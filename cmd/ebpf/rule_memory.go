package ebpf

import (
	"fmt"
	"os"
	"sync/atomic"
	"syscall"
	"unsafe"

	cilium "github.com/cilium/ebpf"
)

// sharedRuleMemory is owned by ruleMutex, including unmapping during Close.
// Only unreachable, exclusively reserved versions may be initialized here.
// The sole live PDR write is an aligned, one-way count fence.
// The subsequent locked descriptor publication makes the completed image
// visible; retired slots still require the ordinary kernel reader grace.
// Linux array mappings: https://docs.kernel.org/bpf/map_array.html
// Publication ordering: https://docs.kernel.org/core-api/wrappers/memory-barriers.html
// The mapping has explicit ownership rather than a garbage-collected lifetime.
type sharedRuleMemory struct {
	object            *cilium.Map
	data              []byte
	valueSize, stride uint64
	entries           uint32
}

func newSharedRuleMemory(object *cilium.Map, nativeSize uintptr) (*sharedRuleMemory, error) {
	info, err := object.Info()
	if err != nil {
		return nil, err
	}
	if info.Type != cilium.Array || uint64(info.ValueSize) != uint64(nativeSize) {
		return nil, fmt.Errorf("rule array layout: native %d, kernel %d", nativeSize, info.ValueSize)
	}
	stride := (uint64(info.ValueSize) + 7) &^ uint64(7)
	page := uint64(os.Getpagesize())
	length := (stride*uint64(info.MaxEntries) + page - 1) &^ (page - 1)
	if length == 0 || length > uint64(^uint(0)>>1) {
		return nil, fmt.Errorf("rule mapping size %d is unavailable", length)
	}
	data, err := mapRuleMemory(object.FD(), int(length))
	if err != nil {
		return nil, err
	}
	if uintptr(unsafe.Pointer(&data[0]))%uintptr(page) != 0 {
		_ = unmapRuleMemory(data)
		return nil, fmt.Errorf("unaligned rule mapping")
	}
	return &sharedRuleMemory{object: object, data: data, valueSize: uint64(info.ValueSize), stride: stride, entries: info.MaxEntries}, nil
}
func (memory *sharedRuleMemory) close() error {
	if memory == nil || memory.data == nil {
		return nil
	}
	if err := unmapRuleMemory(memory.data); err != nil {
		return err
	}
	memory.data = nil
	return nil
}

type sharedRuleValue interface {
	IpEntrypointPdrBucket | IpEntrypointFarInfo
}

func storeSharedRule[T sharedRuleValue](memory *sharedRuleMemory, slot uint32, value *T) error {
	if memory == nil || memory.data == nil || memory.object.FD() < 0 {
		return fmt.Errorf("rule mapping is closed: %w", syscall.EBADF)
	}
	size := uint64(unsafe.Sizeof(*value))
	if slot == 0 || slot >= memory.entries || size != memory.valueSize {
		return fmt.Errorf("invalid rule mapping slot %d or layout %d", slot, size)
	}
	offset := uint64(slot) * memory.stride
	copy(memory.data[offset:offset+size], unsafe.Slice((*byte)(unsafe.Pointer(value)), int(size)))
	return nil
}

// Validate before publication. A transaction pins the mapping under ruleMutex,
// then Close drains its grace callbacks before unmapping it.
func (m *sharedRuleMemory) urr(id uint32) (*IpEntrypointUrrInfo, error) {
	if m == nil || m.data == nil {
		return nil, fmt.Errorf("URR mapping is closed: %w", syscall.EBADF)
	}
	if id == 0 || id >= m.entries || m.stride != 16 || m.valueSize != 16 {
		return nil, fmt.Errorf("invalid URR slot %d or layout", id)
	}
	return (*IpEntrypointUrrInfo)(unsafe.Pointer(&m.data[uint64(id)*m.stride])), nil
}

// TS 29.244 V20.2.0 §§5.2.2.2.1, 8.2.44. The two directions are independent
// live samples. Only after producer grace is the pair a final measurement.
func (v *IpEntrypointUrrInfo) load() UrrInfo {
	return UrrInfo{UplinkVolume: atomic.LoadUint64(&v.Ul), DownlinkVolume: atomic.LoadUint64(&v.Dl)}
}

// Only initialize an unreachable slot or reset one after producer grace.
func (v *IpEntrypointUrrInfo) store(c UrrInfo) {
	atomic.StoreUint64(&v.Ul, c.UplinkVolume)
	atomic.StoreUint64(&v.Dl, c.DownlinkVolume)
}

// FencePDRs commits the forwarding cut before returning. The session allocator
// is shared by every endpoint. CheckPDRPlan excludes foreign keys and prefix
// overlaps, so even a multi-PDR bucket belongs to exactly one local SEID.
// TS 29.244 V20.2.0 §§6.2.6.2.2, 6.2.8.2–3.
func (b *BpfObjects) FencePDRs(owners []uint64) (<-chan error, error) {
	b.ruleMutex.Lock()
	defer b.ruleMutex.Unlock()
	if b.ruleClosed || b.grace == nil || b.bucketMemory == nil {
		return nil, fmt.Errorf("rule maps are not loaded")
	}
	m := b.bucketMemory
	for _, owner := range owners {
		for key := range b.ruleKeys.owners[owner] {
			image, ok := b.ruleImages[key]
			if !ok || image.owner != owner || image.slot == 0 || image.slot >= m.entries {
				return nil, fmt.Errorf("invalid PDR ownership for session %d", owner)
			}
			offset := uint64(image.slot) * m.stride
			bucket := (*IpEntrypointPdrBucket)(unsafe.Pointer(&m.data[offset]))
			if bucket.Info.SessionId != owner {
				return nil, fmt.Errorf("PDR slot %d belongs to another session", image.slot)
			}
			atomic.StoreUint32(&bucket.Info.Count, 0)
			image.fenced = true
			b.ruleImages[key] = image
		}
	}
	if b.rulePoison != nil {
		return nil, b.rulePoison
	}
	if err := b.grace.failure(); err != nil {
		return nil, err
	}
	done := make(chan error, 1)
	b.grace.enqueue(graceWork{done: done})
	return done, nil
}
