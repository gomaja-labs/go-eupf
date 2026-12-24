package ebpf

import (
	"encoding/binary"
	"fmt"
	"math"

	cilium "github.com/cilium/ebpf"
	"github.com/gomaja-labs/go-eupf/cmd/config"
)

// MaxRulesPerSession is the admitted number of rules of each type in a PFCP
// session. A downlink PDR can bind both IPv4 and IPv6.
const MaxRulesPerSession = config.MaxRulesPerSession

// PDRBucketCapacity covers all three live maps, one dual-stack transaction
// and one retiring batch. Smaller maps need at most a full replacement.
func PDRBucketCapacity(keysPerMap uint32) (uint32, error) {
	live := 3 * uint64(keysPerMap)
	reserve := min(live, uint64(4*MaxRulesPerSession))
	total := live + reserve + 1 // Slot zero is never published.
	if keysPerMap == 0 || total > math.MaxUint32 {
		return 0, fmt.Errorf("invalid PDR map capacity %d", keysPerMap)
	}
	return uint32(total), nil
}

func (b *BpfObjects) bucketKey(m *cilium.Map, key interface{}) (uint32, uint32) {
	if m == b.PdrMapTeidIp4 {
		return key.(uint32), 0
	}
	if m == b.PdrMapDownlinkIp6 {
		return key.(IpEntrypointIpv6PdrKey).PrefixLength, 2
	}
	ip := key.([4]byte)
	return binary.LittleEndian.Uint32(ip[:]), 1
}
func (b *BpfObjects) releaseBucket(id uint32) {
	b.bucketMutex.Lock()
	defer b.bucketMutex.Unlock()
	b.bucketIDs.Release(id)
}
func (tx *ruleTransaction) allocateBucket() (uint32, error) {
	b := tx.objects
	id, err := b.nextRuleID(b.bucketIDs, &b.bucketMutex, &tx.capacityDeadline, false)
	if err == nil {
		tx.allocatedBuckets = append(tx.allocatedBuckets, id)
	}
	return id, err
}

// LPM nodes are replaced under kernel RCU. Only the two hash maps use
// BPF_F_LOCK to publish a slot in place.
func (b *BpfObjects) publishSlot(k pdrMutationKey, slot uint32) error {
	if k.m == b.PdrMapDownlinkIp6 {
		return k.m.Put(k.key, &IpEntrypointIpv6PdrIndex{Slot: slot})
	}
	return k.m.Update(k.key, &IpEntrypointPdrIndex{Slot: slot}, cilium.UpdateLock)
}

func (b *BpfObjects) lookupPDR(m *cilium.Map, key any, value *IpEntrypointPdrInfo, exact bool) error {
	var slot uint32
	if m == b.PdrMapDownlinkIp6 {
		var index IpEntrypointIpv6PdrIndex
		if err := m.Lookup(key, &index); err != nil {
			return err
		}
		slot = index.Slot
	} else {
		var index IpEntrypointPdrIndex
		if err := m.Lookup(key, &index); err != nil {
			return err
		}
		slot = index.Slot
	}
	var bucket IpEntrypointPdrBucket
	if err := b.PdrBuckets.Lookup(slot, &bucket); err != nil {
		return err
	}
	k, kind := b.bucketKey(m, key)
	if slot == 0 || bucket.Kind != kind || (kind != 2 && bucket.Key != k) {
		return fmt.Errorf("PDR slot key mismatch")
	}
	// The trie has already matched the address bits. Its covering prefix
	// can be shorter than the query, even when no UE predicate was encoded.
	if exact && kind == 2 && bucket.Key != k {
		return cilium.ErrKeyNotExist
	}
	*value = bucket.Info
	return nil
}

// LookupUplinkPDR copies a stable bucket. Diagnostic callers hold LockRuleSnapshot
// through lookup and decoding, so a retired slot cannot be reused underneath it.
func (b *BpfObjects) LookupUplinkPDR(key uint32, value *IpEntrypointPdrInfo) error {
	return b.lookupPDR(b.PdrMapTeidIp4, key, value, false)
}
