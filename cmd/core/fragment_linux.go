// SPDX-License-Identifier: Apache-2.0

package core

import (
	"encoding/binary"
	"time"

	"github.com/gomaja-labs/go-eupf/cmd/ebpf"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

var fragmentEvictions = promauto.NewCounter(prometheus.CounterOpts{
	Name: "upf_tunnel_fragment_evictions_total",
	Help: "Incomplete outer datagrams dropped from a full reassembly table",
})

// TS 29.281 V19.2.0 §4.2.5. Bound both storage and work before replaying
// a complete G-PDU. A single worker owns this table and its clock.
const (
	fragmentCapacity = 256
	fragmentRate     = 4096
	fragmentLimit    = 64
	fragmentLifetime = 15 * time.Second // RFC 791 §3.2, measured from first arrival
)

type fragmentKey struct {
	ingress, id uint32
	src, dst    [16]byte
	v6          bool
}

type fragment struct {
	key              fragmentKey
	header, data     []byte
	offset, previous int
	next, ecn        byte
	more             bool
}

type assembly struct {
	arrived  time.Time
	deadline time.Time
	// RFC 815 §2. Track the complement of the holes in eight-byte blocks.
	// A single short block is allowed only at the end of the datagram.
	blocks                     [(ebpf.ReassemblyFrameSize + 511) / 512]uint64
	payload                    [ebpf.ReassemblyFrameSize]byte
	header                     []byte
	next, ecn                  byte
	count, received, high, end int
	rejected                   bool
}

type fragmentTable struct {
	entries   map[fragmentKey]*assembly
	reset     time.Time
	remaining int
}

func newFragmentTable() *fragmentTable {
	return &fragmentTable{entries: make(map[fragmentKey]*assembly)}
}

func (t *fragmentTable) expire(now time.Time) {
	for k, a := range t.entries {
		if !now.Before(a.deadline) {
			delete(t.entries, k)
		}
	}
}

// IPv4 and IPv6 have different lifetimes. Prefer an expired entry between
// sweeps, then evict by first arrival regardless of the remaining lifetime.
func (t *fragmentTable) makeRoom(now time.Time) {
	var oldest fragmentKey
	var first *assembly
	for k, a := range t.entries {
		if !now.Before(a.deadline) {
			delete(t.entries, k)
			return
		}
		if first == nil || a.arrived.Before(first.arrived) {
			oldest, first = k, a
		}
	}
	delete(t.entries, oldest)
	fragmentEvictions.Inc()
}

// RFC 791 §§3.1–3.2, Errata 6356. IHL may vary between fragments.
// The checksum covers the current header, including any IPv4 options.
func fragmentChecksum(b []byte, sum uint32) uint16 {
	for len(b) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(b))
		b = b[2:]
	}
	if len(b) > 0 {
		sum += uint32(b[0]) << 8
	}
	for sum > 65535 {
		sum = (sum & 65535) + (sum >> 16)
	}
	return ^uint16(sum)
}

func parseOuterFragment(ingress uint32, frame []byte) (fragment, bool) {
	var f fragment
	f.key.ingress = ingress
	if len(frame) < 34 || ingress == 0 {
		return f, false
	}
	ip := frame[14:]
	switch binary.BigEndian.Uint16(frame[12:]) {
	case 0x0800:
		ihl := int(ip[0]&15) * 4
		length := int(binary.BigEndian.Uint16(ip[2:]))
		if ip[0]>>4 != 4 || ihl < 20 || length < ihl || length > len(ip) || ip[9] != 17 || fragmentChecksum(ip[:ihl], 0) != 0 {
			return f, false
		}
		bits := binary.BigEndian.Uint16(ip[6:])
		// RFC 6864 §4: MF or a nonzero offset identifies a fragment even with DF set.
		if bits&0x3fff == 0 || bits&0x8000 != 0 {
			return f, false
		}
		copy(f.key.src[:], ip[12:16])
		copy(f.key.dst[:], ip[16:20])
		f.key.id = uint32(binary.BigEndian.Uint16(ip[4:]))
		f.offset = int(bits&0x1fff) * 8
		f.more = bits&0x2000 != 0
		f.next = 17
		f.ecn = ip[1] & 3
		f.header = frame[:14+ihl]
		f.data = ip[ihl:length]
		return f, true
	case 0x86dd:
		if len(ip) < 48 || ip[0]>>4 != 6 {
			return f, false
		}
		length := 40 + int(binary.BigEndian.Uint16(ip[4:]))
		if length > len(ip) {
			return f, false
		}
		// RFC 8200 §§4.5, 4.8, Errata 5945 and 5256. Offset zero starts
		// immediately after Fragment, including any following extensions.
		previous, pos := 6, 40
		for range 8 {
			if pos+8 > length {
				return f, false
			}
			switch ip[previous] {
			case 0, 43, 60:
				previous, pos = pos, pos+(int(ip[pos+1])+1)*8
			case 44:
				bits := binary.BigEndian.Uint16(ip[pos+2:])
				if bits&0xfff9 == 0 {
					return f, false
				} // RFC 6946 §4: atomic, unrelated to any queue
				f.key.v6 = true
				copy(f.key.src[:], ip[8:24])
				copy(f.key.dst[:], ip[24:40])
				f.key.id = binary.BigEndian.Uint32(ip[pos+4:])
				f.offset = int(bits & 0xfff8)
				f.more = bits&1 != 0
				f.next = ip[pos]
				f.previous = 14 + previous
				f.ecn = (ip[1] >> 4) & 3
				f.header = frame[:14+pos]
				f.data = ip[pos+8 : length]
				return f, true
			default:
				return f, false
			}
		}
	}
	return f, false
}

// RFC 7112 §5 and RFC 1858 §3 (updated by RFC 3128 §3). Never infer
// transport ports from a later fragment. Only a complete UDP header qualifies.
func fragmentUDP(data []byte, next byte) []byte {
	for range 8 {
		if len(data) < 8 {
			return nil
		}
		size := 0
		switch next {
		case 17:
			if binary.BigEndian.Uint16(data[2:]) != 2152 {
				return nil
			}
			return data
		case 60:
			size = (int(data[1]) + 1) * 8
		case 51:
			size = (int(data[1]) + 2) * 4
		default:
			return nil
		}
		if size > len(data) {
			return nil
		}
		next, data = data[0], data[size:]
	}
	return nil
}

func (t *fragmentTable) accept(ingress uint32, frame []byte, now time.Time) []byte {
	if !now.Before(t.reset) {
		t.reset = now.Add(time.Second)
		t.remaining = fragmentRate
		t.expire(now)
	}
	if t.remaining == 0 {
		return nil
	}
	t.remaining--
	f, ok := parseOuterFragment(ingress, frame)
	if !ok {
		return nil
	}
	a := t.entries[f.key]
	if a != nil && !now.Before(a.deadline) {
		delete(t.entries, f.key)
		a = nil
	}
	if a == nil {
		if len(t.entries) >= fragmentCapacity {
			t.makeRoom(now)
		}
		lifetime := fragmentLifetime
		if f.key.v6 {
			lifetime = 60 * time.Second // RFC 8200 §4.5
		}
		a = &assembly{arrived: now, deadline: now.Add(lifetime), next: f.next}
		t.entries[f.key] = a
	}
	if a.rejected {
		return nil
	}
	if !a.insert(f) {
		// RFC 5722 §4, Errata 3089. Block replacement heads until the
		// original deadline or eviction of this key.
		a.rejected = true
		return nil
	}
	if a.end == 0 || a.received != a.end || a.header == nil {
		return nil
	}
	delete(t.entries, f.key)
	return a.complete(f.key.v6)
}

func (a *assembly) insert(f fragment) bool {
	end := f.offset + len(f.data)
	if len(f.data) == 0 || len(f.header)+end > len(a.payload) || f.next != a.next || a.count >= fragmentLimit ||
		(f.more && len(f.data)%8 != 0) || (a.end != 0 && (!f.more || end >= a.end)) ||
		(!f.more && end <= a.high) {
		return false
	}
	if f.offset == 0 {
		if fragmentUDP(f.data, f.next) == nil {
			return false
		}
		a.header = append([]byte(nil), f.header...)
		if f.key.v6 {
			a.header[f.previous] = f.next
		}
	}
	if end+len(a.header) > len(a.payload) {
		return false
	}
	for i := f.offset / 8; i*8 < end; i++ {
		mask := uint64(1) << (i % 64)
		if a.blocks[i/64]&mask != 0 {
			return false
		}
		a.blocks[i/64] |= mask
	}
	// RFC 3168 §5.3. Preserve CE and reject a mix with non-ECN traffic.
	a.ecn |= 1 << f.ecn
	if a.ecn&1 != 0 && a.ecn != 1 {
		return false
	}
	copy(a.payload[f.offset:], f.data)
	a.count++
	a.received += len(f.data)
	a.high = max(a.high, end)
	if !f.more {
		a.end = end
	}
	return true
}

func (a *assembly) complete(v6 bool) []byte {
	if len(a.header)+a.end > len(a.payload) {
		return nil
	}
	udp := fragmentUDP(a.payload[:a.end], a.next)
	if len(udp) < 16 || udp[9] != 255 {
		return nil
	}
	length := int(binary.BigEndian.Uint16(udp[4:]))
	if length < 16 || length > len(udp) {
		return nil
	}
	// Reuse the production GTP and UDPv6 validators. For UDPv4 check a
	// nonzero checksum over the UDP length, excluding any IP surplus.
	ip := a.header[14:]
	if v6 {
		binary.BigEndian.PutUint16(ip[4:], uint16(len(ip)-40+a.end))
		if a.ecn&8 != 0 {
			ip[1] |= 0x30
		}
	} else {
		if binary.BigEndian.Uint16(udp[6:]) != 0 {
			sum := uint32(^fragmentChecksum(ip[12:20], 0)) + 17 + uint32(length)
			if fragmentChecksum(udp[:length], sum) != 0 {
				return nil
			}
		}
		binary.BigEndian.PutUint16(ip[2:], uint16(len(ip)+a.end))
		ip[6], ip[7], ip[10], ip[11] = 0, 0, 0, 0
		if a.ecn&8 != 0 {
			ip[1] |= 3
		}
		binary.BigEndian.PutUint16(ip[10:], fragmentChecksum(ip, 0))
	}
	return append(a.header, a.payload[:a.end]...)
}
