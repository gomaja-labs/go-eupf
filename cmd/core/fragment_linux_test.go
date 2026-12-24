// SPDX-License-Identifier: Apache-2.0

package core

import (
	"encoding/binary"
	"testing"
	"time"
)

// A zero IPv4 UDP checksum is legal. The tunnel has an eight-octet test T-PDU.
func fragment4(id, offset uint16, more bool, size int) []byte {
	b := make([]byte, 34+size)
	b[12] = 8
	ip := b[14:]
	ip[0] = 0x45
	ip[8] = 64
	ip[9] = 17
	ip[12] = 1
	ip[16] = 2
	binary.BigEndian.PutUint16(ip[2:], uint16(len(ip)))
	binary.BigEndian.PutUint16(ip[4:], id)
	bits := offset / 8
	if more {
		bits |= 0x2000
	}
	binary.BigEndian.PutUint16(ip[6:], bits)
	if offset == 0 {
		copy(ip[20:], []byte{0, 1, 8, 104, 0, 24, 0, 0, 0x30, 255, 0, 8, 0, 0, 0, 1})
	}
	binary.BigEndian.PutUint16(ip[10:], fragmentChecksum(ip[:20], 0))
	return b
}

func setFragment4Header(frame []byte, src, flags byte) {
	ip := frame[14:34]
	ip[12] = src
	ip[6] |= flags
	ip[10], ip[11] = 0, 0
	binary.BigEndian.PutUint16(ip[10:], fragmentChecksum(ip, 0))
}

func TestOuterFragmentDF(t *testing.T) {
	now := time.Now()
	for _, flags := range []byte{0x40, 0x80, 0xc0} {
		first, last := fragment4(1, 0, true, 16), fragment4(1, 16, false, 8)
		setFragment4Header(first, 1, flags)
		setFragment4Header(last, 1, flags)
		table := newFragmentTable()
		table.accept(1, last, now)
		got := table.accept(1, first, now)
		if flags == 0x40 {
			if len(got) != 58 || fragmentChecksum(got[14:34], 0) != 0 || binary.BigEndian.Uint16(got[20:]) != 0 {
				t.Errorf("DF fragments did not reassemble: %x", got)
			}
		} else if got != nil || len(table.entries) != 0 {
			t.Errorf("reserved bit accepted with flags %#x", flags)
		}
	}
}

func TestOuterFragmentEvictsOldest(t *testing.T) {
	const counter = "upf_tunnel_fragment_evictions_total"
	before, _ := bufferMetricValue(t, counter, "")
	table := newFragmentTable()
	now := time.Now()
	for i := range 256 {
		table.accept(1, fragment4(uint16(i), 16, false, 8), now.Add(time.Duration(i)))
	}
	if len(table.entries) != 256 {
		t.Fatalf("incomplete datagrams = %d", len(table.entries))
	}
	// Peer B reuses an ID still pending for peer A.
	first, last := fragment4(1, 0, true, 16), fragment4(1, 16, false, 8)
	setFragment4Header(first, 2, 0)
	setFragment4Header(last, 2, 0)
	now = now.Add(time.Millisecond)
	table.accept(1, first, now)
	if got := table.accept(1, last, now); len(got) != 58 || got[26] != 2 {
		t.Errorf("second peer blocked: %x", got)
	}
	if len(table.entries) != 255 || table.accept(1, fragment4(0, 0, true, 16), now) != nil {
		t.Error("oldest entry survived eviction")
	}
	if table.accept(1, fragment4(1, 0, true, 16), now) == nil {
		t.Error("next oldest entry lost")
	}
	if after, ok := bufferMetricValue(t, counter, ""); !ok || after-before != 1 {
		t.Errorf("evictions = %v, registered = %v", after-before, ok)
	}
}

func TestOuterFragmentEvictionAcrossFamilies(t *testing.T) {
	now := time.Now()
	before := counterValue(t, fragmentEvictions)
	table := newFragmentTable()
	// IPv6 arrived first but has the later deadline.
	tail := fragment6(24, false, make([]byte, 8))
	table.accept(1, tail, now)
	for i := range fragmentCapacity - 1 {
		table.accept(1, fragment4(uint16(i), 16, false, 8), now.Add(time.Millisecond))
	}
	table.accept(1, fragment4(500, 16, false, 8), now.Add(2*time.Millisecond))
	for key := range table.entries {
		if key.v6 {
			t.Error("oldest entry retained because of its longer lifetime")
		}
	}
	// The periodic sweep precedes expiry by one millisecond.
	table.accept(1, nil, now.Add(fragmentLifetime))
	table.accept(1, tail, now.Add(fragmentLifetime+time.Millisecond))
	if got := counterValue(t, fragmentEvictions) - before; got != 1 {
		t.Errorf("evictions including expiry = %v, want 1", got)
	}
}

func TestSendTunnelExhaustedHopLimit(t *testing.T) {
	for _, ttl := range []byte{0, 1} {
		v4 := fragment4(1, 0, false, 24)
		v4[22] = ttl
		v6 := make([]byte, 14+40+24)
		v6[14], v6[19], v6[20], v6[21] = 0x60, 24, 17, ttl
		copy(v6[54:], v4[34:])
		for _, frame := range [][]byte{v4, v6} {
			if err := sendTunnel(frame, 1); err == nil || err.Error() != "tunnel hop limit exceeded" {
				t.Errorf("IPv%d hop limit %d: %v", frame[14]>>4, ttl, err)
			}
		}
	}
}

func TestSendTunnelRequiresEgress(t *testing.T) {
	if err := sendTunnel(fragment4(1, 0, false, 24), 0); err == nil || err.Error() != "missing tunnel egress interface" {
		t.Fatalf("unbound tunnel: %v", err)
	}
}

func TestOuterFragmentBounds(t *testing.T) {
	now := time.Now()
	first, last := fragment4(1, 0, true, 16), fragment4(1, 16, false, 8)
	for _, bad := range [][]byte{first, fragment4(1, 8, false, 16), fragment4(1, 0, true, 15), fragment4(1, 24, false, 8), fragment4(1, 65528, false, 8)} {
		table := newFragmentTable()
		for _, frame := range [][]byte{first, bad, last, first} {
			if got := table.accept(1, frame, now); got != nil {
				t.Fatalf("accepted conflicting fragments %x", bad)
			}
		}
	}
	table := newFragmentTable()
	table.accept(1, last, now)
	if table.accept(2, first, now) != nil || table.accept(1, first, now.Add(fragmentLifetime)) != nil {
		t.Fatal("joined different interfaces or expired fragments")
	}
	if got := table.accept(1, last, now.Add(fragmentLifetime)); len(got) != 58 || fragmentChecksum(got[14:34], 0) != 0 {
		t.Fatalf("fresh datagram %x", got)
	}
	table = newFragmentTable()
	for i := range fragmentCapacity + 5 {
		table.accept(1, fragment4(uint16(i), 16, false, 8), now)
	}
	if len(table.entries) != fragmentCapacity {
		t.Fatalf("table size %d", len(table.entries))
	}
	table.expire(now.Add(fragmentLifetime))
	if len(table.entries) != 0 {
		t.Fatal("stale entries retained")
	}
	table = newFragmentTable()
	for range fragmentRate {
		table.accept(1, nil, now)
	}
	table.accept(1, first, now)
	if len(table.entries) != 0 {
		t.Fatal("fragment rate not bounded")
	}
}

// Destination Options on both sides of Fragment. The second header is
// included in the offset. The first header's Next Header must be repaired.
func fragment6(offset uint16, more bool, data []byte) []byte {
	b := make([]byte, 70+len(data))
	b[12], b[13] = 0x86, 0xdd
	ip := b[14:]
	ip[0], ip[1], ip[6], ip[7] = 0x60, 0x20, 60, 64
	binary.BigEndian.PutUint16(ip[4:], uint16(len(ip)-40))
	ip[8], ip[24], ip[40], ip[48] = 1, 2, 44, 60
	if more {
		offset |= 1
	}
	binary.BigEndian.PutUint16(ip[50:], offset)
	copy(ip[56:], data)
	return b
}

func TestOuterFragmentIPv6(t *testing.T) {
	now := time.Now()
	data := append([]byte{17, 0, 0, 0, 0, 0, 0, 0}, fragment4(1, 0, true, 16)[34:]...)
	first := fragment6(0, true, data)
	last := fragment6(24, false, make([]byte, 8))
	table := newFragmentTable()
	table.accept(1, last, now)
	table.accept(1, fragment6(0, false, data), now)
	got := table.accept(1, first, now)
	if len(got) != 94 || got[54] != 60 || got[62] != 17 || binary.BigEndian.Uint16(got[18:]) != 40 {
		t.Fatalf("extension repair %x", got)
	}
	for _, bad := range [][]byte{fragment6(16, false, make([]byte, 16)), fragment6(0, true, data[:8]), fragment6(0, true, data[:17])} {
		table = newFragmentTable()
		for _, frame := range [][]byte{first, bad, last} {
			if table.accept(1, frame, now) != nil {
				t.Fatalf("joined overlapping or incomplete IPv6 %x", bad)
			}
		}
	}
	table = newFragmentTable()
	table.accept(1, first, now)
	if table.accept(1, last, now.Add(time.Minute)) != nil {
		t.Fatal("IPv6 reassembly exceeded 60 seconds")
	}
	last[15] = 0
	table = newFragmentTable()
	table.accept(1, last, now)
	first[15] = 0x30
	if table.accept(1, first, now) != nil {
		t.Fatal("promoted non-ECN fragment")
	}
}

func TestOuterFragmentPolicy(t *testing.T) {
	now := time.Now()
	for _, idx := range []int{24, 37, 40, 43} { // IP checksum, port, UDP checksum, GTP message type
		first := fragment4(1, 0, true, 16)
		first[idx] ^= 1
		table := newFragmentTable()
		table.accept(1, first, now)
		if table.accept(1, fragment4(1, 16, false, 8), now) != nil {
			t.Fatalf("bad byte %d accepted", idx)
		}
	}
	table := newFragmentTable()
	for i := 1; i <= fragmentLimit; i++ {
		table.accept(1, fragment4(1, uint16(i*8), true, 8), now)
	}
	table.accept(1, fragment4(1, 0, true, 8), now)
	for _, a := range table.entries {
		if !a.rejected || a.count != fragmentLimit {
			t.Fatal("per-datagram fragment cap")
		}
	}
}
