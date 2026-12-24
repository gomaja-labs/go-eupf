package ebpf

import (
	"errors"
	"net"
	"testing"

	"github.com/gopacket/gopacket/layers"
)

func TestIPv6BucketPublicationAndFence(t *testing.T) {
	b := loadBufferContinuationDatapath(t)
	ip := net.ParseIP("2001:db8::2")
	prefix := IpEntrypointIpv6PdrKey{PrefixLength: 64, Address: [16]byte(net.ParseIP("2001:db8::"))}
	p := PdrInfo{SessionID: 42, PdrID: 1, FarId: 3, UEIPv6Mask: net.CIDRMask(64, 128), NotifyFlag: true}
	if err := b.PutDownlinkPdrIp6(ip, p); err != nil {
		t.Fatal(err)
	}
	slot := func() uint32 {
		t.Helper()
		var id uint32
		if err := b.PdrMapDownlinkIp6.Lookup(prefix, &id); err != nil || id == 0 {
			t.Fatalf("trie slot %d: %v", id, err)
		}
		return id
	}
	first := slot()
	p.PdrID = 2
	if err := b.PutDownlinkPdrIp6(net.ParseIP("2001:db8::3"), p); err != nil {
		t.Fatal(err)
	}
	second := slot()
	if first == second {
		t.Fatal("shared prefix was edited in place")
	}
	assertBucket := func(count uint32) {
		t.Helper()
		got, err := b.LookupDownlinkPDR(ip)
		if err != nil || got.Count != count || got.SessionId != 42 || got.Entries[0].Pdr.FarId != 3 {
			t.Fatalf("downlink bucket owner=%d count=%d err=%v", got.SessionId, got.Count, err)
		}
	}
	assertBucket(2)
	other := p
	other.SessionID = 43
	if err := b.PutDownlinkPdrIp6(ip, other); !errors.Is(err, ErrKeyOwned) {
		t.Fatalf("foreign owner accepted: %v", err)
	}
	other.UEIPv6Mask = net.CIDRMask(128, 128)
	if err := b.PutDownlinkPdrIp6(ip, other); !errors.Is(err, ErrKeyOwned) {
		t.Fatalf("foreign overlap accepted: %v", err)
	}
	var covering IpEntrypointPdrInfo
	if err := b.lookupPDR(b.PdrMapDownlinkIp6, IpEntrypointIpv6PdrKey{PrefixLength: 128, Address: [16]byte(ip)}, &covering, true); !isKeyAbsent(err) {
		t.Fatalf("covering prefix mistaken for exact key: %v", err)
	}
	p.PdrID, p.FarId = 1, 2
	journal, err := b.BeginRuleTransaction(42)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = journal.Rollback() }()
	if err := journal.UpdateDownlinkPdrIp6(ip, p); err != nil {
		t.Fatal(err)
	}
	if err := journal.(*ruleTransaction).flushPDRs(); err != nil {
		t.Fatal(err)
	}
	if slot() == second {
		t.Fatal("modified bucket did not replace descriptor")
	}
	if err := journal.Rollback(); err != nil {
		t.Fatal(err)
	}
	if slot() != second {
		t.Fatal("rollback lost original slot")
	}
	assertBucket(2)
	other.NotifyFlag = false
	if err := b.PutDownlinkPdrIp6(net.ParseIP("2001:db8:1::1"), other); err != nil {
		t.Fatal(err)
	}
	frame := ethernetDatapath(t, layers.EthernetTypeIPv6, udpDatapath(t, true))
	if action, _ := runDatapath(t, b, frame); action == 1 || action == 0 {
		t.Fatalf("no forwarding control, action %d", action)
	}
	ready, err := b.FencePDRs([]uint64{42})
	if err != nil || ready == nil {
		t.Fatalf("missing grace: %v", err)
	}
	assertBucket(0)
	if action, _ := runDatapath(t, b, frame); action != 1 {
		t.Fatalf("fenced destination action=%d", action)
	}
	if err := <-ready; err != nil {
		t.Fatal(err)
	}
	retained, err := b.LookupDownlinkPDR(net.ParseIP("2001:db8:1::1"))
	if err != nil || retained.Count != 1 || retained.SessionId != 43 {
		t.Fatal("silenced another session", err)
	}
	for _, id := range []uint32{1, 2} {
		if err := b.DeleteDownlinkPdrIp6(ip, 42, id, 64); err != nil {
			t.Fatal(err)
		}
		if id == 1 {
			if got, err := b.LookupDownlinkPDR(ip); err != nil || got.Count != 0 {
				t.Fatal("partial cleanup reopened a fenced bucket", err)
			}
		}
	}
	if _, err := b.LookupDownlinkPDR(ip); !isKeyAbsent(err) {
		t.Fatalf("lost deletion journal for a fenced notification bucket: %v", err)
	}
}

func TestFenceStopsBufferedRetry(t *testing.T) {
	b := loadBufferContinuationDatapath(t)
	ip := net.ParseIP("2001:db8::2")
	if err := b.PutDownlinkPdrIp6(ip, PdrInfo{PdrID: 9, SessionID: 42, FarId: 3, UEIPv6Mask: net.CIDRMask(128, 128)}); err != nil {
		t.Fatal(err)
	}
	if err := b.UpdateFar(3, FarInfo{Action: 2, OuterHeaderCreation: 1, Teid: 200, RemoteIP: 0x020112c6, BufferSessionID: 42, BufferCookie: 7}); err != nil {
		t.Fatal(err)
	}
	record := BufferRecord{SessionID: 42, PDRID: 9, Cookie: 7, Sequence: 1, Kind: 2, Packet: ethernetDatapath(t, layers.EthernetTypeIPv6, udpDatapath(t, true))}
	if out, err := b.RenderBufferedPacket(record, 3); err != nil || out.Action != 4 {
		t.Fatalf("forwarding control %d: %v", out.Action, err)
	}
	ready, err := b.FencePDRs([]uint64{42})
	if err != nil || ready == nil {
		t.Fatal("missing grace", err)
	}
	for _, seq := range []uint64{1, 2} {
		record.Sequence = seq
		if out, err := b.RenderBufferedPacket(record, 3); err != nil || out.Action != 1 {
			t.Fatalf("fenced render %d action=%d: %v", seq, out.Action, err)
		}
	}
	if err := <-ready; err != nil {
		t.Fatal(err)
	}
}
