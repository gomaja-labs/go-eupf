//go:build linux

package ebpf

import (
	"errors"
	"net"
	"testing"
)

func TestKernelPDRPlanChecksOwnershipCapacityAndPrefixes(t *testing.T) {
	b := NewBpfObjects()
	b.SetPdrMapSize(2)
	if err := b.Load(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := b.Close(); err != nil {
			t.Error(err)
		}
	})
	for id := uint32(1); id <= 2; id++ {
		if err := b.PutPdrUplink(id, PdrInfo{SessionID: 100 + uint64(id), PdrID: 1, FarId: 1}); err != nil {
			t.Fatal(err)
		}
	}
	check := func(name string, owner uint64, keys []PDRKey, want error) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			err := b.CheckPDRPlan(owner, keys)
			if !errors.Is(err, want) {
				t.Fatalf("error=%v want=%v", err, want)
			}
		})
	}
	check("foreign_TEID", 9, []PDRKey{{ID: 1, Lookup: TunnelKey(1)}}, ErrKeyOwned)
	check("key_map_capacity", 9, []PDRKey{{ID: 1, Lookup: TunnelKey(3)}}, ErrRuleCapacity)
	check("replacement_final_capacity", 101, []PDRKey{{ID: 1, Lookup: TunnelKey(3)}}, nil)
	var crowded []PDRKey
	for id := uint32(1); id <= MaxPDRsPerKey+1; id++ {
		crowded = append(crowded, PDRKey{ID: id, Lookup: TunnelKey(1)})
	}
	check("per_key_capacity", 101, crowded, ErrRuleCapacity)
	if err := b.PutPdrDownlink(net.ParseIP("2001:db8::1"), PdrInfo{SessionID: 101, PdrID: 1, UEIPv6Mask: net.CIDRMask(64, 128)}); err != nil {
		t.Fatal(err)
	}
	ueKey := func(ip string, bits int) PDRLookupKey {
		key, err := UEKey(net.ParseIP(ip), bits)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	check("foreign_prefix", 9, []PDRKey{{ID: 1, Lookup: ueKey("2001:db8::2", 128)}}, ErrKeyOwned)
	check("overlapping_final_prefixes", 101, []PDRKey{{ID: 1, Lookup: ueKey("2001:db8::", 64)}, {ID: 2, Lookup: ueKey("2001:db8::2", 128)}}, ErrUnsupportedRuleContent)
	// Preflight must never have changed the kernel's original key ownership.
	for key := uint32(1); key <= 2; key++ {
		var value IpEntrypointPdrInfo
		if err := pdrLookupTest(b, b.PdrMapTeidIp4)(key, &value); err != nil || value.SessionId != 100+uint64(key) {
			t.Fatalf("preflight changed key %d: %+v %v", key, value, err)
		}
	}
}

func TestCanonicalPDRPlanRollback(t *testing.T) {
	b := loadDatapath(t)
	oldIP, nextIP := net.ParseIP("2001:db8:1::1"), net.ParseIP("2001:db8:2::2")
	old, err := UEKey(oldIP, 64)
	if err != nil {
		t.Fatal(err)
	}
	next, err := UEKey(nextIP, 64)
	if err != nil {
		t.Fatal(err)
	}
	info := PdrInfo{PdrID: 4, SessionID: 55, FarId: 1}
	if err := b.PutPdrDownlink(oldIP, info); err == nil {
		t.Fatal("IPv6 publication without mask defaulted to a host")
	}
	if err := b.PutPDR(old, info); err != nil {
		t.Fatal(err)
	}
	for _, missing := range []bool{true, false} {
		controller, err := b.BeginRuleTransaction(55)
		if err != nil {
			t.Fatal(err)
		}
		tx := controller.(*ruleTransaction)
		t.Cleanup(func() { _ = tx.Rollback() })
		wanted := next
		if missing {
			wanted = old
		}
		if err := tx.CheckPDRPlan(55, []PDRKey{{4, wanted}}); err != nil {
			t.Fatal(err)
		}
		if err := tx.DeletePdrDownlink(oldIP, 55, 4); err == nil {
			t.Fatal("IPv6 delete without mask defaulted to a host")
		}
		if err := tx.PutPDR(next, info); err != nil {
			t.Fatal(err)
		}
		if err := tx.DeletePDR(old, 55, 4); err != nil {
			t.Fatal(err)
		}
		failure := errors.New("fail second publication")
		writes := 0
		tx.beforeWrite = func() error {
			writes++
			if writes == 3 { // Fill the bucket, publish the new slot, then fail removal.
				return failure
			}
			return nil
		}
		err = tx.Commit()
		if missing {
			var plan *PDRPlanError
			if writes != 0 || !errors.As(err, &plan) || plan.ID != 4 {
				t.Fatalf("missing binding escaped preflight: %v writes=%d", err, writes)
			}
		} else if !errors.Is(err, failure) {
			t.Fatalf("expected failure after publishing new key: %v", err)
		}
		if err := tx.Rollback(); err != nil {
			t.Fatal(err)
		}
		if got, err := b.LookupDownlinkPDR(oldIP); err != nil || got.Count != 1 || got.Entries[0].PdrId != 4 {
			t.Fatalf("lost original PDR: %v", err)
		}
		if _, err := b.LookupDownlinkPDR(nextIP); !isKeyAbsent(err) {
			t.Fatalf("new prefix survived rollback: %v", err)
		}
	}
}
