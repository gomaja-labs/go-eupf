//go:build linux

package ebpf

import (
	"errors"
	"net"
	"sync"
	"testing"
)

func TestPDRReserveCoversLargestTransactionAndRetirementBatch(t *testing.T) {
	b := NewBpfObjects()
	b.SetPdrMapSize(128)
	b.SetFarMapSize(4)
	b.SetQerMapSize(4)
	b.SetUrrMapSize(4)
	b.SetBufferCapacity(4, 4)
	if err := b.Load(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := b.Close(); err != nil {
			t.Error(err)
		}
	})
	info, err := b.PdrBuckets.Info()
	if err != nil {
		t.Fatal(err)
	}
	// Three full maps plus two batches of 64 dual-stack PDRs.
	if info.MaxEntries != 641 {
		t.Fatalf("reserve is not bounded by transaction fanout: %d slots", info.MaxEntries)
	}
	write := func(owner uint64, far uint32) error {
		tx, err := b.BeginRuleTransaction(owner)
		if err != nil {
			return err
		}
		for id := uint32(1); id <= 64; id++ {
			pdr := PdrInfo{SessionID: owner, PdrID: id, FarId: far}
			if owner > 2 {
				err = tx.PutPdrUplink(uint32(owner-3)*64+id, pdr)
			} else {
				err = tx.PutPdrDownlink(net.IP{198, 51, byte(owner), byte(id)}, pdr)
				if err == nil {
					ip := net.ParseIP("2001:db8::")
					ip[14], ip[15] = byte(owner), byte(id)
					pdr.UEIPv6Mask = net.CIDRMask(128, 128)
					err = tx.PutDownlinkPdrIp6(ip, pdr)
				}
			}
			if err != nil {
				return errors.Join(err, tx.Rollback())
			}
		}
		if err := tx.Commit(); err != nil {
			return errors.Join(err, tx.Rollback())
		}
		return nil
	}
	for owner := uint64(1); owner <= 4; owner++ {
		if err := write(owner, 1); err != nil {
			t.Fatal(err)
		}
	}
	entered, resume := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(resume) })
	signal := sync.OnceFunc(func() { close(entered) })
	t.Cleanup(unblock)
	original := b.grace.synchronize
	b.grace.synchronize = func() error { signal(); <-resume; return original() }
	if err := write(1, 2); err != nil {
		t.Fatal("first full transaction", err)
	}
	<-entered
	if err := write(2, 2); err != nil {
		t.Fatal("transaction could not overlap one full retirement batch", err)
	}
	if err := write(3, 2); !errors.Is(err, ErrRuleCapacity) {
		t.Fatal("stalled readers did not apply bounded backpressure", err)
	}
	var old IpEntrypointPdrInfo
	if err := b.LookupUplinkPDR(1, &old); err != nil || old.Entries[0].Pdr.FarId != 1 {
		t.Fatal("failed transaction changed the original version", err)
	}
	unblock()
	if err := <-b.graceBarrierForTest(); err != nil {
		t.Fatal(err)
	}
	if err := write(3, 2); err != nil {
		t.Fatal("retirement did not restore full-transaction capacity", err)
	}
	if err := <-b.graceBarrierForTest(); err != nil {
		t.Fatal(err)
	}
	b.grace.synchronize = original
}
