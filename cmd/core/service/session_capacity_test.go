package service

import (
	"errors"
	"sync"
	"testing"
)

func TestSessionCapacityBoundariesAndIdempotentRelease(t *testing.T) {
	manager, _ := NewResourceManager("", 1)
	for _, limit := range []uint32{0, MaxResourcePoolSize + 1} {
		if err := manager.SetSessionCapacity(limit); err == nil {
			t.Fatal("invalid capacity accepted", limit)
		}
	}
	if err := manager.SetSessionCapacity(1); err != nil {
		t.Fatal(err)
	}
	if err := manager.AdmitSession(0); err == nil {
		t.Fatal("zero session accepted")
	}
	if err := manager.AdmitSession(1); err != nil {
		t.Fatal(err)
	}
	if err := manager.AdmitSession(1); !errors.Is(err, ErrResourceCollision) {
		t.Fatal("duplicate admission", err)
	}
	if err := manager.AdmitSession(2); !errors.Is(err, ErrResourceExhausted) {
		t.Fatal("maximum exceeded", err)
	}
	if err := manager.SetSessionCapacity(2); err == nil {
		t.Fatal("live capacity changed")
	}
	if err := manager.SetSessionCapacity(1); err != nil {
		t.Fatal("same endpoint capacity rejected", err)
	}
	manager.ReleaseSession(99)
	if err := manager.AdmitSession(2); !errors.Is(err, ErrResourceExhausted) {
		t.Fatal("unknown completion freed another slot", err)
	}
	manager.ReleaseSession(1)
	manager.ReleaseSession(1)
	if err := manager.AdmitSession(2); err != nil {
		t.Fatal(err)
	}
	if err := manager.AdmitSession(3); !errors.Is(err, ErrResourceExhausted) {
		t.Fatal("double completion freed another slot", err)
	}
	var absent *ResourceManager
	if err := absent.AdmitSession(1); !errors.Is(err, ErrResourceExhausted) {
		t.Fatal(err)
	}
}

func TestIdlePeersLeaveSessionHeadroom(t *testing.T) {
	manager := new(ResourceManager)
	if err := manager.SetSessionCapacity(1024); err != nil {
		t.Fatal(err)
	}
	active := manager.SessionPeer(nil)
	idle := make([]*SessionShare, 1023)
	for i := range idle {
		idle[i] = manager.SessionPeer(nil)
	}
	for id := uint64(1); id <= 896; id++ {
		if err := manager.AdmitSessionFor(id, active); err != nil {
			t.Fatalf("active peer session %d: %v", id, err)
		}
	}
	if err := manager.AdmitSessionFor(897, active); !errors.Is(err, ErrResourceExhausted) {
		t.Fatalf("active peer entered reserve: %v", err)
	}
	// With 1,024 peers the equal share is one, even in the reserve.
	for i, peer := range idle[:128] {
		if err := manager.AdmitSessionFor(897+uint64(i), peer); err != nil {
			t.Fatalf("reserved slot %d: %v", i, err)
		}
		if i == 0 {
			if err := manager.AdmitSessionFor(898, peer); !errors.Is(err, ErrResourceExhausted) {
				t.Fatalf("peer took a second reserved slot: %v", err)
			}
		}
	}
	if err := manager.AdmitSessionFor(1025, idle[128]); !errors.Is(err, ErrResourceExhausted) {
		t.Fatalf("global limit exceeded: %v", err)
	}
}

func TestConcurrentSessionAdmissionsRespectCapacity(t *testing.T) {
	manager, _ := NewResourceManager("", 1)
	if err := manager.SetSessionCapacity(7); err != nil {
		t.Fatal(err)
	}
	accepted := make(chan uint64, 128)
	var group sync.WaitGroup
	for id := uint64(1); id <= 128; id++ {
		group.Go(func() {
			err := manager.AdmitSession(id)
			if err == nil {
				accepted <- id
			} else if !errors.Is(err, ErrResourceExhausted) {
				t.Error(err)
			}
		})
	}
	group.Wait()
	close(accepted)
	if len(accepted) != 7 {
		t.Fatalf("admitted %d, want 7", len(accepted))
	}
	for id := range accepted {
		manager.ReleaseSession(id)
	}
	for id := uint64(1); id <= 7; id++ {
		if err := manager.AdmitSession(id); err != nil {
			t.Fatal("released capacity leaked", err)
		}
	}
}

func TestDefaultSessionCapacityMatchesStandaloneConfiguration(t *testing.T) {
	manager, _ := NewResourceManager("", 1)
	for id := uint64(1); id <= 65535; id++ {
		if err := manager.AdmitSession(id); err != nil {
			t.Fatal(id, err)
		}
	}
	if err := manager.AdmitSession(65536); !errors.Is(err, ErrResourceExhausted) {
		t.Fatal("default capacity exceeded", err)
	}
}
