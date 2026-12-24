package ebpf

import (
	"os"
	"sync"
	"testing"
	"time"
	"unsafe"
)

func TestURRFinalReadSurvivesClosedDescriptor(t *testing.T) {
	b := loadDatapath(t)
	runDatapath(t, b, gtpDatapath(t, udpDatapath(t, false), nil, 0x30, false))
	journal, err := b.BeginRuleTransaction(0)
	if err != nil {
		t.Fatal(err)
	}
	tx := journal.(*ruleTransaction)
	defer func() { _ = tx.Rollback() }()
	if err := tx.DetachRule(3, 1); err != nil {
		t.Fatal(err)
	}
	var final UrrInfo
	if err := tx.DeferUsage(1, func(info UrrInfo) { final = info }); err != nil {
		t.Fatal(err)
	}
	// The map and its mapping outlive the descriptor. Any lookup or clear
	// syscall during reclamation would now fail.
	if err := b.UrrMap.Close(); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-tx.UsageCompletion():
		if err != nil || final.UplinkVolume != 32 || final.DownlinkVolume != 0 {
			t.Fatalf("final counters %+v, %v", final, err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no final usage")
	}
	if got, err := b.GetUrr(1); err != nil || got != (UrrInfo{}) {
		t.Fatalf("retired slot %+v, %v", got, err)
	}
}

func TestURRMappingConcurrentReadUpdate(t *testing.T) {
	b := loadDatapath(t)
	packet := gtpDatapath(t, udpDatapath(t, false), nil, 0x30, false)
	const n = 128
	var wg sync.WaitGroup
	wg.Go(func() {
		for range n {
			if _, _, err := b.UpfIpEntrypointFunc.Test(packet); err != nil {
				t.Error(err)
				return
			}
		}
	})
	wg.Go(func() {
		for range n {
			if err := b.UpdateUrr(1, UrrInfo{VolumeThreshold: 80}); err != nil {
				t.Error(err)
				return
			}
		}
	})
	var last uint64
	for range n {
		v, err := b.GetUrr(1)
		if err != nil || v.UplinkVolume < last || v.UplinkVolume%32 != 0 || v.DownlinkVolume != 0 {
			t.Errorf("invalid live counters %+v after %d, %v", v, last, err)
			break
		}
		last = v.UplinkVolume
	}
	wg.Wait()
	if got, err := b.GetUrr(1); err != nil || got.UplinkVolume != n*32 {
		t.Fatalf("live counters %+v, %v", got, err)
	}
	journal, err := b.BeginRuleTransaction(0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = journal.Rollback() }()
	if err := journal.(*ruleTransaction).DeferUsage(^uint32(0), func(UrrInfo) {}); err == nil {
		t.Fatal("invalid slot escaped precommit validation")
	}
}

func TestURRCompletionIndependentOfSlotCleanup(t *testing.T) {
	b := loadDatapath(t)
	controller, err := b.BeginRuleTransaction(0)
	if err != nil {
		t.Fatal(err)
	}
	tx := controller.(*ruleTransaction)
	defer func() { _ = tx.Rollback() }()
	entered, resume := make(chan struct{}), make(chan struct{})
	defer close(resume)
	tx.retired = append(tx.retired, func() error { close(entered); <-resume; return nil })
	if err := tx.DetachRule(3, 1); err != nil {
		t.Fatal(err)
	}
	if err := tx.DeferUsage(1, func(UrrInfo) {}); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("cleanup not started")
	}
	select {
	case err := <-tx.UsageCompletion():
		if err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatal("final usage waited for unrelated slot cleanup after grace")
	}
}

// Exercise both Go atomic operations on an unreachable slot. Concurrent
// producers in the kernel are invisible to the Go race detector.
func TestURRMappingAtomicAccess(t *testing.T) {
	b := loadDatapath(t)
	m := b.urrMemory
	page := os.Getpagesize()
	if len(m.data)%page != 0 || uintptr(unsafe.Pointer(&m.data[0]))%uintptr(page) != 0 {
		t.Fatal("mapping is not page aligned")
	}
	slot, err := m.urr(m.entries - 1)
	if err != nil {
		t.Fatal(err)
	}
	const mask = uint64(0xfedcba9876543210)
	var wg sync.WaitGroup
	wg.Go(func() {
		for range 4096 {
			slot.store(UrrInfo{UplinkVolume: mask, DownlinkVolume: ^mask})
			slot.store(UrrInfo{})
		}
	})
	for range 4096 {
		got := slot.load()
		if got.UplinkVolume != 0 && got.UplinkVolume != mask || got.DownlinkVolume != 0 && got.DownlinkVolume != ^mask {
			t.Errorf("torn counter: %+v", got)
			break
		}
	}
	wg.Wait()
}
