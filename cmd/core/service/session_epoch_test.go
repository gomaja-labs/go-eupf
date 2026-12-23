package service

import (
	"testing"
	"time"
)

func TestSEIDRecoveryEpoch(t *testing.T) {
	var previous uint64
	for _, epoch := range []int64{0, 1800000000, 1800000001, 0xffffffff} {
		m, err := newResourceManagerAt("", 0, time.Unix(epoch, 0))
		if err != nil {
			t.Fatal(err)
		}
		first := m.NextSessionID()
		if first>>32 == 0 || epoch != 0 && first>>32 != uint64(epoch) || uint32(first) != 2 || first == previous || m.NextSessionID() != first+1 {
			t.Fatalf("epoch %d first SEID %x", epoch, first)
		}
		previous = first
		m.nextSEID.Store(0xfffffffe)
		if last := m.NextSessionID(); last>>32 != first>>32 || uint32(last) != 0xffffffff || m.NextSessionID() != 0 || m.NextSessionID() != 0 {
			t.Fatalf("counter carried into next epoch: %x", last)
		}
	}
}
