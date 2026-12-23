//go:build linux

package ebpf

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	cilium "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

func TestBufferBackgroundPreparationDoesNotHoldClose(t *testing.T) {
	b := loadBufferContinuationDatapath(t)
	done := b.StartBufferPrograms(context.Background())
	started := time.Now()
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	if delay := time.Since(started); delay > time.Second {
		t.Fatalf("Close waited for verifier: %s", delay)
	}
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("private loader did not finish")
	}
	b.renderMutex.Lock()
	defer b.renderMutex.Unlock()
	if b.admissionCollection != nil || b.renderCollection != nil {
		t.Fatal("background load installed after close")
	}
	if b.prepareError == nil || strings.Contains(b.prepareError.Error(), "bad file descriptor") {
		t.Fatalf("private loader lost its input descriptors: %v", b.prepareError)
	}
}

func TestBufferCanceledPreparationDoesNotInstall(t *testing.T) {
	b := loadBufferContinuationDatapath(t)
	before := b.UpfIpEntrypointFunc
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	<-b.StartBufferPrograms(ctx)
	if b.UpfIpEntrypointFunc != before || b.admissionCollection != nil || b.renderCollection != nil {
		t.Fatal("canceled load changed live forwarding")
	}
	if _, err := b.BufferKernelIngressProgram(); err == nil {
		t.Fatal("canceled preparation returned output")
	}
	// Starting again must return the same terminal result, without a retry.
	<-b.StartBufferPrograms(context.Background())
	if b.UpfIpEntrypointFunc != before {
		t.Fatal("failed load retried")
	}
}

func TestCloseDataPlaneLinksSynchronizesWithBufferPreparation(t *testing.T) {
	iface, err := net.InterfaceByName("lo")
	if err != nil {
		t.Fatalf("resolve lo: %v", err)
	}
	for _, tc := range []struct {
		name  string
		delay time.Duration
	}{
		{name: "immediate", delay: 0},
		{name: "mid_preparation", delay: 250 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := loadBufferContinuationDatapath(t)
			var links []link.Link
			if err := b.EditDataPlaneLinks(&links, func(program *cilium.Program) error {
				l, err := link.AttachXDP(link.XDPOptions{
					Program:   program,
					Interface: iface.Index,
					Flags:     link.XDPGenericMode,
				})
				if err != nil {
					return err
				}
				links = append(links, l)
				return nil
			}); err != nil {
				t.Fatalf("attach loopback XDP link: %v", err)
			}
			done := b.StartBufferPrograms(context.Background())
			if tc.delay > 0 {
				// Sleep without reading done so CloseDataPlaneLinks itself must
				// synchronize against installBufferEntrypoint under renderMutex.
				time.Sleep(tc.delay)
			}
			if err := b.CloseDataPlaneLinks(&links); err != nil {
				t.Fatalf("close dataplane links: %v", err)
			}
			if len(links) != 0 {
				t.Fatalf("expected detached link slice to be cleared, got %d", len(links))
			}
			select {
			case <-done:
			case <-time.After(15 * time.Second):
				t.Fatal("background buffer preparation did not finish")
			}
		})
	}
}
