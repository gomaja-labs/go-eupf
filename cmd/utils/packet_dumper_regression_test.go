package utils

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/gopacket/gopacket/pcapgo"
)

func TestPacketDumperClosePreservesQueuedPackets(t *testing.T) {
	path := t.TempDir() + string(os.PathSeparator)
	dumper, err := NewPacketDumper(path, 1, 1024*1024, 100)
	if err != nil {
		t.Fatal(err)
	}
	dumper.DumpRawIn(netip.MustParseAddrPort("192.0.2.1:8805"), netip.MustParseAddrPort("192.0.2.2:8805"), []byte{1, 2, 3})
	// Exercise the same shutdown order as TestPacketDumper_RunWrite.
	dumper.Close(false)
	dumper.Write()
	f, err := os.Open(filepath.Join(path, "trace.pcap"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	r, err := pcapgo.NewNgReader(f, pcapgo.NgReaderOptions{WantMixedLinkType: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.ReadPacketData(); err != nil {
		t.Errorf("queued packet missing from closed capture (reported count %d): %v", dumper.GetPacketsWritten(), err)
	}
}

func TestCaptureModesAndNonblockingOverflow(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "pcaps")
	d, err := NewPacketDumper(dir, 1, 1024, 1)
	if err != nil {
		t.Fatal(err)
	}
	d.enqueue(t.Context(), PacketToWrite{})
	d.enqueue(t.Context(), PacketToWrite{})
	d.Close(false)
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 2 {
		t.Fatalf("rotation: %v %v", files, err)
	}
	check := func(path string, want os.FileMode) {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Errorf("%s mode %o, want %o", path, got, want)
		}
	}
	check(dir, 0700)
	for _, f := range files {
		check(filepath.Join(dir, f.Name()), 0600)
	}
	drops := func() float64 {
		families, err := prometheus.DefaultGatherer.Gather()
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range families {
			if f.GetName() == "upf_pcap_drops_total" {
				return f.GetMetric()[0].GetCounter().GetValue()
			}
		}
		return 0
	}
	stalled := &PacketDumper{writeC: make(chan PacketToWrite, 1)}
	before := drops()
	done := make(chan struct{})
	go func() {
		for range 4 {
			stalled.enqueue(t.Context(), PacketToWrite{})
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("capture producer stalled behind a full queue")
	}
	if n := drops() - before; n != 3 {
		t.Fatalf("dropped %v, want 3", n)
	}
}
