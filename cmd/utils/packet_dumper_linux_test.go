//go:build linux

package utils

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
)

func TestPacketDumperNonOwnedVolume(t *testing.T) {
	if os.Getenv("EUPF_TEST_CAPTURE_VOLUME") == "1" {
		dumper, err := NewPacketDumper("dumps", 1, 1024, 1)
		if err != nil {
			t.Fatal(err)
		}
		dumper.Close(false)
		return
	}
	if os.Geteuid() != 0 {
		t.Skip("requires root to run the capture writer as UID 1000")
	}
	root, err := os.MkdirTemp("", "capture-volume-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	if err := os.Chmod(root, 0755); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "dumps")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(dir, 0, 1000); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0770); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("/proc/self/exe", "-test.run=^TestPacketDumperNonOwnedVolume$")
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "EUPF_TEST_CAPTURE_VOLUME=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 1000, Gid: 1000}}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("capture startup as UID 1000: %v\n%s", err, out)
	}
	if !bytes.Contains(out, []byte(`"level":"warn"`)) || !bytes.Contains(out, []byte(`"path":"dumps"`)) {
		t.Errorf("missing volume permission warning: %s", out)
	}
	info, err := os.Stat(filepath.Join(dir, "trace.pcap"))
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0600 {
		t.Errorf("capture mode %o, want 0600", got)
	}
}
