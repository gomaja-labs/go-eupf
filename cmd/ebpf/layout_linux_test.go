package ebpf

import (
	"reflect"
	"strings"
	"testing"
	"unsafe"

	cilium "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/gomaja-labs/go-eupf/cmd/config"
	"golang.org/x/sys/unix"
)

// Check the actual map values in the embedded ELF, including nested PDRs,
// array strides and the explicit padding emitted by bpf2go.
func TestBTFMapValueABI(t *testing.T) {
	spec, err := LoadIpEntrypoint()
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]any{
		"buffer_anchors":           IpEntrypointBufferAnchor{},
		"buffer_bindings":          IpEntrypointBufferBinding{},
		"buffer_continuation_stat": IpEntrypointBufferContinuationCounters{},
		"buffer_pending_packet":    IpEntrypointBufferPending{},
		"buffer_pool":              IpEntrypointBufferPool{},
		"buffer_request":           IpEntrypointBufferRequest{},
		"buffer_states":            IpEntrypointBufferFar{},
		"pdr_buckets":              IpEntrypointPdrBucket{},
		"pdr_map_teid_ip4":         IpEntrypointPdrIndex{},
		"pdr_map_downlink_ip4":     IpEntrypointPdrIndex{},
		"pdr_map_downlink_ip6":     IpEntrypointIpv6PdrIndex{},
		"far_map":                  IpEntrypointFarInfo{},
		"qer_map":                  IpEntrypointQerInfo{},
		"urr_map":                  IpEntrypointUrrInfo{},
		"upf_ext_stat":             IpEntrypointUpfStatistic{},
		"upf_route_stat":           IpEntrypointRouteStat{},
	} {
		t.Run(name, func(t *testing.T) {
			m := spec.Maps[name]
			if m == nil || m.Value == nil {
				t.Fatalf("missing BTF for %s", name)
			}
			typ := reflect.TypeOf(value)
			if uintptr(m.ValueSize) != typ.Size() {
				t.Errorf("map value size %d, Go %d", m.ValueSize, typ.Size())
			}
			checkBTFLayout(t, name, m.Value, typ)
		})
	}
}

func checkBTFLayout(t *testing.T, path string, typ btf.Type, goType reflect.Type) {
	t.Helper()
	size, err := btf.Sizeof(typ)
	if err != nil || uintptr(size) != goType.Size() {
		t.Fatalf("%s size BTF=%d Go=%d err=%v", path, size, goType.Size(), err)
	}
	switch c := btf.UnderlyingType(typ).(type) {
	case *btf.Array:
		if goType.Kind() != reflect.Array || goType.Len() != int(c.Nelems) {
			t.Fatalf("%s expected array of %d, got %v", path, c.Nelems, goType)
		}
		checkBTFLayout(t, path+"[]", c.Type, goType.Elem())
	case *btf.Struct:
		if goType.Kind() != reflect.Struct {
			t.Fatalf("%s expected struct, got %v", path, goType)
		}
		fields := make(map[string]reflect.StructField)
		for i := range goType.NumField() {
			field := goType.Field(i)
			if field.Name != "_" {
				fields[strings.ToLower(field.Name)] = field
			}
		}
		if len(fields) != len(c.Members) {
			t.Fatalf("%s member count BTF=%d Go=%d", path, len(c.Members), len(fields))
		}
		for _, member := range c.Members {
			field, ok := fields[strings.ReplaceAll(strings.ToLower(member.Name), "_", "")]
			if !ok {
				t.Fatalf("%s missing field %s", path, member.Name)
			}
			if member.BitfieldSize != 0 || uintptr(member.Offset) != field.Offset*8 {
				t.Errorf("%s.%s bit offset BTF=%d Go=%d", path, member.Name, member.Offset, field.Offset*8)
			}
			checkBTFLayout(t, path+"."+member.Name, member.Type, field.Type)
		}
	}
}

// Admission and continuation share the live program's maps and .bss.
func TestMarkingSharedABI(t *testing.T) {
	// The ring reader decodes these native-endian fields before the Ethernet frame.
	var record IpEntrypointTunnelRecord
	if unsafe.Offsetof(record.Ingress) != 0 || unsafe.Offsetof(record.Kind) != 4 ||
		unsafe.Offsetof(record.Length) != 8 || unsafe.Offsetof(record.Egress) != 12 || unsafe.Offsetof(record.Frame) != 16 {
		t.Fatal("tunnel record offsets differ from the ring reader")
	}
	live, err := LoadIpEntrypoint()
	if err != nil {
		t.Fatal(err)
	}
	admission, err := LoadBufferAdmission()
	if err != nil {
		t.Fatal(err)
	}
	continuation, err := LoadBufferEntrypoint()
	if err != nil {
		t.Fatal(err)
	}
	for i, spec := range []*cilium.CollectionSpec{live, admission, continuation} {
		t.Run([]string{"live", "admission", "continuation"}[i], func(t *testing.T) {
			for name, value := range map[string]any{
				"far_map":               IpEntrypointFarInfo{},
				"qer_map":               IpEntrypointQerInfo{},
				"upf_ext_stat":          IpEntrypointUpfStatistic{},
				"buffer_pending_packet": IpEntrypointBufferPending{},
				"buffer_request":        IpEntrypointBufferRequest{},
				"upf_route_stat":        IpEntrypointRouteStat{},
				"tunnel_budgets":        IpEntrypointTunnelBudget{},
				"tunnel_scratch":        IpEntrypointTunnelRecord{},
			} {
				m := spec.Maps[name]
				if m == nil || m.Value == nil {
					t.Fatalf("missing BTF for %s", name)
				}
				checkBTFLayout(t, name, m.Value, reflect.TypeOf(value))
			}
			for name, key := range map[string]any{"protected_ip4": IpEntrypointIpv4PrefixKey{}, "protected_ip6": IpEntrypointIpv6PdrKey{}, "interface_roles": uint32(0)} {
				m := spec.Maps[name]
				capacity := uint32(config.MaxProtectedPrefixes)
				if name == "interface_roles" {
					capacity = config.MaxInterfaceRoles
				}
				if m == nil || m.MaxEntries != capacity || m.ValueSize != 1 {
					t.Fatalf("unexpected map definition for %s", name)
				}
				checkBTFLayout(t, name, m.Key, reflect.TypeOf(key))
			}
			var cfg *btf.Struct
			if i == 2 {
				checkBTFLayout(t, "buffer_rendered", spec.Maps["buffer_rendered"].Value, reflect.TypeOf(renderResult{}))
			}
			if err := spec.Types.TypeByName("dataplane_config", &cfg); err != nil {
				t.Fatal(err)
			}
			checkBTFLayout(t, "global_config", cfg, reflect.TypeOf(IpEntrypointDataplaneConfig{}))
		})
	}
}

func TestURRMappingABI(t *testing.T) {
	spec, err := LoadIpEntrypoint()
	if err != nil {
		t.Fatal(err)
	}
	m := spec.Maps["urr_map"]
	if m == nil || m.Type != cilium.Array || m.Flags&unix.BPF_F_MMAPABLE == 0 || m.KeySize != 4 || m.ValueSize != 16 {
		t.Fatalf("expected a mmapable 16-byte URR array, got %v", m)
	}
	var v IpEntrypointUrrInfo
	if unsafe.Offsetof(v.Ul) != 0 || unsafe.Offsetof(v.Dl) != 8 || unsafe.Sizeof(v) != 16 {
		t.Fatal("URR atomic counters must be on 8-byte boundaries")
	}
	checkBTFLayout(t, "urr_map", m.Value, reflect.TypeOf(v))
}

func TestPDRFenceMappingABI(t *testing.T) {
	for _, load := range []func() (*cilium.CollectionSpec, error){LoadIpEntrypoint, LoadBufferAdmission, LoadBufferEntrypoint} {
		spec, err := load()
		if err != nil {
			t.Fatal(err)
		}
		m := spec.Maps["pdr_buckets"]
		var bucket IpEntrypointPdrBucket
		if m == nil || m.Type != cilium.Array || m.Flags&unix.BPF_F_MMAPABLE == 0 || m.ValueSize%8 != 0 || unsafe.Offsetof(bucket.Info)+unsafe.Offsetof(bucket.Info.Count) != 24 {
			t.Fatal("unaligned PDR fence mapping")
		}
		checkBTFLayout(t, "pdr_buckets", m.Value, reflect.TypeOf(bucket))
		index := spec.Maps["pdr_map_downlink_ip6"]
		if index == nil || index.Type != cilium.LPMTrie || index.KeySize != 20 || index.ValueSize != 4 {
			t.Fatalf("expected 32-bit LPM slot, got %v", index)
		}
	}
}

func TestGTPErrorBudgetLayout(t *testing.T) {
	spec, err := LoadIpEntrypoint()
	if err != nil {
		t.Fatal(err)
	}
	m := spec.Maps["gtp_error_budget"]
	if m == nil || m.Type != cilium.LRUHash || m.MaxEntries != 4096 || m.KeySize != 17 || m.ValueSize != 8 {
		t.Fatalf("expected a bounded per-address diagnostic budget, got %v", m)
	}
	checkBTFLayout(t, m.Name, m.Key, reflect.TypeOf(IpEntrypointGtpPeer{}))
	total := spec.Maps["gtp_error_total"]
	if total == nil || total.Type != cilium.Array || total.MaxEntries != 1 || total.KeySize != 4 || total.ValueSize != 8 {
		t.Fatalf("expected one shared diagnostic deadline, got %v", total)
	}
}

func TestQERMapTypeDiagnostic(t *testing.T) {
	if _, err := ListQerMapContents(&cilium.Map{}); err == nil || !strings.Contains(err.Error(), "array") {
		t.Fatalf("expected array map diagnostic, got %v", err)
	}
}
