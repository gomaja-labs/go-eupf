package config

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

func TestPeerBindingsSources(t *testing.T) {
	const peers = `[{"node_id":"CP.Example","addresses":["192.0.2.0/24","2001:db8::1"]},{"node_id":"::ffff:192.0.2.1","addresses":["::ffff:192.0.2.10"]}]`
	for _, kind := range []string{"yaml", "json", "env", "flag"} {
		t.Run(kind, func(t *testing.T) {
			v := newCommonConfig()
			flags := pflag.NewFlagSet("", pflag.ContinueOnError)
			flags.String("pfcp-peers", "[]", "")
			if err := v.BindPFlag("pfcp_peers", flags.Lookup("pfcp-peers")); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "env":
				v.SetEnvPrefix("UPF")
				v.AutomaticEnv()
				t.Setenv("UPF_PFCP_PEERS", peers)
			case "flag":
				if err := flags.Set("pfcp-peers", peers); err != nil {
					t.Fatal(err)
				}
			default:
				v.SetConfigType(kind)
				data := "pfcp_peers: " + peers
				if kind == "json" {
					data = `{"pfcp_peers":` + peers + "}"
				}
				if err := v.ReadConfig(strings.NewReader(data)); err != nil {
					t.Fatal(err)
				}
			}
			var c UpfConfig
			if err := unmarshalConfiguration(v, &c); err != nil {
				t.Fatal(err)
			}
			if err := c.ValidatePFCP(); err != nil {
				t.Fatal(err)
			}
			rules, err := c.PFCPPeerBindings()
			if err != nil || len(rules["cp.example"]) != 2 || !rules["192.0.2.1"][0].Contains(netip.MustParseAddr("192.0.2.10")) {
				t.Fatalf("bindings %v: %v", rules, err)
			}
			clone := c.Clone()
			clone.PfcpPeers[0].Addresses[0] = "changed"
			if c.PfcpPeers[0].Addresses[0] != "192.0.2.0/24" {
				t.Fatal("clone shares peer addresses")
			}
		})
	}
}

func TestInvalidPeerBindings(t *testing.T) {
	for _, node := range []string{"", "::ffff:0.0.0.0", "::ffff:224.0.0.1", "::ffff:192.0.2.1%lo", "..", "cp..example", "cp:8805", "192.0.2.333", "fe80::1%lo", "-cp.example", "cp example", strings.Repeat("x", 64) + ".test"} {
		c := UpfConfig{PfcpPeers: []PFCPPeerConfig{{NodeID: node, Addresses: []string{"192.0.2.1"}}}}
		if c.ValidatePFCP() == nil {
			t.Errorf("accepted node %q", node)
		}
	}
	for _, inputs := range [][]string{nil, {""}, {"bad"}, {"fe80::1%lo"}, {"::ffff:192.0.2.1/90"}, {"192.0.2.1/33"}, {"192.0.2.1", "::ffff:192.0.2.1"}, {"192.0.2.1/32", "::ffff:192.0.2.1/128"}, {"192.0.2.1/24", "192.0.2.0/24"}} {
		c := UpfConfig{PfcpPeers: []PFCPPeerConfig{{NodeID: "cp.example", Addresses: inputs}}}
		if c.ValidatePFCP() == nil {
			t.Errorf("accepted %v", inputs)
		}
	}
	for _, data := range []string{`null`, `{}`, `[{"node_id":"cp.example","addresses":["127.0.0.1"],"typo":1}]`, `[{"node_id":"CP","addresses":["::1"]},{"node_id":"cp","addresses":["::1"]}]`} {
		v := viper.New()
		v.Set("pfcp_peers", data)
		var c UpfConfig
		if unmarshalConfiguration(v, &c) == nil && c.ValidatePFCP() == nil {
			t.Errorf("accepted %s", data)
		}
	}
}

func TestNativePeerListNull(t *testing.T) {
	for _, tc := range []struct {
		file, content string
		invalid       bool
	}{
		{"null.yaml", "pfcp_peers: null", true}, {"implicit.yml", "PFCP_PEERS:", true}, {"null.json", `{"pfcp_peers":null}`, true},
		{"empty.yaml", "pfcp_peers: []", false}, {"empty.json", `{"pfcp_peers":[]}`, false}, {"omitted.json", "{}", false},
	} {
		t.Run(tc.file, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), tc.file)
			if err := os.WriteFile(path, []byte(tc.content), 0600); err != nil {
				t.Fatal(err)
			}
			v := newCommonConfig()
			flags := pflag.NewFlagSet("", pflag.ContinueOnError)
			flags.String("pfcp-peers", "[]", "")
			if err := v.BindPFlag("pfcp_peers", flags.Lookup("pfcp-peers")); err != nil {
				t.Fatal(err)
			}
			v.SetConfigFile(path)
			err := readConfig(v, true)
			if (err != nil) != tc.invalid || (err != nil && !strings.Contains(err.Error(), "pfcp_peers")) {
				t.Fatalf("file decode: %v", err)
			}
			if !tc.invalid {
				var c UpfConfig
				if err := unmarshalConfiguration(v, &c); err != nil || len(c.PfcpPeers) != 0 {
					t.Fatalf("empty list: %v", err)
				}
			}
		})
	}
}

func FuzzPFCPPeerBinding(f *testing.F) {
	f.Add("5gc.example", "2001:db8::1/64")
	f.Add("::ffff:192.0.2.1", "::ffff:192.0.2.0/120")
	f.Add("bad..example", "192.0.2.0/33")
	f.Fuzz(func(t *testing.T, id, addr string) {
		c := UpfConfig{PfcpPeers: []PFCPPeerConfig{{NodeID: id, Addresses: []string{addr}}}}
		peers, err := c.PFCPPeerBindings()
		if err != nil {
			return
		}
		if len(peers) != 1 {
			t.Fatalf("missing binding for %q", id)
		}
		for name, prefixes := range peers {
			if name == "" || len(prefixes) != 1 || !prefixes[0].IsValid() || prefixes[0].Addr().Is4In6() || prefixes[0] != prefixes[0].Masked() {
				t.Fatalf("invalid policy %v", peers)
			}
		}
	})
}
