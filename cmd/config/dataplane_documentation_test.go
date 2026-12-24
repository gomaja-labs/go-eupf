package config

import (
	"net"
	"os"
	"strings"
	"testing"

	"github.com/spf13/pflag"
)

func TestDataplaneStartupDefaults(t *testing.T) {
	initConfigFixture(t, "{}\n")
	var c UpfConfig
	if err := c.Unmarshal(); err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if len(c.InterfaceName) != 0 || c.XDPAttachMode != "generic" {
		t.Fatalf("attachment defaults: %v %s", c.InterfaceName, c.XDPAttachMode)
	}
	if c.N3Address != "127.0.0.1" || c.N9Address != c.N3Address {
		t.Fatalf("local address defaults: %s/%s", c.N3Address, c.N9Address)
	}
	if !c.TraceIn || !c.TraceOut || c.TraceBlocked || c.IP6RaSupport {
		t.Fatalf("XDP switch defaults: in=%v out=%v blocked=%v RA=%v", c.TraceIn, c.TraceOut, c.TraceBlocked, c.IP6RaSupport)
	}
	if c.Ip6RaPrefix != "2a03:d000:29a0:509::/64" {
		t.Fatalf("RA prefix default: %s", c.Ip6RaPrefix)
	}
	if len(c.GtpPeer) != 0 || c.GtpEchoInterval != 60 || c.TraceMaxDumpFiles != 10 || c.TraceMaxDumpSize != 10485760 || c.TraceMaxDumpPackets != 100000 {
		t.Fatal("GTP path or dump defaults differ from the documented values")
	}
	if c.S1UAddress != "127.0.0.1" || c.S5S8Address != "127.0.0.1" || c.PAAddress != "127.0.0.1" {
		t.Fatalf("Sxa/Sxb defaults: %s/%s/%s", c.S1UAddress, c.S5S8Address, c.PAAddress)
	}
}

func TestTunnelMarkingSettings(t *testing.T) {
	initConfigFixture(t, `n3_ipv6_address: "2001:db8::1"
n9_ipv6_address: "2001:db8::2"
gtp_ecn_peers: ["192.0.2.3", "2001:db8::3"]
qci_dscp_mapping: {"0": 0, "201": 187}
`)
	var c UpfConfig
	if err := c.Unmarshal(); err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if !c.ECNCapable(net.ParseIP("192.0.2.3")) || !c.ECNCapable(net.ParseIP("2001:db8:0::3")) || c.ECNCapable(net.ParseIP("192.0.2.4")) {
		t.Fatalf("unexpected peer selection from %v", c.GTPECNPeers)
	}
	for _, tc := range []struct {
		key, want uint8
		present   bool
	}{{0, 0, true}, {9, 0, false}, {201, 184, true}} {
		if got, ok := c.GetDscpMarkByQci(tc.key); got != tc.want || ok != tc.present {
			t.Errorf("key %d: DSCP octet %d, present=%t", tc.key, got, ok)
		}
	}
}

func TestDataplaneDocumentedValueValidation(t *testing.T) {
	for _, tc := range []struct {
		name  string
		edit  func(*UpfConfig)
		valid bool
	}{
		{"generic", func(c *UpfConfig) { c.XDPAttachMode = "generic" }, true},
		{"native", func(c *UpfConfig) { c.XDPAttachMode = "native" }, true},
		{"offload", func(c *UpfConfig) { c.XDPAttachMode = "offload" }, true},
		{"unknown mode", func(c *UpfConfig) { c.XDPAttachMode = "auto" }, false},
		{"N3 hostname", func(c *UpfConfig) { c.N3Address = "upf.example" }, false},
		{"N9 IPv6", func(c *UpfConfig) { c.N9Address = "2001:db8::1" }, false},
		{"missing N9 IPv6", func(c *UpfConfig) { c.N3IPv6Address = "2001:db8::1" }, false},
		{"multicast N3 IPv6", func(c *UpfConfig) { c.N3IPv6Address, c.N9IPv6Address = "ff02::1", "2001:db8::1" }, false},
		{"ECN hostname", func(c *UpfConfig) { c.GTPECNPeers = []string{"peer.example"} }, false},
		{"QCI leading zero", func(c *UpfConfig) { c.Qci2DscpMapping = map[string]int{"09": 184} }, false},
		{"QCI overflow", func(c *UpfConfig) { c.Qci2DscpMapping = map[string]int{"256": 0} }, false},
		{"DS octet overflow", func(c *UpfConfig) { c.Qci2DscpMapping = map[string]int{"1": 256} }, false},
		{"advertised N3 hostname", func(c *UpfConfig) { c.N3AdvertisedAddress = "upf.example" }, false},
		{"advertised 5G IPv6", func(c *UpfConfig) { c.N3AdvertisedAddress5G = "2001:db8::1" }, false},
		{"advertised N9 hostname", func(c *UpfConfig) { c.N9AdvertisedAddress = "upf.example" }, false},
		{"S1U IPv6", func(c *UpfConfig) { c.S1UAddress = "2001:db8::1" }, false},
		{"S5S8 hostname", func(c *UpfConfig) { c.S5S8Address = "upf.example" }, false},
		{"PA IPv6", func(c *UpfConfig) { c.PAAddress = "2001:db8::1" }, false},
		{"empty Sxa Sxb", func(c *UpfConfig) { c.S1UAddress, c.S5S8Address, c.PAAddress = "", "", "" }, true},
		{"IPv6 prefix 48", func(c *UpfConfig) { c.Ip6RaPrefix = "2001:db8::/48" }, true},
		{"IPv6 prefix 64 enabled", func(c *UpfConfig) { c.IP6RaSupport = true; c.Ip6RaPrefix = "2001:db8::/64" }, true},
		{"IPv4 prefix disabled", func(c *UpfConfig) { c.IP6RaSupport = false; c.Ip6RaPrefix = "192.0.2.0/24" }, false},
		{"missing prefix disabled", func(c *UpfConfig) { c.IP6RaSupport = false; c.Ip6RaPrefix = "" }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := validLimitsConfig()
			tc.edit(&c)
			if err := c.Validate(); (err == nil) != tc.valid {
				t.Fatalf("valid=%v, error=%v", tc.valid, err)
			}
		})
	}
}

func TestAdvertisedAddressDocumentationExample(t *testing.T) {
	doc, err := os.ReadFile("../../docs/advertised-addresses.md")
	if err != nil {
		t.Fatal(err)
	}
	_, example, ok := strings.Cut(string(doc), "```yaml\n")
	if !ok {
		t.Fatal("advertised-address YAML example missing")
	}
	example, _, _ = strings.Cut(example, "```")
	initConfigFixture(t, example)
	var c UpfConfig
	if err := c.Unmarshal(); err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	c.N3Address, c.N9Address = "192.0.2.20", "192.0.2.21"
	c.RefreshDerivedAdvertisedAddresses()
	if c.N3AdvertisedAddress != "198.51.100.10" || c.N3AdvertisedAddress5G != "198.51.100.10" || c.N9AdvertisedAddress != "198.51.100.11" {
		t.Fatalf("explicit example addresses changed: %s/%s/%s", c.N3AdvertisedAddress, c.N3AdvertisedAddress5G, c.N9AdvertisedAddress)
	}
}

func TestIngressSettings(t *testing.T) {
	initConfigFixture(t, "interface_name: [eth0, eth1]\ninterface_roles: {eth0: [n3, n9], eth1: [n6]}\nprotected_prefixes: [192.0.2.0/24, '2001:db8::/64']\n")
	var c UpfConfig
	if err := c.Unmarshal(); err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestIngressSettingsSources(t *testing.T) {
	for _, source := range []string{"file", "env", "flag"} {
		t.Run(source, func(t *testing.T) {
			const roles = `{"N3.100":["n3","n9"],"eth1":["n6"]}`
			const prefixes = "192.0.2.0/24,2001:db8::/64"
			path := initConfigFixture(t, "interface_name: [N3.100, eth1]\ninterface_roles: "+roles+"\nprotected_prefixes: ["+prefixes+"]\n")
			commonConfigV = newCommonConfig()
			if source != "file" {
				if err := os.WriteFile(path, []byte("interface_name: [N3.100, eth1]\ninterface_roles: {eth1: [n9]}\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if source == "env" {
				t.Setenv("UPF_INTERFACE_ROLES", roles)
				t.Setenv("UPF_PROTECTED_PREFIXES", prefixes)
			}
			if source == "flag" {
				if err := pflag.Set("interface-roles", roles); err != nil {
					t.Fatal(err)
				}
				if err := pflag.Set("protected-prefixes", prefixes); err != nil {
					t.Fatal(err)
				}
			}
			if err := initCommonConfig(); err != nil {
				t.Fatal(err)
			}
			check := func() {
				t.Helper()
				var c UpfConfig
				if err := c.Unmarshal(); err != nil {
					t.Fatal(err)
				}
				masks, err := c.InterfaceRoleMasks()
				if err != nil || masks["N3.100"] != RoleN3|RoleN9 || masks["eth1"] != RoleN6 || strings.Join(c.ProtectedPrefixes, ",") != prefixes {
					t.Fatalf("roles=%v networks=%v error=%v", c.InterfaceRoles, c.ProtectedPrefixes, err)
				}
				copied := c.Clone()
				copied.InterfaceRoles["eth1"][0] = "n3"
				copied.ProtectedPrefixes[0] = "changed"
				if c.InterfaceRoles["eth1"][0] != "n6" || c.ProtectedPrefixes[0] != "192.0.2.0/24" {
					t.Fatal("shared policy snapshot")
				}
			}
			check()
			if source == "file" {
				var c UpfConfig
				if err := c.UpdateFile(map[string]any{"logging_level": "warn"}); err != nil {
					t.Fatal(err)
				}
				if err := commonConfigV.ReadInConfig(); err != nil {
					t.Fatal(err)
				}
				check()
			}
		})
	}
}

func TestInvalidIngressSettings(t *testing.T) {
	for _, raw := range []string{
		"interface_roles: null", "interface_roles: []", "interface_roles: {eth0: n3}",
		"interface_roles: {eth0: []}", "interface_roles: {eth0: [n3, n3]}",
		"interface_roles: {eth0: [n4]}", "interface_roles: {other: [n6]}",
		"interface_roles: {eth0: [n3], eth1: [n6]}", "protected_prefixes: null",
		"protected_prefixes: [192.0.2.1/24]", "protected_prefixes: [bad]",
		"protected_prefixes: ['::ffff:192.0.2.0/120']", "protected_prefixes: ['::/0', '::/0']",
	} {
		v := newCommonConfig()
		v.SetConfigType("yaml")
		if err := v.ReadConfig(strings.NewReader("interface_name: [eth0]\n" + raw + "\n")); err != nil {
			continue
		}
		var c UpfConfig
		if err := unmarshalConfiguration(v, &c); err != nil {
			continue
		}
		_, roles := c.InterfaceRoleMasks()
		_, prefixes := c.ProtectedNetworks()
		if roles == nil && prefixes == nil {
			t.Errorf("accepted %s", raw)
		}
	}
}
