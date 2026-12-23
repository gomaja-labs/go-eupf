package config

import (
	"strings"
	"testing"

	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

func TestPFCPOptionsDecodeAndValidate(t *testing.T) {
	v := viper.New()
	v.SetConfigType("yaml")
	err := v.ReadConfig(strings.NewReader("pfcp_peer_allow_list: [192.0.2.0/24, '2001:db8::1']\npfcp_request_timeout: 2\npfcp_request_retries: 4\npfcp_response_retention: 30\npfcp_max_replay_entries: 128\npfcp_max_associations: 16\nheartbeat_failure_grace: 15\n"))
	if err != nil {
		t.Fatal(err)
	}
	var config UpfConfig
	if err := v.UnmarshalExact(&config); err != nil {
		t.Fatal(err)
	}
	if err := config.ValidatePFCP(); err != nil {
		t.Fatal(err)
	}
	if len(config.PfcpPeerAllowList) != 2 || config.PfcpRequestTimeout != 2 || config.PfcpRequestRetries != 4 || config.PfcpResponseRetention != 30 || config.PfcpMaxReplayEntries != 128 || config.PfcpMaxAssociations != 16 || config.HeartbeatFailureGrace != 15 {
		t.Fatal("incorrect decoded PFCP options")
	}
}

func TestPFCPOptionBounds(t *testing.T) {
	for _, tt := range []struct {
		name   string
		config UpfConfig
		valid  bool
	}{
		{"defaults", UpfConfig{}, true},
		{"bad-peer", UpfConfig{PfcpPeerAllowList: []string{"invalid"}}, false},
		{"bad-prefix", UpfConfig{PfcpPeerAllowList: []string{"192.0.2.0/33"}}, false},
		{"broad-mapped", UpfConfig{PfcpPeerAllowList: []string{"::ffff:192.0.2.1/80"}}, false},
		{"short-retention", UpfConfig{PfcpRequestTimeout: 5, PfcpRequestRetries: 3, PfcpResponseRetention: 19}, false},
		{"exact-retention", UpfConfig{PfcpRequestTimeout: 5, PfcpRequestRetries: 3, PfcpResponseRetention: 20}, true},
		{"retry-bound", UpfConfig{PfcpRequestRetries: 101}, false},
		{"timeout-bound", UpfConfig{PfcpRequestTimeout: 3601}, false},
		{"originated-bound", UpfConfig{PfcpMaxOriginatedRequests: 65537}, false},
		{"memory-too-small", UpfConfig{PfcpReplayMemoryMiB: 15}, false},
		{"memory-too-large", UpfConfig{PfcpReplayMemoryMiB: 1025}, false},
		{"memory-minimum", UpfConfig{PfcpReplayMemoryMiB: 16}, true},
		{"memory-maximum", UpfConfig{PfcpReplayMemoryMiB: 1024}, true},
		{"capacity-bound", UpfConfig{PfcpMaxReplayEntries: 1048577}, false},
		{"association-bound", UpfConfig{PfcpMaxAssociations: 65537}, false},
		{"restoration-zero", UpfConfig{RestorationPeriod: 0}, true},
		{"restoration-max", UpfConfig{RestorationPeriod: 86400}, true},
		{"restoration-bound", UpfConfig{RestorationPeriod: 86401}, false},
		{"grace-bound", UpfConfig{HeartbeatFailureGrace: 86401}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.config.ValidatePFCP(); (err == nil) != tt.valid {
				t.Fatalf("valid=%t err=%v", tt.valid, err)
			}
		})
	}
}

func TestPFCPListenerPeerPolicy(t *testing.T) {
	for _, address := range []string{"127.0.0.2:8805", "[::1]:8805", "[::ffff:127.0.0.1]:8805", "localhost:8805"} {
		c := UpfConfig{PfcpAddress: address}
		if err := c.ValidatePFCP(); err != nil {
			t.Errorf("loopback %s: %v", address, err)
		}
	}
	for _, address := range []string{":8805", "0.0.0.0:8805", "[::]:8805", "192.0.2.1:8805", "[2001:db8::1]:8805", "[::ffff:192.0.2.1]:8805"} {
		t.Run(address, func(t *testing.T) {
			for _, c := range []UpfConfig{{PfcpAddress: address}, {SxaLocalAddress: address}, {SxbLocalAddress: address}} {
				if err := c.ValidatePFCP(); err == nil || !strings.Contains(err.Error(), "pfcp_peer_allow_list") {
					t.Fatalf("unrestricted listener: %v", err)
				}
				c.PfcpPeerAllowList = []string{"192.0.2.10"}
				if err := c.ValidatePFCP(); err != nil {
					t.Fatal(err)
				}
				c.PfcpAllowAnyPeer = true
				c.PfcpPeerAllowList = []string{"bad"}
				if err := c.ValidatePFCP(); err == nil {
					t.Fatal("opt-in bypassed allow-list validation")
				}
			}
		})
	}
}

func TestPFCPPeerPolicySources(t *testing.T) {
	for _, source := range []string{"default", "file", "environment", "flag", "list"} {
		t.Run(source, func(t *testing.T) {
			data := "pfcp_address: ':8805'\n"
			if source == "file" {
				data += "pfcp_allow_any_peer: true\n"
			}
			initConfigFixture(t, data)
			switch source {
			case "environment":
				t.Setenv("UPF_PFCP_ALLOW_ANY_PEER", "true")
			case "flag":
				if err := pflag.Set("pfcp-allow-any-peer", "true"); err != nil {
					t.Fatal(err)
				}
			case "list":
				t.Setenv("UPF_PFCP_PEER_ALLOW_LIST", "192.0.2.10,2001:db8::/64")
			}
			var c UpfConfig
			if err := c.Unmarshal(); err != nil {
				t.Fatal(err)
			}
			if err := c.ValidatePFCP(); (err != nil) != (source == "default") {
				t.Fatalf("unexpected validation result: %v", err)
			}
			if source == "list" && (len(c.PfcpPeerAllowList) != 2 || c.PfcpAllowAnyPeer) {
				t.Fatal("expected a restricted two-entry policy")
			}
		})
	}
}
