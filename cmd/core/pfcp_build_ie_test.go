package core

import (
	"bytes"
	"testing"
	"time"

	"github.com/gomaja-labs/go-eupf/cmd/ebpf"

	"github.com/gomaja-labs/go-pfcp/ie"
)

func TestBuildSessionReportUsageIEs(t *testing.T) {
	tests := []struct {
		name            string
		profile         PfcpProfile
		wantVendorCount int
		wantURSEQNVal   uint32
	}{
		{"Default", DefaultProfile{}, 0, 7},
		{"Huawei", testHuaweiProfile, 5, 7},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ies := buildSessionReportUsageIEs(tt.profile, 1, 7, 100, 200, time.Unix(1700000000, 0), time.Unix(1700000060, 0))
			if len(ies) != 2 {
				t.Fatalf("expected 2 top-level IEs (ReportType + UsageReport), got %d", len(ies))
			}
			if ies[0].Type != ie.ReportType {
				t.Errorf("expected ReportType, got %d", ies[0].Type)
			}
			if ies[1].Type != ie.UsageReportWithinSessionReportRequest {
				t.Errorf("expected UsageReport, got %d", ies[1].Type)
			}
			fields, err := ies[1].UsageReportWithinSessionReportRequest()
			if err != nil {
				t.Fatal(err)
			}
			urseqnVal, err := fields.URSEQN.URSEQN()
			if err != nil {
				t.Fatal(err)
			}
			vendorCount := 0
			for _, child := range fields.OtherIEs {
				if child.EnterpriseID == 2011 {
					vendorCount++
				}
			}

			if urseqnVal != tt.wantURSEQNVal {
				t.Errorf("URSEQN: expected %d, got %d", tt.wantURSEQNVal, urseqnVal)
			}
			if vendorCount != tt.wantVendorCount {
				t.Errorf("vendor IEs: expected %d, got %d", tt.wantVendorCount, vendorCount)
			}
		})
	}
}

func TestBuildDefaultSetupRequestIEs(t *testing.T) {
	tests := []struct {
		name    string
		profile PfcpProfile
	}{
		{"Default", DefaultProfile{}},
		{"Huawei", testHuaweiProfile},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ies := buildDefaultSetupRequestIEs(tt.profile, "10.0.0.1", time.Now(), []uint8{0, 0, 0})
			if len(ies) != 3 {
				t.Fatalf("expected 3 IEs, got %d", len(ies))
			}
			if ies[0].Type != ie.NodeID {
				t.Errorf("expected NodeID, got %d", ies[0].Type)
			}
			if ies[1].Type != ie.RecoveryTimeStamp {
				t.Errorf("expected RecoveryTimeStamp, got %d", ies[1].Type)
			}
			if ies[2].Type != ie.UPFunctionFeatures {
				t.Errorf("expected UPFunctionFeatures, got %d", ies[2].Type)
			}
			for _, item := range ies {
				if item.EnterpriseID == 2011 {
					t.Errorf("Default setup should have no vendor IEs, found type %d with enterprise-id 2011", item.Type)
				}
			}
		})
	}
}

func TestBuildSxaSetupRequestIEs(t *testing.T) {
	tests := []struct {
		name          string
		profile       PfcpProfile
		wantVendorIEs int
	}{
		{"Default", DefaultProfile{}, 6},
		{"Huawei", testHuaweiProfile, 6},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ies, err := buildSxaSetupRequestIEs(tt.profile, "10.0.0.1", time.Now(), "127.0.0.1", "127.0.0.2", []uint8{0x10, 0, 4})
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(ies) != 9 {
				t.Fatalf("expected 9 IEs (NodeID+TS+Features+6 vendor), got %d", len(ies))
			}
			if ies[0].Type != ie.NodeID {
				t.Errorf("expected NodeID, got %d", ies[0].Type)
			}
			vendorTypes := []ie.IEType{32787, 32803, 32806, 32857, 32900, 32901}
			vendorCount := 0
			for _, item := range ies {
				if item.EnterpriseID == 2011 {
					vendorCount++
				}
			}
			if vendorCount != tt.wantVendorIEs {
				t.Errorf("expected %d vendor IEs, got %d", tt.wantVendorIEs, vendorCount)
			}
			for i, vt := range vendorTypes {
				found := false
				for _, item := range ies {
					if item.Type == vt && item.EnterpriseID == 2011 {
						found = true
						break
					}
				}
				if !found {
					t.Errorf("expected vendor IE type %d not found (index %d)", vt, i)
				}
			}
		})
	}
}

func TestBuildSxbSetupRequestIEs(t *testing.T) {
	tests := []struct {
		name          string
		profile       PfcpProfile
		wantVendorIEs int
	}{
		{"Default", DefaultProfile{}, 6},
		{"Huawei", testHuaweiProfile, 6},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ies, err := buildSxbSetupRequestIEs(tt.profile, "10.0.0.1", time.Now(), "127.0.0.3", []uint8{0x10, 0, 4})
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(ies) != 9 {
				t.Fatalf("expected 9 IEs, got %d", len(ies))
			}
			if ies[0].Type != ie.NodeID {
				t.Errorf("expected NodeID, got %d", ies[0].Type)
			}
			vendorCount := 0
			for _, item := range ies {
				if item.EnterpriseID == 2011 {
					vendorCount++
				}
			}
			if vendorCount != tt.wantVendorIEs {
				t.Errorf("expected %d vendor IEs, got %d", tt.wantVendorIEs, vendorCount)
			}
		})
	}
}

func TestBuildSxaSetupRequestIEsInvalidIP(t *testing.T) {
	_, err := buildSxaSetupRequestIEs(testHuaweiProfile, "10.0.0.1", time.Now(), "invalid", "127.0.0.2", nil)
	if err == nil {
		t.Error("expected error for invalid s1u address, got nil")
	}
}

func TestBuildSxbSetupRequestIEsInvalidIP(t *testing.T) {
	_, err := buildSxbSetupRequestIEs(testHuaweiProfile, "10.0.0.1", time.Now(), "invalid", nil)
	if err == nil {
		t.Error("expected error for invalid pa address, got nil")
	}
}

// TS 29.244 V20.2.0 Tables 7.5.8.3-1, 7.5.5.2-1 and 7.5.7.2-1.
func TestOutboundUsageTriggers(t *testing.T) {
	for _, p := range []PfcpProfile{DefaultProfile{}, testHuaweiProfile} {
		start := time.Unix(1700000000, 0)
		usage := &deletedSessionUsage{}
		usage.report(p, 1, SUrrInfo{windowStart: start}, true)(ebpf.UrrInfo{UplinkVolume: 100})
		var mod detachedUsage
		mod.report(p, 1, SUrrInfo{windowStart: start}, false)(ebpf.UrrInfo{UplinkVolume: 100})
		release := &localSessionRelease{usage: usage}
		if err := buildLocalReleaseReports(release); err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			name    string
			group   *ie.IE
			trigger []byte
		}{
			{"threshold", buildSessionReportUsageIEs(p, 1, 1, 100, 0, start, start)[1], []byte{2, 0, 0}},
			{"local release", release.reports[0], []byte{0, 0, 2}},
			{"modification", mod.reports[0], []byte{0, 8, 0}},
			{"deletion", usage.reports[0], []byte{0, 8, 0}},
		} {
			count := 0
			for _, child := range tc.group.ChildIEs {
				if child.Type == ie.UsageReportTrigger {
					count++
					if !bytes.Equal(child.Payload, tc.trigger) {
						t.Errorf("%T %s trigger %x", p, tc.name, child.Payload)
					}
				}
			}
			if count != 1 {
				t.Errorf("%T %s has %d triggers", p, tc.name, count)
			}
		}
	}
}
