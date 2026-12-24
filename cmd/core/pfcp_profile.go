package core

import (
	"fmt"
	"net"

	"github.com/gomaja-labs/go-pfcp/ie"
)

// FarHeaderFields is the profile-agnostic result of parsing an Outer Header
// Creation IE. Profiles project their dialect-specific representation into
// this struct so that the downstream code can map it to ebpf.FarInfo uniformly.
type FarHeaderFields struct {
	// OuterHeaderCreation is the pre-computed ebpf.FarInfo.OuterHeaderCreation
	// value (profile-specific bit transformation of Description).
	OuterHeaderCreation uint8
	// Description is the raw OuterHeaderCreationDescription for display.
	Description uint16
	Teid        uint32
	IPv4Address net.IP
	IPv6Address net.IP
	PortNumber  uint16
	CTag        uint32
	STag        uint32
}

// PfcpProfile encapsulates the dialect of PFCP interaction with a particular
// control plane (CP). Implementations decide how connectors are built, how IEs
// are parsed/encoded, and how URR sequence numbering works.
//
// The profile is selected once at startup (see cmd/main.go) and injected into
// every PfcpConnection, replacing the scattered "if config.Conf.HuaweiSupport"
// branches that previously gated Huawei-specific behavior.
type PfcpProfile interface {
	// SxaConnector builds the AssociationConnector for an Sxa (S1U/S5S8) peer.
	SxaConnector(remoteNode string) (AssociationConnector, error)
	// SxbConnector builds the AssociationConnector for an Sxb (PA) peer.
	SxbConnector(remoteNode string) (AssociationConnector, error)
	// N4Connector builds the AssociationConnector for an N4 (5G SMF) peer.
	// Both profiles use NewDefaultAssociationConnector (N4 is always
	// standard 3GPP), but the method exists for symmetry with
	// SxaConnector/SxbConnector.
	N4Connector(remoteNode string) (AssociationConnector, error)

	// ParseOuterHeaderCreation extracts FarHeaderFields from an Outer Header
	// Creation IE (or a wrapping ForwardingParameters/UpdateForwardingParameters
	// IE) according to the profile's dialect.
	ParseOuterHeaderCreation(i *ie.IE) (FarHeaderFields, error)
	// ParseSubscriberData extracts IMSI and MSISDN from enterprise-specific
	// IEs if the profile supports them. Returns empty strings otherwise.
	ParseSubscriberData(ieArr []*ie.IE) (imsi, msisdn string)
	// ParseQFI distinguishes a 5GS flow identifier from a local EPC marking key.
	ParseQFI(qer *ie.IE) ParsedQFI

	// NodeID encodes a Node ID IE for every PFCP message that carries one
	// (Association Setup/Update, Session Establishment Response, etc.).
	NodeID(nodeID string) *ie.IE

	// URSEQN builds the per-URR sequence mandated by TS 29.244 clause 5.2.2.3.1.
	URSEQN(reportSeq uint32) *ie.IE

	// HeartbeatRequestAdditionalIEs returns extra IEs to append to PFCP
	// Heartbeat Request messages, or nil if none. HuaweiProfile adds
	// ie.NewMetric(25); DefaultProfile adds none.
	HeartbeatRequestAdditionalIEs() []*ie.IE

	// SessionEstablishmentResponseAdditionalIEs returns extra IEs to append
	// to the Session Establishment Response after the standard IEs, or nil.
	// HuaweiProfile adds a second FSEID with a profile-specific IP;
	// DefaultProfile adds none.
	SessionEstablishmentResponseAdditionalIEs(localSEID uint64, nodeAddrV4 net.IP) []*ie.IE

	// UsageReportDeletionVendorIEs returns vendor-specific IEs for the
	// Usage Report within Session Deletion Response, or nil.
	// HuaweiProfile returns Huawei enterprise IEs (enterprise-id 2011);
	// DefaultProfile returns nil.
	UsageReportDeletionVendorIEs() []*ie.IE

	// UsageReportSessionReportVendorIEs returns vendor-specific IEs for
	// SendSessionReportUsage (volume threshold report), or nil.
	// HuaweiProfile returns Huawei enterprise IEs (enterprise-id 2011);
	// DefaultProfile returns nil.
	UsageReportSessionReportVendorIEs() []*ie.IE
}

// DefaultProfile implements the standard 3GPP PFCP dialect using the go-pfcp
// library. It does not parse enterprise-specific IEs and uses standard URR
// sequence numbering.
type DefaultProfile struct{}

func (DefaultProfile) SxaConnector(remoteNode string) (AssociationConnector, error) {
	return NewDefaultAssociationConnector(remoteNode)
}

func (DefaultProfile) SxbConnector(remoteNode string) (AssociationConnector, error) {
	return NewDefaultAssociationConnector(remoteNode)
}

func (DefaultProfile) N4Connector(remoteNode string) (AssociationConnector, error) {
	return NewDefaultAssociationConnector(remoteNode)
}

func (DefaultProfile) ParseOuterHeaderCreation(i *ie.IE) (FarHeaderFields, error) {
	oc, err := i.OuterHeaderCreation()
	if err != nil {
		return FarHeaderFields{}, err
	}
	return FarHeaderFields{
		OuterHeaderCreation: uint8(oc.OuterHeaderCreationDescription >> 8),
		Description:         oc.OuterHeaderCreationDescription,
		Teid:                oc.TEID,
		IPv4Address:         oc.IPv4Address,
		IPv6Address:         oc.IPv6Address,
		PortNumber:          oc.PortNumber,
		CTag:                oc.CTag,
		STag:                oc.STag,
	}, nil
}

func (DefaultProfile) ParseSubscriberData(ieArr []*ie.IE) (imsi, msisdn string) {
	return "", ""
}

type QFIKind uint8

const (
	QFIAbsent QFIKind = iota
	QFIClear
	QFIStandard
	QFIVendorQCI
)

type ParsedQFI struct {
	Value uint8
	Kind  QFIKind
}

func (DefaultProfile) extensionQFI([]*ie.IE) (uint8, bool) { return 0, false }

func (p DefaultProfile) ParseQFI(qer *ie.IE) ParsedQFI {
	return (*ruleViews)(nil).qfi(qer, p)
}

func (DefaultProfile) NodeID(nodeID string) *ie.IE {
	return newIeNodeID(nodeID)
}

func (DefaultProfile) URSEQN(reportSeq uint32) *ie.IE {
	return ie.NewURSEQN(reportSeq)
}

func (DefaultProfile) HeartbeatRequestAdditionalIEs() []*ie.IE {
	return nil
}

func (DefaultProfile) SessionEstablishmentResponseAdditionalIEs(localSEID uint64, nodeAddrV4 net.IP) []*ie.IE {
	return nil
}

func (DefaultProfile) UsageReportDeletionVendorIEs() []*ie.IE {
	return nil
}

func (DefaultProfile) UsageReportSessionReportVendorIEs() []*ie.IE {
	return nil
}

// HuaweiProfile implements the Huawei SPGW-C PFCP dialect. It uses Huawei's
// Outer Header Creation encoding, enterprise-specific IEs for subscriber data
// and QCI, Huawei Node ID format, session-level URR sequence numbering, and a
// vendor-specific IE in usage reports.
type HuaweiProfile struct {
	S1UAddress  string
	S5S8Address string
	PAAddress   string
}

func (h HuaweiProfile) SxaConnector(remoteNode string) (AssociationConnector, error) {
	return NewSxaAssociationConnector(remoteNode, h.S1UAddress, h.S5S8Address)
}

func (h HuaweiProfile) SxbConnector(remoteNode string) (AssociationConnector, error) {
	return NewSxbAssociationConnector(remoteNode, h.PAAddress)
}

func (h HuaweiProfile) N4Connector(remoteNode string) (AssociationConnector, error) {
	return NewDefaultAssociationConnector(remoteNode)
}

func (h HuaweiProfile) ParseOuterHeaderCreation(i *ie.IE) (FarHeaderFields, error) {
	oc, err := HuaweiOuterHeaderCreation(i)
	if err != nil {
		return FarHeaderFields{}, err
	}
	return FarHeaderFields{
		OuterHeaderCreation: uint8(1 << oc.OuterHeaderCreationDescription),
		Description:         oc.OuterHeaderCreationDescription,
		Teid:                oc.TEID,
		IPv4Address:         oc.IPv4Address,
		IPv6Address:         oc.IPv6Address,
		PortNumber:          oc.PortNumber,
		CTag:                oc.CTag,
		STag:                oc.STag,
	}, nil
}

func (h HuaweiProfile) ParseSubscriberData(ieArr []*ie.IE) (imsi, msisdn string) {
	imsiIdx := findEnterpriseSpecificIEindex(ieArr, 32769, 2011)
	if imsiIdx != -1 {
		imsi = DecodeDigitsFromBytes(ieArr[imsiIdx].Payload)
	}
	msisdnIdx := findEnterpriseSpecificIEindex(ieArr, 32770, 2011)
	if msisdnIdx != -1 {
		msisdn = DecodeDigitsFromBytes(ieArr[msisdnIdx].Payload)
	}
	return imsi, msisdn
}

func (p HuaweiProfile) ParseQFI(qer *ie.IE) ParsedQFI {
	return (*ruleViews)(nil).qfi(qer, p)
}

// TS 29.281 V19.2.0 §5.2.2.7. Huawei enterprise 2011 IE 32785
// selects an EPC marking only. Preserve all eight QCI bits.
func (HuaweiProfile) extensionQFI(extensions []*ie.IE) (uint8, bool) {
	if index := findEnterpriseSpecificIEindex(extensions, 32785, 2011); index != -1 && len(extensions[index].Payload) > 0 {
		return extensions[index].Payload[0], true
	}
	return 0, false
}

func qerQFI(qer *ie.IE) (*ie.IE, []*ie.IE, error) {
	return (*ruleViews)(nil).qerQFI(qer)
}

func (views *ruleViews) qerQFI(qer *ie.IE) (*ie.IE, []*ie.IE, error) {
	switch qer.Type {
	case ie.CreateQER:
		f, err := cachedRuleView(views, qer, (*ie.IE).CreateQER)
		if err != nil {
			return nil, nil, err
		}
		return f.QoSFlowIdentifier, f.OtherIEs, nil
	case ie.UpdateQER:
		f, err := cachedRuleView(views, qer, (*ie.IE).UpdateQER)
		if err != nil {
			return nil, nil, err
		}
		return f.QoSFlowIdentifier, f.OtherIEs, nil
	default:
		return nil, nil, &ie.InvalidTypeError{Type: qer.Type}
	}
}

func (h HuaweiProfile) NodeID(nodeID string) *ie.IE {
	return newIeNodeIDHuawei(nodeID)
}

func (h HuaweiProfile) URSEQN(reportSeq uint32) *ie.IE {
	return ie.NewURSEQN(reportSeq)
}

func (h HuaweiProfile) HeartbeatRequestAdditionalIEs() []*ie.IE {
	return []*ie.IE{ie.NewMetric(25)}
}

func (h HuaweiProfile) SessionEstablishmentResponseAdditionalIEs(localSEID uint64, nodeAddrV4 net.IP) []*ie.IE {
	return []*ie.IE{ie.NewFSEID(localSEID, net.IPv4(10, 169, 26, 130), nil)}
}

func (h HuaweiProfile) UsageReportDeletionVendorIEs() []*ie.IE {
	return []*ie.IE{
		// CHOICE
		// urr-type
		//    enterprise-id: ---- 0x7db(2011)
		//    urr-level-type: ---- bearer(2)
		//    urr-function-type: ---- charging(1)
		//    urr-charging-type: ---- offlinepgw(3)
		ie.NewVendorSpecificIE(34000, 2011, []byte{0x02, 0x01, 0x03}),
		// CHOICE
		// bearer-sequence
		//    enterprise-id: ---- 0x7db(2011)
		//    bearer-sequence-value: ---- 0x1(1)
		ie.NewVendorSpecificIE(32843, 2011, []byte{1}),
		// CHOICE
		// private-stop-time
		//    enterprise-id: ---- 0x7db(2011)
		//    private-stop-time-value: ---- 0x000001917EEC1EEC
		ie.NewVendorSpecificIE(34010, 2011, []byte{0x00, 0x00, 0x01, 0x92, 0x1d, 0xca, 0x24, 0x8c}),
	}
}

func (h HuaweiProfile) UsageReportSessionReportVendorIEs() []*ie.IE {
	return []*ie.IE{
		// CHOICE
		// urr-type
		//    enterprise-id: ---- 0x7db(2011)
		//    urr-level-type: ---- bearer(2)
		//    urr-function-type: ---- charging(1)
		//    urr-charging-type: ---- offlinepgw(3)
		ie.NewVendorSpecificIE(34000, 2011, []byte{0x02, 0x01, 0x03}),
		// CHOICE
		// bearer-sequence
		//    enterprise-id: ---- 0x7db(2011)
		//    bearer-sequence-value: ---- 0x1(1)
		ie.NewVendorSpecificIE(32843, 2011, []byte{1}),
		// CHOICE
		// private-stop-time
		//    enterprise-id: ---- 0x7db(2011)
		//    private-stop-time-value: ---- 0x000001917EEC1EEC
		ie.NewVendorSpecificIE(34010, 2011, []byte{0x00, 0x00, 0x01, 0x92, 0x1d, 0xca, 0x24, 0x8c}),
		// CHOICE
		// private-time-of-first-packet
		//    enterprise-id: ---- 0x7db(2011)
		//    time-of-first-packet-value: ---- 0x000001917EEC1BE9
		ie.NewVendorSpecificIE(34011, 2011, []byte{0x00, 0x00, 0x01, 0x92, 0x1d, 0xca, 0x20, 0xad}),
		// CHOICE
		// private-time-of-last-packet
		//    enterprise-id: ---- 0x7db(2011)
		//    time-of-last-packet-value: ---- 0x000001917EEC1EEC
		ie.NewVendorSpecificIE(34012, 2011, []byte{0x00, 0x00, 0x01, 0x92, 0x1d, 0xca, 0x24, 0x8c}),
	}
}

// validateLocalNodeID rejects configuration that cannot identify this node in a response.
// TS 29.244 V20.2.0 clause 8.2.38 and Tables 7.4.4.2/4/6-1.
func validateLocalNodeID(profile PfcpProfile, nodeID string) error {
	value := profile.NodeID(nodeID)
	if value == nil {
		return fmt.Errorf("local PFCP Node ID: %w", ie.ErrIENotFound)
	}
	if _, err := value.Marshal(); err != nil {
		return fmt.Errorf("local PFCP Node ID: %w", err)
	}
	return nil
}

// Classify only the normalized fields. Re-decoding the original group could
// restore a QFI discarded for this reference point.
func (views *ruleViews) classifyQFI(typ ie.IEType, field *ie.IE, other []*ie.IE, profile PfcpProfile) ParsedQFI {
	if field != nil {
		// TS 29.244 V20.2.0 §5.6.3. An explicit removal takes precedence
		// over a vendor extension in the same update.
		if typ == ie.UpdateQER && isNullIE(field) {
			return ParsedQFI{Kind: QFIClear}
		}
		if value, err := cachedRuleView(views, field, (*ie.IE).QFI); err == nil {
			return ParsedQFI{Value: value, Kind: QFIStandard}
		}
		return ParsedQFI{}
	}
	if len(other) > 0 {
		if vendor, ok := profile.(interface{ extensionQFI([]*ie.IE) (uint8, bool) }); ok {
			if value, ok := vendor.extensionQFI(other); ok {
				return ParsedQFI{Value: value, Kind: QFIVendorQCI}
			}
			return ParsedQFI{}
		}
		// Give other profiles only the extensions. Re-reading the original
		// rule would restore a QFI discarded on Sxb.
		return profile.ParseQFI(ie.NewGroupedIE(typ, other...))
	}
	return ParsedQFI{}
}
