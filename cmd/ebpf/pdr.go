// SPDX-License-Identifier: Apache-2.0
// Copyright 2023-2026 Edgecom LLC

package ebpf

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"
	"syscall"

	"github.com/cilium/ebpf"

	"github.com/rs/zerolog/log"
)

// The BPF_ARRAY map type has no delete operation. The only way to delete an element is to replace it with a new one.

// isKeyAbsent reports whether an eBPF map operation failed because the key
// does not exist. Delete operations treat that as success: the desired end
// state — the entry being absent — is already achieved.
func isKeyAbsent(err error) bool {
	return err != nil && (errors.Is(err, ebpf.ErrKeyNotExist) || errors.Is(err, syscall.ENOENT))
}

// Fixed bounds are rejected before map writes, never silently truncated.
const (
	MaxQERsPerPDR       = 4
	MaxURRsPerPDR       = 3
	MaxPDRsPerKey       = 4
	MaxSDFFiltersPerPDR = 5
	MaxQFIsPerPDR       = 8
)

var ErrRuleCapacity = errors.New("rule capacity exceeded")
var ErrKeyOwned = errors.New("lookup key belongs to another session")
var ErrUnsupportedRuleContent = errors.New("rule content is not supported")

type PdrInfo struct {
	ReturnFarID                uint32      `json:"return_far_id"`
	ReturnQerIDs               []uint32    `json:"return_qer_ids"`
	ReturnNR                   bool        `json:"return_nr"`
	ActivitySlot               uint32      `json:"-"`
	SessionID                  uint64      `json:"session_id"`
	PdrID                      uint32      `json:"pdr_id"`
	Precedence                 uint32      `json:"precedence"`
	GtpExtensionHeaderDeletion uint8       `json:"gtp_extension_header_deletion"`
	OuterHeaderRemovalPresent  bool        `json:"outer_header_removal_present"`
	OuterHeaderRemoval         uint8       `json:"outer_header_removal"`
	FarId                      uint32      `json:"far_id"`
	QerIDs                     []uint32    `json:"qer_ids"`
	UrrIDs                     []uint32    `json:"urr_ids"`
	SdfFilter                  []SdfFilter `json:"sdf_filters"`
	QFIs                       []uint8     `json:"qfis" swaggertype:"string" format:"byte" extensions:"x-nullable"`
	AssignedIPv4               net.IP      `json:"assigned_ipv4" swaggertype:"string" extensions:"x-nullable"`
	AssignedIPv6               net.IP      `json:"assigned_ipv6" swaggertype:"string" extensions:"x-nullable"`
	AssignedIPv6Mask           net.IPMask  `json:"assigned_ipv6_mask" swaggertype:"string" extensions:"x-nullable"`
	UEIPv4                     net.IP      `json:"ue_ipv4" swaggertype:"string" extensions:"x-nullable"`
	UEIPv6                     net.IP      `json:"ue_ipv6" swaggertype:"string" extensions:"x-nullable"`
	UEIPv6Mask                 net.IPMask  `json:"ue_ipv6_mask" swaggertype:"string" extensions:"x-nullable"`
	UEDestination              bool        `json:"ue_destination"`
	SourceInterface            uint8       `json:"source_interface"`
	SourceInterfacePresent     bool        `json:"source_interface_present"`
	TraceFlag                  bool        `json:"trace"`
	NotifyFlag                 bool        `json:"notify"`
	NRFlag                     bool        `json:"nr"`
}

// SDFProtocolAny is distinct from all eight-bit IP protocol numbers.
const SDFProtocolAny uint16 = 256

type SdfFilter struct {
	Direction    string `json:"direction,omitempty"`
	Protocol     uint16 // IP protocol number, or SDFProtocolAny
	PortsPresent bool
	SrcAddress   IpWMask
	SrcPortRange PortRange
	DstAddress   IpWMask
	DstPortRange PortRange
}

type IpWMask struct {
	Type uint8      // 0: any, 1: ip4, 2: ip6, 3: session-assigned addresses
	Ip   net.IP     `swaggertype:"string" extensions:"x-nullable"`
	Mask net.IPMask `swaggertype:"string" format:"byte" extensions:"x-nullable"`
}

type PortRange struct {
	LowerBound uint16
	UpperBound uint16
}

// mutatePDR also protects callers outside PFCP (fixtures and local diagnostics)
// with the same publication and reclamation discipline.
func (b *BpfObjects) mutatePDR(owner uint64, change func(RuleTransaction) error) error {
	tx, err := b.BeginRuleTransaction(owner)
	if err != nil {
		return err
	}
	if err = change(tx); err == nil {
		err = tx.Commit()
	}
	if err != nil {
		return errors.Join(err, tx.Rollback())
	}
	return nil
}
func (b *BpfObjects) PutPdrUplink(teid uint32, info PdrInfo) error {
	return b.mutatePDR(info.SessionID, func(tx RuleTransaction) error { return tx.PutPdrUplink(teid, info) })
}
func (b *BpfObjects) PutPdrDownlink(ip net.IP, info PdrInfo) error {
	key, err := downlinkKey(ip, info.UEIPv6Mask)
	if err != nil {
		return err
	}
	return b.PutPDR(key, info)
}
func (b *BpfObjects) UpdatePdrUplink(teid uint32, info PdrInfo) error {
	return b.PutPdrUplink(teid, info)
}
func (b *BpfObjects) UpdatePdrDownlink(ip net.IP, info PdrInfo) error {
	return b.PutPdrDownlink(ip, info)
}
func (b *BpfObjects) DeletePdrUplink(teid uint32, owner uint64, id uint32) error {
	return b.mutatePDR(owner, func(tx RuleTransaction) error { return tx.DeletePdrUplink(teid, owner, id) })
}
func (b *BpfObjects) DeletePdrDownlink(ip net.IP, owner uint64, id uint32) error {
	return b.mutatePDR(owner, func(tx RuleTransaction) error { return tx.DeletePdrDownlink(ip, owner, id) })
}
func (b *BpfObjects) PutDownlinkPdrIp6(ip net.IP, info PdrInfo) error {
	return b.PutPdrDownlink(ip, info)
}
func (b *BpfObjects) UpdateDownlinkPdrIp6(ip net.IP, info PdrInfo) error {
	return b.PutPdrDownlink(ip, info)
}
func (b *BpfObjects) DeleteDownlinkPdrIp6(ip net.IP, owner uint64, id, prefix uint32) error {
	return b.mutatePDR(owner, func(tx RuleTransaction) error { return tx.DeleteDownlinkPdrIp6(ip, owner, id, prefix) })
}

type FarInfo struct {
	BufferSessionID uint64 `json:"-"`
	BufferCookie    uint64 `json:"-"`
	BufferLane      uint32 `json:"-"`
	// EndMarkerSuppressed is derived from the N19/N19mb destination label.
	EndMarkerSuppressed bool `json:"end_marker_suppressed"`
	// InsertHandoverContainer is derived from N3/N9 data-forwarding labels.
	InsertHandoverContainer     bool     `json:"insert_handover_container"`
	DestinationInterface        uint8    `json:"destination_interface"`
	DestinationInterfacePresent bool     `json:"destination_interface_present"`
	Action                      uint8    `json:"action"`
	OuterHeaderCreation         uint8    `json:"outer_header_creation"`
	Teid                        uint32   `json:"teid"`
	RemoteIP                    uint32   `json:"remote_ip" swaggertype:"string"`
	RemoteIPv6                  [16]byte `json:"-"`
	// MarshalJSON encodes the DSCP and its presence as a PFCP value/mask pair.
	Dscp        uint8 `json:"transport_level_marking" swaggertype:"integer"`
	DscpPresent bool  `json:"-"`
	ECNCapable  bool  `json:"-"`
}

// TransportLevelMarking preserves the PFCP representation in the REST API.
// TS 29.244 V20.2.0 §8.2.12. Explicit DSCP zero encodes as 0x00fc.
func TransportLevelMarking(dscp uint8, present bool) uint16 {
	if !present {
		return 0
	}
	return uint16(dscp&0xfc)<<8 | 0xfc
}

func (f FarInfo) PeerIP() net.IP {
	if f.OuterHeaderCreation == 2 {
		return net.IP(f.RemoteIPv6[:])
	}
	ip := make(net.IP, 4)
	binary.LittleEndian.PutUint32(ip, f.RemoteIP)
	return ip
}

func (f FarInfo) MarshalJSON() ([]byte, error) {
	remoteIP := f.PeerIP()
	data := map[string]interface{}{
		"end_marker_suppressed":         f.EndMarkerSuppressed,
		"insert_handover_container":     f.InsertHandoverContainer,
		"action":                        f.Action,
		"outer_header_creation":         f.OuterHeaderCreation,
		"teid":                          f.Teid,
		"remote_ip":                     remoteIP.String(),
		"transport_level_marking":       TransportLevelMarking(f.Dscp, f.DscpPresent),
		"destination_interface":         f.DestinationInterface,
		"destination_interface_present": f.DestinationInterfacePresent,
	}
	return json.Marshal(data)
}

func (bpfObjects *BpfObjects) NewFar(farInfo FarInfo) (uint32, error) {
	internalId, err := bpfObjects.GetNextFAR()
	if err != nil {
		return 0, err
	}

	log.Debug().Msgf("EBPF: Put FAR: internalId=%d, farInfo=%+v", internalId, farInfo)

	if err := bpfObjects.UpdateFar(internalId, farInfo); err != nil {
		bpfObjects.ReleaseFAR(internalId)
		return 0, fmt.Errorf("create FAR: %w", err)
	}
	return internalId, nil
}

func (bpfObjects *BpfObjects) GetFar(internalId uint32) (FarInfo, error) {
	if bpfObjects.BufferBindings == nil {
		return FarInfo{}, errors.New("buffer binding map is not loaded")
	}
	log.Debug().Msgf("EBPF: Get FAR: internalId=%d", internalId)

	farToStore := IpEntrypointFarInfo{}
	if err := bpfObjects.FarMap.Lookup(internalId, &farToStore); err != nil {
		return FarInfo{}, err
	}

	farInfo := FarInfo{
		EndMarkerSuppressed:         farToStore.EndMarkerSuppressed != 0,
		InsertHandoverContainer:     farToStore.InsertHandoverContainer != 0,
		Action:                      farToStore.Action,
		OuterHeaderCreation:         farToStore.OuterHeaderCreation,
		Teid:                        farToStore.Teid,
		RemoteIP:                    farToStore.Remoteip,
		RemoteIPv6:                  farToStore.Remoteip6,
		Dscp:                        farToStore.Dscp,
		DscpPresent:                 farToStore.DscpPresent != 0,
		ECNCapable:                  farToStore.EcnCapable != 0,
		DestinationInterface:        farToStore.DestinationInterface,
		DestinationInterfacePresent: farToStore.DestinationInterfacePresent != 0,
	}

	var binding bufferBinding
	if err := bpfObjects.lookupBufferBinding(internalId, &binding); err != nil && !isKeyAbsent(err) {
		return FarInfo{}, err
	}
	farInfo.BufferSessionID, farInfo.BufferCookie, farInfo.BufferLane = binding.SessionID, binding.Cookie, binding.Lane
	if farInfo.Action&bufferReleaseAction != 0 && binding.Cookie != 0 {
		farInfo.Action = (farInfo.Action &^ (bufferReleaseAction | 4)) | 2
	}
	log.Debug().Msgf("EBPF: Get FAR: internalId=%d, farInfo=%+v", internalId, farInfo)
	return farInfo, nil
}

func (bpfObjects *BpfObjects) UpdateFar(internalId uint32, farInfo FarInfo) error {
	if bpfObjects.BufferBindings == nil {
		return errors.New("buffer binding map is not loaded")
	}
	if internalId == 0 {
		return fmt.Errorf("cannot update reserved FAR 0")
	}
	log.Debug().Msgf("EBPF: Update FAR: internalId=%d, farInfo=%+v", internalId, farInfo)

	var before bufferBinding
	err := bpfObjects.lookupBufferBinding(internalId, &before)
	if err != nil && !isKeyAbsent(err) {
		return err
	}
	if err := bpfObjects.putBufferBinding(internalId, farInfo); err != nil {
		return err
	}
	farToStore := farMapValue(farInfo)
	if err := bpfObjects.FarMap.Update(internalId, &farToStore, ebpf.UpdateExist); err != nil {
		return errors.Join(err, bpfObjects.putBufferBinding(internalId, FarInfo{BufferSessionID: before.SessionID, BufferCookie: before.Cookie, BufferLane: before.Lane}))
	}
	return nil
}

func (bpfObjects *BpfObjects) DeleteFar(intenalId uint32) error {
	if intenalId == 0 {
		return fmt.Errorf("cannot delete reserved Far 0")
	}
	log.Debug().Msgf("EBPF: Delete FAR: intenalId=%d", intenalId)
	if err := bpfObjects.FarMap.Update(intenalId, &IpEntrypointFarInfo{}, ebpf.UpdateExist); err != nil && !isKeyAbsent(err) {
		return err
	}
	if err := bpfObjects.clearBufferBinding(intenalId); err != nil {
		return err
	}
	bpfObjects.ReleaseFAR(intenalId)
	return nil
}

type QerInfo struct {
	// PolicerID is the stable initial QER slot shared by its configuration versions.
	PolicerID    uint32 `json:"-"`
	GateStatusUL uint8
	GateStatusDL uint8
	QFIPresent   bool
	RQI          uint8
	Qfi          uint8
	Dscp         uint8
	DscpPresent  bool
	MaxBitrateUL uint64
	MaxBitrateDL uint64
}

func (bpfObjects *BpfObjects) NewQer(qerInfo QerInfo) (uint32, error) {
	internalId, err := bpfObjects.GetNextQER()
	if err != nil {
		return 0, err
	}
	log.Debug().Msgf("EBPF: Put QER: internalId=%d, qerInfo=%+v", internalId, qerInfo)

	qerToStore := qerMapValue(qerInfo)
	if qerToStore.PolicerId == internalId {
		qerToStore.PolicerId = 0
	}
	if err := bpfObjects.QerMap.Put(internalId, &qerToStore); err != nil {
		bpfObjects.ReleaseQER(internalId)
		return 0, fmt.Errorf("create QER: %w", err)
	}
	return internalId, nil
}

func (bpfObjects *BpfObjects) UpdateQer(internalId uint32, qerInfo QerInfo) error {
	if internalId == 0 {
		return fmt.Errorf("cannot update reserved QER 0")
	}
	var previous IpEntrypointQerInfo
	if err := bpfObjects.QerMap.Lookup(internalId, &previous); err != nil {
		return err
	}
	log.Debug().Msgf("EBPF: Update QER: internalId=%d, qerInfo=%+v", internalId, qerInfo)

	qerToStore := qerMapValue(qerInfo)
	if qerToStore.PolicerId == internalId {
		qerToStore.PolicerId = 0
	}
	qerToStore.UlStart, qerToStore.DlStart = previous.UlStart, previous.DlStart
	return bpfObjects.QerMap.Update(internalId, &qerToStore, ebpf.UpdateExist)
}

func (b *BpfObjects) DeleteQer(id uint32) error {
	if id == 0 {
		return fmt.Errorf("reserved QER slot")
	}
	var value IpEntrypointQerInfo
	if err := b.QerMap.Lookup(id, &value); err != nil {
		return err
	}
	return b.deleteQerSlots(id, value.PolicerId)
}
func (b *BpfObjects) deleteQerSlots(id, anchor uint32) error {
	if err := b.QerMap.Put(id, &IpEntrypointQerInfo{}); err != nil {
		return err
	}
	if anchor != 0 && anchor != id {
		if err := b.QerMap.Put(anchor, &IpEntrypointQerInfo{}); err != nil {
			return err
		}
		b.ReleaseQER(anchor)
	}
	b.ReleaseQER(id)
	return nil
}

// TODO: add required fields and implement methods
type UrrInfo struct {
	UplinkVolume    uint64
	DownlinkVolume  uint64
	VolumeThreshold uint64
	VolumeTrigger   bool
}

func (bpfObjects *BpfObjects) NewUrr(urrInfo UrrInfo) (uint32, error) {
	internalId, err := bpfObjects.GetNextURR()
	if err != nil {
		return 0, err
	}
	log.Debug().Msgf("EBPF: Put URR: internalId=%d, urrInfo=%+v", internalId, urrInfo)

	urrToStore := IpEntrypointUrrInfo{
		Ul: urrInfo.UplinkVolume,
		Dl: urrInfo.DownlinkVolume,
	}

	if err := bpfObjects.UrrMap.Put(internalId, &urrToStore); err != nil {
		bpfObjects.ReleaseURR(internalId)
		return 0, fmt.Errorf("create URR: %w", err)
	}
	return internalId, nil
}

func (bpfObjects *BpfObjects) UpdateUrr(internalId uint32, urrInfo UrrInfo) error {
	log.Debug().Msgf("EBPF: Update URR: internalId=%d, urrInfo=%+v", internalId, urrInfo)

	// TS 29.244 V20.2.0 clause 5.2.2.2.1: a URR configuration update
	// must preserve traffic counted since the last report. Thresholds live
	// in the control plane; only creation/deletion may initialize counters.
	if internalId == 0 {
		return fmt.Errorf("cannot update reserved URR 0")
	}
	_, err := bpfObjects.GetUrr(internalId)
	return err
}

func (bpfObjects *BpfObjects) GetUrr(internalId uint32) (UrrInfo, error) {
	log.Debug().Msgf("EBPF: Get URR: internalId=%d", internalId)

	urrToStore := IpEntrypointUrrInfo{}
	if err := bpfObjects.UrrMap.Lookup(internalId, &urrToStore); err != nil {
		return UrrInfo{}, err
	}

	urrInfo := UrrInfo{
		UplinkVolume:   urrToStore.Ul,
		DownlinkVolume: urrToStore.Dl,
	}
	return urrInfo, nil
}

func (bpfObjects *BpfObjects) DeleteUrr(internalId uint32) (UrrInfo, error) {
	if internalId == 0 {
		return UrrInfo{}, fmt.Errorf("cannot delete reserved URR 0")
	}
	log.Debug().Msgf("EBPF: Delete URR: internalId=%d", internalId)

	urrToStore := IpEntrypointUrrInfo{}
	if err := bpfObjects.UrrMap.Lookup(internalId, &urrToStore); err != nil {
		if isKeyAbsent(err) {
			return UrrInfo{}, nil
		}
		return UrrInfo{}, err
	}
	if err := bpfObjects.UrrMap.Update(internalId, &IpEntrypointUrrInfo{}, ebpf.UpdateExist); err != nil && !isKeyAbsent(err) {
		return UrrInfo{}, err
	}

	bpfObjects.ReleaseURR(internalId)
	urrInfo := UrrInfo{
		UplinkVolume:   urrToStore.Ul,
		DownlinkVolume: urrToStore.Dl,
	}
	return urrInfo, nil
}

type ForwardingPlaneController interface {
	TunnelSourceAddresses() (net.IP, net.IP, error)
	BeginRuleTransaction(sessionID uint64) (RuleTransaction, error)
	CheckPDRPlan(sessionID uint64, keys []PDRKey) error
	PutPDR(PDRLookupKey, PdrInfo) error
	DeletePDR(PDRLookupKey, uint64, uint32) error
	GetNextFAR() (uint32, error)
	GetNextQER() (uint32, error)
	GetNextURR() (uint32, error)
	PutPdrUplink(teid uint32, pdrInfo PdrInfo) error
	PutPdrDownlink(ipv4 net.IP, pdrInfo PdrInfo) error
	PutDownlinkPdrIp6(ipv6 net.IP, pdrInfo PdrInfo) error
	UpdatePdrUplink(teid uint32, pdrInfo PdrInfo) error
	UpdatePdrDownlink(ipv4 net.IP, pdrInfo PdrInfo) error
	DeletePdrUplink(teid uint32, sessionID uint64, pdrID uint32) error
	DeletePdrDownlink(ipv4 net.IP, sessionID uint64, pdrID uint32) error
	UpdateDownlinkPdrIp6(ipv6 net.IP, pdrInfo PdrInfo) error
	DeleteDownlinkPdrIp6(ipv6 net.IP, sessionID uint64, pdrID uint32, prefixLength uint32) error
	NewFar(farInfo FarInfo) (uint32, error)
	GetFar(internalId uint32) (FarInfo, error)
	UpdateFar(internalId uint32, farInfo FarInfo) error
	DeleteFar(internalId uint32) error
	NewQer(qerInfo QerInfo) (uint32, error)
	UpdateQer(internalId uint32, qerInfo QerInfo) error
	DeleteQer(internalId uint32) error
	RetireQer(internalId uint32) error
	NewUrr(urrInfo UrrInfo) (uint32, error)
	UpdateUrr(internalId uint32, urrInfo UrrInfo) error
	GetUrr(internalId uint32) (UrrInfo, error)
	ResetUrr(internalId uint32) error
	DetachRule(kind uint8, id uint32) error
	SynchronizeRules() error
	DeleteUrr(internalId uint32) (UrrInfo, error)
}

// TunnelSourceAddresses returns the local IPv4 sources currently programmed for
// native encapsulation and relay. Advertised F-TEID addresses are independent.
// TS 29.281 V19.2.0 clause 4.4.3.6 requires these same sources for End Markers.
func (b *BpfObjects) TunnelSourceAddresses() (net.IP, net.IP, error) {
	var cfg IpEntrypointDataplaneConfig
	if err := b.GlobalConfig.Get(&cfg); err != nil {
		return nil, nil, fmt.Errorf("read tunnel source addresses: %w", err)
	}
	n3, n9 := make(net.IP, 4), make(net.IP, 4)
	binary.LittleEndian.PutUint32(n3, cfg.N3Ipv4Address)
	binary.LittleEndian.PutUint32(n9, cfg.N9Ipv4Address)
	return n3, n9, nil
}

func encodePDR(info PdrInfo) (IpEntrypointPdrEntry, error) {
	var entry IpEntrypointPdrEntry
	if len(info.SdfFilter) > MaxSDFFiltersPerPDR || len(info.QFIs) > MaxQFIsPerPDR || len(info.ReturnQerIDs) > MaxQERsPerPDR || len(info.QerIDs) > MaxQERsPerPDR || len(info.UrrIDs) > MaxURRsPerPDR {
		return entry, ErrRuleCapacity
	}
	entry.PdrId, entry.Precedence = info.PdrID, info.Precedence
	// Common unfiltered PDRs need only one byte from the first cache line.
	// The full classifier remains authoritative whenever any tuple/QFI/UE
	// constraint is present.
	if len(info.SdfFilter) == 0 && len(info.QFIs) == 0 && info.UEIPv4 == nil && info.UEIPv6 == nil {
		entry.MatchMode = 1
		if info.SourceInterfacePresent && info.SourceInterface <= 1 {
			entry.MatchMode = info.SourceInterface + 2
		} else if info.SourceInterfacePresent {
			entry.MatchMode = 0
		}
	}
	entry.ActivityId = info.ActivitySlot
	entry.ReturnPdr.FarId = info.ReturnFarID
	entry.ReturnPdr.QerCount = uint8(len(info.ReturnQerIDs))
	copy(entry.ReturnPdr.QerId[:], info.ReturnQerIDs)
	if info.ReturnNR {
		entry.ReturnNrFlag = 1
	}
	if info.OuterHeaderRemovalPresent {
		entry.Pdr.OuterHeaderRemovalPresent = 1
	}
	entry.Pdr.GtpExtensionHeaderDeletion = info.GtpExtensionHeaderDeletion
	entry.Pdr.OuterHeaderRemoval, entry.Pdr.FarId = info.OuterHeaderRemoval, info.FarId
	entry.Pdr.QerCount = uint8(len(info.QerIDs))
	copy(entry.Pdr.QerId[:], info.QerIDs)
	for _, list := range []struct {
		name  string
		slots []uint32
	}{{"QER", info.QerIDs}, {"return QER", info.ReturnQerIDs}, {"URR", info.UrrIDs}} {
		for i, id := range list.slots {
			if id == 0 {
				return entry, fmt.Errorf("reserved %s slot 0", list.name)
			}
			if slices.Contains(list.slots[:i], id) {
				return entry, fmt.Errorf("duplicate %s slot %d", list.name, id)
			}
		}
	}
	copy(entry.Pdr.UrrId[:], info.UrrIDs)
	if info.TraceFlag {
		entry.TraceFlag = 1
	}
	if info.NRFlag {
		entry.NrFlag = 1
	}
	if info.NotifyFlag {
		entry.Notify = 1
	}
	if info.UEDestination {
		entry.UeDestination = 1
	}
	if info.SourceInterfacePresent {
		entry.SourceInterfacePresent = 1
		entry.SourceInterface = info.SourceInterface
	}
	if info.UEIPv4 != nil {
		ip := info.UEIPv4.To4()
		if ip == nil {
			return entry, fmt.Errorf("invalid PDI IPv4 address")
		}
		entry.UeIp4Present = 1
		entry.UeIp4 = binary.LittleEndian.Uint32(ip)
		entry.UeMask4 = ^uint32(0)
	}
	if info.UEIPv6 != nil {
		ip := info.UEIPv6.To16()
		if ip == nil {
			return entry, fmt.Errorf("invalid PDI IPv6 address")
		}
		entry.UeIp6Present = 1
		copy(entry.UeIp6[:], ip)
		mask := info.UEIPv6Mask
		if mask == nil {
			mask = net.CIDRMask(128, 128)
		}
		if len(mask) != 16 {
			return entry, fmt.Errorf("invalid PDI IPv6 mask")
		}
		copy(entry.UeMask6[:], mask)
	}
	if ip := info.AssignedIPv4.To4(); ip != nil {
		entry.AssignedIp4Present = 1
		entry.AssignedIp4 = binary.LittleEndian.Uint32(ip)
	}
	if ip := info.AssignedIPv6.To16(); ip != nil && info.AssignedIPv6.To4() == nil {
		entry.AssignedIp6Present = 1
		copy(entry.AssignedIp6[:], ip)
		mask := info.AssignedIPv6Mask
		if mask == nil {
			mask = net.CIDRMask(128, 128)
		}
		if len(mask) != 16 {
			return entry, fmt.Errorf("invalid assigned IPv6 mask")
		}
		copy(entry.AssignedMask6[:], mask)
	}
	entry.QfiCount = uint8(len(info.QFIs))
	copy(entry.Qfis[:], info.QFIs)
	entry.SdfCount = uint8(len(info.SdfFilter))
	for i, source := range info.SdfFilter {
		target := &entry.SdfFilters[i]
		target.Protocol = source.Protocol
		if source.PortsPresent {
			target.PortsPresent = 1
		}
		target.SrcAddr.Type = source.SrcAddress.Type
		target.SrcAddr.Ip = Copy16Ip(source.SrcAddress.Ip)
		target.SrcAddr.Mask = Copy16Ip(source.SrcAddress.Mask)
		target.DstAddr.Type = source.DstAddress.Type
		target.DstAddr.Ip = Copy16Ip(source.DstAddress.Ip)
		target.DstAddr.Mask = Copy16Ip(source.DstAddress.Mask)
		target.SrcPort.LowerBound = source.SrcPortRange.LowerBound
		target.SrcPort.UpperBound = source.SrcPortRange.UpperBound
		target.DstPort.LowerBound = source.DstPortRange.LowerBound
		target.DstPort.UpperBound = source.DstPortRange.UpperBound
	}
	return entry, nil
}

// DecodePDRBucket returns the ordered, occupied rules for diagnostics.
func DecodePDRBucket(bucket IpEntrypointPdrInfo) []PdrInfo {
	count := int(min(bucket.Count, uint32(MaxPDRsPerKey)))
	result := make([]PdrInfo, 0, count)
	for _, entry := range bucket.Entries[:count] {
		info := PdrInfo{ActivitySlot: entry.ActivityId, ReturnFarID: entry.ReturnPdr.FarId, ReturnQerIDs: append([]uint32(nil), entry.ReturnPdr.QerId[:min(int(entry.ReturnPdr.QerCount), MaxQERsPerPDR)]...), ReturnNR: entry.ReturnNrFlag != 0, SessionID: bucket.SessionId, PdrID: entry.PdrId, Precedence: entry.Precedence, FarId: entry.Pdr.FarId, QerIDs: append([]uint32(nil), entry.Pdr.QerId[:min(int(entry.Pdr.QerCount), MaxQERsPerPDR)]...), GtpExtensionHeaderDeletion: entry.Pdr.GtpExtensionHeaderDeletion, OuterHeaderRemoval: entry.Pdr.OuterHeaderRemoval, OuterHeaderRemovalPresent: entry.Pdr.OuterHeaderRemovalPresent != 0, TraceFlag: entry.TraceFlag != 0, NRFlag: entry.NrFlag != 0, NotifyFlag: entry.Notify != 0, SourceInterfacePresent: entry.SourceInterfacePresent != 0, SourceInterface: entry.SourceInterface, UEDestination: entry.UeDestination != 0}
		for _, id := range entry.Pdr.UrrId {
			if id != 0 {
				info.UrrIDs = append(info.UrrIDs, id)
			}
		}
		info.QFIs = append([]uint8(nil), entry.Qfis[:min(int(entry.QfiCount), MaxQFIsPerPDR)]...)
		if entry.UeIp4Present != 0 {
			info.UEIPv4 = make(net.IP, 4)
			binary.LittleEndian.PutUint32(info.UEIPv4, entry.UeIp4)
		}
		if entry.UeIp6Present != 0 {
			info.UEIPv6 = append(net.IP(nil), entry.UeIp6[:]...)
			info.UEIPv6Mask = append(net.IPMask(nil), entry.UeMask6[:]...)
		}
		if entry.AssignedIp4Present != 0 {
			info.AssignedIPv4 = make(net.IP, 4)
			binary.LittleEndian.PutUint32(info.AssignedIPv4, entry.AssignedIp4)
		}
		if entry.AssignedIp6Present != 0 {
			info.AssignedIPv6 = append(net.IP(nil), entry.AssignedIp6[:]...)
			info.AssignedIPv6Mask = append(net.IPMask(nil), entry.AssignedMask6[:]...)
		}
		for _, filter := range entry.SdfFilters[:min(int(entry.SdfCount), MaxSDFFiltersPerPDR)] {
			info.SdfFilter = append(info.SdfFilter, SdfFilter{Protocol: filter.Protocol, SrcAddress: decodeSubnet(filter.SrcAddr.Type, filter.SrcAddr.Ip, filter.SrcAddr.Mask), DstAddress: decodeSubnet(filter.DstAddr.Type, filter.DstAddr.Ip, filter.DstAddr.Mask), SrcPortRange: PortRange{filter.SrcPort.LowerBound, filter.SrcPort.UpperBound}, DstPortRange: PortRange{filter.DstPort.LowerBound, filter.DstPort.UpperBound}})
		}
		result = append(result, info)
	}
	return result
}
func decodeSubnet(kind uint8, ip, mask [16]byte) IpWMask {
	if kind == 0 || kind == 3 {
		return IpWMask{Type: kind}
	}
	size := 16
	if kind == 1 {
		size = 4
	}
	result := IpWMask{Type: kind, Ip: make(net.IP, size), Mask: make(net.IPMask, size)}
	for i := 0; i < size; i++ {
		result.Ip[i] = ip[size-1-i]
		result.Mask[i] = mask[size-1-i]
	}
	return result
}

func Copy16Ip[T ~[]byte](arr T) [16]byte {
	const Ipv4len = 4
	const Ipv6len = 16
	var c [Ipv6len]byte
	var arrLen int
	if len(arr) == Ipv4len {
		arrLen = Ipv4len
	} else if len(arr) == Ipv6len {
		arrLen = Ipv6len
	} else if len(arr) == 0 || arr == nil {
		return c
	}
	for i := 0; i < arrLen; i++ {
		c[i] = (arr)[arrLen-1-i]
	}
	return c
}

func (sdfFilter *SdfFilter) String() string {
	return fmt.Sprintf("%+v", *sdfFilter)
}

func downlinkKey(ip net.IP, mask net.IPMask) (PDRLookupKey, error) {
	if ip.To4() != nil {
		return UEKey(ip, 32)
	}
	ones, bits := mask.Size()
	if bits != 128 {
		return PDRLookupKey{}, fmt.Errorf("IPv6 PDR requires a valid prefix mask")
	}
	return UEKey(ip, ones)
}

// LookupDownlinkPDR selects the longest matching IPv6 prefix or an exact IPv4 key.
func (b *BpfObjects) LookupDownlinkPDR(ip net.IP) (IpEntrypointPdrInfo, error) {
	var bucket IpEntrypointPdrInfo
	lookup, err := downlinkKey(ip, net.CIDRMask(128, 128))
	if err != nil {
		return bucket, err
	}
	key, err := b.mutationKey(lookup)
	if err != nil {
		return bucket, err
	}
	err = b.lookupPDR(key.m, key.key, &bucket, false)
	return bucket, err
}
func (b *BpfObjects) checkIPv6Overlap(key IpEntrypointIpv6PdrKey, owner uint64) error {
	tree := b.ruleKeys.prefixes
	if tree == nil {
		return nil
	}
	if tree.conflicts(key.Address, int(key.PrefixLength), owner) {
		return ErrKeyOwned
	}
	if tree.distinctOverlap(key.Address, int(key.PrefixLength)) {
		return fmt.Errorf("overlapping distinct IPv6 prefixes: %w", ErrUnsupportedRuleContent)
	}
	return nil
}

func boolByte(value bool) uint8 {
	if value {
		return 1
	}
	return 0
}

func qerMapValue(info QerInfo) IpEntrypointQerInfo {
	return IpEntrypointQerInfo{
		UlGateStatus:     info.GateStatusUL,
		DlGateStatus:     info.GateStatusDL,
		Qfi:              info.Qfi,
		QfiPresent:       boolByte(info.QFIPresent),
		Rqi:              info.RQI,
		Dscp:             info.Dscp & 0xfc,
		DscpPresent:      boolByte(info.DscpPresent),
		PolicerId:        info.PolicerID,
		UlMaximumBitrate: info.MaxBitrateUL,
		DlMaximumBitrate: info.MaxBitrateDL,
	}
}

// ResetUrr resets a retained counter only after its final PDR is detached.
// Callers must quiesce rule users through a RuleTransaction.
func (b *BpfObjects) ResetUrr(id uint32) error {
	if id == 0 {
		return fmt.Errorf("reserved URR slot")
	}
	return b.UrrMap.Put(id, &IpEntrypointUrrInfo{})
}

// lookupRuleValue requires an exact rule key. LPM lookup may otherwise return a
// covering prefix during make-before-break, which is a distinct map entry.
func lookupRuleValue(m *ebpf.Map, key, value interface{}) error {
	if err := m.Lookup(key, value); err != nil {
		return err
	}
	prefix, ok := key.(IpEntrypointIpv6PdrKey)
	if !ok {
		return nil
	}
	bucket, ok := value.(*IpEntrypointPdrInfo)
	if !ok || bucket.Count == 0 {
		return ebpf.ErrKeyNotExist
	}
	bits, _ := net.IPMask(bucket.Entries[0].UeMask6[:]).Size()
	if uint32(bits) != prefix.PrefixLength {
		*bucket = IpEntrypointPdrInfo{}
		return ebpf.ErrKeyNotExist
	}
	return nil
}

// RetireQer removes an obsolete configuration without releasing its shared
// policer anchor. The final DeleteQer releases both after readers complete.
func (b *BpfObjects) RetireQer(id uint32) error {
	if id == 0 {
		return fmt.Errorf("reserved QER slot")
	}
	var value IpEntrypointQerInfo
	if err := b.QerMap.Lookup(id, &value); err != nil {
		return err
	}
	if value.PolicerId == 0 || value.PolicerId == id {
		return nil
	}
	if err := b.QerMap.Put(id, &IpEntrypointQerInfo{}); err != nil {
		return err
	}
	b.ReleaseQER(id)
	return nil
}
func (tx *ruleTransaction) RetireQer(id uint32) error {
	if id == 0 {
		return fmt.Errorf("reserved QER slot")
	}
	var value IpEntrypointQerInfo
	if err := tx.objects.QerMap.Lookup(id, &value); err != nil {
		return err
	}
	tx.removedVersions[1] = appendVersionRemoval(tx.removedVersions[1], id)
	if value.PolicerId == 0 || value.PolicerId == id {
		return nil
	}
	tx.retired = append(tx.retired, func() error {
		if err := tx.objects.QerMap.Put(id, &IpEntrypointQerInfo{}); err != nil {
			return err
		}
		tx.objects.ReleaseQER(id)
		return nil
	})
	return nil
}

func farMapValue(info FarInfo) IpEntrypointFarInfo {
	action := info.Action
	if action&2 != 0 && info.BufferCookie != 0 {
		action = (action &^ 2) | 4 | bufferReleaseAction
	}
	return IpEntrypointFarInfo{
		InsertHandoverContainer:     boolByte(info.InsertHandoverContainer),
		EndMarkerSuppressed:         boolByte(info.EndMarkerSuppressed),
		Action:                      action,
		OuterHeaderCreation:         info.OuterHeaderCreation,
		Teid:                        info.Teid,
		Remoteip:                    info.RemoteIP,
		Remoteip6:                   info.RemoteIPv6,
		Dscp:                        info.Dscp & 0xfc,
		DscpPresent:                 boolByte(info.DscpPresent),
		EcnCapable:                  boolByte(info.ECNCapable),
		DestinationInterface:        info.DestinationInterface,
		DestinationInterfacePresent: boolByte(info.DestinationInterfacePresent),
	}
}
