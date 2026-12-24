// SPDX-License-Identifier: Apache-2.0
// Copyright 2023-2026 Edgecom LLC
// Copyright 2026 the go-eupf authors

package core

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"slices"

	"github.com/gomaja-labs/go-eupf/cmd/config"
	"github.com/gomaja-labs/go-eupf/cmd/core/service"
	"github.com/gomaja-labs/go-eupf/cmd/ebpf"
	"github.com/gomaja-labs/go-pfcp/ie"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/rs/zerolog/log"
)

var ignoredSDFFilters = promauto.NewCounter(prometheus.CounterOpts{
	Name: "upf_ignored_sdf_filters_total",
	Help: "Semantically incorrect optional SDF filters ignored under TS 29.244 clause 7.6.8",
})

func ignoreSDFFilter(info *SPDRInfo, err error) {
	ignoredSDFFilters.Inc()
	log.Warn().Err(err).Uint64("SEID", info.PdrInfo.SessionID).Uint32("PDRID", info.PdrID).Msg("Ignore semantically incorrect optional SDF Filter")
}

type PDRCreationContext struct {
	Session              *Session
	ResourceManager      *service.ResourceManager
	TEIDCache            map[uint8]uint32
	TEIDSources          map[uint8]uint8
	teidIPv6             [256]bool
	views                ruleViews
	Restoration          bool
	N3Address, N9Address net.IP
}

func NewPDRCreationContext(session *Session, resourceManager *service.ResourceManager) *PDRCreationContext {
	return &PDRCreationContext{
		Session:         session,
		ResourceManager: resourceManager,
		TEIDCache:       make(map[uint8]uint32),
		TEIDSources:     make(map[uint8]uint8),
	}
}

func (pdrContext *PDRCreationContext) extractPDR(pdr *ie.IE, spdrInfo *SPDRInfo) error {
	var activate, deactivate []*ie.IE
	var removal, pdiIE, precedence *ie.IE

	switch pdr.Type {
	case ie.CreatePDR:
		f, err := cachedRuleView(&pdrContext.views, pdr, (*ie.IE).CreatePDR)
		if err != nil {
			return err
		}
		activate, removal, pdiIE, precedence = f.ActivatePredefinedRules, f.OuterHeaderRemoval, f.PDI, f.Precedence
	case ie.UpdatePDR:
		f, err := cachedRuleView(&pdrContext.views, pdr, (*ie.IE).UpdatePDR)
		if err != nil {
			return err
		}
		activate, deactivate, removal, pdiIE, precedence = f.ActivatePredefinedRules, f.DeactivatePredefinedRules, f.OuterHeaderRemoval, f.PDI, f.Precedence
	default:
		return &ie.InvalidTypeError{Type: pdr.Type}
	}
	spdrInfo.AllocatedTEID, spdrInfo.AllocatedUEIP = false, false
	spdrInfo.PdrInfo.PdrID = spdrInfo.PdrID
	if pdrContext.Session != nil {
		spdrInfo.PdrInfo.SessionID = pdrContext.Session.LocalSEID
	}
	if precedence != nil {
		value, err := cachedRuleView(&pdrContext.views, precedence, (*ie.IE).Precedence)
		if err != nil {
			return err
		}
		spdrInfo.PdrInfo.Precedence = value
	}
	for _, rule := range activate {
		if ruleName, err := cachedRuleView(&pdrContext.views, rule, (*ie.IE).ActivatePredefinedRules); err == nil {
			log.Debug().Msgf("find activate pcc rule with name: %s", ruleName)

			if spdrInfo.PCCInfo == nil {
				spdrInfo.PCCInfo = &PCCInfo{
					PCCName: ruleName,
				}
			} else {
				spdrInfo.PCCInfo.PCCName = ruleName
			}
		}

	}
	for _, rule := range deactivate {
		if ruleName, err := cachedRuleView(&pdrContext.views, rule, (*ie.IE).DeactivatePredefinedRules); err == nil {
			log.Debug().Msgf("find deactivate pcc rule with name: %s", ruleName)

			if spdrInfo.PCCInfo != nil && spdrInfo.PCCInfo.PCCName == ruleName {
				spdrInfo.PCCInfo = nil
			}
		}

	}
	if isNullIE(removal) {
		spdrInfo.PdrInfo.OuterHeaderRemovalPresent = false
		spdrInfo.PdrInfo.GtpExtensionHeaderDeletion = 0
	}
	if outerHeaderRemoval, err := cachedRuleView(&pdrContext.views, removal, decodeRemoval); err == nil {
		spdrInfo.PdrInfo.OuterHeaderRemovalPresent = true
		spdrInfo.PdrInfo.OuterHeaderRemoval = outerHeaderRemoval.description
		spdrInfo.PdrInfo.GtpExtensionHeaderDeletion = outerHeaderRemoval.deletion
	}
	refs, err := readPDRReferences(pdr, &pdrContext.views)
	if err != nil {
		return err
	}
	if farid, err := cachedRuleView(&pdrContext.views, refs.far, (*ie.IE).FARID); err == nil {
		spdrInfo.FARID = &farid
		spdrInfo.PdrInfo.FarId = pdrContext.getFARID(farid)
	}
	if refs.clearQERs || len(refs.qers) > 0 {
		spdrInfo.QERIDs = refs.qers
		spdrInfo.PdrInfo.QerIDs = nil
		for _, id := range refs.qers {
			spdrInfo.PdrInfo.QerIDs = append(spdrInfo.PdrInfo.QerIDs, pdrContext.getQERID(id))
		}
	}
	if refs.clearURRs || len(refs.urrs) > 0 {
		spdrInfo.URRIDs = refs.urrs
		spdrInfo.PdrInfo.UrrIDs = nil
		for _, id := range refs.urrs {
			spdrInfo.PdrInfo.UrrIDs = append(spdrInfo.PdrInfo.UrrIDs, pdrContext.getURRID(id))
		}
	}

	pdi, err := cachedRuleView(&pdrContext.views, pdiIE, (*ie.IE).PDI)
	if err != nil {
		//return fmt.Errorf("PDI IE is missing")
		return nil
	}

	// TS 29.244 V20.2.0 clause 6.3.3.2: an included PDI replaces
	// the complete existing PDI, including fields absent from the new group.
	spdrInfo.keys = pdrKeys{}
	spdrInfo.LocalFTEIDIPv4, spdrInfo.LocalFTEIDIPv6 = nil, nil
	spdrInfo.Teid, spdrInfo.Ipv4, spdrInfo.Ipv6 = 0, nil, nil
	spdrInfo.NetworkInstance, spdrInfo.SourceInterface = "", 0
	spdrInfo.PdrInfo.UEIPv4, spdrInfo.PdrInfo.UEIPv6, spdrInfo.PdrInfo.UEIPv6Mask = nil, nil, nil
	spdrInfo.PdrInfo.SourceInterfacePresent, spdrInfo.PdrInfo.UEDestination = false, false
	if ne, err := cachedRuleView(&pdrContext.views, pdi.NetworkInstance, (*ie.IE).NetworkInstanceHeuristic); err == nil {
		spdrInfo.NetworkInstance = ne
	}

	if sourceInterface, err := cachedRuleView(&pdrContext.views, pdi.SourceInterface, (*ie.IE).SourceInterface); err == nil {
		spdrInfo.SourceInterface = sourceInterface
		spdrInfo.PdrInfo.SourceInterface = sourceInterface
		spdrInfo.PdrInfo.SourceInterfacePresent = true
	}

	spdrInfo.PdrInfo.SdfFilter = nil
	spdrInfo.SDFUplink = spdrInfo.PdrInfo.SourceInterfacePresent && spdrInfo.SourceInterface == ie.SrcInterfaceAccess
	spdrInfo.PdrInfo.QFIs = nil
	if len(pdi.QFI) > ebpf.MaxQFIsPerPDR {
		return ebpf.ErrRuleCapacity
	}
	for _, field := range pdi.QFI {
		qfi, err := cachedRuleView(&pdrContext.views, field, (*ie.IE).QFI)
		if err != nil {
			return err
		}
		spdrInfo.PdrInfo.QFIs = append(spdrInfo.PdrInfo.QFIs, qfi)
	}
	for _, field := range pdi.SDFFilter {
		value, err := cachedRuleView(&pdrContext.views, field, decodeSDF)
		if err != nil {
			ignoreSDFFilter(spdrInfo, err)
			continue
		}
		// Unsupported filter attributes are rejected by validatePDICapability
		// before rule installation. They have no tuple to extract.
		if value.unsupported {
			continue
		}
		filter := value.filter
		// TS 29.244 V20.2.0 §5.2.1A.2A. Reverse the copy for uplink matching.
		if spdrInfo.SDFUplink {
			filter.SrcAddress, filter.DstAddress = filter.DstAddress, filter.SrcAddress
			filter.SrcPortRange, filter.DstPortRange = filter.DstPortRange, filter.SrcPortRange
		}
		spdrInfo.PdrInfo.SdfFilter = append(spdrInfo.PdrInfo.SdfFilter, filter)
		if len(spdrInfo.PdrInfo.SdfFilter) > ebpf.MaxSDFFiltersPerPDR {
			return ebpf.ErrRuleCapacity
		}
	}
	if pdi.LocalFTEID != nil {
		fteid, err := cachedRuleView(&pdrContext.views, pdi.LocalFTEID, (*ie.IE).FTEID)
		if err != nil {
			return fmt.Errorf("F-TEID IE is missing")
		}
		// TS 29.244 V20.2.0 clauses 5.5.1, 8.2.3 and Table 7.5.2.1-1 note 4.
		// TS 29.244 V20.2.0 §8.2.3. Prefer IPv4 on a dual offer
		// unless the PDR explicitly removes an IPv6 tunnel header.
		useIPv6 := fteid.Flags&3 == 2 || fteid.HasCh() && fteid.Flags&3 == 3 && spdrInfo.PdrInfo.OuterHeaderRemoval == 1
		address, expected := fteid.IPv4Address, pdrContext.N3Address
		if spdrInfo.SourceInterface == ie.SrcInterfaceCore {
			expected = pdrContext.N9Address
		}
		if useIPv6 {
			address, expected = fteid.IPv6Address, net.ParseIP(config.Conf.N3IPv6Address)
			if spdrInfo.SourceInterface == ie.SrcInterfaceCore {
				expected = net.ParseIP(config.Conf.N9IPv6Address)
			}
			if expected == nil {
				return unsupportedRuleIE(ie.FTEID)
			}
		}
		if fteid.HasChID() && !fteid.HasCh() || fteid.Flags&3 == 0 || !fteid.HasCh() && !pdrContext.Restoration && !pdrContext.hasSessionFTEID(fteid.TEID, spdrInfo.SourceInterface, address) {
			return &requestIEError{ie.CauseInvalidFTEIDAllocationOption, ie.FTEID, fmt.Errorf("incompatible F-TEID allocation option")}
		}
		if !fteid.HasCh() && fteid.Flags&3 == 3 {
			return unsupportedRuleIE(ie.FTEID)
		}
		if !fteid.HasCh() && fteid.TEID == 0 {
			return invalidRequestIE(ie.FTEID, fmt.Errorf("zero user-plane TEID"))
		}
		if !fteid.HasCh() && expected != nil && !expected.Equal(address) {
			cause := ie.CauseRuleCreationModificationFailure
			if pdrContext.Restoration {
				cause = ie.CauseSessionRestorationResourceUnavailable
			}
			return &requestIEError{cause, ie.FTEID, fmt.Errorf("F-TEID address is not available on the requested interface")}
		}
		if fteid.HasCh() {
			address = expected
		}
		if useIPv6 {
			spdrInfo.LocalFTEIDIPv6 = cloneIP(address)
		} else {
			spdrInfo.LocalFTEIDIPv4 = cloneIP(address)
		}
		var teid = fteid.TEID
		if fteid.HasCh() {
			var allocate = true
			if fteid.HasChID() {
				if teidFromCache, ok := pdrContext.hasTEIDCache(fteid.ChooseID); ok {
					// Clause 8.2.3 requires the same complete F-TEID, not
					// only the TEID number, for a shared CHOOSE ID.
					if pdrContext.TEIDSources[fteid.ChooseID] != spdrInfo.SourceInterface || pdrContext.teidIPv6[fteid.ChooseID] != useIPv6 {
						return &requestIEError{ie.CauseInvalidFTEIDAllocationOption, ie.FTEID, fmt.Errorf("CHOOSE ID spans distinct interface addresses")}
					}
					allocate = false
					teid = teidFromCache
					spdrInfo.AllocatedTEID = true
				}
			}
			if allocate {
				allocatedTeid, err := pdrContext.getFTEID(pdrContext.Session.LocalSEID, spdrInfo.PdrID)
				if err != nil {
					log.Error().Msgf("AllocateTEID err: %v", err)
					return fmt.Errorf("allocate TEID: %w", err)
				}
				teid = allocatedTeid
				spdrInfo.AllocatedTEID = true
				if fteid.HasChID() {
					pdrContext.setTEIDCache(fteid.ChooseID, teid, spdrInfo.SourceInterface)
					pdrContext.teidIPv6[fteid.ChooseID] = useIPv6
				}
			}
		}
		if pdrContext.ResourceManager != nil && pdrContext.ResourceManager.FTEIDM != nil {
			if err := pdrContext.ResourceManager.FTEIDM.ReserveTEID(pdrContext.Session.LocalSEID, spdrInfo.PdrID, teid); err != nil {
				return err
			}
		}
		spdrInfo.Teid = teid
		spdrInfo.keys.tunnel = ebpf.TunnelKey(teid)
	}

	if len(pdi.UEIPAddress) > 0 {
		decodedIP, err := cachedRuleView(&pdrContext.views, pdi.UEIPAddress[0], (*ie.IE).UEIPAddress)
		if err != nil {
			return fmt.Errorf("UE IP Address IE is missing")
		}
		ueIP := *decodedIP
		if hasCHV4(ueIP.Flags) && !config.Conf.FeatureUEIP {
			return unsupportedRuleIE(ie.UEIPAddress)
		}
		if config.Conf.FeatureUEIP && hasCHV4(ueIP.Flags) {
			if ip, err := pdrContext.getIP(); err == nil {
				ueIP.IPv4Address = cloneIP(ip)
				spdrInfo.AllocatedUEIP = true
			} else {
				return fmt.Errorf("allocate UE IP: %w", err)
			}
		}

		if ueIP.IPv4Address == nil && ueIP.IPv6Address == nil {
			return fmt.Errorf("UE IP Address IE is missing")
		}

		spdrInfo.PdrInfo.UEDestination = ueIP.Flags&4 != 0
		if ueIP.IPv4Address != nil {
			// TS 23.527 V20.0.0 clause 4.3.2 NOTE: explicit UE addresses
			// have the same availability during restoration and new admission.
			// The automatic pool bounds only UPF allocation.
			spdrInfo.Ipv4 = cloneIP(ueIP.IPv4Address)
			spdrInfo.keys.v4, err = ebpf.UEKey(ueIP.IPv4Address, 32)
			if err != nil {
				return err
			}
			spdrInfo.PdrInfo.UEIPv4 = spdrInfo.keys.v4.Prefix().Addr().AsSlice()
		}
		if ueIP.IPv6Address != nil {
			spdrInfo.Ipv6 = cloneIP(ueIP.IPv6Address)
			// TS 29.244 V20.2.0 §8.2.62. Delegation is relative to /64.
			prefix := 64
			if ueIP.Flags&8 != 0 {
				prefix = 64 - int(ueIP.IPv6PrefixDelegationBits)
			} else if ueIP.Flags&64 != 0 && ueIP.IPv6PrefixLength != 0 {
				prefix = int(ueIP.IPv6PrefixLength)
			}
			minimum := config.Conf.MinUEIPv6PrefixLength
			if minimum == 0 {
				minimum = config.DefaultMinUEIPv6PrefixLength
			}
			if prefix < minimum || prefix > 128 || ueIP.IPv6Address.To4() != nil {
				return invalidRequestIE(ie.UEIPAddress, fmt.Errorf("invalid UE IPv6 prefix length %d (minimum %d)", prefix, minimum))
			}
			spdrInfo.keys.v6, err = ebpf.UEKey(ueIP.IPv6Address, prefix)
			if err != nil {
				return err
			}
			network := spdrInfo.keys.v6.Prefix()
			spdrInfo.PdrInfo.UEIPv6 = network.Addr().AsSlice()
			spdrInfo.PdrInfo.UEIPv6Mask = net.CIDRMask(network.Bits(), 128)
		}
		if pdrContext.ResourceManager != nil && pdrContext.ResourceManager.IPAM != nil {
			pool := pdrContext.ResourceManager.IPAM
			owner := pdrContext.Session.LocalSEID
			if v6 := spdrInfo.keys.v6.Prefix(); v6.IsValid() {
				if err := pool.ReserveUEPrefix(owner, v6); err != nil {
					return err
				}
			}
			if v4 := spdrInfo.keys.v4.Prefix(); v4.IsValid() {
				if err := pool.ReserveIP(owner, v4.Addr().AsSlice()); err != nil {
					return err
				}
			}
		}
		return nil
	}

	if spdrInfo.keys.tunnel.TEID() == 0 {
		log.Warn().Msg("Both F-TEID IE and UE IP Address IE are missing")
		return fmt.Errorf("both F-TEID IE and UE IP Address IE are missing")
	}

	return nil
}

func (pdrContext *PDRCreationContext) deletePDR(info SPDRInfo, maps ebpf.ForwardingPlaneController) error {
	if info.PCCInfo != nil {
		return nil
	}
	return pdrContext.deleteReplacedPDR(info, SPDRInfo{}, maps)
}

func (pdrContext *PDRCreationContext) getFARID(farid uint32) uint32 {
	return pdrContext.Session.GetFar(farid).GlobalId
}

func (pdrContext *PDRCreationContext) getQERID(qerid uint32) uint32 {
	return pdrContext.Session.GetQer(qerid).GlobalId
}

func (pdrContext *PDRCreationContext) getURRID(urrid uint32) uint32 {
	return pdrContext.Session.GetUrr(urrid).GlobalId
}

func (pdrContext *PDRCreationContext) getFTEID(seID uint64, pdrID uint32) (uint32, error) {
	if pdrContext.ResourceManager == nil || pdrContext.ResourceManager.FTEIDM == nil {
		return 0, errors.New("FTEID manager is nil")
	}

	allocatedTeid, err := pdrContext.ResourceManager.FTEIDM.AllocateTEID(seID, pdrID)
	if err != nil {
		log.Error().Msgf("AllocateTEID err: %v", err)
		return 0, fmt.Errorf("allocate TEID: %w", err)
	}
	return allocatedTeid, nil
}

func (pdrContext PDRCreationContext) getIP() (net.IP, error) {
	if pdrContext.ResourceManager == nil || pdrContext.ResourceManager.IPAM == nil {
		return nil, errors.New("IP address manager is nil")
	}
	allocatedIP, err := pdrContext.ResourceManager.IPAM.AllocateIP(pdrContext.Session.LocalSEID)
	if err != nil {
		return nil, fmt.Errorf("allocate UE IP: %w", err)
	}
	return allocatedIP, nil
}

func (pdrContext *PDRCreationContext) hasTEIDCache(chooseID uint8) (uint32, bool) {
	teid, ok := pdrContext.TEIDCache[chooseID]
	return teid, ok
}

func (pdrContext *PDRCreationContext) setTEIDCache(chooseID uint8, teid uint32, source uint8) {
	pdrContext.TEIDCache[chooseID] = teid
	pdrContext.TEIDSources[chooseID] = source
}

func hasCHV4(flags uint8) bool {
	return flags&(1<<4) != 0
}

// isNullIE distinguishes a present removal instruction from an absent field.
// TS 29.244 V20.2.0 clauses 5.6.3 and 8.1.2.
func isNullIE(value *ie.IE) bool {
	return value != nil && len(value.Payload) == 0 && len(value.ChildIEs) == 0
}

// resolvePDRSlots binds only rules from this session, after slot reservation.
// The logical references remain in the draft for subsequent modifications.
func resolvePDRSlots(info *SPDRInfo, session *Session) error {
	if session.activity != nil {
		info.PdrInfo.ActivitySlot = session.activity.slot
	}
	if info.FARID != nil {
		rule, ok := session.FARs[*info.FARID]
		if !ok || rule.GlobalId == 0 {
			return fmt.Errorf("FAR binding is not assigned")
		}
		info.PdrInfo.FarId = rule.GlobalId
	}
	if info.QERIDs != nil {
		info.PdrInfo.QerIDs = nil
		for _, id := range info.QERIDs {
			rule, ok := session.QERs[id]
			if !ok || rule.GlobalId == 0 {
				return fmt.Errorf("QER binding is not assigned")
			}
			info.PdrInfo.QerIDs = append(info.PdrInfo.QerIDs, rule.GlobalId)
		}
	}
	if info.URRIDs != nil {
		info.PdrInfo.UrrIDs = nil
		for _, id := range info.URRIDs {
			rule, ok := session.URRs[id]
			if !ok || rule.GlobalId == 0 {
				return fmt.Errorf("URR binding is not assigned")
			}
			info.PdrInfo.UrrIDs = append(info.PdrInfo.UrrIDs, rule.GlobalId)
		}
	}
	return nil
}

// hasSessionFTEID permits referencing an existing UP-allocated tunnel without
// treating the reference as a new CP allocation (TS 29.244 clause 5.5.1).
func (pdrContext *PDRCreationContext) hasSessionFTEID(teid uint32, source uint8, address net.IP) bool {
	if pdrContext.Session == nil || address == nil {
		return false
	}
	for _, pdr := range pdrContext.Session.PDRs {
		if pdr.Teid == teid && pdr.SourceInterface == source && (pdr.LocalFTEIDIPv4.Equal(address) || pdr.LocalFTEIDIPv6.Equal(address)) {
			return true
		}
	}
	return false
}

func relaysTunnel(session *Session, pdr SPDRInfo) bool {
	return pdr.FARID != nil && session.FARs[*pdr.FARID].FarInfo.OuterHeaderCreation&3 != 0
}

// bindAssignedAddresses resolves RFC 6733 section 4.3.1's terminal address set
// after all PDIs and address allocations in the request have been processed.
func (conn *PfcpConnection) bindAssignedAddresses(session *Session) error {
	// RFC 2827 §3 and RFC 3704 §2.1. A TEID-only PDI also needs the
	// session addresses. An explicit assigned filter still requires one.
	needsBinding := false
	for _, pdr := range session.PDRs {
		for _, f := range pdr.PdrInfo.SdfFilter {
			needsBinding = needsBinding || f.SrcAddress.Type == 3 || f.DstAddress.Type == 3
		}
		if pdr.keys.tunnel.TEID() != 0 && pdr.SourceInterface != ie.SrcInterfaceCPFunction {
			needsBinding = true
		}
		if needsBinding {
			break
		}
	}
	if !needsBinding {
		return nil
	}
	var ip4, ip6 net.IP
	var mask6 net.IPMask
	var ambiguous error
	for _, pdr := range session.PDRs {
		if pdr.keys.v4.Prefix().IsValid() {
			if ip4 != nil && !ip4.Equal(pdr.PdrInfo.UEIPv4) {
				ambiguous = fmt.Errorf("multiple assigned IPv4 addresses: %w", ebpf.ErrUnsupportedRuleContent)
			}
			ip4 = pdr.PdrInfo.UEIPv4
		}
		if pdr.keys.v6.Prefix().IsValid() {
			candidate := pdr.PdrInfo.UEIPv6
			if ip6 != nil && (!ip6.Equal(candidate) || !bytes.Equal(mask6, pdr.PdrInfo.UEIPv6Mask)) {
				ambiguous = fmt.Errorf("multiple assigned IPv6 prefixes: %w", ebpf.ErrUnsupportedRuleContent)
			}
			ip6, mask6 = candidate, pdr.PdrInfo.UEIPv6Mask
		}
	}
	for id, pdr := range session.PDRs {
		assigned := false
		for _, filter := range pdr.PdrInfo.SdfFilter {
			assigned = assigned || filter.SrcAddress.Type == 3 || filter.DstAddress.Type == 3
		}
		if !assigned && (pdr.keys.tunnel.TEID() == 0 || pdr.SourceInterface == ie.SrcInterfaceCPFunction) {
			continue
		}
		if assigned && ip4 == nil && ip6 == nil {
			return &ruleFailure{ie.RuleIDTypePDR, id, fmt.Errorf("assigned address is unavailable: %w", ebpf.ErrUnsupportedRuleContent)}
		}
		want4, want6, wantMask := ip4, ip6, mask6
		has4, has6 := pdr.keys.v4.Prefix().IsValid(), pdr.keys.v6.Prefix().IsValid()
		switch {
		case !assigned && (has4 || has6):
			// TS 23.501 V20.4.0 §5.6.4.3. A branching point selects
			// an anchor by the source prefix in each PDI.
			want4, want6, wantMask = nil, nil, nil
			if has4 {
				want4 = pdr.PdrInfo.UEIPv4
			}
			if has6 {
				want6, wantMask = pdr.PdrInfo.UEIPv6, pdr.PdrInfo.UEIPv6Mask
			}
		case ambiguous != nil && !assigned && relaysTunnel(session, pdr):
			// A relay needs no source check. Clear any old binding.
			want4, want6, wantMask = nil, nil, nil
		case ambiguous != nil:
			return &ruleFailure{ie.RuleIDTypePDR, id, ambiguous}
		}
		if pdr.PdrInfo.AssignedIPv4.Equal(want4) && pdr.PdrInfo.AssignedIPv6.Equal(want6) && bytes.Equal(pdr.PdrInfo.AssignedIPv6Mask, wantMask) {
			continue
		}
		pdr.PdrInfo.AssignedIPv4, pdr.PdrInfo.AssignedIPv6 = cloneIP(want4), cloneIP(want6)
		pdr.PdrInfo.AssignedIPv6Mask = append(net.IPMask(nil), wantMask...)
		if err := applyPDR(pdr, conn.mapOperations); err != nil {
			return &ruleFailure{ie.RuleIDTypePDR, id, err}
		}
		session.PDRs[id] = pdr
	}
	return nil
}

// Apply precedes Detach. A retained bucket already contains the new entry.
func (pdrContext *PDRCreationContext) deleteReplacedPDR(old, current SPDRInfo, maps ebpf.ForwardingPlaneController) error {
	retained := current.keys.lookups()
	for _, key := range old.keys.lookups() {
		if !slices.Contains(retained, key) {
			if err := maps.DeletePDR(key, old.PdrInfo.SessionID, old.PdrID); err != nil {
				return err
			}
		}
	}
	return nil
}

// rebindSessionRules includes unchanged PDRs when a FAR/QER gets a fresh slot.
// Return bindings are refreshed by bindSessionReplies after this step.
// TS 29.244 V20.2.0 clauses 5.2.3 and 6.3.3.3.
func (conn *PfcpConnection) rebindSessionRules(session *Session) error {
	for id, pdr := range session.PDRs {
		oldActivity := pdr.PdrInfo.ActivitySlot
		oldFar, oldQers, oldUrrs := pdr.PdrInfo.FarId, pdr.PdrInfo.QerIDs, pdr.PdrInfo.UrrIDs
		directionChanged := orientPDRFilters(&pdr, session)
		if err := resolvePDRSlots(&pdr, session); err != nil {
			return &ruleFailure{ie.RuleIDTypePDR, id, err}
		}
		if !directionChanged && oldActivity == pdr.PdrInfo.ActivitySlot && oldFar == pdr.PdrInfo.FarId && slices.Equal(oldQers, pdr.PdrInfo.QerIDs) && slices.Equal(oldUrrs, pdr.PdrInfo.UrrIDs) {
			continue
		}
		if err := applyPDR(pdr, conn.mapOperations); err != nil {
			return &ruleFailure{ie.RuleIDTypePDR, id, err}
		}
		session.PDRs[id] = pdr
	}
	return nil
}

// orientPDRFilters applies the same UL/DL decision as packet QoS/accounting.
// TS 29.244 V20.2.0 clauses 5.2.1A.2A and 5.4.4.
func orientPDRFilters(pdr *SPDRInfo, session *Session) bool {
	uplink := pdr.PdrInfo.SourceInterfacePresent && pdr.SourceInterface == ie.SrcInterfaceAccess
	if pdr.SourceInterface == ie.SrcInterfaceCPFunction && pdr.FARID != nil {
		far := session.FARs[*pdr.FARID].FarInfo
		uplink = far.DestinationInterfacePresent && (far.DestinationInterface == ie.DstInterfaceCore || far.DestinationInterface == ie.DstInterfaceSGiLANN6LAN)
	}
	if uplink == pdr.SDFUplink {
		return false
	}
	for i := range pdr.PdrInfo.SdfFilter {
		f := &pdr.PdrInfo.SdfFilter[i]
		f.SrcAddress, f.DstAddress = f.DstAddress, f.SrcAddress
		f.SrcPortRange, f.DstPortRange = f.DstPortRange, f.SrcPortRange
	}
	pdr.SDFUplink = uplink
	return true
}
