package core

import (
	"errors"
	"slices"
	"strconv"
	"time"

	"github.com/gomaja-labs/go-eupf/cmd/ebpf"
	"github.com/gomaja-labs/go-pfcp/ie"
	"github.com/gomaja-labs/go-pfcp/message"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/rs/zerolog/log"
)

var inapplicableRequestIEs = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "upf_pfcp_inapplicable_ies_total",
	Help: "PFCP request IEs discarded because they do not apply to the receiving reference point, by IE type",
}, []string{"ie_type"})

var discardedRequestIEs = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "upf_pfcp_discarded_ies_total",
	Help: "Semantically incorrect optional PFCP request IEs discarded by IE type",
}, []string{"ie_type"})

// TS 29.244 V20.2.0 §7.2.3.2. The enclosing group sets an upper bound
// on a child's presence. A verifiable C group makes M children conditional.
// CO and O both use optional error handling (§7.6.8).
type presence uint8

const (
	optional presence = iota
	conditional
	mandatory
)

// validatedRequest is private to one frame. The message copy and codec views
// can drop fields without editing the received syntax or the replay digest.
type validatedRequest struct {
	msg              message.Message
	point            string
	profile          PfcpProfile
	views            ruleViews
	cp               *ie.FSEIDFields
	nodeID           string
	recovery         time.Time
	cpFeatures       []byte
	retainedEntities []string // nil means no request, empty retains all
	heartbeatSource  string
	timer            *time.Duration
	flags            uint8
	hasQFI           bool
	wantsBuffer      bool
	imsi, msisdn     string
	failure          *requestIEError
	discards         []ie.IEType
	inapplicable     []ie.IEType
}

// TS 29.244 V20.2.0 §7.6.9. Discard an IE its table marks "-" for this
// reference point, log it, and process the rest of the message.
func (v *validatedRequest) drop(fields ...**ie.IE) {
	for _, field := range fields {
		if *field != nil {
			v.inapplicable, *field = append(v.inapplicable, (*field).Type), nil
		}
	}
}

func (v *validatedRequest) dropAll(lists ...*[]*ie.IE) {
	for _, list := range lists {
		for _, field := range *list {
			v.inapplicable = append(v.inapplicable, field.Type)
		}
		*list = nil
	}
}

func (v *validatedRequest) cpSEID() uint64 {
	if v.cp != nil {
		return v.cp.SEID
	}
	return 0
}

// One line per IE type. A datagram can carry thousands of bad occurrences.
func (v *validatedRequest) recordDiscards() {
	seid := v.msg.SEID()
	if v.msg.MessageType() == message.MsgTypeSessionEstablishmentRequest {
		seid = v.cpSEID()
	}
	record := func(types []ie.IEType, counter *prometheus.CounterVec, reason string) {
		counts := make(map[ie.IEType]int)
		for _, typ := range types {
			counts[typ]++
		}
		for typ, n := range counts {
			counter.WithLabelValues(strconv.Itoa(int(typ))).Add(float64(n))
			log.Warn().Uint64("seid", seid).Str("interface", v.point).Uint16("ie_type", uint16(typ)).Int("count", n).Msg(reason)
		}
		if n := counts[ie.SDFFilter]; n > 0 && counter == discardedRequestIEs {
			ignoredSDFFilters.Add(float64(n))
		}
	}
	record(v.discards, discardedRequestIEs, "Discard semantically incorrect optional PFCP IE")
	record(v.inapplicable, inapplicableRequestIEs, "Discard PFCP IE that does not apply to this reference point")
}

func missingIE(p presence, typ ie.IEType) *requestIEError {
	cause := ie.CauseMandatoryIEMissing
	if p == conditional {
		cause = ie.CauseConditionalIEMissing
	}
	return &requestIEError{cause, typ, ie.ErrIENotFound}
}

// Strict framing has already succeeded. A short *value* (including a
// length inside the value) is a semantic defect under §7.6.8. Retain the
// selected occurrence and its typed value together, or discard both.
func checkedValue[T any](v *validatedRequest, field *ie.IE, p presence, decode func(*ie.IE) (T, error)) (*ie.IE, T) {
	var zero T
	if field == nil || v.failure != nil {
		return field, zero
	}
	value, err := cachedRuleView(&v.views, field, decode)
	if err == nil {
		return field, value
	}
	if p == optional {
		v.discards = append(v.discards, field.Type)
		return nil, zero
	}
	v.failure = &requestIEError{ie.CauseMandatoryIEIncorrect, field.Type, err}
	return field, zero
}

func check[T any](v *validatedRequest, field *ie.IE, p presence, decode func(*ie.IE) (T, error)) *ie.IE {
	kept, _ := checkedValue(v, field, p, decode)
	return kept
}

func decoded[T any](v *validatedRequest, field *ie.IE, p presence, decode func(*ie.IE) (T, error)) T {
	_, value := checkedValue(v, field, p, decode)
	return value
}

func required[T any](v *validatedRequest, field *ie.IE, typ ie.IEType, p presence, decode func(*ie.IE) (T, error)) {
	if v.failure != nil {
		return
	}
	if field == nil {
		v.failure = missingIE(p, typ)
		return
	}
	check(v, field, p, decode)
}

// Keep the first selected identifier with its group so preflight never
// needs to walk the original children again.
func identifier[T uint16 | uint32](v *validatedRequest, rule, field *ie.IE, typ ie.IEType, p presence, decode func(*ie.IE) (T, error)) {
	required(v, field, typ, p, decode)
	if v.failure != nil {
		return
	}
	if v.views.ids == nil {
		v.views.ids = make(map[*ie.IE]uint32)
	}
	id, _ := cachedRuleView(&v.views, field, decode)
	v.views.ids[rule] = uint32(id)
}

func optionalList[T any](v *validatedRequest, fields []*ie.IE, decode func(*ie.IE) (T, error)) []*ie.IE {
	// Typed group decoders build their own occurrence lists (§7.6.10).
	return slices.DeleteFunc(fields, func(f *ie.IE) bool { return check(v, f, optional, decode) == nil })
}

// TS 29.244 V20.2.0 §5.6.3. A null update removes a provisioned
// parameter. A zero-length create has no such meaning.
func change[T any](v *validatedRequest, field *ie.IE, update bool, decode func(*ie.IE) (T, error)) {
	if update && isNullIE(field) {
		return
	}
	check(v, field, conditional, decode)
}

func group[T any](v *validatedRequest, field *ie.IE, decode func(*ie.IE) (*T, error)) *T {
	if field == nil || v.failure != nil {
		return nil
	}
	f, err := cachedRuleView(&v.views, field, decode)
	if err != nil {
		v.failure = invalidRequestIE(field.Type, err)
		return nil
	}
	return f
}

// Reserve space for the common group, identifier and scalar views. A
// repeated IE in an invalid request must not drive the initial allocation.
func (v *validatedRequest) reserveRules(n int) {
	if n > 1 {
		v.views.values = make(map[*ie.IE]any, min(5*n, 64))
	}
}

func normalizeRequest(msg message.Message, point string, profile PfcpProfile) (*validatedRequest, *requestIEError) {
	v := &validatedRequest{msg: msg, point: point, profile: profile}
	switch r := msg.(type) {
	case *message.SessionEstablishmentRequest:
		req := *r
		v.msg = &req
		v.reserveRules(len(req.CreatePDR) + len(req.CreateFAR) + len(req.CreateQER) + len(req.CreateURR))
		v.establishment(&req)
	case *message.SessionModificationRequest:
		req := *r
		v.msg = &req
		v.reserveRules(len(req.CreatePDR) + len(req.CreateFAR) + len(req.CreateQER) + len(req.CreateURR) + len(req.UpdatePDR) + len(req.UpdateFAR) + len(req.UpdateQER) + len(req.UpdateURR))
		v.modification(&req)
	case *message.AssociationSetupRequest:
		v.node(r.NodeID, mandatory)
		v.timestamp(r.RecoveryTimeStamp)
		v.features(r.CPFunctionFeatures, conditional)
		v.retention(r.PFCPSessionRetentionInformation)
	case *message.AssociationUpdateRequest:
		v.node(r.NodeID, mandatory)
		v.features(r.CPFunctionFeatures, optional)
		v.flags = decoded(v, r.PFCPAUReqFlags, optional, (*ie.IE).PFCPAUReqFlags)
	case *message.AssociationReleaseRequest:
		v.node(r.NodeID, mandatory)
	case *message.HeartbeatRequest:
		v.timestamp(r.RecoveryTimeStamp)
		if ip := decoded(v, r.SourceIPAddress, optional, (*ie.IE).SourceIPAddress); ip != nil {
			if ip.IPv4Address != nil {
				v.heartbeatSource = ip.IPv4Address.String()
			} else if ip.IPv6Address != nil {
				v.heartbeatSource = ip.IPv6Address.String()
			}
		}
	}
	return v, v.failure
}

// TS 29.244 V20.2.0 Tables 7.4.4.1-1 and 7.4.4.3-1. For compatibility,
// treat an empty feature list as omitted. An update then keeps the old list.
func (v *validatedRequest) features(field *ie.IE, p presence) {
	if !isNullIE(field) {
		v.cpFeatures = decoded(v, field, p, (*ie.IE).CPFunctionFeatures)
	}
}

func (v *validatedRequest) timestamp(field *ie.IE) {
	if field == nil && v.failure == nil {
		v.failure = missingIE(mandatory, ie.RecoveryTimeStamp)
		return
	}
	v.recovery = decoded(v, field, mandatory, (*ie.IE).RecoveryTimeStamp)
}

// TS 29.244 V20.2.0 Table 7.4.4.1-2. Invalid optional entities do
// not suppress valid siblings or turn a retention request into an omission.
func (v *validatedRequest) retention(field *ie.IE) {
	f := group(v, field, (*ie.IE).PFCPSessionRetentionInformation)
	if f == nil {
		return
	}
	v.retainedEntities = []string{}
	for _, entity := range f.CPPFCPEntityIPAddress {
		ip := decoded(v, entity, optional, (*ie.IE).CPPFCPEntityIPAddress)
		if ip == nil {
			continue
		}
		if ip.IPv4Address != nil {
			v.retainedEntities = append(v.retainedEntities, ip.IPv4Address.String())
		}
		if ip.IPv6Address != nil {
			v.retainedEntities = append(v.retainedEntities, ip.IPv6Address.String())
		}
	}
}

func (v *validatedRequest) node(field *ie.IE, p presence) {
	if field == nil {
		if p == mandatory {
			v.failure = missingIE(p, ie.NodeID)
		}
		return
	}
	node, err := field.NodeID()
	if err != nil {
		v.failure = invalidRequestIE(ie.NodeID, err)
		return
	}
	v.nodeID = nodeIDText(node)
}

func (v *validatedRequest) inactivity(field *ie.IE, p presence) *ie.IE {
	if v.point == SxaPFCPKeyName {
		v.drop(&field)
	}
	if field == nil {
		return nil
	}
	if p == conditional && isNullIE(field) {
		v.timer = new(time.Duration)
		return field
	}
	field, timer := checkedValue(v, field, p, (*ie.IE).UserPlaneInactivityTimer)
	if field != nil && v.failure == nil {
		v.timer = &timer
	}
	return field
}

// TS 29.244 V20.2.0 Table 7.5.2.1-1. Decode even on a Node ID error so
// the rejection can still use the peer's SEID (§7.2.2.4.2).
func (v *validatedRequest) establishment(r *message.SessionEstablishmentRequest) {
	v.establishmentHeader(r)
	if v.failure != nil {
		return
	}
	if len(r.CreatePDR) == 0 {
		v.failure = missingIE(mandatory, ie.CreatePDR)
		return
	}
	if len(r.CreateFAR) == 0 {
		v.failure = missingIE(mandatory, ie.CreateFAR)
		return
	}
	if v.point == SxaPFCPKeyName {
		v.dropAll(&r.CreateQER)
	}
	if v.point == SxbPFCPKeyName {
		v.drop(&r.CreateBAR)
	}
	v.rules(mandatory, r.CreatePDR, r.CreateFAR)
	v.rules(conditional, r.CreateQER, r.CreateURR)
	r.CreateBAR = v.bar(r.CreateBAR, optional)
}

func (v *validatedRequest) establishmentHeader(r *message.SessionEstablishmentRequest) {
	v.node(r.NodeID, mandatory)
	var failure *requestIEError
	v.cp, failure = parseCPFSEID(r.CPFSEID)
	if v.failure != nil {
		return
	}
	if failure != nil {
		v.failure = failure
		return
	}
	v.imsi, v.msisdn = v.profile.ParseSubscriberData(r.OtherIEs)
	r.UserPlaneInactivityTimer = v.inactivity(r.UserPlaneInactivityTimer, optional)
	r.RecoveryTimeStamp, v.recovery = checkedValue(v, r.RecoveryTimeStamp, optional, (*ie.IE).RecoveryTimeStamp)
	if v.point != N4PFCPKeyName {
		v.drop(&r.SNSSAI, &r.HPLMNSNSSAI)
	}
	r.SNSSAI = check(v, r.SNSSAI, optional, (*ie.IE).SNSSAI)
	r.UserID = check(v, r.UserID, optional, (*ie.IE).UserID)
	r.TraceInformation = checkMetadata(v, r.TraceInformation, optional, (*ie.IE).TraceInformation)
	// Decode APN/DNN only for debug output. Some peers omit the operator
	// identifier required by TS 29.244 V20.2.0 §8.2.117.
	r.RATType = check(v, r.RATType, optional, (*ie.IE).RATType)
	check(v, r.PDNType, conditional, (*ie.IE).PDNType)
	checkMetadata(v, r.HPLMNSNSSAI, conditional, (*ie.IE).HPLMNSNSSAI)
	v.flags = decoded(v, r.PFCPSEReqFlags, conditional, (*ie.IE).PFCPSEReqFlags)
}

// TS 29.244 V20.2.0 Table 7.5.4.1-1. A null Trace Information stops
// tracing on modification. Also tolerate empty HPLMN S-NSSAI metadata.
func checkMetadata[T any](v *validatedRequest, field *ie.IE, p presence, decode func(*ie.IE) (T, error)) *ie.IE {
	if isNullIE(field) {
		return field
	}
	return check(v, field, p, decode)
}

// TS 29.244 V20.2.0 Table 7.5.4.1-1. Omission preserves the session's
// CP F-SEID. A present replacement has the same address rules as creation.
func (v *validatedRequest) modification(r *message.SessionModificationRequest) {
	v.modificationHeader(r)
	if v.failure != nil {
		return
	}
	if v.point == SxaPFCPKeyName {
		v.dropAll(&r.CreateQER, &r.UpdateQER, &r.RemoveQER)
	}
	if v.point == SxbPFCPKeyName {
		v.drop(&r.CreateBAR, &r.UpdateBAR, &r.RemoveBAR)
	}
	v.rules(conditional, r.CreatePDR, r.UpdatePDR, r.RemovePDR, r.CreateFAR, r.UpdateFAR, r.RemoveFAR, r.CreateQER, r.UpdateQER, r.RemoveQER, r.CreateURR, r.UpdateURR, r.RemoveURR)
	v.bar(r.CreateBAR, conditional)
	v.bar(r.UpdateBAR, conditional)
	v.bar(r.RemoveBAR, conditional)
}

func (v *validatedRequest) modificationHeader(r *message.SessionModificationRequest) {
	if r.CPFSEID != nil {
		v.cp, v.failure = parseCPFSEID(r.CPFSEID)
		if v.failure != nil {
			return
		}
	}
	if v.point != N4PFCPKeyName {
		v.drop(&r.NodeID, &r.DNN)
	}
	v.node(r.NodeID, conditional)
	v.imsi, v.msisdn = v.profile.ParseSubscriberData(r.OtherIEs)
	r.UserPlaneInactivityTimer = v.inactivity(r.UserPlaneInactivityTimer, conditional)
	r.TraceInformation = checkMetadata(v, r.TraceInformation, optional, (*ie.IE).TraceInformation)
	if v.point != N4PFCPKeyName {
		v.drop(&r.SNSSAI, &r.HPLMNSNSSAI)
	}
	r.SNSSAI = check(v, r.SNSSAI, optional, (*ie.IE).SNSSAI)
	checkMetadata(v, r.HPLMNSNSSAI, conditional, (*ie.IE).HPLMNSNSSAI)
	v.flags = decoded(v, r.PFCPSMReqFlags, conditional, (*ie.IE).PFCPSMReqFlags)
}

func (v *validatedRequest) rules(p presence, lists ...[]*ie.IE) {
	for _, list := range lists {
		for _, rule := range list {
			if v.failure != nil {
				return
			}
			v.rule(rule, p)
		}
	}
}

// TS 29.244 V20.2.0 Tables 7.5.2.2-1 through 7.5.2.5-1 and
// 7.5.4.2-1 through 7.5.4.9-1. Normalize the codec's first-occurrence
// views, never the child list of the received IE (§7.6.10).
func (v *validatedRequest) rule(rule *ie.IE, p presence) {
	switch rule.Type {
	case ie.CreatePDR:
		f := group(v, rule, (*ie.IE).CreatePDR)
		if f == nil {
			return
		}
		identifier(v, rule, f.PDRID, ie.PDRID, p, (*ie.IE).PDRID)
		if v.point == SxaPFCPKeyName {
			v.drop(&f.Precedence)
			v.dropAll(&f.QERID, &f.ActivatePredefinedRules)
		} else {
			required(v, f.Precedence, ie.Precedence, p, (*ie.IE).Precedence)
		}
		if f.PDI == nil && v.failure == nil {
			v.failure = missingIE(p, ie.PDI)
			return
		}
		v.pdi(f.PDI, p)
		// Table 8.2.64-1 NOTE 7 explicitly requires Cause 69 for an unknown description.
		check(v, f.OuterHeaderRemoval, conditional, decodeRemoval)
		if v.point != N4PFCPKeyName {
			v.drop(&f.MARID)
		}
		check(v, f.MARID, conditional, (*ie.IE).MARID)
		for _, name := range f.ActivatePredefinedRules {
			check(v, name, conditional, (*ie.IE).ActivatePredefinedRules)
		}
		if v.point == SxaPFCPKeyName {
			v.dropAll(&f.UEIPAddressPoolIdentity)
		}
		f.UEIPAddressPoolIdentity = optionalList(v, f.UEIPAddressPoolIdentity, (*ie.IE).UEIPAddressPoolIdentity)
		if len(f.ActivatePredefinedRules) == 0 && f.MARID == nil {
			required(v, f.FARID, ie.FARID, conditional, (*ie.IE).FARID)
		} else {
			check(v, f.FARID, conditional, (*ie.IE).FARID)
		}
		if v.point != N4PFCPKeyName {
			v.drop(&f.RATType)
		}
		if v.point == SxaPFCPKeyName {
			v.drop(&f.ActivationTime, &f.DeactivationTime)
		}
		f.RATType = check(v, f.RATType, optional, (*ie.IE).RATType)
		f.ActivationTime = check(v, f.ActivationTime, optional, (*ie.IE).ActivationTime)
		f.DeactivationTime = check(v, f.DeactivationTime, optional, (*ie.IE).DeactivationTime)
		v.references(rule)
	case ie.UpdatePDR:
		f := group(v, rule, (*ie.IE).UpdatePDR)
		if f == nil {
			return
		}
		identifier(v, rule, f.PDRID, ie.PDRID, p, (*ie.IE).PDRID)
		if v.point == SxaPFCPKeyName {
			v.drop(&f.Precedence)
			v.dropAll(&f.QERID, &f.ActivatePredefinedRules, &f.DeactivatePredefinedRules)
		}
		for _, name := range f.ActivatePredefinedRules {
			change(v, name, true, (*ie.IE).ActivatePredefinedRules)
		}
		for _, name := range f.DeactivatePredefinedRules {
			change(v, name, true, (*ie.IE).DeactivatePredefinedRules)
		}
		check(v, f.Precedence, conditional, (*ie.IE).Precedence)
		v.pdi(f.PDI, conditional)
		change(v, f.OuterHeaderRemoval, true, decodeRemoval)
		change(v, f.FARID, true, (*ie.IE).FARID)
		if !isNullIE(f.ActivationTime) {
			f.ActivationTime = check(v, f.ActivationTime, optional, (*ie.IE).ActivationTime)
		}
		if !isNullIE(f.DeactivationTime) {
			f.DeactivationTime = check(v, f.DeactivationTime, optional, (*ie.IE).DeactivationTime)
		}
		if v.point != N4PFCPKeyName {
			v.drop(&f.RATType)
		}
		if v.point == SxaPFCPKeyName {
			v.drop(&f.ActivationTime, &f.DeactivationTime)
		}
		f.RATType = check(v, f.RATType, optional, (*ie.IE).RATType)
		v.references(rule)
	case ie.RemovePDR:
		if f := group(v, rule, (*ie.IE).RemovePDR); f != nil {
			identifier(v, rule, f.PDRID, ie.PDRID, p, (*ie.IE).PDRID)
		}
	case ie.CreateFAR:
		f := group(v, rule, (*ie.IE).CreateFAR)
		if f == nil {
			return
		}
		identifier(v, rule, f.FARID, ie.FARID, p, (*ie.IE).FARID)
		required(v, f.ApplyAction, ie.ApplyAction, p, decodeAction)
		if v.failure != nil {
			return
		}
		flags, _ := cachedRuleView(&v.views, f.ApplyAction, decodeAction)
		v.wantsBuffer = v.wantsBuffer || flags[0]&4 != 0
		if flags[0]&2 != 0 && f.ForwardingParameters == nil {
			v.failure = missingIE(conditional, ie.ForwardingParameters)
			return
		}
		if v.point == SxbPFCPKeyName {
			v.drop(&f.BARID)
		}
		f.BARID = check(v, f.BARID, optional, (*ie.IE).BARID)
		if fw := group(v, f.ForwardingParameters, (*ie.IE).ForwardingParameters); fw != nil {
			required(v, fw.DestinationInterface, ie.DestinationInterface, conditional, (*ie.IE).DestinationInterface)
			fw.NetworkInstance = check(v, fw.NetworkInstance, optional, (*ie.IE).NetworkInstanceHeuristic)
			v.forwarding(fw.OuterHeaderCreation, fw.TransportLevelMarking, fw.DestinationInterfaceType, false)
		}
	case ie.UpdateFAR:
		f := group(v, rule, (*ie.IE).UpdateFAR)
		if f == nil {
			return
		}
		identifier(v, rule, f.FARID, ie.FARID, p, (*ie.IE).FARID)
		flags := decoded(v, f.ApplyAction, conditional, decodeAction)
		v.wantsBuffer = v.wantsBuffer || len(flags) > 0 && flags[0]&4 != 0
		if v.point == SxbPFCPKeyName {
			v.drop(&f.BARID)
		}
		change(v, f.BARID, true, (*ie.IE).BARID)
		if fw := group(v, f.UpdateForwardingParameters, (*ie.IE).UpdateForwardingParameters); fw != nil {
			check(v, fw.DestinationInterface, conditional, (*ie.IE).DestinationInterface)
			change(v, fw.NetworkInstance, true, (*ie.IE).NetworkInstanceHeuristic)
			check(v, fw.PFCPSMReqFlags, conditional, (*ie.IE).PFCPSMReqFlags)
			v.forwarding(fw.OuterHeaderCreation, fw.TransportLevelMarking, fw.DestinationInterfaceType, true)
		}
	case ie.RemoveFAR:
		if f := group(v, rule, (*ie.IE).RemoveFAR); f != nil {
			identifier(v, rule, f.FARID, ie.FARID, p, (*ie.IE).FARID)
		}
	case ie.CreateQER:
		f := group(v, rule, (*ie.IE).CreateQER)
		if f == nil {
			return
		}
		identifier(v, rule, f.QERID, ie.QERID, p, (*ie.IE).QERID)
		required(v, f.GateStatus, ie.GateStatus, p, (*ie.IE).GateStatus)
		if v.point != N4PFCPKeyName {
			v.drop(&f.QoSFlowIdentifier, &f.ReflectiveQoS)
		}
		check(v, f.QERCorrelationID, conditional, (*ie.IE).QERCorrelationID)
		check(v, f.GuaranteedBitrate, conditional, (*ie.IE).GBR)
		f.AveragingWindow = check(v, f.AveragingWindow, optional, (*ie.IE).AveragingWindow)
		v.qos(f.MaximumBitrate, f.QoSFlowIdentifier, f.ReflectiveQoS, false)
	case ie.UpdateQER:
		f := group(v, rule, (*ie.IE).UpdateQER)
		if f == nil {
			return
		}
		identifier(v, rule, f.QERID, ie.QERID, p, (*ie.IE).QERID)
		change(v, f.GateStatus, true, (*ie.IE).GateStatus)
		if v.point != N4PFCPKeyName {
			v.drop(&f.QoSFlowIdentifier, &f.ReflectiveQoS)
		}
		change(v, f.QERCorrelationID, true, (*ie.IE).QERCorrelationID)
		change(v, f.GuaranteedBitrate, true, (*ie.IE).GBR)
		if !isNullIE(f.AveragingWindow) {
			f.AveragingWindow = check(v, f.AveragingWindow, optional, (*ie.IE).AveragingWindow)
		}
		v.qos(f.MaximumBitrate, f.QoSFlowIdentifier, f.ReflectiveQoS, true)
	case ie.RemoveQER:
		if f := group(v, rule, (*ie.IE).RemoveQER); f != nil {
			identifier(v, rule, f.QERID, ie.QERID, p, (*ie.IE).QERID)
		}
	case ie.CreateURR:
		f := group(v, rule, (*ie.IE).CreateURR)
		if f == nil {
			return
		}
		identifier(v, rule, f.URRID, ie.URRID, p, (*ie.IE).URRID)
		required(v, f.MeasurementMethod, ie.MeasurementMethod, p, (*ie.IE).MeasurementMethod)
		required(v, f.ReportingTriggers, ie.ReportingTriggers, p, (*ie.IE).ReportingTriggers)
		check(v, f.VolumeThreshold, conditional, (*ie.IE).VolumeThreshold)
		check(v, f.MeasurementInformation, conditional, (*ie.IE).MeasurementInformation)
	case ie.UpdateURR:
		f := group(v, rule, (*ie.IE).UpdateURR)
		if f == nil {
			return
		}
		identifier(v, rule, f.URRID, ie.URRID, p, (*ie.IE).URRID)
		check(v, f.MeasurementMethod, conditional, (*ie.IE).MeasurementMethod)
		change(v, f.ReportingTriggers, true, (*ie.IE).ReportingTriggers)
		change(v, f.VolumeThreshold, true, (*ie.IE).VolumeThreshold)
		change(v, f.MeasurementInformation, true, (*ie.IE).MeasurementInformation)
	case ie.RemoveURR:
		if f := group(v, rule, (*ie.IE).RemoveURR); f != nil {
			identifier(v, rule, f.URRID, ie.URRID, p, (*ie.IE).URRID)
		}
	}
}

func (v *validatedRequest) references(rule *ie.IE) {
	if v.failure != nil {
		return
	}
	// Capacity is checked by rule planning, after list removal and deduplication.
	if _, err := readPDRReferences(rule, &v.views); err != nil {
		if failure, ok := errors.AsType[*requestIEError](err); ok {
			v.failure = failure
		}
	}
}

// TS 29.244 V20.2.0 Table 7.5.2.2-2. Losing both keys is a PDR
// installation failure (73), decided by extractPDR after optional discards.
func (v *validatedRequest) pdi(field *ie.IE, p presence) {
	f := group(v, field, (*ie.IE).PDI)
	if f == nil {
		return
	}
	required(v, f.SourceInterface, ie.SourceInterface, p, (*ie.IE).SourceInterface)
	if v.point == SxaPFCPKeyName {
		v.dropAll(&f.UEIPAddress, &f.SDFFilter)
		v.drop(&f.ApplicationID, &f.FramedRouting)
		v.dropAll(&f.FramedRoute, &f.FramedIPv6Route)
	}
	if v.point != N4PFCPKeyName {
		v.dropAll(&f.QFI)
		v.drop(&f.ProtocolDescription)
	}
	for _, endpoint := range f.TrafficEndpointID {
		check(v, endpoint, conditional, (*ie.IE).TrafficEndpointID)
	}
	f.ApplicationID = check(v, f.ApplicationID, optional, (*ie.IE).ApplicationID)
	f.FramedRouting = check(v, f.FramedRouting, optional, (*ie.IE).FramedRouting)
	f.LocalFTEID = check(v, f.LocalFTEID, optional, (*ie.IE).FTEID)
	f.NetworkInstance = check(v, f.NetworkInstance, optional, (*ie.IE).NetworkInstanceHeuristic)
	f.UEIPAddress = optionalList(v, f.UEIPAddress, decodeUEAddress)
	f.SDFFilter = optionalList(v, f.SDFFilter, decodeSDF)
	f.QFI = optionalList(v, f.QFI, (*ie.IE).QFI)
	f.ProtocolDescription = check(v, f.ProtocolDescription, optional, (*ie.IE).ProtocolDescription)
	check(v, f.SourceInterfaceType, conditional, (*ie.IE).TGPPInterfaceType)
}

type normalizedSDF struct {
	description string
	filter      ebpf.SdfFilter
	unsupported bool
}

// TS 29.244 V20.2.0 §7.6.8. A malformed filter is absent, which can
// broaden the match. A valid request for other matching features must still
// reach capability checks. Never substitute an empty tuple for a bad filter.
func decodeSDF(field *ie.IE) (normalizedSDF, error) {
	f, err := field.SDFFilter()
	if err != nil {
		return normalizedSDF{}, err
	}
	if f.Flags&1 == 0 && f.Flags&0x3e != 0 {
		return normalizedSDF{unsupported: true}, nil
	}
	if f.FlowDescription == "" {
		return normalizedSDF{}, errors.New("empty Flow Description")
	}
	filter, err := ParseSdfFilter(f.FlowDescription)
	return normalizedSDF{filter: filter, description: f.FlowDescription, unsupported: f.Flags&0x3e != 0}, err
}

// TS 29.244 §8.2.62. A PDI address must supply or request an address
// family (V4, V6, CHV4 or CHV6).
func decodeUEAddress(field *ie.IE) (*ie.UEIPAddressFields, error) {
	ip, err := field.UEIPAddress()
	if err == nil && ip.Flags&0x33 == 0 {
		return nil, ie.ErrInvalidValue
	}
	return ip, err
}

type removalFields struct{ description, deletion uint8 }

func decodeRemoval(field *ie.IE) (removalFields, error) {
	description, err := field.OuterHeaderRemovalDescription()
	if err != nil {
		return removalFields{}, err
	}
	// TS 29.244 §8.2.64. An absent deletion octet preserves the container.
	deletion, _ := field.GTPExtensionHeaderDeletion()
	return removalFields{description, deletion}, nil
}

func decodeAction(field *ie.IE) ([]byte, error) {
	if err := field.ValidateApplyAction(); err != nil {
		return nil, err
	}
	return field.ApplyAction()
}

func (v *validatedRequest) forwarding(outer, marking, interfaceType *ie.IE, update bool) {
	change(v, outer, update, v.profile.ParseOuterHeaderCreation)
	change(v, marking, update, (*ie.IE).TransportLevelMarking)
	change(v, interfaceType, update, (*ie.IE).TGPPInterfaceType)
}

func (v *validatedRequest) qos(mbr, qfi, rqi *ie.IE, update bool) {
	change(v, mbr, update, decodeBitrates)
	change(v, qfi, update, (*ie.IE).QFI)
	change(v, rqi, update, (*ie.IE).RQI)
	v.hasQFI = v.hasQFI || qfi != nil && !isNullIE(qfi)
}

// Tables 7.5.2.6-1, 7.5.4.11-1 and 7.5.4.12-1. An optional BAR with
// no usable identity cannot be installed. Count the group once. Errors in
// its other children discard only the affected child.
func (v *validatedRequest) bar(field *ie.IE, p presence) *ie.IE {
	if field == nil || v.failure != nil {
		return field
	}
	switch field.Type {
	case ie.CreateBAR:
		f := group(v, field, (*ie.IE).CreateBAR)
		if f == nil {
			return field
		}
		if v.point == SxaPFCPKeyName {
			v.drop(&f.SuggestedBufferingPacketsCount, &f.MTSDTControlInformation)
		} else {
			v.drop(&f.DownlinkDataNotificationDelay, &f.MTEDTControlInformation)
		}
		if p == optional {
			if _, err := cachedRuleView(&v.views, f.BARID, (*ie.IE).BARID); err != nil {
				v.discards = append(v.discards, ie.CreateBAR)
				return nil
			}
			v.drop(&f.DLBufferingDuration, &f.DLBufferingSuggestedPacketCount)
		} else {
			required(v, f.BARID, ie.BARID, p, (*ie.IE).BARID)
		}
		f.MTEDTControlInformation = check(v, f.MTEDTControlInformation, optional, (*ie.IE).MTEDTControlInformation)
		f.MTSDTControlInformation = check(v, f.MTSDTControlInformation, optional, (*ie.IE).MTSDTControlInformation)
		f.DownlinkDataNotificationDelay = check(v, f.DownlinkDataNotificationDelay, p, (*ie.IE).DownlinkDataNotificationDelay)
		f.SuggestedBufferingPacketsCount = check(v, f.SuggestedBufferingPacketsCount, p, (*ie.IE).SuggestedBufferingPacketsCount)
		check(v, f.DLBufferingDuration, p, (*ie.IE).DLBufferingDuration)
		f.DLBufferingSuggestedPacketCount = check(v, f.DLBufferingSuggestedPacketCount, optional, (*ie.IE).DLBufferingSuggestedPacketCount)
	case ie.UpdateBARWithinSessionModificationRequest:
		f := group(v, field, (*ie.IE).UpdateBARWithinSessionModificationRequest)
		if f == nil {
			return field
		}
		required(v, f.BARID, ie.BARID, p, (*ie.IE).BARID)
		if v.point == SxaPFCPKeyName {
			v.drop(&f.SuggestedBufferingPacketsCount, &f.MTSDTControlInformation)
		} else {
			v.drop(&f.DownlinkDataNotificationDelay, &f.MTEDTControlInformation)
		}
		if !isNullIE(f.MTEDTControlInformation) {
			f.MTEDTControlInformation = check(v, f.MTEDTControlInformation, optional, (*ie.IE).MTEDTControlInformation)
		}
		if !isNullIE(f.MTSDTControlInformation) {
			f.MTSDTControlInformation = check(v, f.MTSDTControlInformation, optional, (*ie.IE).MTSDTControlInformation)
		}
		change(v, f.DownlinkDataNotificationDelay, true, (*ie.IE).DownlinkDataNotificationDelay)
		change(v, f.SuggestedBufferingPacketsCount, true, (*ie.IE).SuggestedBufferingPacketsCount)
		change(v, f.DLBufferingDuration, true, (*ie.IE).DLBufferingDuration)
		if !isNullIE(f.DLBufferingSuggestedPacketCount) {
			f.DLBufferingSuggestedPacketCount = check(v, f.DLBufferingSuggestedPacketCount, optional, (*ie.IE).DLBufferingSuggestedPacketCount)
		}
	case ie.RemoveBAR:
		if f := group(v, field, (*ie.IE).RemoveBAR); f != nil {
			required(v, f.BARID, ie.BARID, p, (*ie.IE).BARID)
		}
	}
	return field
}
