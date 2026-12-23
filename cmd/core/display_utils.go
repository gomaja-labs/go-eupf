// SPDX-License-Identifier: Apache-2.0
// Copyright 2023-2026 Edgecom LLC

package core

import (
	"fmt"
	"strings"
	"time"

	"github.com/gomaja-labs/go-pfcp/ie"
	"github.com/gomaja-labs/go-pfcp/message"
	"github.com/rs/zerolog/log"
)

func writeLineTabbed(sb *strings.Builder, s string, tab int) {
	sb.WriteString(strings.Repeat("  ", tab))
	sb.WriteString(s)
	sb.WriteString("\n")
}

func (v *validatedRequest) printAssociationSetupRequest() {
	log.Info().Str("node_id", v.nodeID).Time("recovery_time", v.recovery).Msg("Association Setup Request")
}

func (v *validatedRequest) printAssociationUpdateRequest() {
	log.Info().Str("node_id", v.nodeID).Msg("Association Update Request")
}

func GetFSEID(CPFSEID *ie.IE) uint64 {
	if CPFSEID != nil {
		if fseid, err := CPFSEID.FSEID(); err == nil {
			return fseid.SEID
		}
	}
	return 0
}

func (v *validatedRequest) printSessionEstablishmentRequest(req *message.SessionEstablishmentRequest) {
	var sb strings.Builder
	sb.WriteString("\n")
	writeLineTabbed(&sb, fmt.Sprintf("%s( SEID: %#016x, F-SEID: %#016x ):", req.MessageTypeName(), req.SEID(), v.cpSEID()), 0)

	for _, pdr := range req.CreatePDR {
		sb.WriteString("  Create")
		v.displayPdr(&sb, pdr)
	}

	for _, far := range req.CreateFAR {
		sb.WriteString("  Create")
		v.displayFar(&sb, far)
	}

	for _, qer := range req.CreateQER {
		sb.WriteString("  Create")
		v.displayQer(&sb, qer)
	}

	for _, urr := range req.CreateURR {
		sb.WriteString("  Create")
		v.displayUrr(&sb, urr)
	}

	if req.CreateBAR != nil {
		sb.WriteString("  Create")
		v.displayBar(&sb, req.CreateBAR)
	}

	if imsi, msisdn := v.imsi, v.msisdn; imsi != "" || msisdn != "" {
		if imsi != "" {
			writeLineTabbed(&sb, fmt.Sprintf("IMSI: %s ", imsi), 1)
		}
		if msisdn != "" {
			writeLineTabbed(&sb, fmt.Sprintf("MSISDN: %s ", msisdn), 1)
		}
	}

	if req.UserID != nil {
		if userID, err := cachedRuleView(&v.views, req.UserID, (*ie.IE).UserID); err == nil {
			if (userID.Flags & 0x01) == 0x01 {
				writeLineTabbed(&sb, fmt.Sprintf("IMSI: %s ", userID.IMSI), 1)
			}

			if (userID.Flags & 0x02) == 0x02 {
				writeLineTabbed(&sb, fmt.Sprintf("IMEI: %s ", userID.IMEI), 1)
			}

			if (userID.Flags & 0x04) == 0x04 {
				writeLineTabbed(&sb, fmt.Sprintf("MSISDN: %s ", userID.MSISDN), 1)
			}
		}
	}

	if req.APNDNN != nil {
		if apn, err := cachedRuleView(&v.views, req.APNDNN, (*ie.IE).APNDNN); err == nil {
			writeLineTabbed(&sb, fmt.Sprintf("APN/DNN: %s ", apn), 1)
		}
	}

	if req.SNSSAI != nil {
		if snssai, err := cachedRuleView(&v.views, req.SNSSAI, (*ie.IE).SNSSAI); err == nil && len(snssai) == 4 {
			writeLineTabbed(&sb, fmt.Sprintf("S-NSSAI: SST: %d SD: %x ", snssai[0], snssai[1:3]), 1)
		}
	}

	log.Debug().Msg(sb.String())
}

// IE Contents of Create/Update/Remove are mostly the same
func (v *validatedRequest) printSessionModificationRequest(req *message.SessionModificationRequest) {
	var sb strings.Builder
	sb.WriteString("\n")
	writeLineTabbed(&sb, fmt.Sprintf("%s( SEID: %#016x, F-SEID: %#016x ):", req.MessageTypeName(), req.SEID(), v.cpSEID()), 0)
	for _, pdr := range req.CreatePDR {
		sb.WriteString("  Create")
		v.displayPdr(&sb, pdr)
	}

	for _, far := range req.CreateFAR {
		sb.WriteString("  Create")
		v.displayFar(&sb, far)
	}

	for _, qer := range req.CreateQER {
		sb.WriteString("  Create")
		v.displayQer(&sb, qer)
	}

	for _, urr := range req.CreateURR {
		sb.WriteString("  Create")
		v.displayUrr(&sb, urr)
	}

	if req.CreateBAR != nil {
		sb.WriteString("  Create")
		v.displayBar(&sb, req.CreateBAR)
	}

	for _, pdr := range req.UpdatePDR {
		sb.WriteString("  Update")
		v.displayPdr(&sb, pdr)
	}

	for _, far := range req.UpdateFAR {
		sb.WriteString("  Update")
		v.displayFar(&sb, far)
	}

	for _, qer := range req.UpdateQER {
		sb.WriteString("  Update")
		v.displayQer(&sb, qer)
	}

	for _, urr := range req.UpdateURR {
		sb.WriteString("  Update")
		v.displayUrr(&sb, urr)
	}

	if req.UpdateBAR != nil {
		updateBAR, err := cachedRuleView(&v.views, req.UpdateBAR, (*ie.IE).UpdateBARWithinSessionModificationRequest)
		if err != nil {
			return
		}
		writeLineTabbed(&sb, "Update BAR:", 1)
		barId, err := cachedRuleView(&v.views, updateBAR.BARID, (*ie.IE).BARID)
		if err == nil {
			writeLineTabbed(&sb, fmt.Sprintf("BAR ID: %d ", barId), 2)
		}
		downlink, err := cachedRuleView(&v.views, updateBAR.DownlinkDataNotificationDelay, (*ie.IE).DownlinkDataNotificationDelay)
		if err == nil {
			writeLineTabbed(&sb, fmt.Sprintf("Downlink Data Notification Delay: %s ", downlink), 2)
		}
		suggestedBufferingPackets, err := cachedRuleView(&v.views, updateBAR.SuggestedBufferingPacketsCount, (*ie.IE).SuggestedBufferingPacketsCount)
		if err == nil {
			writeLineTabbed(&sb, fmt.Sprintf("Suggested Buffering Packets Count: %d ", suggestedBufferingPackets), 2)
		}
		mtEdtControl, err := cachedRuleView(&v.views, updateBAR.MTEDTControlInformation, (*ie.IE).MTEDTControlInformation)
		if err == nil {
			writeLineTabbed(&sb, fmt.Sprintf("MT EDI: %d ", mtEdtControl), 2)
		}
	}

	//log.Println("------ Remove:")
	for _, pdr := range req.RemovePDR {
		sb.WriteString("  Remove")
		v.displayPdr(&sb, pdr)
	}

	for _, far := range req.RemoveFAR {
		sb.WriteString("  Remove")
		v.displayFar(&sb, far)
	}

	for _, qer := range req.RemoveQER {
		sb.WriteString("  Remove")
		v.displayQer(&sb, qer)
	}

	for _, urr := range req.RemoveURR {
		sb.WriteString("  Remove")
		v.displayUrr(&sb, urr)
	}

	if req.RemoveBAR != nil {
		removeBAR, err := cachedRuleView(&v.views, req.RemoveBAR, (*ie.IE).RemoveBAR)
		if err != nil {
			return
		}
		writeLineTabbed(&sb, "Remove BAR:", 1)
		barId, err := cachedRuleView(&v.views, removeBAR.BARID, (*ie.IE).BARID)
		if err == nil {
			writeLineTabbed(&sb, fmt.Sprintf("BAR ID: %d ", barId), 2)
		}
	}

	if imsi, msisdn := v.imsi, v.msisdn; imsi != "" || msisdn != "" {
		if imsi != "" {
			writeLineTabbed(&sb, fmt.Sprintf("IMSI: %s ", imsi), 1)
		}
		if msisdn != "" {
			writeLineTabbed(&sb, fmt.Sprintf("MSISDN: %s ", msisdn), 1)
		}
	}

	log.Debug().Msg(sb.String())
}

func printSessionDeleteRequest(req *message.SessionDeletionRequest) {
	var sb strings.Builder
	sb.WriteString("\n")
	writeLineTabbed(&sb, fmt.Sprintf("%s( SEID: %#016x, F-SEID: %#016x ):", req.MessageTypeName(), req.SEID(), 0), 0)
	log.Debug().Msg(sb.String())
}

func (v *validatedRequest) displayBar(sb *strings.Builder, bar *ie.IE) {
	var fieldBARID, fieldDownlinkDataNotificationDelay, fieldSuggestedBufferingPacketsCount, fieldMTEDTControlInformation *ie.IE
	switch bar.Type {
	case ie.CreateBAR:
		f, err := cachedRuleView(&v.views, bar, (*ie.IE).CreateBAR)
		if err != nil {
			return
		}
		fieldBARID, fieldDownlinkDataNotificationDelay, fieldSuggestedBufferingPacketsCount, fieldMTEDTControlInformation = f.BARID, f.DownlinkDataNotificationDelay, f.SuggestedBufferingPacketsCount, f.MTEDTControlInformation
	case ie.UpdateBARWithinSessionModificationRequest:
		f, err := cachedRuleView(&v.views, bar, (*ie.IE).UpdateBARWithinSessionModificationRequest)
		if err != nil {
			return
		}
		fieldBARID, fieldDownlinkDataNotificationDelay, fieldSuggestedBufferingPacketsCount, fieldMTEDTControlInformation = f.BARID, f.DownlinkDataNotificationDelay, f.SuggestedBufferingPacketsCount, f.MTEDTControlInformation
	case ie.RemoveBAR:
		f, err := cachedRuleView(&v.views, bar, (*ie.IE).RemoveBAR)
		if err != nil {
			return
		}
		fieldBARID = f.BARID
	default:
		return
	}

	barId, _ := cachedRuleView(&v.views, fieldBARID, (*ie.IE).BARID)
	fmt.Fprintf(sb, "BAR ID: %d\n", barId)

	downlink, err := cachedRuleView(&v.views, fieldDownlinkDataNotificationDelay, (*ie.IE).DownlinkDataNotificationDelay)
	if err == nil {
		writeLineTabbed(sb, fmt.Sprintf("Downlink Data Notification Delay: %s ", downlink), 2)
	}
	suggestedBufferingPackets, err := cachedRuleView(&v.views, fieldSuggestedBufferingPacketsCount, (*ie.IE).SuggestedBufferingPacketsCount)
	if err == nil {
		writeLineTabbed(sb, fmt.Sprintf("Suggested Buffering Packets Count: %d ", suggestedBufferingPackets), 2)
	}
	mtEdtControl, err := cachedRuleView(&v.views, fieldMTEDTControlInformation, (*ie.IE).MTEDTControlInformation)
	if err == nil {
		writeLineTabbed(sb, fmt.Sprintf("MT EDI: %d ", mtEdtControl), 2)
	}
}

func (v *validatedRequest) displayUrr(sb *strings.Builder, urr *ie.IE) {
	var fieldURRID, fieldMeasurementMethod, fieldVolumeThreshold, fieldTimeThreshold, fieldMonitoringTime *ie.IE
	switch urr.Type {
	case ie.CreateURR:
		f, err := cachedRuleView(&v.views, urr, (*ie.IE).CreateURR)
		if err != nil {
			return
		}
		fieldURRID, fieldMeasurementMethod, fieldVolumeThreshold, fieldTimeThreshold, fieldMonitoringTime = f.URRID, f.MeasurementMethod, f.VolumeThreshold, f.TimeThreshold, f.MonitoringTime
	case ie.UpdateURR:
		f, err := cachedRuleView(&v.views, urr, (*ie.IE).UpdateURR)
		if err != nil {
			return
		}
		fieldURRID, fieldMeasurementMethod, fieldVolumeThreshold, fieldTimeThreshold, fieldMonitoringTime = f.URRID, f.MeasurementMethod, f.VolumeThreshold, f.TimeThreshold, f.MonitoringTime
	case ie.RemoveURR:
		f, err := cachedRuleView(&v.views, urr, (*ie.IE).RemoveURR)
		if err != nil {
			return
		}
		fieldURRID = f.URRID
	default:
		return
	}

	urrId, _ := cachedRuleView(&v.views, fieldURRID, (*ie.IE).URRID)
	fmt.Fprintf(sb, "URR ID: %d \n", urrId)

	if measurementMethod, err := cachedRuleView(&v.views, fieldMeasurementMethod, (*ie.IE).MeasurementMethod); err == nil {
		writeLineTabbed(sb, fmt.Sprintf("Measurement Method: %d ", measurementMethod), 2)
	}
	if volumeThreshold, err := cachedRuleView(&v.views, fieldVolumeThreshold, (*ie.IE).VolumeThreshold); err == nil {
		writeLineTabbed(sb, fmt.Sprintf("Volume Threshold: %+v ", volumeThreshold), 2)
	}
	if timeThreshold, err := fieldTimeThreshold.TimeThreshold(); err == nil {
		writeLineTabbed(sb, fmt.Sprintf("Time Threshold: %f s", timeThreshold.Seconds()), 2)
	}
	if monitoringTime, err := fieldMonitoringTime.MonitoringTime(); err == nil {
		writeLineTabbed(sb, fmt.Sprintf("Monitoring Time: %s ", monitoringTime.Format(time.RFC3339)), 2)
	}
}

func (v *validatedRequest) displayQer(sb *strings.Builder, qer *ie.IE) {
	var fieldQERID, fieldGateStatus, fieldMBR *ie.IE
	switch qer.Type {
	case ie.CreateQER:
		f, err := cachedRuleView(&v.views, qer, (*ie.IE).CreateQER)
		if err != nil {
			return
		}
		fieldQERID, fieldGateStatus, fieldMBR = f.QERID, f.GateStatus, f.MaximumBitrate
	case ie.UpdateQER:
		f, err := cachedRuleView(&v.views, qer, (*ie.IE).UpdateQER)
		if err != nil {
			return
		}
		fieldQERID, fieldGateStatus, fieldMBR = f.QERID, f.GateStatus, f.MaximumBitrate
	case ie.RemoveQER:
		f, err := cachedRuleView(&v.views, qer, (*ie.IE).RemoveQER)
		if err != nil {
			return
		}
		fieldQERID = f.QERID
	default:
		return
	}

	qerId, _ := cachedRuleView(&v.views, fieldQERID, (*ie.IE).QERID)
	fmt.Fprintf(sb, "QER ID: %d \n", qerId)

	if gate, err := cachedRuleView(&v.views, fieldGateStatus, (*ie.IE).GateStatus); err == nil {
		gateStatusDL := gate & 3
		writeLineTabbed(sb, fmt.Sprintf("Gate Status DL: %d ", gateStatusDL), 2)
	}
	if gate, err := cachedRuleView(&v.views, fieldGateStatus, (*ie.IE).GateStatus); err == nil {
		gateStatusUL := gate >> 2
		writeLineTabbed(sb, fmt.Sprintf("Gate Status UL: %d ", gateStatusUL), 2)
	}
	if rates, err := cachedRuleView(&v.views, fieldMBR, decodeBitrates); err == nil {
		maxBitrateDL := rates.dl
		writeLineTabbed(sb, fmt.Sprintf("Max Bitrate DL: %d ", uint32(maxBitrateDL)), 2)
	}
	if rates, err := cachedRuleView(&v.views, fieldMBR, decodeBitrates); err == nil {
		maxBitrateUL := rates.ul
		writeLineTabbed(sb, fmt.Sprintf("Max Bitrate UL: %d ", uint32(maxBitrateUL)), 2)
	}
	switch qfi := v.views.qfi(qer, v.profile); qfi.Kind {
	case QFIStandard:
		writeLineTabbed(sb, fmt.Sprintf("QFI: %d ", qfi.Value), 2)
	case QFIVendorQCI:
		writeLineTabbed(sb, fmt.Sprintf("QCI: %d ", qfi.Value), 2)
	}
}

func (v *validatedRequest) displayFar(sb *strings.Builder, far *ie.IE) {
	var id, action, bar, forwardIE *ie.IE
	var update bool
	switch far.Type {
	case ie.CreateFAR:
		f, err := cachedRuleView(&v.views, far, (*ie.IE).CreateFAR)
		if err != nil {
			return
		}
		id, action, bar, forwardIE = f.FARID, f.ApplyAction, f.BARID, f.ForwardingParameters
	case ie.UpdateFAR:
		f, err := cachedRuleView(&v.views, far, (*ie.IE).UpdateFAR)
		if err != nil {
			return
		}
		id, action, bar, forwardIE = f.FARID, f.ApplyAction, f.BARID, f.UpdateForwardingParameters
		update = true
	case ie.RemoveFAR:
		f, err := cachedRuleView(&v.views, far, (*ie.IE).RemoveFAR)
		if err != nil {
			return
		}
		id = f.FARID
	default:
		return
	}
	farId, _ := cachedRuleView(&v.views, id, (*ie.IE).FARID)
	fmt.Fprintf(sb, "FAR ID: %d \n", farId)

	applyAction, err := cachedRuleView(&v.views, action, (*ie.IE).ApplyAction)
	if err == nil {
		writeLineTabbed(sb, fmt.Sprintf("Apply Action: %+v ", applyAction), 2)
	}
	var network, outer, redirect, enrichment, marking *ie.IE
	if forwardIE != nil {
		if update {
			f, err := cachedRuleView(&v.views, forwardIE, (*ie.IE).UpdateForwardingParameters)
			if err != nil {
				return
			}
			network, outer, redirect, enrichment, marking = f.NetworkInstance, f.OuterHeaderCreation, f.RedirectInformation, f.HeaderEnrichment, f.TransportLevelMarking
		} else {
			f, err := cachedRuleView(&v.views, forwardIE, (*ie.IE).ForwardingParameters)
			if err != nil {
				return
			}
			network, outer, redirect, enrichment, marking = f.NetworkInstance, f.OuterHeaderCreation, f.RedirectInformation, f.HeaderEnrichment, f.TransportLevelMarking
		}
		if value, err := cachedRuleView(&v.views, network, (*ie.IE).NetworkInstanceHeuristic); err == nil {
			writeLineTabbed(sb, fmt.Sprintf("Network Instance: %s", value), 3)
		}
		if outer != nil {
			if f, err := cachedRuleView(&v.views, outer, v.profile.ParseOuterHeaderCreation); err == nil {
				writeLineTabbed(sb, fmt.Sprintf("Outer Header Creation: description=%d teid=%d ipv4=%v ipv6=%v port=%d ctag=%d stag=%d", f.Description, f.Teid, f.IPv4Address, f.IPv6Address, f.PortNumber, f.CTag, f.STag), 3)
			}
		}
		if value, err := redirect.RedirectInformation(); err == nil {
			writeLineTabbed(sb, fmt.Sprintf("Redirect Information: %s %s", value.RedirectServerAddress, value.OtherRedirectServerAddress), 3)
		}
		if value, err := enrichment.HeaderEnrichment(); err == nil {
			writeLineTabbed(sb, fmt.Sprintf("Header Enrichment: %s : %s", value.HeaderFieldName, value.HeaderFieldValue), 3)
		}
	}
	barId, err := cachedRuleView(&v.views, bar, (*ie.IE).BARID)
	if err == nil {
		writeLineTabbed(sb, fmt.Sprintf("BAR ID: %d ", barId), 2)
	}
	transportLevelMarking, err := cachedRuleView(&v.views, marking, (*ie.IE).TransportLevelMarking)
	if err == nil {
		writeLineTabbed(sb, fmt.Sprintf("Transport Level Marking: %d", transportLevelMarking), 2)
		// DSCP (first octet) and ToS or Traffic Class mask (second octet)
		buf := transportLevelMarking
		writeLineTabbed(sb, fmt.Sprintf("DSCP: %x", buf[0]), 3)
		writeLineTabbed(sb, fmt.Sprintf("ToS or Traffic Class mask: %x", buf[1]), 3)
	}
}

func (v *validatedRequest) displayPdr(sb *strings.Builder, pdr *ie.IE) {
	var id, removal, farID, pdiIE *ie.IE
	switch pdr.Type {
	case ie.CreatePDR:
		f, err := cachedRuleView(&v.views, pdr, (*ie.IE).CreatePDR)
		if err != nil {
			return
		}
		id, removal, farID, pdiIE = f.PDRID, f.OuterHeaderRemoval, f.FARID, f.PDI
	case ie.UpdatePDR:
		f, err := cachedRuleView(&v.views, pdr, (*ie.IE).UpdatePDR)
		if err != nil {
			return
		}
		id, removal, farID, pdiIE = f.PDRID, f.OuterHeaderRemoval, f.FARID, f.PDI
	case ie.RemovePDR:
		f, err := cachedRuleView(&v.views, pdr, (*ie.IE).RemovePDR)
		if err != nil {
			return
		}
		id = f.PDRID
	default:
		return
	}

	pdrId, _ := cachedRuleView(&v.views, id, (*ie.IE).PDRID)
	fmt.Fprintf(sb, "PDR ID: %d \n", pdrId)

	if outerHeaderRemoval, err := cachedRuleView(&v.views, removal, decodeRemoval); err == nil {
		writeLineTabbed(sb, fmt.Sprintf("Outer Header Removal: %d ", outerHeaderRemoval.description), 2)
	}

	if farid, err := cachedRuleView(&v.views, farID, (*ie.IE).FARID); err == nil {
		writeLineTabbed(sb, fmt.Sprintf("FAR ID: %d ", farid), 2)
	}

	if pdr.Type != ie.RemovePDR {
		refs, _ := readPDRReferences(pdr, &v.views)
		for _, id := range refs.qers {
			writeLineTabbed(sb, fmt.Sprintf("QER ID: %d", id), 2)
		}
		for _, id := range refs.urrs {
			writeLineTabbed(sb, fmt.Sprintf("URR ID: %d", id), 2)
		}
	}

	if pdi, err := cachedRuleView(&v.views, pdiIE, (*ie.IE).PDI); err == nil {
		for _, x := range append(append([]*ie.IE{pdi.SourceInterface, pdi.LocalFTEID, pdi.NetworkInstance}, pdi.UEIPAddress...), pdi.SDFFilter...) {
			if x == nil {
				continue
			}
			switch x.Type {
			case 20: // IE Type source interface
				srcInterface, _ := cachedRuleView(&v.views, x, (*ie.IE).SourceInterface)
				writeLineTabbed(sb, fmt.Sprintf("Source Interface: %d ", srcInterface), 2)
			case 21: // IE Type F-TEID
				if fteid, err := cachedRuleView(&v.views, x, (*ie.IE).FTEID); err == nil {
					writeLineTabbed(sb, fmt.Sprintf("F-TEID: TEID: %d, IPv4: %+v, IPv6: %+v ", fteid.TEID, fteid.IPv4Address, fteid.IPv6Address), 2)
				}
			case 93: // IE Type UE IP Address
				if ueIp, _ := cachedRuleView(&v.views, x, (*ie.IE).UEIPAddress); ueIp != nil {
					if ueIp.IPv4Address != nil {
						writeLineTabbed(sb, fmt.Sprintf("UE IPv4 Address: %s ", ueIp.IPv4Address), 2)
					}
					if ueIp.IPv6Address != nil {
						writeLineTabbed(sb, fmt.Sprintf("UE IPv6 Address: %s ", ueIp.IPv6Address), 2)
					}
				}
			case 22: // IE Type Network Instance
				if ne, err := cachedRuleView(&v.views, x, (*ie.IE).NetworkInstanceHeuristic); err == nil {
					writeLineTabbed(sb, fmt.Sprintf("Network Instance: %s ", ne), 2)
				}

			case 23: // IE Type SDF Filter
				if sdfFilter, err := cachedRuleView(&v.views, x, decodeSDF); err == nil {
					writeLineTabbed(sb, fmt.Sprintf("SDF Filter: %s ", sdfFilter.description), 2)
				}
			}
		}
	}
}

func printSessionReportResponse(req *message.SessionReportResponse) {
	var sb strings.Builder
	sb.WriteString("\n")
	writeLineTabbed(&sb, fmt.Sprintf("%s( SEID: %#016x, F-SEID: %#016x ):", req.MessageTypeName(), req.SEID(), GetFSEID(req.CPFSEID)), 0)

	log.Debug().Msg(sb.String())
}
