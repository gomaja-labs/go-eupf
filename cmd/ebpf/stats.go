// SPDX-License-Identifier: Apache-2.0
// Copyright 2023-2026 Edgecom LLC

package ebpf

import (
	"github.com/rs/zerolog/log"
)

type UpfXdpActionStatistic struct {
	BpfObjects          *BpfObjects
	upfCountersPrevious UpfCounters
	upfRoutePrevious    IpEntrypointRouteStat
}

type UpfCounters struct {
	RxArp              uint64
	RxIcmp             uint64
	RxIcmp6            uint64
	RxIp4              uint64
	RxIp6              uint64
	RxTcp              uint64
	RxUdp              uint64
	RxOther            uint64
	RxGtpEcho          uint64
	RxGtpPdu           uint64
	RxGtpOther         uint64
	RxGtpUnexp         uint64
	GtpErrorSuppressed uint64
	EcnCeNotEctDrops   uint64
}

type UpfStatistic struct {
	Counters UpfCounters
	XdpStats [5]uint64
}

func (current *UpfCounters) Add(new UpfCounters) {
	current.RxArp += new.RxArp
	current.RxIcmp += new.RxIcmp
	current.RxIcmp6 += new.RxIcmp6
	current.RxIp4 += new.RxIp4
	current.RxIp6 += new.RxIp6
	current.RxTcp += new.RxTcp
	current.RxUdp += new.RxUdp
	current.RxOther += new.RxOther
	current.RxGtpEcho += new.RxGtpEcho
	current.RxGtpPdu += new.RxGtpPdu
	current.RxGtpOther += new.RxGtpOther
	current.RxGtpUnexp += new.RxGtpUnexp
	current.GtpErrorSuppressed += new.GtpErrorSuppressed
	current.EcnCeNotEctDrops += new.EcnCeNotEctDrops
}

func (current *UpfCounters) Delta(new UpfCounters) UpfCounters {

	delta := UpfCounters{}

	delta.RxArp = new.RxArp - current.RxArp
	delta.RxIcmp = new.RxIcmp - current.RxIcmp
	delta.RxIcmp6 = new.RxIcmp6 - current.RxIcmp6
	delta.RxIp4 = new.RxIp4 - current.RxIp4
	delta.RxIp6 = new.RxIp6 - current.RxIp6
	delta.RxTcp = new.RxTcp - current.RxTcp
	delta.RxUdp = new.RxUdp - current.RxUdp
	delta.RxOther = new.RxOther - current.RxOther
	delta.RxGtpEcho = new.RxGtpEcho - current.RxGtpEcho
	delta.RxGtpPdu = new.RxGtpPdu - current.RxGtpPdu
	delta.RxGtpOther = new.RxGtpOther - current.RxGtpOther
	delta.RxGtpUnexp = new.RxGtpUnexp - current.RxGtpUnexp
	delta.GtpErrorSuppressed = new.GtpErrorSuppressed - current.GtpErrorSuppressed
	delta.EcnCeNotEctDrops = new.EcnCeNotEctDrops - current.EcnCeNotEctDrops
	return delta
}

// Getters for the upf_xdp_statistic (xdp_action)

func (stat *UpfXdpActionStatistic) getUpfXdpStatisticField(field uint32) uint64 {

	var statistics []IpEntrypointUpfStatistic
	err := stat.BpfObjects.UpfExtStat.Lookup(uint32(0), &statistics)
	if err != nil {
		log.Info().Msg(err.Error())
		return 0
	}

	var totalValue uint64 = 0
	for _, statistic := range statistics {
		totalValue += statistic.XdpActions[field]
	}

	return totalValue
}

func (stat *UpfXdpActionStatistic) GetAborted() uint64 {
	return stat.getUpfXdpStatisticField(uint32(0))
}

func (stat *UpfXdpActionStatistic) GetDrop() uint64 {
	return stat.getUpfXdpStatisticField(uint32(1))
}

func (stat *UpfXdpActionStatistic) GetPass() uint64 {
	return stat.getUpfXdpStatisticField(uint32(2))
}

func (stat *UpfXdpActionStatistic) GetTx() uint64 {
	return stat.getUpfXdpStatisticField(uint32(3))
}

func (stat *UpfXdpActionStatistic) GetRedirect() uint64 {
	return stat.getUpfXdpStatisticField(uint32(4))
}

// Getters for the upf_ext_stat (upf_counters)
func (stat *UpfXdpActionStatistic) GetUpfExtStat() UpfCounters {

	var statistics []IpEntrypointUpfStatistic
	var counters UpfCounters
	err := stat.BpfObjects.UpfExtStat.Lookup(uint32(0), &statistics)
	if err != nil {
		log.Info().Msg(err.Error())
		return counters
	}

	for _, statistic := range statistics {
		counters.Add(UpfCounters{
			RxArp:              statistic.UpfCounters.RxArp,
			RxIcmp:             statistic.UpfCounters.RxIcmp,
			RxIcmp6:            statistic.UpfCounters.RxIcmp6,
			RxIp4:              statistic.UpfCounters.RxIp4,
			RxIp6:              statistic.UpfCounters.RxIp6,
			RxTcp:              statistic.UpfCounters.RxTcp,
			RxUdp:              statistic.UpfCounters.RxUdp,
			RxOther:            statistic.UpfCounters.RxOther,
			RxGtpEcho:          statistic.UpfCounters.RxGtpEcho,
			RxGtpPdu:           statistic.UpfCounters.RxGtpPdu,
			RxGtpOther:         statistic.UpfCounters.RxGtpOther,
			RxGtpUnexp:         statistic.UpfCounters.RxGtpUnexp,
			GtpErrorSuppressed: statistic.UpfCounters.GtpErrorSuppressed,
			EcnCeNotEctDrops:   statistic.UpfCounters.EcnCeNotEctDrops,
		})
	}

	return counters
}

// Getters for the upf_ext_stat (upf_counters)
func (stat *UpfXdpActionStatistic) GetUpfExtStatDelta() UpfCounters {

	var statistics []IpEntrypointUpfStatistic
	var counters UpfCounters
	err := stat.BpfObjects.UpfExtStat.Lookup(uint32(0), &statistics)
	if err != nil {
		log.Info().Msg(err.Error())
		return counters
	}

	for _, statistic := range statistics {
		counters.Add(UpfCounters{
			RxArp:              statistic.UpfCounters.RxArp,
			RxIcmp:             statistic.UpfCounters.RxIcmp,
			RxIcmp6:            statistic.UpfCounters.RxIcmp6,
			RxIp4:              statistic.UpfCounters.RxIp4,
			RxIp6:              statistic.UpfCounters.RxIp6,
			RxTcp:              statistic.UpfCounters.RxTcp,
			RxUdp:              statistic.UpfCounters.RxUdp,
			RxOther:            statistic.UpfCounters.RxOther,
			RxGtpEcho:          statistic.UpfCounters.RxGtpEcho,
			RxGtpPdu:           statistic.UpfCounters.RxGtpPdu,
			RxGtpOther:         statistic.UpfCounters.RxGtpOther,
			RxGtpUnexp:         statistic.UpfCounters.RxGtpUnexp,
			GtpErrorSuppressed: statistic.UpfCounters.GtpErrorSuppressed,
			EcnCeNotEctDrops:   statistic.UpfCounters.EcnCeNotEctDrops,
		})
	}

	delta := stat.upfCountersPrevious.Delta(counters)
	stat.upfCountersPrevious = counters
	return delta
}

func (current *IpEntrypointRouteStat) Add(new IpEntrypointRouteStat) {
	current.SpoofedSourceDrops += new.SpoofedSourceDrops
	current.ProtectedPrefixDrops += new.ProtectedPrefixDrops
	current.InterfaceRoleDrops += new.InterfaceRoleDrops
	current.PolicerRateDrops += new.PolicerRateDrops
	current.PolicerContentionDrops += new.PolicerContentionDrops
	current.TunnelSlowPath += new.TunnelSlowPath
	current.TunnelQueueDrops += new.TunnelQueueDrops
	current.FibLookupIp4Ok += new.FibLookupIp4Ok
	current.FibLookupIp4ErrorDrop += new.FibLookupIp4ErrorDrop
	current.FibLookupIp4ErrorPass += new.FibLookupIp4ErrorPass

	current.FibLookupIp6Ok += new.FibLookupIp6Ok
	current.FibLookupIp6ErrorDrop += new.FibLookupIp6ErrorDrop
	current.FibLookupIp6ErrorPass += new.FibLookupIp6ErrorPass
}

func (current *IpEntrypointRouteStat) Delta(new IpEntrypointRouteStat) IpEntrypointRouteStat {
	delta := IpEntrypointRouteStat{}

	delta.SpoofedSourceDrops = new.SpoofedSourceDrops - current.SpoofedSourceDrops
	delta.ProtectedPrefixDrops = new.ProtectedPrefixDrops - current.ProtectedPrefixDrops
	delta.InterfaceRoleDrops = new.InterfaceRoleDrops - current.InterfaceRoleDrops
	delta.PolicerRateDrops = new.PolicerRateDrops - current.PolicerRateDrops
	delta.PolicerContentionDrops = new.PolicerContentionDrops - current.PolicerContentionDrops
	delta.TunnelSlowPath = new.TunnelSlowPath - current.TunnelSlowPath
	delta.TunnelQueueDrops = new.TunnelQueueDrops - current.TunnelQueueDrops
	delta.FibLookupIp4Ok = new.FibLookupIp4Ok - current.FibLookupIp4Ok
	delta.FibLookupIp4ErrorDrop = new.FibLookupIp4ErrorDrop - current.FibLookupIp4ErrorDrop
	delta.FibLookupIp4ErrorPass = new.FibLookupIp4ErrorPass - current.FibLookupIp4ErrorPass

	delta.FibLookupIp6Ok = new.FibLookupIp6Ok - current.FibLookupIp6Ok
	delta.FibLookupIp6ErrorDrop = new.FibLookupIp6ErrorDrop - current.FibLookupIp6ErrorDrop
	delta.FibLookupIp6ErrorPass = new.FibLookupIp6ErrorPass - current.FibLookupIp6ErrorPass

	return delta
}

// Getters for the upf_route_stat (route_stat)
func (stat *UpfXdpActionStatistic) GetUpfRouteStat() IpEntrypointRouteStat {
	var statistics []IpEntrypointRouteStat
	var counters IpEntrypointRouteStat

	err := stat.BpfObjects.UpfRouteStat.Lookup(uint32(0), &statistics)
	if err != nil {
		log.Warn().Err(err).Msgf("failed to get upf_route_stat")
		return counters
	}

	for _, statistic := range statistics {
		counters.Add(statistic)
	}

	return counters
}

// Getters for the upf_route_stat (route_stat)
func (stat *UpfXdpActionStatistic) GetUpfRouteStatDelta() IpEntrypointRouteStat {
	var statistics []IpEntrypointRouteStat
	var counters IpEntrypointRouteStat

	err := stat.BpfObjects.UpfRouteStat.Lookup(uint32(0), &statistics)
	if err != nil {
		log.Warn().Err(err).Msgf("failed to get upf_route_stat")
		return counters
	}

	for _, statistic := range statistics {
		counters.Add(statistic)
	}

	delta := stat.upfRoutePrevious.Delta(counters)
	stat.upfRoutePrevious = counters
	return delta
}
