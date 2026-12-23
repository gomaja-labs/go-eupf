// SPDX-License-Identifier: Apache-2.0
// Copyright 2023-2026 Edgecom LLC
// Copyright 2026 the go-eupf authors

package rest

import (
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/gomaja-labs/go-eupf/cmd/core"
	"github.com/rs/zerolog/log"
)

// DeletePfcpSessions godoc
//
//	@Summary	Delete PFCP session by IMSI, MSISDN or ID
//	@Description	Deletes a PFCP session based on provided parameters. Exactly one query key must be provided. Final usage delivery continues asynchronously; epfar reports whether both functions negotiated PSDBU in the final report.
//	@Tags		PFCP
//	@Accept		json
//	@Produce	json
//	@Param		imsi	query		string	false	"IMSI of the session to delete"
//	@Param		msisdn	query		string	false	"MSISDN of the session to delete"
//	@Param		id		query		string	false	"Unsigned decimal localSEIDString returned by GET"
//	@Success	200		{object}	core.SessionReleaseResult
//	@Failure	400		{object}	map[string]string
//	@Failure	404		{object}	map[string]string
//	@Failure 413 "Request body exceeds 64 KiB"
//	@Failure 503 {object} map[string]string
//	@Router /pfcp_sessions [delete]
func (h *ApiHandler) deletePfcpSessions(c *gin.Context) {
	query, ok := parseSelectors(c, "id", "imsi", "msisdn")
	if !ok {
		return
	}
	if len(query) != 1 {
		log.Warn().Msg("Ambiguous session deletion query")
		c.JSON(http.StatusBadRequest, gin.H{"error": "ambiguous query parameter"})
		return
	}

	if query.Has("id") {
		id, err := strconv.ParseUint(query.Get("id"), 10, 64)
		if err != nil || id == 0 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid session ID"})
			return
		}
		for _, con := range h.GetPFCPSrv() {
			result, releaseErr := con.ReleaseSessionByIDContext(c.Request.Context(), id)
			if releaseErr == nil {
				c.IndentedJSON(http.StatusOK, result)
				return
			}
			if !errors.Is(releaseErr, core.ErrSessionNotFound) {
				c.JSON(http.StatusServiceUnavailable, gin.H{"error": releaseErr.Error()})
				return
			}
		}

		log.Warn().Msg("Session ID not found")
		c.JSON(http.StatusNotFound, gin.H{"error": "can't release session by id"})
		return
	}

	imsi := query.Get("imsi")
	msisdn := query.Get("msisdn")
	if imsi != "" || msisdn != "" {
		for _, con := range h.GetPFCPSrv() {
			result, err := con.ReleaseSessionByUserIDContext(c.Request.Context(), imsi, msisdn)
			if err == nil {
				c.IndentedJSON(http.StatusOK, result)
				return
			}
			if !errors.Is(err, core.ErrSessionNotFound) {
				c.JSON(http.StatusServiceUnavailable, gin.H{"error": err.Error()})
				return
			}
		}
	}

	log.Warn().Msgf("can't release session")
	c.JSON(http.StatusNotFound, gin.H{"error": "can't release session"})
}

// ListPfcpSessionsFiltered godoc
// @Summary List PFCP sessions matching all supplied filters
// @Description Filters may match different PDRs of the same session. IPv6 uses the assigned UE prefix. Results are ordered by interface, peer and local SEID. Empty pages return an empty array. Use localSEIDString and remoteSEIDString for lossless unsigned 64-bit identifiers.
// @Tags PFCP
// @Produce json
// @Param ip query string false "UE address or overlapping CIDR prefix"
// @Param teid query int false "Local TEID" format(uint32) minimum(1) maximum(4294967295)
// @Param limit query int false "Maximum rows per page" minimum(1) maximum(1000) default(100)
// @Param offset query int false "Number of matching rows to skip" minimum(0) default(0)
// @Failure 400 {object} map[string]string
// @Success 200 {array} core.Session "Session page"
// @Header 200 {integer} X-Next-Offset "Offset for the next page, absent on the last page"
// @Router /pfcp_sessions [get]
func (h *ApiHandler) listPfcpSessionsFiltered(c *gin.Context) {
	p, ok := parsePage(c, "ip", "teid")
	if !ok {
		return
	}
	filter, err := parseSessionFilter(p.query)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	var match func(*core.Session) bool
	if filter.ip.IsValid() || filter.teid != 0 {
		match = filter.matches
	}
	rows := make([]*core.Session, 0)
	skip := p.offset
	for _, k := range h.associationKeys() {
		_, sessions, skipped := h.pfcpSrv[k.iface].SnapshotAssociation(k.key, skip, p.limit+1-len(rows), match)
		skip -= skipped
		rows = append(rows, sessions...)
		if len(rows) > p.limit {
			p.next(c)
			rows = rows[:p.limit]
			break
		}
	}
	c.JSON(http.StatusOK, rows)
}

type sessionFilter struct {
	ip   netip.Prefix
	teid uint32
}

func parseSessionFilter(q url.Values) (sessionFilter, error) {
	var f sessionFilter
	if values, ok := q["teid"]; ok {
		v, err := strconv.ParseUint(values[0], 10, 32)
		if len(values) != 1 || err != nil || v == 0 {
			return f, errors.New("invalid TEID")
		}
		f.teid = uint32(v)
	}
	if values, ok := q["ip"]; ok {
		addr, err := netip.ParseAddr(values[0])
		if err == nil && addr.Zone() == "" {
			addr = addr.Unmap()
			f.ip = netip.PrefixFrom(addr, addr.BitLen())
		} else if prefix, err := netip.ParsePrefix(values[0]); err == nil {
			if prefix.Addr().Is4In6() && prefix.Bits() >= 96 {
				prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
			}
			f.ip = prefix.Masked()
		}
		if len(values) != 1 || !f.ip.IsValid() {
			return f, errors.New("invalid UE address or prefix")
		}
	}
	return f, nil
}

func (f sessionFilter) matches(s *core.Session) bool {
	ipMatch, teidMatch := !f.ip.IsValid(), f.teid == 0
	for _, r := range s.PDRs {
		teidMatch = teidMatch || r.Teid == f.teid
		ipMatch = ipMatch || f.matchesIP(&r)
		if ipMatch && teidMatch {
			return true
		}
	}
	return false
}

func (f sessionFilter) matchesIP(r *core.SPDRInfo) bool {
	if f.ip.Addr().Is4() {
		addr, ok := netip.AddrFromSlice(r.Ipv4)
		return ok && f.ip.Contains(addr.Unmap())
	}
	addr, ok := netip.AddrFromSlice(r.Ipv6)
	if !ok {
		return false
	}
	bits, size := r.PdrInfo.UEIPv6Mask.Size()
	if size == 0 {
		bits = 128
	}
	return f.ip.Overlaps(netip.PrefixFrom(addr, bits))
}
