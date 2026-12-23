// SPDX-License-Identifier: Apache-2.0
// Copyright 2023-2026 Edgecom LLC
// Copyright 2026 the go-eupf authors

package rest

import (
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/gomaja-labs/go-eupf/cmd/core"
)

type NodeAssociationDescription struct {
	ID        string `json:"ID"`
	Addr      string `json:"Addr"`
	Interface string `json:"interface"`
}

type associationKey struct {
	iface, key string
}

func (h *ApiHandler) associationKeys() []associationKey {
	var keys []associationKey
	for iface, conn := range h.pfcpSrv {
		for _, key := range conn.AssociationKeys() {
			keys = append(keys, associationKey{iface, key})
		}
	}
	slices.SortFunc(keys, func(a, b associationKey) int {
		if a.iface != b.iface {
			return strings.Compare(a.iface, b.iface)
		}
		return strings.Compare(a.key, b.key)
	})
	return keys
}

// ListPfcpAssociations godoc
// @Summary List PFCP associations by interface and peer
// @Tags PFCP
// @Produce json
// @Param limit query int false "Maximum rows per page" minimum(1) maximum(1000) default(100)
// @Param offset query int false "Number of matching rows to skip" minimum(0) default(0)
// @Failure 400 {object} map[string]string
// @Success 200 {array} NodeAssociationDescription
// @Header 200 {integer} X-Next-Offset "Offset for the next page, absent on the last page"
// @Router /pfcp_associations [get]
func (h *ApiHandler) listPfcpAssociations(c *gin.Context) {
	p, ok := parsePage(c)
	if !ok {
		return
	}
	keys := h.associationKeys()
	rows := []NodeAssociationDescription{}
	for _, k := range keys[min(p.offset, len(keys)):] {
		if len(rows) == p.limit {
			p.next(c)
			break
		}
		a, _, _ := h.pfcpSrv[k.iface].SnapshotAssociation(k.key, 0, 0, nil)
		if a != nil {
			rows = append(rows, NodeAssociationDescription{ID: a.ID, Addr: a.Addr, Interface: k.iface})
		}
	}
	c.IndentedJSON(http.StatusOK, rows)
}

type FullAssociation struct {
	NodeAssociationDescription
	Sessions          map[uint64]*core.Session `json:"Sessions"`
	RecoveryTimestamp time.Time                `json:"RecoveryTimestamp"`
	CPFeatures        []byte                   `json:"CPFeatures" swaggertype:"string"`
	UPFeatures        []byte                   `json:"UPFeatures" swaggertype:"string"`
}

// ListPfcpAssociationsFull godoc
// @Summary List PFCP associations with their sessions
// @Description Each session or empty association counts as one row. Merge Sessions by peer key across pages. Duplicate peer keys use interface/peer.
// @Tags PFCP
// @Produce json
// @Param limit query int false "Maximum rows per page" minimum(1) maximum(1000) default(100)
// @Param offset query int false "Number of matching rows to skip" minimum(0) default(0)
// @Failure 400 {object} map[string]string
// @Success 200 {object} map[string]FullAssociation
// @Header 200 {integer} X-Next-Offset "Offset for the next page, absent on the last page"
// @Router /pfcp_associations/full [get]
func (h *ApiHandler) listPfcpAssociationsFull(c *gin.Context) {
	p, ok := parsePage(c)
	if !ok {
		return
	}
	keys := h.associationKeys()
	counts := make(map[string]int)
	for _, k := range keys {
		counts[k.key]++
	}
	result := map[string]FullAssociation{}
	skip, left := p.offset, p.limit
	for _, k := range keys {
		a, rows, skipped := h.pfcpSrv[k.iface].SnapshotAssociation(k.key, skip, left+1, nil)
		if a == nil {
			continue
		}
		skip -= skipped
		if len(rows) == 0 {
			if skipped > 0 {
				continue
			}
			if skip > 0 {
				skip--
				continue
			}
		}
		if left == 0 {
			p.next(c)
			break
		}
		sessions := make(map[uint64]*core.Session, min(left, len(rows)))
		for _, s := range rows[:min(left, len(rows))] {
			sessions[s.LocalSEID] = s
		}
		name := k.key
		if counts[name] > 1 {
			name = k.iface + "/" + name
		}
		result[name] = FullAssociation{
			NodeAssociationDescription: NodeAssociationDescription{ID: a.ID, Addr: a.Addr, Interface: k.iface},
			Sessions:                   sessions,
			RecoveryTimestamp:          a.RecoveryTimestamp,
			CPFeatures:                 a.CPFeatures,
			UPFeatures:                 a.UPFeatures,
		}
		if len(rows) > left {
			p.next(c)
			break
		}
		left -= max(1, len(rows))
	}
	c.JSON(http.StatusOK, result)
}

// pfcpAssociationRelease requests release of every association.
// @Summary Release PFCP associations
// @Description Queue bounded UP-initiated release. Concurrent requests coalesce into one follow-up pass. Associations and sessions remain until CP Release or the advertised grace period expires.
// @Tags PFCP
// @Success 204 "No Content"
// @Failure 413 "Request body exceeds 64 KiB"
// @Failure 503 {object} map[string]string
// @Router /pfcp_associations/release [post]
func (h *ApiHandler) pfcpAssociationRelease(c *gin.Context) {
	// RFC 9110 §§15.3.5, 15.6.4. Only acknowledge accepted work.
	ctx := c.Request.Context()
	if h.stopping.Load() || ctx.Err() != nil || h.requestRelease == nil || !h.requestRelease(ctx) {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "association release unavailable"})
		return
	}
	c.Status(http.StatusNoContent)
}
