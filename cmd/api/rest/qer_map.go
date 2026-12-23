// SPDX-License-Identifier: Apache-2.0
// Copyright 2023-2026 Edgecom LLC
// Copyright 2026 the go-eupf authors

package rest

import (
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/gomaja-labs/go-eupf/cmd/ebpf"
	"github.com/rs/zerolog/log"
)

// ListQerMapContent godoc
// @Summary List QER slots in ascending ID order
// @Tags QER
// @Produce json
// @Param limit query int false "Maximum rows per page" minimum(1) maximum(1000) default(100)
// @Param offset query int false "Number of matching rows to skip" minimum(0) default(0)
// @Failure 400 {object} map[string]string
// @Success 200 {array} ebpf.QerMapElement
// @Header 200 {integer} X-Next-Offset "Offset for the next page, absent on the last page"
// @Router /qer_map [get]
func (h *ApiHandler) listQerMapContent(c *gin.Context) {
	p, ok := parsePage(c)
	if !ok {
		return
	}
	size := int(h.BpfObjects.QerMap.MaxEntries())
	start := min(p.offset, size)
	end := min(start+p.limit, size)
	rows, err := h.qerPage(start, end)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if end < size {
		p.next(c)
	}
	c.IndentedJSON(http.StatusOK, rows)
}

func (h *ApiHandler) qerPage(start, end int) ([]ebpf.QerMapElement, error) {
	rows := make([]ebpf.QerMapElement, 0, end-start)
	unlock := h.BpfObjects.LockRuleSnapshot()
	defer unlock()
	for i := start; i < end; i++ {
		row, err := h.readQer(uint32(i))
		if err != nil {
			return nil, err
		}
		rows = append(rows, row)
	}
	return rows, nil
}

// GetQerValue godoc
//
//	@Summary		List QER map content
//	@Description	List QER map content
//	@Tags			QER
//	@Produce		json
//	@Param			id	path		int	true	"Qer ID"
//	@Success		200	{object}	ebpf.QerMapElement
//	@Router			/qer_map/{id} [get]
func (h *ApiHandler) getQerValue(c *gin.Context) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 32)
	if err != nil {
		log.Info().Msgf("Error converting id to uint32: %s", err.Error())
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	unlock := h.BpfObjects.LockRuleSnapshot()
	row, err := h.readQer(uint32(id))
	unlock()
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	c.IndentedJSON(http.StatusOK, row)
}

func (h *ApiHandler) readQer(id uint32) (ebpf.QerMapElement, error) {
	var value ebpf.IpEntrypointQerInfo
	if err := h.BpfObjects.QerMap.Lookup(id, &value); err != nil {
		return ebpf.QerMapElement{}, err
	}
	return ebpf.QerMapElement{
		Id:           id,
		GateStatusUL: value.UlGateStatus,
		GateStatusDL: value.DlGateStatus,
		Qfi:          value.Qfi,
		MaxBitrateUL: value.UlMaximumBitrate,
		MaxBitrateDL: value.DlMaximumBitrate,
	}, nil
}

// SetQerValue godoc
//
//	@Summary Reject direct QER writes; use PFCP
//	@Description Create or update QER map element
//	@Tags QER
//	@Accept json
//	@Produce json
//	@Param id path int true "QER ID"
//	@Param qer body ebpf.QerMapElement true "QER element data"
//	@Failure 405 {object} map[string]string
//	@Failure 400 {object} map[string]string
//	@Failure 500 {object} map[string]string
func (h *ApiHandler) setQerValue(c *gin.Context) {
	c.Header("Allow", "GET")
	c.JSON(http.StatusMethodNotAllowed, gin.H{"error": "forwarding rules are managed through PFCP"})
}
