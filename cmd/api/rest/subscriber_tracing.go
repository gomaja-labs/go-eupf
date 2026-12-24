package rest

import (
	"net/http"
	"slices"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/gomaja-labs/go-eupf/cmd/core"
	"github.com/gomaja-labs/go-eupf/cmd/core/tracing"
)

// ListTraces godoc
//
//	@Summary List active subscriber traces
//	@Description List traces with at most one identifier (IMSI or MSISDN).
//	@Tags Tracing
//	@Produce json
//	@Param imsi query string false "IMSI of subscriber"
//	@Param msisdn query string false "MSISDN of subscriber"
//	@Param limit query int false "Maximum rows per page" minimum(1) maximum(1000) default(100)
//	@Param offset query int false "Number of matching rows to skip" minimum(0) default(0)
//	@Success 200 {array} tracing.TraceRecord
//	@Header 200 {integer} X-Next-Offset "Offset for the next page, absent on the last page"
//	@Failure 400 {object} map[string]string
//	@Failure 404 "Not Found"
//	@Router /subscriber_trace [get]
func (h *ApiHandler) listTraces(c *gin.Context) {
	p, ok := parsePage(c, "imsi", "msisdn")
	if !ok {
		return
	}
	imsi := p.query.Get("imsi")
	msisdn := p.query.Get("msisdn")

	var subsList []tracing.TraceRecord
	for _, conn := range h.GetPFCPSrv() {
		if imsi != "" {
			if s, err := conn.GetTracingRecordByImsi(imsi); err == nil {
				subsList = append(subsList, s)
			}
		} else if msisdn != "" {
			if s, err := conn.GetTracingRecordByMsisdn(msisdn); err == nil {
				subsList = append(subsList, s)
			}
		} else {
			traces, _ := conn.GetAllTracingRecords()
			subsList = append(subsList, traces...)
		}
	}

	if len(subsList) == 0 {
		c.Status(http.StatusNotFound)
		return
	}

	slices.SortFunc(subsList, func(a, b tracing.TraceRecord) int {
		if a.Imsi != b.Imsi {
			return strings.Compare(a.Imsi, b.Imsi)
		}
		if a.Msisdn != b.Msisdn {
			return strings.Compare(a.Msisdn, b.Msisdn)
		}
		return a.Timestamp.Compare(b.Timestamp)
	})
	rows := subsList[min(p.offset, len(subsList)):]
	if len(rows) > p.limit {
		p.next(c)
		rows = rows[:p.limit]
	}
	c.IndentedJSON(http.StatusOK, rows)
}

// StartTrace godoc
//
//	@Summary Start subscriber trace
//	@Description Supply exactly one identifier (IMSI or MSISDN). Each PFCP endpoint accepts up to 1024 active traces across both types. Repeating an active identifier is idempotent.
//	@Tags Tracing
//	@Produce json
//	@Param imsi query string false "IMSI of subscriber"
//	@Param msisdn query string false "MSISDN of subscriber"
//	@Success 201 "Created"
//	@Failure 400 {object} map[string]string
//	@Failure 413 "Request body exceeds 64 KiB"
//	@Failure 503 {object} map[string]string "Trace capacity reached or service shutting down"
//	@Router /subscriber_trace [post]
func (h *ApiHandler) startTrace(c *gin.Context) {
	q, ok := parseSelectors(c, "imsi", "msisdn")
	if !ok {
		return
	}
	imsi, msisdn := q.Get("imsi"), q.Get("msisdn")

	if imsi == "" && msisdn == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "missing parameter. IMSI or MSISDN required"})
		return
	}

	// Serialize changes across endpoints. On capacity failure, roll back
	// only the new traces so an idempotent retry preserves existing ones.
	h.traceMu.Lock()
	defer h.traceMu.Unlock()
	var added []*core.PfcpConnection
	for _, conn := range h.GetPFCPSrv() {
		if conn.NeedSessionTrace(imsi, msisdn) {
			continue
		}
		var err error
		if imsi != "" {
			err = conn.EnableTracingByImsi(imsi)
		} else {
			err = conn.EnableTracingByMsisdn(msisdn)
		}
		if err != nil {
			for _, prior := range added {
				if imsi != "" {
					_, _ = prior.DisableTracingByImsi(imsi)
				} else {
					_, _ = prior.DisableTracingByMsisdn(msisdn)
				}
			}
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": "subscriber trace unavailable"})
			return
		}
		added = append(added, conn)
	}

	c.Status(http.StatusCreated)
}

// StopTrace godoc
//
//	@Summary Stop subscriber trace
//	@Description Supply one identifier (IMSI or MSISDN). An empty query disables all traces.
//	@Tags Tracing
//	@Produce json
//	@Param imsi query string false "IMSI of subscriber"
//	@Param msisdn query string false "MSISDN of subscriber"
//	@Success 200 {array} tracing.TraceRecord
//	@Failure 400 {object} map[string]string
//	@Failure 404 "Not Found"
//	@Failure 413 "Request body exceeds 64 KiB"
//	@Failure 503 {object} map[string]string
//	@Router /subscriber_trace [delete]
func (h *ApiHandler) stopTrace(c *gin.Context) {
	q, ok := parseSelectors(c, "imsi", "msisdn")
	if !ok {
		return
	}
	imsi, msisdn := q.Get("imsi"), q.Get("msisdn")

	h.traceMu.Lock()
	defer h.traceMu.Unlock()
	var subsList []tracing.TraceRecord
	for _, conn := range h.GetPFCPSrv() {
		if imsi != "" {
			if s, err := conn.DisableTracingByImsi(imsi); err == nil {
				subsList = append(subsList, s)
			}
		} else if msisdn != "" {
			if s, err := conn.DisableTracingByMsisdn(msisdn); err == nil {
				subsList = append(subsList, s)
			}
		} else if c.Request.URL.RawQuery == "" {
			traces, _ := conn.DisableTracing()
			subsList = append(subsList, traces...)
		}
	}

	if len(subsList) == 0 {
		c.Status(http.StatusNotFound)
		return
	}

	c.IndentedJSON(http.StatusOK, subsList)
}
