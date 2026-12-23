// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the go-eupf authors

package rest

import (
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
)

const (
	defaultLimit     = 100
	maxLimit         = 1000
	nextOffsetHeader = "X-Next-Offset"
)

type page struct {
	offset, limit int
	query         url.Values
}

// ParseQuery can return partial results on error. Empty pairs also disappear
// during parsing, so validate the whole raw query before using any selector.
func parseSelectors(c *gin.Context, allowed ...string) (url.Values, bool) {
	raw := c.Request.URL.RawQuery
	q, err := url.ParseQuery(raw)
	invalid := err != nil || (raw != "" && len(q) != strings.Count(raw, "&")+1)
	for key, values := range q {
		if !slices.Contains(allowed, key) || len(values) != 1 || values[0] == "" {
			invalid = true
			break
		}
		switch key {
		case "imsi", "msisdn":
			if _, err := strconv.ParseUint(values[0], 10, 64); err != nil {
				invalid = true
			}
		}
	}
	if invalid || (q.Has("imsi") && q.Has("msisdn")) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid or ambiguous query parameters"})
		return nil, false
	}
	return q, true
}

func parsePage(c *gin.Context, filters ...string) (page, bool) {
	q, ok := parseSelectors(c, append(filters, "limit", "offset")...)
	if !ok {
		return page{}, false
	}
	p := page{limit: defaultLimit, query: q}
	for key, dst := range map[string]*int{"offset": &p.offset, "limit": &p.limit} {
		if values, ok := q[key]; ok {
			n, parseErr := strconv.ParseUint(values[0], 10, 31)
			if parseErr != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": "invalid " + key})
				return page{}, false
			}
			*dst = int(n)
		}
	}
	if p.limit < 1 || p.limit > maxLimit {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid query or limit outside 1..1000"})
		return page{}, false
	}
	return p, true
}

func (p page) next(c *gin.Context) {
	c.Header(nextOffsetHeader, strconv.Itoa(p.offset+p.limit))
}
