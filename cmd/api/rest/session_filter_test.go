package rest

import (
	"encoding/json"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/gomaja-labs/go-eupf/cmd/core"
)

func TestInvalidSessionFilterReturnsSingleJSONResponse(t *testing.T) {
	h := &ApiHandler{}
	r := gin.New()
	r.GET("/sessions", h.listPfcpSessionsFiltered)
	for _, query := range []string{"ip=invalid", "teid=invalid"} {
		t.Run(query, func(t *testing.T) {
			w := httptest.NewRecorder()
			r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/sessions?"+query, nil))
			if w.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400", w.Code)
			}
			decoder := json.NewDecoder(w.Body)
			var value any
			if err := decoder.Decode(&value); err != nil {
				t.Fatal(err)
			}
			if err := decoder.Decode(&value); err != io.EOF {
				t.Errorf("extra response after error: %v", err)
			}
		})
	}
}

func TestSessionListKeepsFullSEIDs(t *testing.T) {
	const low uint64 = 1800000000<<32 | 2
	const high uint64 = 0xf000000100000002
	assoc := core.NewNodeAssociation("cp.example", "192.0.2.1")
	for _, id := range []uint64{low, low + 1, high} {
		assoc.Sessions[id] = core.NewSession(id, math.MaxUint64, "", "", false)
	}
	conn := &core.PfcpConnection{NodeAssociations: map[string]*core.NodeAssociation{assoc.ID: assoc}}
	h := &ApiHandler{pfcpSrv: map[string]*core.PfcpConnection{"n4": conn}}
	r := gin.New()
	r.GET("/sessions", h.listPfcpSessionsFiltered)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/sessions", nil))
	var rows []map[string]json.RawMessage
	if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		for _, key := range []string{"localSEID", "remoteSEID"} {
			decimal := string(row[key])
			if _, err := strconv.ParseUint(decimal, 10, 64); err != nil || string(row[key+"String"]) != strconv.Quote(decimal) {
				t.Fatalf("invalid %s pair in %s", key, w.Body)
			}
		}
		if row["LocalSEID"] != nil || row["RemoteSEID"] != nil || string(row["remoteSEIDString"]) != `"18446744073709551615"` {
			t.Fatal(w.Body)
		}
	}
	var result []struct{ LocalSEID uint64 }
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	seen := map[uint64]bool{}
	for _, s := range result {
		seen[s.LocalSEID] = true
	}
	if len(result) != 3 || !seen[low] || !seen[low+1] || !seen[high] {
		t.Fatalf("session IDs changed in JSON: %v", result)
	}
}
