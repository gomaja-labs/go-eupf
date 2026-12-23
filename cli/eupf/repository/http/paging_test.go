package http

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gomaja-labs/go-eupf/cli/config"
)

func TestSessionShowFollowsOffsets(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("ip") != "2001:db8::1" || q.Get("teid") != "9" {
			t.Error("filters missing")
		}
		w.Header().Set("Content-Type", "application/json")
		switch q.Get("offset") {
		case "", "0":
			w.Header().Set("X-Next-Offset", "1")
			_, _ = w.Write([]byte(`[{"LocalSEID":4}]`))
		case "1":
			_, _ = w.Write([]byte(`[{"LocalSEID":7,"PDRs":{"1":{"PdrInfo":{"sdf_filters":[{"Protocol":256}]}}}}]`))
		default:
			t.Error("unexpected offset")
			w.WriteHeader(400)
		}
	}))
	defer srv.Close()
	repo, err := NewEupfHttpRepository(srv.URL, &config.Config{})
	if err != nil {
		t.Fatal(err)
	}
	rows, err := repo.SessionShow(t.Context(), "2001:db8::1", "9", "")
	if err != nil || len(rows) != 2 || rows[0].LocalSEID != 4 || rows[1].LocalSEID != 7 {
		t.Fatalf("rows=%v error=%v", rows, err)
	}
	if filters := rows[1].PDRs["1"].PdrInfo.SdfFilter; len(filters) != 1 || int(filters[0].Protocol) != 256 {
		t.Fatalf("wildcard SDF protocol lost on page 2: %+v", filters)
	}
}

func TestTraceListRejectsNonAdvancingPage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/subscriber_trace" {
			t.Error("wrong route")
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Next-Offset", "0")
		_, _ = w.Write([]byte(`[{"Imsi":"123"}]`))
	}))
	defer srv.Close()
	repo, err := NewEupfHttpRepository(srv.URL, &config.Config{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if _, err := repo.TraceList(ctx, ""); err == nil || !strings.Contains(err.Error(), "offset") {
		t.Fatalf("non-advancing page: %v", err)
	}
}

func TestTraceMutationsSendOneIdentifier(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/subscriber_trace" || r.URL.RawQuery != "imsi=123" && r.URL.RawQuery != "msisdn=456" {
			t.Errorf("unexpected trace target %s", r.URL)
			w.WriteHeader(400)
			return
		}
		w.WriteHeader(200)
	}))
	defer srv.Close()
	repo, err := NewEupfHttpRepository(srv.URL, &config.Config{})
	if err != nil {
		t.Fatal(err)
	}
	empty, imsi, msisdn := "", "123", "456"
	for _, op := range []func(context.Context, *string, *string, string) error{repo.StartTrace, repo.StopTrace} {
		for _, tc := range []struct {
			a, b  *string
			valid bool
		}{{&imsi, &empty, true}, {&empty, &msisdn, true}, {&imsi, &msisdn, false}, {&empty, &empty, false}, {nil, nil, false}} {
			if err := op(t.Context(), tc.a, tc.b, ""); (err == nil) != tc.valid {
				t.Errorf("want valid=%v: %v", tc.valid, err)
			}
		}
	}
}
