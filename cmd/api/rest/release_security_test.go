package rest

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestReleaseRequiresSupervisorAcceptance(t *testing.T) {
	for _, accepted := range []bool{false, true} {
		h := &ApiHandler{requestRelease: func(context.Context) bool { return accepted }}
		r := newReleaseRouter(h)
		request := func() int {
			w := httptest.NewRecorder()
			r.ServeHTTP(w, httptest.NewRequest("POST", "/release", nil))
			return w.Code
		}
		if code := request(); accepted && code != 204 || !accepted && code != 503 {
			t.Fatalf("accepted %v: status %d", accepted, code)
		}
		h.BeginShutdown()
		if request() != 503 {
			t.Fatal("acknowledged during shutdown")
		}
	}
}

func TestCrossSiteRequestsCannotChangeState(t *testing.T) {
	t.Chdir(t.TempDir())
	h := &ApiHandler{Cfg: validEditConfigPtr(), requestRelease: func(context.Context) bool { t.Error("unexpected release"); return false }}
	r := h.InitRoutes()
	for _, tc := range []struct {
		method, path, host, content string
		status                      int
	}{
		{"GET", "/api/v1/pfcp_associations/release", "127.0.0.1", "", 404},
		{"HEAD", "/api/v1/pfcp_associations/release", "127.0.0.1", "", 404},
		{"POST", "/api/v1/config/logging_caller", "127.0.0.1", "text/plain", 415},
		{"POST", "/api/v1/config/logging_caller", "attacker.example", "application/json", 403},
	} {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(`{"logging_caller":true}`))
		req.Host = tc.host
		req.Header.Set("Content-Type", tc.content)
		r.ServeHTTP(w, req)
		if w.Code != tc.status {
			t.Errorf("%s %s host=%s status=%d want=%d", tc.method, tc.path, tc.host, w.Code, tc.status)
		}
	}
}

func newReleaseRouter(h *ApiHandler) *gin.Engine {
	r := gin.New()
	r.POST("/release", h.pfcpAssociationRelease)
	return r
}

func TestLoopbackManagementHosts(t *testing.T) {
	for _, host := range []string{"localhost", "localhost:8080", "LOCALHOST.", "127.0.0.2", "[::1]", "[::1]:8080"} {
		if !allowedManagementHost(host, "127.0.0.1") {
			t.Errorf("rejected %q", host)
		}
	}
	for _, host := range []string{"attacker.example", "localhost.attacker.example", "127.0.0.1.attacker.example", "192.0.2.1", ""} {
		if allowedManagementHost(host, "127.0.0.1") {
			t.Errorf("accepted %q", host)
		}
	}
}
