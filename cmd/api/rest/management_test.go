package rest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/gomaja-labs/go-eupf/cmd/core"
	"github.com/gomaja-labs/go-eupf/cmd/core/tracing"
	"github.com/gomaja-labs/go-eupf/cmd/docs"
	"github.com/gomaja-labs/go-eupf/cmd/ebpf"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

func managementPeer(count int) *core.PfcpConnection {
	a := core.NewNodeAssociation("peer.example", "192.0.2.1")
	for i := count; i > 0; i-- {
		id := uint64(i)
		s := core.NewSession(id, id, "", "", false)
		s.PDRs[1] = core.SPDRInfo{Teid: uint32(i)}
		s.PDRs[2] = core.SPDRInfo{Ipv4: net.IPv4(192, 0, 2, byte(i)), Ipv6: net.ParseIP("2001:db8:0:1::abc"), PdrInfo: ebpf.PdrInfo{UEIPv6Mask: net.CIDRMask(63, 128)}}
		a.Sessions[id] = s
	}
	return &core.PfcpConnection{NodeAssociations: map[string]*core.NodeAssociation{a.ID: a}}
}

func TestSessionQuery(t *testing.T) {
	h := &ApiHandler{Cfg: validEditConfigPtr(), pfcpSrv: map[string]*core.PfcpConnection{"n4": managementPeer(3)}}
	r := h.InitRoutes()
	for _, tc := range []struct {
		query string
		ids   []uint64
		next  string
	}{
		{"ip=::ffff:192.0.2.2", []uint64{2}, ""},
		{"ip=::ffff:192.0.2.2/128", []uint64{2}, ""},
		{"ip=::ffff:192.0.2.2/120", []uint64{1, 2, 3}, ""},
		{"ip=192.0.2.2&teid=2", []uint64{2}, ""},
		{"ip=192.0.2.1&teid=2", nil, ""},
		{"ip=2001:db8::1&teid=3", []uint64{3}, ""},
		{"ip=2001:db8:0:2::1", nil, ""},
		{"ip=2001:db8::/63&limit=2", []uint64{1, 2}, "2"},
		{"ip=2001:db8::a&offset=2&limit=2", []uint64{3}, ""},
		{"limit=1000&offset=0", []uint64{1, 2, 3}, ""},
		{"ip=192.0.2.0/24&teid=1", []uint64{1}, ""},
		{"teid=3&limit=1", []uint64{3}, ""},
		{"teid=3&offset=1", nil, ""},
		{"offset=2147483647", nil, ""},
	} {
		t.Run(tc.query, func(t *testing.T) {
			w := getConfig(t, r, "/api/v1/pfcp_sessions?"+tc.query)
			var rows []core.Session
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &rows) != nil || len(rows) != len(tc.ids) || w.Header().Get("X-Next-Offset") != tc.next {
				t.Fatalf("status=%d count=%d next=%q", w.Code, len(rows), w.Header().Get("X-Next-Offset"))
			}
			if len(tc.ids) == 0 && w.Body.String() != "[]" {
				t.Error("expected an empty session array")
			}
			for i, id := range tc.ids {
				if rows[i].LocalSEID != id {
					t.Errorf("got SEID %d, want %d", rows[i].LocalSEID, id)
				}
			}
		})
	}
	for _, query := range []string{"seid=2", "teid=0", "teid=", "teid=4294967296", "teid=1&teid=2", "ip=", "ip=%zz", "ip=2001:db8::/129", "ip=fe80::1%25lo", "limit=0", "limit=1001", "limit=-1", "offset=-1", "offset=x", "limit=1&limit=2"} {
		if w := getConfig(t, r, "/api/v1/pfcp_sessions?"+query); w.Code != 400 {
			t.Errorf("%s status=%d", query, w.Code)
		}
	}
}

func TestSessionSnapshotSwagger(t *testing.T) {
	conn := managementPeer(1)
	conn.NodeAssociations["peer.example"].Sessions[1].PDRs[1] = core.SPDRInfo{Teid: 1<<32 - 1}
	h := &ApiHandler{Cfg: validEditConfigPtr(), pfcpSrv: map[string]*core.PfcpConnection{"n4": conn}}
	r := h.InitRoutes()
	w := getConfig(t, r, "/api/v1/pfcp_sessions?teid=4294967295")
	var sessions []core.Session
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &sessions) != nil || len(sessions) != 1 || sessions[0].PDRs[1].Teid != 1<<32-1 {
		t.Fatalf("maximum TEID: %s", w.Body)
	}
	if w := getConfig(t, r, "/api/v1/pfcp_sessions?offset=1"); w.Code != 200 || w.Body.String() != "[]" {
		t.Errorf("empty page: %d %s", w.Code, w.Body)
	}
	type schema struct{ Name, Type, Format string }
	var spec struct {
		Definitions map[string]struct{ Properties map[string]schema }
		Paths       map[string]struct {
			Get struct {
				Parameters []schema
				Responses  map[string]struct{ Schema schema }
			}
		}
	}
	if err := json.Unmarshal([]byte(docs.SwaggerInfo.ReadDoc()), &spec); err != nil {
		t.Fatal(err)
	}
	get := spec.Paths["/pfcp_sessions"].Get
	if get.Responses["200"].Schema.Type != "array" {
		t.Error("session page schema must be an array")
	}
	field := spec.Definitions["core.SPDRInfo"].Properties["Teid"]
	var filter schema
	for _, p := range get.Parameters {
		if p.Name == "teid" {
			filter = p
		}
	}
	for _, s := range []schema{field, filter} {
		if s.Type != "integer" || s.Format != "uint32" {
			t.Errorf("TEID must be an unsigned 32-bit integer: %+v", s)
		}
	}
}

func TestAssociationPages(t *testing.T) {
	h := &ApiHandler{Cfg: validEditConfigPtr(), pfcpSrv: map[string]*core.PfcpConnection{"n4": managementPeer(102), "Sxa": managementPeer(0)}}
	r := h.InitRoutes()
	w := getConfig(t, r, "/api/v1/pfcp_associations")
	var brief []map[string]string
	if json.Unmarshal(w.Body.Bytes(), &brief) != nil || len(brief) != 2 || brief[0]["ID"] != "peer.example" || brief[0]["Addr"] != "192.0.2.1" || brief[0]["interface"] == brief[1]["interface"] {
		t.Fatal(w.Body.String())
	}
	w = getConfig(t, r, "/api/v1/pfcp_associations?limit=1")
	if json.Unmarshal(w.Body.Bytes(), &brief) != nil || len(brief) != 1 || w.Header().Get("X-Next-Offset") != "1" {
		t.Fatal(w.Body.String())
	}
	w = getConfig(t, r, "/api/v1/pfcp_associations/full")
	var full map[string]struct {
		Interface string `json:"interface"`
		Sessions  map[uint64]*core.Session
	}
	if json.Unmarshal(w.Body.Bytes(), &full) != nil || len(full) != 2 || w.Header().Get("X-Next-Offset") != "100" {
		t.Fatalf("peers=%d next=%s", len(full), w.Header().Get("X-Next-Offset"))
	}
	total := 0
	for _, a := range full {
		if a.Interface == "" {
			t.Error("missing interface")
		}
		total += len(a.Sessions)
	}
	if total != 99 {
		t.Errorf("first page has %d sessions", total)
	}
	delete(h.pfcpSrv, "Sxa")
	w = getConfig(t, r, "/api/v1/pfcp_associations/full?offset=100")
	full = nil
	if json.Unmarshal(w.Body.Bytes(), &full) != nil || len(full["peer.example"].Sessions) != 2 || full["peer.example"].Sessions[101] == nil || w.Header().Get("X-Next-Offset") != "" {
		t.Fatal("missing continuation or changed unique peer key")
	}
	w = getConfig(t, r, "/api/v1/pfcp_sessions")
	var sessions []core.Session
	if json.Unmarshal(w.Body.Bytes(), &sessions) != nil || len(sessions) != 100 || w.Header().Get("X-Next-Offset") != "100" {
		t.Error("missing session page limit")
	}
}

type stalledWriter struct {
	*httptest.ResponseRecorder
	entered chan struct{}
	resume  chan struct{}
}

func (w *stalledWriter) Write(b []byte) (int, error) {
	close(w.entered)
	<-w.resume
	return w.ResponseRecorder.Write(b)
}

func TestConfigKeysAndBodyLimit(t *testing.T) {
	t.Chdir(t.TempDir())
	h := &ApiHandler{Cfg: validEditConfigPtr()}
	r := h.InitRoutes()
	for _, body := range []string{
		`{"logging_caller":true,"logging_caller":false}`,
		`{"logging_caller":false,"Logging_Caller":true}`,
		`{"logging_caller":true,"\u006cogging_caller":false}`,
		`{"logging_caller":true,"extra":false}`,
		`{"logging_caller":true}{}`,
		`{"Logging_Caller":true}`,
		`{"logging_caller":null}`,
		`{"logging_caller":{"value":true}}`,
		`{"logging_caller":false`,
		`{"logging_caller":0}`,
	} {
		if out := postConfig(t, r, "/api/v1/config/logging_caller", body); out.Code != 400 {
			t.Errorf("accepted %s, status %d", body, out.Code)
		}
	}
	body := `{"logging_caller":false}`
	body += strings.Repeat(" ", (64<<10)-len(body))
	for _, tc := range []struct {
		body   string
		status int
	}{{body, 200}, {body + " ", 413}} {
		if w := postConfig(t, r, "/api/v1/config/logging_caller", tc.body); w.Code != tc.status {
			t.Errorf("size %d: status %d", len(tc.body), w.Code)
		}
	}
}

func TestInvalidEditDoesNotWaitForEditMutex(t *testing.T) {
	h := &ApiHandler{Cfg: validEditConfigPtr()}
	r := h.InitRoutes()
	h.editMu.Lock()
	defer h.editMu.Unlock()
	for _, body := range []string{"{", `{"logging_level":"bad-level"}`, `{"logging_level":"warn","logging_level":"info"}`} {
		result := make(chan int, 1)
		go func() { result <- postConfig(t, r, "/api/v1/config/logging_level", body).Code }()
		select {
		case code := <-result:
			if code != 400 {
				t.Fatal(code)
			}
		case <-time.After(500 * time.Millisecond):
			t.Fatal("invalid body queued behind editMu")
		}
	}
}

func TestAccessLogOmitsSubscriberQuery(t *testing.T) {
	var buf bytes.Buffer
	old := gin.DefaultWriter
	gin.DefaultWriter = &buf
	defer func() { gin.DefaultWriter = old }()
	h := &ApiHandler{Cfg: validEditConfigPtr()}
	r := h.InitRoutes()
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://localhost/api/v1/pfcp_sessions?ip=192.0.2.7&imsi=12345&msisdn=67890&supi=111222&gpsi=888999&token=sensitive", nil))
	if !strings.Contains(buf.String(), "/pfcp_sessions") || strings.ContainsAny(buf.String(), "?=") || strings.Contains(buf.String(), "sensitive") {
		t.Errorf("access log: %s", buf.String())
	}
}

func TestTracePagesAndCombinedFilter(t *testing.T) {
	conn, err := core.NewPfcpConnection("127.0.0.1:0", "127.0.0.1", "127.0.0.1", "127.0.0.1", nil, testResources(t), nil, nil, core.DefaultProfile{})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for _, id := range []string{"333", "111", "222"} {
		if err := conn.EnableTracingByImsi(id); err != nil {
			t.Fatal(err)
		}
	}
	h := &ApiHandler{Cfg: validEditConfigPtr(), pfcpSrv: map[string]*core.PfcpConnection{"n4": conn}}
	r := h.InitRoutes()
	out := getConfig(t, r, "/api/v1/subscriber_trace?limit=1&offset=1")
	var rows []struct{ Imsi string }
	if out.Code != 200 || json.Unmarshal(out.Body.Bytes(), &rows) != nil || len(rows) != 1 || rows[0].Imsi != "222" || out.Header().Get("X-Next-Offset") != "2" {
		t.Fatalf("trace page: %d %s", out.Code, out.Body)
	}
	if w := getConfig(t, r, "/api/v1/subscriber_trace?imsi=111&msisdn=123"); w.Code != 400 {
		t.Errorf("ambiguous trace identifiers: status %d", w.Code)
	}
}

func TestSessionPageDetachesRuleData(t *testing.T) {
	conn := managementPeer(4)
	a := conn.NodeAssociations["peer.example"]
	a.CPFeatures = []byte{42}
	live := a.Sessions[2]
	pdr := live.PDRs[2]
	pdr.PdrInfo.AssignedIPv4 = net.IP{192, 0, 2, 2}
	pdr.PdrInfo.AssignedIPv6 = net.ParseIP("2001:db8::1")
	pdr.PdrInfo.AssignedIPv6Mask = net.CIDRMask(64, 128)
	live.PDRs[2] = pdr
	bar := uint8(42)
	live.FARs[1] = core.SFarInfo{BARID: &bar}
	header, rows, skipped := conn.SnapshotAssociation(a.ID, 1, 1, nil)
	if skipped != 1 || len(rows) != 1 || rows[0].LocalSEID != 2 {
		t.Fatal("unexpected session page")
	}
	header.CPFeatures[0] = 0
	detached := rows[0].PDRs[2].PdrInfo
	detached.AssignedIPv4[0], detached.AssignedIPv6[0], detached.AssignedIPv6Mask[0] = 0, 0, 0
	*rows[0].FARs[1].BARID = 0
	if pdr.PdrInfo.AssignedIPv4[0] != 192 || pdr.PdrInfo.AssignedIPv6[0] != 0x20 || pdr.PdrInfo.AssignedIPv6Mask[0] != 255 || bar != 42 {
		t.Error("assigned address, mask or BAR ID aliases live state")
	}
	rows[0].PDRs[2].Ipv6[0] = 0
	rows[0].PDRs[2].PdrInfo.UEIPv6Mask[0] = 0
	delete(rows[0].PDRs, 1)
	if a.CPFeatures[0] != 42 || a.Sessions[2].PDRs[2].Ipv6[0] != 0x20 || a.Sessions[2].PDRs[2].PdrInfo.UEIPv6Mask[0] != 255 || len(a.Sessions[2].PDRs) != 2 {
		t.Fatal("session page references live PFCP data")
	}
}

func FuzzConfigSectionKeys(f *testing.F) {
	for _, key := range []string{"logging_caller", "Logging_Caller", "LOGGING_CALLER", "", "logging_caller\x00"} {
		f.Add(key)
	}
	f.Fuzz(func(t *testing.T, key string) {
		quoted, err := json.Marshal(key)
		if err != nil {
			t.Fatal(err)
		}
		var section LoggingCallerConfig
		body := []byte("{" + string(quoted) + ":false}")
		if err := decodeSection(body, &section); (err == nil) != (key == "logging_caller") {
			t.Fatalf("field %q: %v", key, err)
		}
		duplicate := append([]byte(`{"logging_caller":true,`), body[1:]...)
		if err := decodeSection(duplicate, &section); err == nil {
			t.Fatal("accepted additional key")
		}
	})
}

func TestSelectorsFailClosed(t *testing.T) {
	conn, err := core.NewPfcpConnection("127.0.0.1:0", "127.0.0.1", "127.0.0.1", "127.0.0.1", nil, testResources(t), nil, nil, core.DefaultProfile{})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	h := &ApiHandler{Cfg: validEditConfigPtr(), pfcpSrv: map[string]*core.PfcpConnection{"n4": conn}}
	router := h.InitRoutes()
	request := func(method, path string) int {
		r := httptest.NewRequest(method, "http://localhost/api/v1/"+path, nil)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		return w.Code
	}
	if request("POST", "subscriber_trace?imsi=111") != 201 {
		t.Fatal("cannot start trace")
	}
	for _, query := range []string{"id=7&id=8", "id=bad", "id=0", "id=18446744073709551616", "imsi=", "msisdn=", "imsi=abc", "msisdn=bad", "imsi=111&imsi=222", "imsi=111&msisdn=333", "limit=1", "imsi=111&bad=%xx", "imsi=111;foo", "&", "imsi=111&"} {
		for _, path := range []string{"pfcp_sessions", "subscriber_trace"} {
			if got := request("DELETE", path+"?"+query); got != 400 {
				t.Errorf("DELETE %s?%s returned %d", path, query, got)
			}
		}
		if _, err := conn.GetTracingRecordByImsi("111"); err != nil {
			t.Fatalf("deleted trace with %q", query)
		}
	}
	for _, method := range []string{"GET", "POST"} {
		for _, q := range []string{"imsi=111&msisdn=333", "imsi=111&imsi=111", "msisdn=", "seid=1", "imsi=111&bad=%xx"} {
			if got := request(method, "subscriber_trace?"+q); got != 400 {
				t.Errorf("%s %s returned %d", method, q, got)
			}
		}
	}
	if traces, _ := conn.GetAllTracingRecords(); len(traces) != 1 {
		t.Fatalf("invalid request changed traces: %+v", traces)
	}
	if request("DELETE", "subscriber_trace") != 200 || request("GET", "subscriber_trace") != 404 {
		t.Fatal("bulk deletion failed")
	}
}

func TestRecoveryOmitsSubscriberQuery(t *testing.T) {
	var output bytes.Buffer
	logger := log.Logger
	log.Logger = zerolog.New(&output)
	defer func() { log.Logger = logger }()
	old, oldErr := gin.DefaultWriter, gin.DefaultErrorWriter
	gin.DefaultWriter, gin.DefaultErrorWriter = &output, &output
	defer func() { gin.DefaultWriter, gin.DefaultErrorWriter = old, oldErr }()
	router := newRouter()
	router.GET("/panic", func(c *gin.Context) { panic(c.Request.RequestURI) })
	router.GET("/disconnect", func(*gin.Context) { panic(http.ErrAbortHandler) })
	for _, path := range []string{"/panic", "/disconnect"} {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest("GET", path+"?imsi=12345678&msisdn=23456789", nil))
		if path == "/panic" && w.Code != 500 {
			t.Errorf("status %d", w.Code)
		}
	}
	if !strings.Contains(output.String(), "HTTP handler panic") {
		t.Fatal("missing recovery diagnostic")
	}
	for _, s := range []string{"imsi", "msisdn", "12345678", "23456789"} {
		if strings.Contains(output.String(), s) {
			t.Error("subscriber query in logs")
			break
		}
	}
}

func TestChunkedReleaseRequiresAuthenticationBeforeRead(t *testing.T) {
	h := &ApiHandler{Cfg: validEditConfigPtr(), requestRelease: func(context.Context) bool { t.Error("unexpected release"); return false }}
	h.Cfg.ApiToken = "test-token"
	engine := h.InitRoutes()
	for _, auth := range []bool{false, true} {
		body := strings.NewReader(strings.Repeat("x", 65537))
		req := httptest.NewRequest(http.MethodPost, "http://localhost/api/v1/pfcp_associations/release", io.NopCloser(body))
		req.Header.Set("Content-Type", "application/json")
		if auth {
			req.Header.Set("Authorization", "Bearer test-token")
		}
		w := httptest.NewRecorder()
		engine.ServeHTTP(w, req)
		if !auth && (w.Code != 401 || body.Len() != 65537) || auth && w.Code != 413 {
			t.Errorf("authenticated %v: status %d, remaining %d", auth, w.Code, body.Len())
		}
	}
}

func TestWaitingEditCancelled(t *testing.T) {
	for _, shutdown := range []bool{false, true} {
		t.Run(map[bool]string{true: "shutdown", false: "request canceled"}[shutdown], func(t *testing.T) {
			t.Chdir(t.TempDir())
			h := &ApiHandler{Cfg: validEditConfigPtr()}
			router := h.InitRoutes()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			req := httptest.NewRequestWithContext(ctx, "POST", "http://localhost/api/v1/config/logging_caller", strings.NewReader(`{"logging_caller":true}`))
			req.Header.Set("Content-Type", "application/json")
			h.editMu.Lock()
			result := make(chan int, 1)
			go func() {
				w := httptest.NewRecorder()
				router.ServeHTTP(w, req)
				result <- w.Code
			}()
			select {
			case <-result:
				h.editMu.Unlock()
				t.Fatal("edit did not queue")
			case <-time.After(30 * time.Millisecond):
			}
			if shutdown {
				h.BeginShutdown()
			} else {
				cancel()
			}
			h.editMu.Unlock()
			if code := <-result; code != 503 || h.Cfg.LoggingCaller {
				t.Fatalf("queued edit status %d, caller %v", code, h.Cfg.LoggingCaller)
			}
		})
	}
}

func TestShutdownGatesEditsAndDrainsActiveReaders(t *testing.T) {
	h := &ApiHandler{Cfg: validEditConfigPtr(), pfcpSrv: map[string]*core.PfcpConnection{"n4": managementPeer(2)}}
	r := h.InitRoutes()
	h.BeginShutdown()
	if w := postConfig(t, r, "/api/v1/config/logging_caller", `{"logging_caller":true}`); w.Code != 503 || h.Cfg.LoggingCaller {
		t.Fatal("accepted a new mutation")
	}
	w := &stalledWriter{httptest.NewRecorder(), make(chan struct{}), make(chan struct{})}
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.ServeHTTP(w, httptest.NewRequest("GET", "http://localhost/api/v1/pfcp_sessions", nil))
	}()
	select {
	case <-w.entered:
	case <-time.After(time.Second):
		close(w.resume)
		t.Fatal("read did not reach response")
	}
	drained := make(chan struct{})
	go func() {
		if err := h.Drain(t.Context()); err != nil {
			t.Error(err)
		}
		close(drained)
	}()
	select {
	case <-drained:
		t.Error("teardown overtook handler")
	case <-time.After(30 * time.Millisecond):
	}
	close(w.resume)
	<-done
	<-drained
	if w.Code != 200 {
		t.Fatal("grace-period read unavailable")
	}
	if out := getConfig(t, r, "/api/v1/pfcp_sessions"); out.Code != 503 {
		t.Fatal("late access after teardown")
	}
}

func TestShutdownDrainDeadlineKeepsAdmissionClosed(t *testing.T) {
	h := &ApiHandler{Cfg: validEditConfigPtr()}
	r := h.InitRoutes()
	w := &stalledWriter{httptest.NewRecorder(), make(chan struct{}), make(chan struct{})}
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.ServeHTTP(w, httptest.NewRequest("GET", "http://localhost/api/v1/health", nil))
	}()
	defer func() { close(w.resume); <-done }()
	select {
	case <-w.entered:
	case <-time.After(time.Second):
		t.Fatal("response did not stall")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- h.Drain(ctx) }()
	select {
	case err := <-result:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("drain error: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("stalled response prevented cleanup")
	}
	if w := getConfig(t, r, "/api/v1/health"); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("late request after deadline: %d", w.Code)
	}
}

func FuzzDeleteTraceSelector(f *testing.F) {
	for _, s := range []string{"", "imsi=", "&", "msisdn=111", "imsi=123&imsi=456", "x=%ff", "imsi=222&bad=%xx", "imsi=111;msisdn=222"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest("DELETE", "/subscriber_trace", nil)
		c.Request.URL.RawQuery = raw
		q, ok := parseSelectors(c, "imsi", "msisdn")
		if ok && raw != "" && (len(q) != 1 || (q.Get("imsi") == "") == (q.Get("msisdn") == "") || strings.Contains(raw, "&")) {
			t.Fatal("nonempty query did not select exactly one subscriber")
		}
		if !ok && w.Code != 400 {
			t.Fatal("invalid selector status")
		}
	})
}

func TestTraceLimitAcrossIdentifierTypes(t *testing.T) {
	c, err := core.NewPfcpConnection("127.0.0.1:0", "127.0.0.1", "127.0.0.1", "127.0.0.1", nil, testResources(t), nil, nil, core.DefaultProfile{})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	other, err := core.NewPfcpConnection("127.0.0.1:0", "127.0.0.1", "127.0.0.1", "127.0.0.1", nil, testResources(t), nil, nil, core.DefaultProfile{})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if _, err := other.GetTracingRecordByImsi("00123456789"); err == nil || strings.Contains(err.Error(), "00123456789") {
		t.Errorf("unsafe trace lookup error %v", err)
	}
	for i := range tracing.MaxTraceRecords {
		if err := c.EnableTracingByImsi(strconv.Itoa(i + 1)); err != nil {
			t.Fatal(err)
		}
	}
	h := &ApiHandler{Cfg: validEditConfigPtr(), pfcpSrv: map[string]*core.PfcpConnection{"n4": c, "sxa": other}}
	r := h.InitRoutes()
	start := func(query string) int {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "http://localhost/api/v1/subscriber_trace?"+query, nil)
		req.Header.Set("Content-Type", "application/json")
		r.ServeHTTP(w, req)
		return w.Code
	}
	if code := start("imsi=1"); code != 201 {
		t.Fatalf("duplicate status %d", code)
	}
	if code := start("msisdn=1234"); code != 503 {
		t.Errorf("over capacity status %d", code)
	}
	if _, err := other.GetTracingRecordByMsisdn("1234"); err == nil {
		t.Error("capacity rejection left a partial trace")
	}
	if records, err := c.GetAllTracingRecords(); err != nil || len(records) != tracing.MaxTraceRecords {
		t.Errorf("stored %d records: %v", len(records), err)
	}
	if _, err := c.DisableTracingByImsi("1"); err != nil {
		t.Fatal(err)
	}
	if code := start("msisdn=1234"); code != 201 {
		t.Fatalf("released slot status %d", code)
	}
}

func TestMetricsRouteRetainsConfiguredGatherer(t *testing.T) {
	registerer, gatherer := prometheus.DefaultRegisterer, prometheus.DefaultGatherer
	sessions, associations := core.UpfPfcpSessions, core.UpfPfcpAssociationsTotal
	defer func() {
		prometheus.DefaultRegisterer, prometheus.DefaultGatherer = registerer, gatherer
		core.UpfPfcpSessions, core.UpfPfcpAssociationsTotal = sessions, associations
	}()
	registry := prometheus.NewRegistry()
	registry.MustRegister(prometheus.NewGauge(prometheus.GaugeOpts{Name: "test_route_marker", Help: "Test marker"}))
	prometheus.DefaultRegisterer, prometheus.DefaultGatherer = prometheus.NewRegistry(), registry
	h := &ApiHandler{ForwardPlaneStats: &ebpf.UpfXdpActionStatistic{BpfObjects: ebpf.NewBpfObjects()}}
	r := h.InitMetricsRoute()
	prometheus.DefaultGatherer = prometheus.NewRegistry()
	for range 2 {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		if w.Code != 200 || !strings.Contains(w.Body.String(), "test_route_marker") {
			t.Fatal("scrape did not use the gatherer configured at route initialization")
		}
	}
}
