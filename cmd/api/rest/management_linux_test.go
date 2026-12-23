//go:build linux

package rest

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gomaja-labs/go-eupf/cmd/core"
	"github.com/gomaja-labs/go-eupf/cmd/core/service"
	"github.com/gomaja-labs/go-eupf/cmd/ebpf"
	"github.com/gomaja-labs/go-pfcp/ie"
	"github.com/gomaja-labs/go-pfcp/message"
)

func TestSlowManagementResponse(t *testing.T) {
	b := ebpf.NewBpfObjects()
	b.SetQerMapSize(8)
	b.SetPdrMapSize(4)
	if err := b.Load(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = b.Close() }()
	if err := b.PutPdrUplink(1, ebpf.PdrInfo{FarId: 1}); err != nil {
		t.Fatal(err)
	}
	if err := b.PutPdrDownlink(net.ParseIP("192.0.2.1"), ebpf.PdrInfo{FarId: 1}); err != nil {
		t.Fatal(err)
	}
	conn := managementPeer(1)
	h := &ApiHandler{Cfg: validEditConfigPtr(), BpfObjects: b, pfcpSrv: map[string]*core.PfcpConnection{"n4": conn}}
	r := h.InitRoutes()
	for _, path := range []string{"qer_map?limit=2&offset=2", "qer_map/1", "far_map/1", "uplink_pdr_map/1", "downlink_pdr_map/192.0.2.1", "uplink_pdr_map/99", "config", "pfcp_sessions", "pfcp_associations/full"} {
		t.Run(path, func(t *testing.T) {
			w := &stalledWriter{httptest.NewRecorder(), make(chan struct{}), make(chan struct{})}
			done := make(chan struct{})
			go func() {
				defer close(done)
				r.ServeHTTP(w, httptest.NewRequest("GET", "http://localhost/api/v1/"+path, nil))
			}()
			select {
			case <-w.entered:
			case <-time.After(time.Second):
				close(w.resume)
				t.Fatal("response did not reach writer")
			}
			acquired := make(chan struct{})
			go func() {
				unlock := b.LockRuleSnapshot()
				unlock()
				h.cfgMu.Lock()
				h.Cfg.LoggingCaller = !h.Cfg.LoggingCaller
				h.cfgMu.Unlock()
				conn.SetRemoteNodes(nil)
				close(acquired)
			}()
			select {
			case <-acquired:
			case <-time.After(300 * time.Millisecond):
				t.Error("blocked by HTTP response")
			}
			close(w.resume)
			<-done
			<-acquired
			want := http.StatusOK
			if path == "uplink_pdr_map/99" {
				want = http.StatusNotFound
			}
			if w.Code != want {
				t.Errorf("%s returned %d, want %d", path, w.Code, want)
			}
			if strings.HasPrefix(path, "qer_map?") {
				var rows []ebpf.QerMapElement
				if json.Unmarshal(w.Body.Bytes(), &rows) != nil || len(rows) != 2 || rows[0].Id != 2 || rows[1].Id != 3 || w.Header().Get("X-Next-Offset") != "4" {
					t.Error("wrong QER page")
				}
			}
		})
	}
}

// A pipe gives the HTTP reader control of backpressure, independent of OS
// socket buffer sizes. Stop after the first response byte.
type pipeResponse struct {
	*httptest.ResponseRecorder
	body io.Writer
}

func (w *pipeResponse) Write(p []byte) (int, error) { return w.body.Write(p) }

func TestSessionModificationWhileHTTPReaderPaused(t *testing.T) {
	b := ebpf.NewBpfObjects()
	b.SetPdrMapSize(8)
	b.SetFarMapSize(8)
	b.SetQerMapSize(8)
	if err := b.Load(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = b.Close() }()
	resources, err := service.NewResourceManager("", 16)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := core.NewPfcpConnection("127.0.0.1:0", "127.0.0.1", "127.0.0.1", "127.0.0.1", b, resources, nil, nil, core.DefaultProfile{})
	if err != nil {
		t.Fatal(err)
	}
	finished := make(chan struct{})
	go func() { defer close(finished); conn.Run() }()
	defer func() { conn.Close(); <-finished }()
	addr, err := net.ResolveUDPAddr("udp4", conn.GetLocalAddr())
	if err != nil {
		t.Fatal(err)
	}
	cp, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 225)}, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cp.Close() }()
	exchange := func(msg message.Message) message.Message {
		t.Helper()
		wire := make([]byte, msg.MarshalLen())
		if err := msg.MarshalTo(wire); err != nil {
			t.Fatal(err)
		}
		if err := cp.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := cp.Write(wire); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 65535)
		n, err := cp.Read(buf)
		if err != nil {
			t.Fatalf("PFCP %s: %v", message.MessageTypeName(msg.MessageType()), err)
		}
		reply, err := message.Parse(buf[:n])
		if err != nil {
			t.Fatal(err)
		}
		if reply.Sequence() != msg.Sequence() {
			t.Fatal("unmatched response")
		}
		return reply
	}
	node := ie.NewNodeIDFQDN("cp.example")
	setup := exchange(message.NewAssociationSetupRequest(1, node, ie.NewRecoveryTimeStamp(time.Now()))).(*message.AssociationSetupResponse)
	if cause, _ := setup.Cause.Cause(); cause != ie.CauseRequestAccepted {
		t.Fatalf("setup: %d", cause)
	}
	establish := func(seq uint32, remote uint64) uint64 {
		t.Helper()
		establishment := exchange(message.NewSessionEstablishmentRequest(0, seq, node, ie.NewFSEID(remote, cp.LocalAddr().(*net.UDPAddr).IP, nil),
			ie.NewCreatePDR(ie.NewPDRID(1), ie.NewPrecedence(1), ie.NewPDI(ie.NewSourceInterface(0), ie.NewFTEID(5, 0, nil, nil, 0)), ie.NewFARID(1)),
			ie.NewCreateFAR(ie.NewFARID(1), ie.NewApplyAction(1)))).(*message.SessionEstablishmentResponse)
		if cause, _ := establishment.Cause.Cause(); cause != ie.CauseRequestAccepted {
			t.Fatalf("establish: %d", cause)
		}
		up, err := establishment.UPFSEID.FSEID()
		if err != nil {
			t.Fatal(err)
		}
		return up.SEID
	}
	firstSEID := establish(2, 77)
	h := &ApiHandler{Cfg: validEditConfigPtr(), BpfObjects: b, pfcpSrv: map[string]*core.PfcpConnection{"n4": conn}}
	router := h.InitRoutes()
	const path = "/api/v1/pfcp_sessions"
	for _, suffix := range []string{"&id=8", "&bad=%xx", "&limit=1"} {
		req := httptest.NewRequest("DELETE", fmt.Sprintf("http://localhost%s?id=%d%s", path, firstSEID, suffix), nil)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != 400 || conn.GetSessionCount() != 1 {
			t.Fatalf("malformed DELETE changed the live session: %d", rec.Code)
		}
	}
	reader, writer := io.Pipe()
	defer func() { _ = reader.Close() }()
	w := &pipeResponse{httptest.NewRecorder(), writer}
	done := make(chan struct{})
	go func() {
		defer close(done)
		router.ServeHTTP(w, httptest.NewRequest("GET", "http://localhost"+path, nil))
		_ = writer.Close()
	}()
	var first [1]byte
	if _, err := io.ReadFull(reader, first[:]); err != nil {
		t.Fatal(err)
	}
	reply := exchange(message.NewSessionModificationRequest(firstSEID, 3, ie.NewUpdatePDR(ie.NewPDRID(1), ie.NewPrecedence(17)))).(*message.SessionModificationResponse)
	if cause, _ := reply.Cause.Cause(); cause != ie.CauseRequestAccepted {
		t.Fatalf("modification: %d", cause)
	}
	retained := exchange(message.NewAssociationSetupRequest(4, node, ie.NewRecoveryTimeStamp(time.Now()), ie.NewPFCPSessionRetentionInformation())).(*message.AssociationSetupResponse)
	if !retained.PFCPASRspFlags.HasPSREI() {
		t.Fatal("association did not retain the modified session")
	}
	// A new establishment before the first GET must not hide a retained SEID.
	secondSEID := establish(5, 78)
	t.Run("retained session pages", func(t *testing.T) {
		for offset, want := range []uint64{firstSEID, secondSEID} {
			page := getConfig(t, router, fmt.Sprintf("%s?limit=1&offset=%d", path, offset))
			var rows []struct{ LocalSEID uint64 }
			if err := json.Unmarshal(page.Body.Bytes(), &rows); err != nil {
				t.Fatal(err)
			}
			if page.Code != http.StatusOK || len(rows) != 1 || rows[0].LocalSEID != want {
				t.Fatalf("offset %d: want SEID %d, got %d %v", offset, want, page.Code, rows)
			}
			if next := page.Header().Get("X-Next-Offset"); next != []string{"1", ""}[offset] {
				t.Fatalf("offset %d: unexpected continuation %q", offset, next)
			}
		}
	})
	select {
	case <-done:
		t.Fatal("HTTP writer did not stall")
	default:
	}
	rest, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	<-done
	for want, body := range map[uint32][]byte{1: append(first[:], rest...), 17: getConfig(t, router, path+"?limit=1").Body.Bytes()} {
		var rows []struct{ PDRs map[uint32]core.SPDRInfo }
		if json.Unmarshal(body, &rows) != nil || len(rows) != 1 || rows[0].PDRs[1].PdrInfo.Precedence != want {
			t.Fatalf("wrong session snapshot, want precedence %d: %s", want, body)
		}
	}
}
