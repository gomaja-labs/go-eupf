//go:build linux

package core

import (
	"encoding/binary"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/gomaja-labs/go-eupf/cmd/ebpf"
	"github.com/gomaja-labs/go-pfcp/ie"
	"github.com/gomaja-labs/go-pfcp/message"
)

func checkBufferService(t *testing.T, conn *PfcpConnection) {
	t.Helper()
	if err := conn.FatalError(); err != nil || conn.isClosed() {
		t.Fatalf("PFCP stopped: %v", err)
	}
	select {
	case err := <-conn.packetBuffers.Failures():
		t.Fatalf("buffer supervisor received %v", err)
	case err := <-conn.Failures():
		t.Fatalf("connection supervisor received %v", err)
	default:
	}
}

// These fixtures drive maintenance manually, without the receive loop.
func serviceAfterFence(t *testing.T, conn *PfcpConnection, assoc *NodeAssociation) {
	t.Helper()
	conn.stateMu.RLock()
	fence := assoc.fence
	conn.stateMu.RUnlock()
	select {
	case <-fence:
	case <-time.After(5 * time.Second):
		t.Fatal("association reader barrier stalled")
	}
	conn.serviceHeartbeats(time.Now())
}

func waitBufferRelease(t *testing.T, conn *PfcpConnection, owner *bufferOwner) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		checkBufferService(t, conn)
		conn.stateMu.RLock()
		released := owner.released
		conn.stateMu.RUnlock()
		if released {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("buffer reservation was not released")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func queueBufferPage(t *testing.T, plane *ebpf.BpfObjects, conn *PfcpConnection, session *Session) {
	t.Helper()
	if _, _, err := plane.UpfIpEntrypointFunc.Test(bufferKernelPacket(t, 100)); err != nil {
		t.Fatal(err)
	}
	waitBufferStorage(t, conn.packetBuffers, 1)
	deadline := time.Now().Add(time.Second)
	for {
		conn.stateMu.RLock()
		pending := len(session.downlink.pending)
		conn.stateMu.RUnlock()
		if pending != 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("no pending downlink notification")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestBufferRetentionPagesAndDrains(t *testing.T) {
	plane, buffering, conn, old, session, peer := publishPacketBufferFixture(t)
	packetBufferRoute(t, plane)
	if err := buffering.sender.Close(); err != nil {
		t.Fatal(err)
	}
	var deliveries atomic.Int32
	buffering.sender = bufferSenderFunc(func(ebpf.RenderedBuffer) error {
		deliveries.Add(1)
		return nil
	})
	queueBufferPage(t, plane, conn, session)
	conn.stateMu.Lock()
	retained, err := conn.replaceAssociation(old.ID, old.endpoint.Addr(), []string{}, nil)
	fresh := conn.associationByID(old.ID)
	conn.stateMu.Unlock()
	if err != nil || !retained || fresh == old {
		t.Fatalf("association retention failed: %v", err)
	}
	conn.serviceDownlinkNotifications(time.Now())
	report, ok := pipelineRead(t, peer, time.Second).(*message.SessionReportRequest)
	if !ok || !report.ReportType.HasDLDR() || report.DownlinkDataReport == nil || report.SEID() != session.RemoteSEID {
		t.Error("retained session did not page its CP")
	} else {
		conn.Handle(protocolWire(t, message.NewSessionReportResponse(session.LocalSEID, report.Sequence(), ie.NewCause(ie.CauseRequestAccepted))), peer.LocalAddr().(*net.UDPAddr))
	}
	switchBufferedFARToForward(t, conn, fresh, session)
	waitBufferRelease(t, conn, session.buffers.owner)
	if deliveries.Load() != 1 {
		t.Fatalf("drain sent %d packets, want one", deliveries.Load())
	}
	waitBufferStorage(t, buffering, 0)
	checkBufferService(t, conn)
}

func TestBufferRestartMidDrain(t *testing.T) {
	plane, buffering, conn, assoc, session, _ := publishPacketBufferFixture(t)
	queueBufferPage(t, plane, conn, session)
	hold := make(chan struct{})
	resume := sync.OnceFunc(func() { close(hold) })
	defer resume()
	switchBufferedFARToForward(t, conn, assoc, session, hold)
	owner := session.buffers.owner
	conn.stateMu.Lock()
	stamp := time.Unix(1700000000, 0)
	conn.observeEntityRecovery(assoc.ID, assoc.Addr, stamp)
	conn.observeEntityRecovery(assoc.ID, assoc.Addr, stamp.Add(time.Second))
	if !owner.canceled || conn.downlinkSessions[session.LocalSEID] != nil || assoc.Sessions[session.LocalSEID] != nil {
		t.Error("restart left the retired drain or its notification active")
	}
	resume()
	conn.stateMu.Unlock()
	serviceAfterFence(t, conn, assoc)
	waitBufferRelease(t, conn, owner)
	waitBufferStorage(t, buffering, 0)
	checkBufferService(t, conn)
}

func TestBufferSupersededDrain(t *testing.T) {
	_, _, conn, assoc, session, _ := publishPacketBufferFixture(t)
	hold := make(chan struct{})
	forward := switchBufferedFARToForward(t, conn, assoc, session, hold)
	conn.stateMu.Lock()
	delete(assoc.Sessions, session.LocalSEID)
	conn.stateMu.Unlock()
	defer func() {
		conn.stateMu.Lock()
		assoc.Sessions[session.LocalSEID] = forward
		conn.stateMu.Unlock()
	}()
	counter := bufferCycleFailures.WithLabelValues("superseded")
	initial := counterValue(t, counter)
	close(hold)
	waitBufferRelease(t, conn, session.buffers.owner)
	if counterValue(t, counter) != initial+1 {
		t.Fatal("superseded drain was not counted once")
	}
	checkBufferService(t, conn)
}

func TestBufferFailureIsolation(t *testing.T) {
	for _, failure := range []string{"send", "report_update"} {
		t.Run(failure, func(t *testing.T) {
			plane, buffering, conn, assoc, session, peer := publishPacketBufferFixture(t)
			packetBufferRoute(t, plane)
			if err := buffering.sender.Close(); err != nil {
				t.Fatal(err)
			}
			var attempts, delivered atomic.Int32
			buffering.sender = bufferSenderFunc(func(packet ebpf.RenderedBuffer) error {
				if binary.BigEndian.Uint16(packet.Frame[54:56]) == 100 {
					attempts.Add(1)
					return syscall.ENETDOWN
				}
				delivered.Add(1)
				return nil
			})
			other := NewSession(12, 78, "", "", false)
			other.CPFSEIDIPv4 = session.CPFSEIDIPv4
			other.FARs[1] = SFarInfo{FarInfo: ebpf.FarInfo{Action: 4}}
			destination := net.IP{198, 51, 100, 3}
			publishBufferSession(t, conn, assoc, other, destination)
			queueBufferPage(t, plane, conn, session)
			counter := bufferCycleFailures.WithLabelValues(failure)
			initial := counterValue(t, counter)
			var outageEnd time.Time
			switch failure {
			case "send":
				outageEnd = time.Now().Add(10 * time.Second)
				switchBufferedFARToForward(t, conn, assoc, session)
				waitBufferRelease(t, conn, session.buffers.owner)
				if attempts.Load() < 2 {
					t.Fatal("failed send was not retried")
				}
			case "report_update":
				conn.serviceDownlinkNotifications(time.Now())
				report := identityRead(t, peer).(*message.SessionReportRequest)
				response := message.NewSessionReportResponse(session.LocalSEID, report.Sequence(), ie.NewCause(ie.CauseRequestAccepted), ie.NewPFCPSRRspFlags(1))
				conn.stateMu.Lock()
				conn.mapOperations = &activityPlane{failBegin: true}
				conn.stateMu.Unlock()
				conn.Handle(protocolWire(t, response), peer.LocalAddr().(*net.UDPAddr))
				conn.stateMu.Lock()
				conn.mapOperations = plane
				conn.stateMu.Unlock()
				checkBufferService(t, conn)
			}
			waitBufferStorage(t, buffering, 0)
			if got := counterValue(t, counter); got != initial+1 {
				t.Fatalf("counted %v failures, want one", got-initial)
			}
			if _, _, err := plane.UpfIpEntrypointFunc.Test(bufferKernelPacketFor(t, 101, destination)); err != nil {
				t.Fatal(err)
			}
			waitBufferStorage(t, buffering, 1)
			switchBufferedFARToForward(t, conn, assoc, other)
			waitBufferRelease(t, conn, other.buffers.owner)
			if delivered.Load() != 1 {
				t.Fatal("healthy session failed to drain")
			}
			if failure == "report_update" {
				// A later BUFF instruction must get a live cookie and page again.
				conn.stateMu.Lock()
				resumed, err := setBufferAction(conn, assoc, assoc.Sessions[session.LocalSEID], 12)
				conn.stateMu.Unlock()
				if err != nil {
					t.Fatal(err)
				}
				firstBufferReport(t, plane, conn, assoc, peer, 102)
				switchBufferedFARToForward(t, conn, assoc, resumed)
				waitBufferRelease(t, conn, resumed.buffers.owner)
				if delivered.Load() != 2 {
					t.Fatal("failed report prevented the next buffering period")
				}
			} else {
				retries := attempts.Load()
				time.Sleep(time.Until(outageEnd))
				if attempts.Load() != retries {
					t.Fatal("canceled cycle kept retrying during the outage")
				}
			}
			if outstanding, _, err := plane.BufferPoolUsage(); err != nil || outstanding != 0 {
				t.Fatalf("outstanding kernel credits = %d, error %v", outstanding, err)
			}
			checkBufferService(t, conn)
		})
	}
}
