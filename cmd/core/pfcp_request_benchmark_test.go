package core

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"sync"
	"testing"
	"time"

	"github.com/gomaja-labs/go-eupf/cmd/config"
	"github.com/gomaja-labs/go-eupf/cmd/core/service"
	"github.com/gomaja-labs/go-eupf/cmd/ebpf"
	"github.com/gomaja-labs/go-pfcp/ie"
	"github.com/gomaja-labs/go-pfcp/message"
	"github.com/rs/zerolog"
)

// Run privileged on Linux with -benchtime=1024x. Allocation counts cover the
// UPF's decode/handler/encode path; client construction and validation are timed
// out. Each operation starts with 16384 sessions, a /16 and 65535 TEIDs.
func BenchmarkPFCPRequests(b *testing.B) {
	for _, operation := range []string{"establishment", "modification", "deletion"} {
		for _, policy := range []string{"default", "local", "cp"} {
			b.Run(operation+"/"+policy, func(b *testing.B) {
				b.StopTimer()
				level := zerolog.GlobalLevel()
				zerolog.SetGlobalLevel(zerolog.ErrorLevel)
				b.Cleanup(func() { zerolog.SetGlobalLevel(level) })
				if b.N > 16384 {
					b.Fatal("use -benchtime=1024x (maximum 16384 iterations)")
				}
				previous := config.Conf
				config.Conf = config.UpfConfig{PfcpMaxReplayEntries: 65536}
				b.Cleanup(func() { config.Conf = previous })
				plane := ebpf.NewBpfObjects()
				if err := ebpf.IncreaseResourceLimits(); err != nil {
					b.Fatal(err)
				}
				if err := plane.ResizeAllMaps(65535, 131070, 131070, 196605); err != nil {
					b.Fatal(err)
				}
				if err := plane.Load(); err != nil {
					b.Fatal(err)
				}
				resources, err := service.NewResourceManager("10.60.0.0/16", 65535)
				if err != nil {
					b.Fatal(err)
				}
				conn, err := NewPfcpConnection("127.0.0.1:0", "127.0.0.1", "127.0.0.1", "127.0.0.1", plane, resources, nil, nil, DefaultProfile{})
				if err != nil {
					b.Fatal(err)
				}
				if policy == "local" {
					conn.inactivityReleaseTimeout = 24 * time.Hour
				}
				samplerDone := make(chan struct{})
				if policy == "default" {
					close(samplerDone)
				} else {
					go func() {
						defer close(samplerDone)
						conn.runInactivity()
					}()
				}
				b.Cleanup(func() {
					resources.BeginShutdown()
					conn.Close()
					<-samplerDone
					if err := plane.Close(); err != nil {
						b.Error(err)
					}
				})
				cp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
				if err != nil {
					b.Fatal(err)
				}
				defer func() {
					if err := cp.Close(); err != nil {
						b.Error(err)
					}
				}()
				buffer := make([]byte, 65535)
				sequence := uint32(0)
				encode := func(request message.Message) []byte {
					sequence++
					request.SetSequenceNumber(sequence)
					wire := make([]byte, request.MarshalLen())
					if err := request.MarshalTo(wire); err != nil {
						b.Fatal(err)
					}
					return wire
				}
				read := func() message.Message {
					if err := cp.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
						b.Fatal(err)
					}
					n, _, err := cp.ReadFromUDP(buffer)
					if err != nil {
						b.Fatal(err)
					}
					reply, err := message.Parse(buffer[:n])
					if err != nil {
						b.Fatal(err)
					}
					var cause *ie.IE
					switch msg := reply.(type) {
					case *message.AssociationSetupResponse:
						cause = msg.Cause
					case *message.SessionEstablishmentResponse:
						cause = msg.Cause
					case *message.SessionModificationResponse:
						cause = msg.Cause
					case *message.SessionDeletionResponse:
						cause = msg.Cause
					default:
						b.Fatalf("unexpected reply %T", reply)
					}
					if value, err := cause.Cause(); err != nil || value != ie.CauseRequestAccepted {
						b.Fatalf("cause %d: %v", value, err)
					}
					return reply
				}
				exchange := func(request message.Message) message.Message {
					conn.Handle(encode(request), cp.LocalAddr().(*net.UDPAddr))
					return read()
				}
				exchange(message.NewAssociationSetupRequest(0, ie.NewNodeIDFQDN("bench.example"), ie.NewRecoveryTimeStamp(time.Now())))
				establishment := func(index int) message.Message {
					var inactivity *ie.IE
					if policy == "cp" {
						inactivity = ie.NewUserPlaneInactivityTimer(24 * time.Hour)
					}
					return message.NewSessionEstablishmentRequest(0, 0, ie.NewNodeIDFQDN("bench.example"), ie.NewFSEID(uint64(index+1000), net.ParseIP("127.0.0.1"), nil),
						ie.NewCreatePDR(ie.NewPDRID(1), ie.NewPrecedence(100), ie.NewPDI(ie.NewSourceInterface(0), ie.NewFTEID(5, 0, nil, nil, 0), ie.NewUEIPAddress(2, fmt.Sprintf("10.60.%d.%d", index/250, index%250+1), "", 0, 0)), ie.NewOuterHeaderRemoval(0), ie.NewFARID(1)),
						ie.NewCreateFAR(ie.NewFARID(1), ie.NewApplyAction(2), ie.NewForwardingParameters(ie.NewDestinationInterface(1))), inactivity)
				}
				localSEIDs := make([]uint64, 16384)
				for i := range localSEIDs {
					response := exchange(establishment(i)).(*message.SessionEstablishmentResponse)
					fields, err := response.UPFSEID.FSEID()
					if err != nil {
						b.Fatal(err)
					}
					localSEIDs[i] = fields.SEID
				}
				requests := make([][]byte, b.N)
				for i := range requests {
					var request message.Message
					if operation == "establishment" {
						request = establishment(i + 16384)
					} else {
						if operation == "deletion" {
							request = message.NewSessionDeletionRequest(localSEIDs[i], 0)
						} else {
							marking := byte(0x10 + 0x10*(i%2))
							request = message.NewSessionModificationRequest(localSEIDs[len(localSEIDs)-1], 0, ie.NewUpdateFAR(ie.NewFARID(1), ie.NewUpdateForwardingParameters(ie.NewTransportLevelMarking([]byte{marking, 0xfc}))))
						}
					}
					requests[i] = encode(request)
				}
				finishProfiles := requestBenchmarkProfiles(b, operation+"-"+policy)
				b.ReportAllocs()
				b.ResetTimer()
				// Small batches amortize testing's timer bookkeeping in CPU
				// profiles while keeping every client read outside ReportAllocs.
				for first := 0; first < len(requests); first += 16 {
					end := min(first+16, len(requests))
					b.StartTimer()
					for _, wire := range requests[first:end] {
						conn.Handle(wire, cp.LocalAddr().(*net.UDPAddr))
					}
					b.StopTimer()
					for range end - first {
						read()
					}
				}
				finishProfiles()
				runtime.KeepAlive(conn)
			})
		}
	}
}

// EUPF_REQUEST_PROFILES excludes fixture construction from CPU profiles and
// writes allocation snapshots for subtraction. Profiles include response reads
// and validation; ReportAllocs excludes that client work through StopTimer.
func requestBenchmarkProfiles(b *testing.B, name string) func() {
	b.Helper()
	directory := os.Getenv("EUPF_REQUEST_PROFILES")
	if directory == "" {
		return func() {}
	}
	if err := os.MkdirAll(directory, 0750); err != nil {
		b.Fatal(err)
	}
	snapshot := func(suffix string) {
		b.Helper()
		runtime.GC()
		file, err := os.Create(filepath.Join(directory, name+suffix))
		if err != nil {
			b.Fatal(err)
		}
		err = pprof.WriteHeapProfile(file)
		if closeErr := file.Close(); err != nil || closeErr != nil {
			b.Fatalf("write allocation profile: %v; close: %v", err, closeErr)
		}
	}
	snapshot(".before.allocs")
	file, err := os.Create(filepath.Join(directory, name+".cpu"))
	if err != nil {
		b.Fatal(err)
	}
	if err := pprof.StartCPUProfile(file); err != nil {
		if closeErr := file.Close(); closeErr != nil {
			b.Error(closeErr)
		}
		b.Fatal(err)
	}
	finish := sync.OnceFunc(func() {
		pprof.StopCPUProfile()
		if err := file.Close(); err != nil {
			b.Error(err)
		}
		snapshot(".after.allocs")
	})
	b.Cleanup(finish)
	return finish
}

// BenchmarkUsagePolling measures a full pass over 10k sessions with 1%
// threshold-enabled URRs. Use the same mmap counter path as the service.
func BenchmarkUsagePolling(b *testing.B) {
	plane := ebpf.NewBpfObjects()
	if err := ebpf.IncreaseResourceLimits(); err != nil {
		b.Fatal(err)
	}
	if err := plane.ResizeAllMaps(8, 8, 8, 10001); err != nil {
		b.Fatal(err)
	}
	if err := plane.Load(); err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() {
		if err := plane.Close(); err != nil {
			b.Error(err)
		}
	})
	a := NewNodeAssociation("bench.example", "127.0.0.1")
	c := &PfcpConnection{NodeAssociations: map[string]*NodeAssociation{a.ID: a}, mapOperations: plane}
	for id := uint64(1); id <= 10000; id++ {
		s := NewSession(id, id, "", "", false)
		s.NewUrr(1, uint32(id), ebpf.UrrInfo{VolumeTrigger: id%100 == 0, VolumeThreshold: 1024})
		c.indexSession(a, s, 1)
	}
	b.ReportAllocs()
	for b.Loop() {
		c.SendReports()
	}
}

func BenchmarkPendingDeadlines(b *testing.B) {
	for _, count := range []int{1, 4096} {
		b.Run(fmt.Sprint(count), func(b *testing.B) {
			c := &PfcpConnection{requestTimeout: time.Hour}
			addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8805}
			for range count {
				if _, err := c.prepareRequest(message.NewAssociationUpdateRequest(0, ie.NewNodeIDFQDN("bench.example")), addr, false, nil); err != nil {
					b.Fatal(err)
				}
			}
			now := time.Now()
			b.ReportAllocs()
			for b.Loop() {
				c.serviceTransactions(now)
			}
		})
	}
}

func BenchmarkPFCPRuleViews(b *testing.B) {
	req := message.NewSessionModificationRequest(1, 1,
		ie.NewCreateQER(ie.NewQERID(1), ie.NewGateStatus(0, 0), ie.NewMBR(1000, 2000), ie.NewQFI(9)),
		ie.NewCreateURR(ie.NewURRID(1), ie.NewMeasurementMethod(false, true, false), ie.NewReportingTriggers(2, 0, 0), ie.NewVolumeThreshold(1, 1000, 0, 0)))
	session := NewSession(1, 1, "", "", false)
	b.ReportAllocs()
	for b.Loop() {
		v, failure := normalizeRequest(req, N4PFCPKeyName, DefaultProfile{})
		if failure != nil {
			b.Fatal(failure)
		}
		if err := validateSessionRuleIDs(session, &v.views, req.CreateQER, req.CreateURR); err != nil {
			b.Fatal(err)
		}
		var q ebpf.QerInfo
		var u ebpf.UrrInfo
		v.views.updateQer(&q, req.CreateQER[0], v.profile)
		v.views.updateUrr(&u, req.CreateURR[0])
		if q.Qfi != 9 || u.VolumeThreshold != 1000 {
			b.Fatal("missing rule fields")
		}
	}
}
