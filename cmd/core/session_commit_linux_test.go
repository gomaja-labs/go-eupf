package core

import (
	"errors"
	"net"
	"reflect"
	"syscall"
	"testing"
	"time"

	cilium "github.com/cilium/ebpf"
	"github.com/gomaja-labs/go-eupf/cmd/ebpf"
	"github.com/gomaja-labs/go-pfcp/ie"
	"github.com/gomaja-labs/go-pfcp/message"
)

// Inject at the controller boundary while keeping the real reservation,
// staging, undo and grace paths. The old URR has a nonzero measurement.
type commitFaultPlane struct {
	observedRulePlane
	step          string
	hit           bool
	onCommitError func(error)
}

type commitFaultTx struct {
	*observedRuleTransaction
	fault *commitFaultPlane
}

func (p *commitFaultPlane) fail(step string) bool {
	if p.step != step {
		return false
	}
	p.hit = true
	return true
}
func (p *commitFaultPlane) BeginRuleTransaction(id uint64) (ebpf.RuleTransaction, error) {
	if p.fail("begin") {
		return nil, syscall.EIO
	}
	tx, err := p.observedRulePlane.BeginRuleTransaction(id)
	if err != nil {
		return nil, err
	}
	return &commitFaultTx{tx.(*observedRuleTransaction), p}, nil
}
func (tx *commitFaultTx) CheckPDRPlan(id uint64, keys []ebpf.PDRKey) error {
	if tx.fault.fail("plan") {
		return syscall.EIO
	}
	return tx.RuleTransaction.CheckPDRPlan(id, keys)
}
func (tx *commitFaultTx) GetNextFAR() (uint32, error) {
	if tx.fault.fail("slot-far") {
		return 0, ebpf.ErrRuleCapacity
	}
	return tx.RuleTransaction.GetNextFAR()
}
func (tx *commitFaultTx) GetNextQER() (uint32, error) {
	if tx.fault.fail("slot-qer") {
		return 0, ebpf.ErrRuleCapacity
	}
	return tx.RuleTransaction.GetNextQER()
}
func (tx *commitFaultTx) GetNextURR() (uint32, error) {
	if tx.fault.fail("slot-urr") {
		return 0, ebpf.ErrRuleCapacity
	}
	return tx.RuleTransaction.GetNextURR()
}
func (tx *commitFaultTx) UpdateFar(id uint32, v ebpf.FarInfo) error {
	if tx.fault.fail("stage-far") {
		return syscall.EIO
	}
	return tx.RuleTransaction.UpdateFar(id, v)
}
func (tx *commitFaultTx) UpdateQer(id uint32, v ebpf.QerInfo) error {
	if tx.fault.fail("stage-qer") {
		return syscall.EIO
	}
	return tx.RuleTransaction.UpdateQer(id, v)
}
func (tx *commitFaultTx) UpdateUrr(id uint32, v ebpf.UrrInfo) error {
	if tx.fault.fail("stage-urr") {
		return syscall.EIO
	}
	return tx.RuleTransaction.UpdateUrr(id, v)
}
func (tx *commitFaultTx) PutPDR(k ebpf.PDRLookupKey, v ebpf.PdrInfo) error {
	if tx.fault.fail("stage-pdr") {
		return syscall.EIO
	}
	return tx.RuleTransaction.PutPDR(k, v)
}
func (tx *commitFaultTx) DeferUsage(id uint32, report func(ebpf.UrrInfo)) error {
	if tx.fault.fail("retire-urr") {
		return syscall.EIO
	}
	return tx.observedRuleTransaction.DeferUsage(id, report)
}
func (tx *commitFaultTx) Commit() error {
	if tx.fault.fail("publish-capacity") {
		return ebpf.ErrRuleCapacity
	}
	if tx.fault.fail("publish") {
		return syscall.EIO
	}
	err := tx.RuleTransaction.Commit()
	if err != nil && tx.fault.onCommitError != nil {
		tx.fault.onCommitError(err)
	}
	return err
}

func newCommitFaultPlane(t *testing.T, pdrSize uint32) *commitFaultPlane {
	t.Helper()
	if err := ebpf.IncreaseResourceLimits(); err != nil {
		t.Fatal(err)
	}
	b := ebpf.NewBpfObjects()
	b.SetPdrMapSize(pdrSize)
	b.SetFarMapSize(8)
	b.SetQerMapSize(8)
	b.SetUrrMapSize(8)
	b.SetBufferCapacity(8, 8)
	if err := b.Load(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := b.Close(); err != nil {
			t.Error(err)
		}
	})
	return &commitFaultPlane{observedRulePlane: observedRulePlane{BpfObjects: b}}
}

func TestSessionCommitBoundary(t *testing.T) {
	pipelineQuiet(t)
	for _, procedure := range []string{"establishment", "modification"} {
		t.Run(procedure, func(t *testing.T) {
			plane := newCommitFaultPlane(t, 8)
			b := plane.BpfObjects
			conn := sessionLimitConnection(t, 2, nil, plane)
			peer := identityPeer(t, "127.0.0.25", 0)
			identitySetup(t, conn, peer, "capacity.example")
			rules := func(id uint32) []*ie.IE {
				return []*ie.IE{capacityCreateRule(ie.RuleIDTypeFAR, id), capacityCreateRule(ie.RuleIDTypeQER, id), capacityCreateRule(ie.RuleIDTypeURR, id),
					ie.NewCreatePDR(ie.NewPDRID(uint16(id)), ie.NewPrecedence(1), ie.NewPDI(ie.NewSourceInterface(0), ie.NewFTEID(5, 0, nil, nil, 0)), ie.NewFARID(id), ie.NewQERID(id), ie.NewURRID(id))}
			}
			first := sessionLimitExchange(t, conn, peer, capacityEstablishment(2, rules(1)...)).(*message.SessionEstablishmentResponse)
			if cause := pipelineCause(t, first); cause != 1 {
				t.Fatalf("fixture cause %d", cause)
			}
			fseid, _ := first.UPFSEID.FSEID()
			assoc := conn.associationByID("capacity.example")
			old := assoc.Sessions[fseid.SEID]
			saved := cloneSession(old)
			if err := b.UrrMap.Put(old.URRs[1].GlobalId, &ebpf.IpEntrypointUrrInfo{Ul: 123, Dl: 456}); err != nil {
				t.Fatal(err)
			}
			before := snapshotCapacityMaps(t, b)
			steps := []string{"resource", "begin", "buffer", "plan", "slot-far", "slot-qer", "slot-urr", "stage-far", "stage-qer", "stage-urr", "stage-pdr", "publish", "publish-capacity"}
			if procedure == "modification" {
				steps = append(steps, "retire-urr")
			}
			steps = append(steps, "encode", "size")
			for i, step := range steps {
				t.Run(step, func(t *testing.T) {
					plane.step, plane.hit = step, false
					conn.profile = DefaultProfile{}
					next := rules(2)
					want := ie.CauseSystemFailure
					inject := true
					switch step {
					case "resource":
						inject = false
						want = ie.CauseNoResourcesAvailable
						for id := uint32(2); id <= 16; id++ {
							if _, err := conn.ResourceManager.FTEIDM.AllocateTEID(999, id); err != nil {
								t.Fatal(err)
							}
						}
						defer conn.ResourceManager.FTEIDM.ReleaseTEID(999)
					case "buffer":
						inject = false
						want = ie.CauseRuleCreationModificationFailure
						// No buffer journal is available on this controller.
						next = append(next, ie.NewCreateBAR(ie.NewBARID(1)))
					case "slot-far", "slot-qer", "slot-urr", "publish-capacity":
						want = ie.CauseNoResourcesAvailable
					case "encode":
						inject = false
						conn.profile = commitEncodingProfile{field: ie.NewVendorSpecificIE(1, 1, nil)}
					case "size":
						inject = false
						conn.profile = commitEncodingProfile{field: ie.New(ie.URSEQN, make([]byte, 65500))}
					}
					seq := uint32(i + 3)
					var req message.Message = capacityEstablishment(seq, next...)
					if procedure == "modification" {
						next = append(next, ie.NewFSEID(99, net.ParseIP("127.0.0.26"), nil), ie.NewRemoveURR(ie.NewURRID(1)))
						req = message.NewSessionModificationRequest(fseid.SEID, seq, next...)
					}
					conn.Handle(protocolWire(t, req), peer.LocalAddr().(*net.UDPAddr))
					reply := pipelineRead(t, peer, time.Second)
					if reply == nil || pipelineCause(t, reply) != want {
						t.Errorf("want rejection %d, got %v", want, reply)
					}
					if reply != nil && procedure == "modification" && reply.SEID() != old.RemoteSEID {
						t.Error("rejected modification adopted proposed CP F-SEID")
					}
					if inject && !plane.hit {
						t.Error("did not reach injection")
					}
					if err := b.SynchronizeRules(); err != nil {
						t.Fatal(err)
					}
					checkRejectedSession(t, conn, assoc, old, saved, before, b)
					if !conn.ResourceManager.FTEIDM.HasTEID(old.PDRs[1].Teid) || step != "resource" && conn.ResourceManager.FTEIDM.HasTEID(old.PDRs[1].Teid+1) {
						t.Error("rejection changed tunnel leases")
					}
				})
			}
		})
	}
}

func checkRejectedSession(t *testing.T, conn *PfcpConnection, assoc *NodeAssociation, old, saved *Session, before []map[string]string, b *ebpf.BpfObjects) {
	t.Helper()
	id := saved.LocalSEID
	if len(assoc.Sessions) != 1 || assoc.Sessions[id] != old || conn.sessionBindings[id].current() != old {
		t.Error("rejected request changed session or binding")
	}
	if saved.LocalSEID != old.LocalSEID || saved.RemoteSEID != old.RemoteSEID || !saved.CPFSEIDIPv4.Equal(old.CPFSEIDIPv4) ||
		!reflect.DeepEqual(saved.PDRs, old.PDRs) || !reflect.DeepEqual(saved.FARs, old.FARs) ||
		!reflect.DeepEqual(saved.QERs, old.QERs) || !reflect.DeepEqual(saved.URRs, old.URRs) {
		t.Error("rejected request changed session rules or CP identity")
	}
	if !reflect.DeepEqual(before, snapshotCapacityMaps(t, b)) {
		t.Error("rejection changed maps or counters")
	}
}

func TestSessionCommitRollbackDuringPDRPublication(t *testing.T) {
	pipelineQuiet(t)
	pdr := func(id uint16, address string, rule uint32) *ie.IE {
		return ie.NewCreatePDR(ie.NewPDRID(id), ie.NewPrecedence(1),
			ie.NewPDI(ie.NewSourceInterface(ie.SrcInterfaceCore), ie.NewUEIPAddress(5, "", address, 0, 0)),
			ie.NewFARID(rule), ie.NewQERID(rule), ie.NewURRID(rule))
	}
	for _, procedure := range []string{"establishment", "modification"} {
		t.Run(procedure, func(t *testing.T) {
			plane := newCommitFaultPlane(t, 3)
			b := plane.BpfObjects
			conn := sessionLimitConnection(t, 2, nil, plane)
			peer := identityPeer(t, "127.0.0.25", 0)
			identitySetup(t, conn, peer, "capacity.example")
			first := capacityEstablishment(2, capacityCreateRule(ie.RuleIDTypeFAR, 1),
				capacityCreateRule(ie.RuleIDTypeQER, 1), capacityCreateRule(ie.RuleIDTypeURR, 1),
				pdr(1, "2001:db8:1::", 1))
			reply := sessionLimitExchange(t, conn, peer, first).(*message.SessionEstablishmentResponse)
			if cause := pipelineCause(t, reply); cause != ie.CauseRequestAccepted {
				t.Fatalf("initial establishment cause %d", cause)
			}
			seid, _ := reply.UPFSEID.FSEID()
			assoc := conn.associationByID("capacity.example")
			old := assoc.Sessions[seid.SEID]
			saved := cloneSession(old)
			if err := b.UrrMap.Put(old.URRs[1].GlobalId, &ebpf.IpEntrypointUrrInfo{Ul: 123, Dl: 456}); err != nil {
				t.Fatal(err)
			}

			// Occupy a slot outside the planner's index. The plan fits three
			// prefixes, but only one new Put can succeed inside publishPDRs.
			extra := ebpf.IpEntrypointIpv6PdrKey{PrefixLength: 64, Address: [16]byte(net.ParseIP("2001:db8:4::"))}
			if err := b.PdrMapDownlinkIp6.Put(extra, &ebpf.IpEntrypointIpv6PdrIndex{}); err != nil {
				t.Fatal(err)
			}
			before := snapshotCapacityMaps(t, b)
			addresses := []string{"2001:db8:2::", "2001:db8:3::"}
			var commitErr error
			var published ebpf.IpEntrypointPdrEntry
			plane.onCommitError = func(err error) {
				commitErr = err
				published = checkPartialPublication(t, b, old, addresses)
			}
			request := func(seq uint32) message.Message {
				rules := []*ie.IE{capacityCreateRule(ie.RuleIDTypeFAR, 2),
					ie.NewCreateQER(ie.NewQERID(2), ie.NewGateStatus(1, 1)), capacityCreateRule(ie.RuleIDTypeURR, 2),
					pdr(2, addresses[0], 2), pdr(3, addresses[1], 2)}
				if procedure == "establishment" {
					return capacityEstablishment(seq, rules...)
				}
				rules = append(rules, ie.NewFSEID(99, net.ParseIP("127.0.0.26"), nil), ie.NewRemoveURR(ie.NewURRID(1)))
				return message.NewSessionModificationRequest(seid.SEID, seq, rules...)
			}
			rejected := sessionLimitExchange(t, conn, peer, request(3))
			if !errors.Is(commitErr, syscall.ENOSPC) {
				t.Fatalf("commit error %v, want ENOSPC during PDR publication", commitErr)
			}
			if cause := pipelineCause(t, rejected); cause != ie.CauseNoResourcesAvailable {
				t.Fatalf("publication failure cause %d", cause)
			}
			if err := b.SynchronizeRules(); err != nil {
				t.Fatal(err)
			}
			checkRejectedSession(t, conn, assoc, old, saved, before, b)
			plane.onCommitError = nil
			if err := b.PdrMapDownlinkIp6.Delete(extra); err != nil {
				t.Fatal(err)
			}
			if cause := pipelineCause(t, sessionLimitExchange(t, conn, peer, request(4))); cause != ie.CauseRequestAccepted {
				t.Fatalf("fresh request after freeing the slot failed with cause %d", cause)
			}
			retried, err := b.LookupDownlinkPDR(net.ParseIP(addresses[0]))
			if err != nil || retried.Count != 1 || retried.Entries[0].Pdr != published.Pdr {
				t.Fatalf("retry did not reuse the rolled-back rule slots: %v", err)
			}
		})
	}
}

// Inspect the trie after the real Commit fails, before the PFCP handler
// rolls back. Either prefix may have been published first.
func checkPartialPublication(t *testing.T, b *ebpf.BpfObjects, old *Session, addresses []string) ebpf.IpEntrypointPdrEntry {
	t.Helper()
	var published ebpf.IpEntrypointPdrEntry
	visible := 0
	for _, address := range addresses {
		value, err := b.LookupDownlinkPDR(net.ParseIP(address))
		if errors.Is(err, cilium.ErrKeyNotExist) {
			continue
		}
		if err != nil || value.Count != 1 {
			t.Errorf("lookup of %s before rollback: %d PDRs, %v", address, value.Count, err)
			continue
		}
		visible++
		published = value.Entries[0]
	}
	if visible != 1 {
		t.Errorf("expected exactly one new PDR before rollback, got %d", visible)
		return published
	}
	rule := published.Pdr
	var far ebpf.IpEntrypointFarInfo
	var qer ebpf.IpEntrypointQerInfo
	if err := b.FarMap.Lookup(rule.FarId, &far); err != nil || far.Action != 1 || rule.FarId == old.FARs[1].GlobalId {
		t.Errorf("new FAR %d before rollback: %+v, %v", rule.FarId, far, err)
	}
	if err := b.QerMap.Lookup(rule.QerId[0], &qer); err != nil || qer.UlGateStatus != 1 || rule.QerId[0] == old.QERs[1].GlobalId {
		t.Errorf("new QER %d before rollback: %+v, %v", rule.QerId[0], qer, err)
	}
	// Make counter cleanup observable even for a newly allocated URR.
	if id := rule.UrrId[0]; id == 0 || id == old.URRs[1].GlobalId {
		t.Errorf("expected a fresh URR before rollback, got %d", id)
	} else if err := b.UrrMap.Put(id, &ebpf.IpEntrypointUrrInfo{Ul: 42}); err != nil {
		t.Error(err)
	}
	return published
}

func TestBufferNotificationExhaustionBeforePublication(t *testing.T) {
	_, _, conn, assoc, before, _ := publishPacketBufferFixture(t)
	conn.stateMu.Lock()
	defer conn.stateMu.Unlock()
	state := before.downlink
	flow := downlinkFARState{epoch: ^uint64(0), cookie: before.buffers.cycles[1].cookie}
	state.fars[1] = flow
	after := cloneSession(before)
	mutation := conn.prepareSessionMutation(after, updateSessionMutation, true)
	defer func() {
		if err := mutation.rollback(); err != nil {
			t.Error(err)
		}
	}()
	conn.stagePacketBuffering(assoc, before, after, updateSessionMutation, false, 1)
	err := mutation.start()
	if err == nil {
		err = mutation.publish()
	}
	if err == nil || state.stopped || state.fars[1] != flow || conn.terminalError != nil || conn.sessionBindings[11].current() != before {
		t.Fatal("notification exhaustion must reject without changing the live buffer or failing the process")
	}
}

type failingNoticeJournal struct{ bufferJournal }

func (failingNoticeJournal) JournalBufferControl(ebpf.BufferCommand) error { return syscall.EIO }

func TestBARRemovalJournalsPreviousNotification(t *testing.T) {
	after := NewSession(11, 77, "", "", false)
	after.FARs[1] = SFarInfo{FarInfo: ebpf.FarInfo{Action: 12}}
	cycle := &bufferCycle{lane: 3, farID: 1, cookie: 2}
	after.buffers = &packetBufferSession{owner: &bufferOwner{cycles: map[uint32]*bufferCycle{3: cycle}}, cycles: map[uint32]*bufferCycle{1: cycle}}
	after.downlink = newDownlinkNotifications(1)
	flow := downlinkFARState{bar: true, cookie: 2, epoch: 1}
	after.downlink.fars[1] = flow
	after.downlink.durationRevision = 1
	plan := packetBufferPlan{after: after, activated: time.Now()}
	err := plan.prepareNotifications(&PfcpConnection{}, failingNoticeJournal{})
	if !errors.Is(err, syscall.EIO) || after.downlink.fars[1] != flow || plan.notifications != nil {
		t.Fatalf("BAR removal bypassed the journal or changed live state: %v", err)
	}
}
