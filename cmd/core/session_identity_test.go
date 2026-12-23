package core

import (
	"net"
	"testing"

	"github.com/gomaja-labs/go-eupf/cmd/core/service"

	"github.com/gomaja-labs/go-pfcp/ie"
	"github.com/gomaja-labs/go-pfcp/message"
)

func TestLocalSEIDUniqueAcrossAssociations(t *testing.T) {
	conn, peer := PreparePfcpConnection(t)
	other := "127.0.0.3"
	conn.NodeAssociations[other] = NewNodeAssociation("other", other)
	seen := make(map[uint64]bool)
	for _, addr := range []string{peer, other, peer, other} {
		req := message.NewSessionEstablishmentRequest(0, 1,
			ie.NewNodeIDFQDN(conn.GetAssociation(addr).ID), ie.NewFSEID(42, net.ParseIP(addr), nil))
		response, _, err := handleFrom(HandlePfcpSessionEstablishmentRequest, conn, req, addr)
		if err != nil {
			t.Fatal(err)
		}
		fseid, err := response.(*message.SessionEstablishmentResponse).UPFSEID.FSEID()
		if err != nil {
			t.Fatal(err)
		}
		if seen[fseid.SEID] || fseid.SEID == 0 {
			t.Fatalf("UPF reused local SEID %d for peer %s", fseid.SEID, addr)
		}
		seen[fseid.SEID] = true
	}
}

func TestLocalSEIDResolvesOwnerFromAnyAdmittedAddress(t *testing.T) {
	conn, peer := PreparePfcpConnection(t)
	other := "127.0.0.3"
	conn.NodeAssociations[other] = NewNodeAssociation("other", other)
	for _, addr := range []string{peer, other} {
		_, _, err := handleFrom(HandlePfcpSessionEstablishmentRequest, conn, message.NewSessionEstablishmentRequest(0, 1,
			ie.NewNodeIDFQDN(conn.GetAssociation(addr).ID), ie.NewFSEID(42, net.ParseIP(addr), nil)), addr)
		if err != nil {
			t.Fatal(err)
		}
	}
	var seid uint64
	for id := range conn.GetAssociation(peer).Sessions {
		seid = id
	}
	response, _, err := handleFrom(HandlePfcpSessionDeletionRequest, conn, message.NewSessionDeletionRequest(seid, 2), other)
	if err != nil {
		t.Fatal(err)
	}
	cause, err := response.(*message.SessionDeletionResponse).Cause.Cause()
	if err != nil || cause != ie.CauseRequestAccepted {
		t.Fatalf("owner SEID deletion cause=%d err=%v", cause, err)
	}
	if len(conn.GetAssociation(other).Sessions) != 1 {
		t.Fatal("foreign SEID deleted the other peer's own session")
	}
}

func TestLocalSEIDSkipsLiveSessions(t *testing.T) {
	conn, peer := PreparePfcpConnection(t)
	id := testSEID(conn.ResourceManager, 2)
	conn.GetAssociation(peer).Sessions[id] = NewSession(id, 20, "", "", false)
	if got := conn.newLocalSEID(); got != id+1 {
		t.Fatalf("allocated %d, want %d", got, id+1)
	}
}

func TestLocalSEIDUniqueAcrossPFCPInterfaces(t *testing.T) {
	shared, _ := service.NewResourceManager("", 0)
	seen := map[uint64]bool{}
	for range 3 {
		conn, peer := PreparePfcpConnection(t)
		conn.ResourceManager = shared
		reply, _, err := handleFrom(HandlePfcpSessionEstablishmentRequest, conn, message.NewSessionEstablishmentRequest(0, 1, ie.NewNodeIDFQDN(conn.GetAssociation(peer).ID), ie.NewFSEID(42, net.ParseIP(peer), nil)), peer)
		if err != nil {
			t.Fatal(err)
		}
		f, _ := reply.(*message.SessionEstablishmentResponse).UPFSEID.FSEID()
		if f == nil || seen[f.SEID] {
			t.Fatal("shared forwarding plane reused a local SEID across PFCP interfaces")
		}
		seen[f.SEID] = true
	}
}
