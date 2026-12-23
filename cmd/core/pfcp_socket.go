package core

import (
	"fmt"
	"net"
	"strconv"

	"github.com/gomaja-labs/go-pfcp/message"
	"golang.org/x/sys/unix"
)

// listenPFCP leaves room for bursts while final-usage replies complete in
// batches. The OS may clamp this request to its configured receive-buffer limit;
// reliable PFCP delivery still relies on retransmission (TS 29.244 V20.2.0 6.4).
func listenPFCP(address *net.UDPAddr) (*net.UDPConn, error) {
	socket, err := net.ListenUDP("udp", address)
	if err != nil {
		return nil, err
	}
	if err := socket.SetReadBuffer(4 << 20); err != nil {
		_ = socket.Close()
		return nil, fmt.Errorf("set PFCP receive buffer: %w", err)
	}
	return socket, nil
}

func (conn *PfcpConnection) sendErrorResponse(ctx RequestContext, msg message.Message) error {
	wire := make([]byte, msg.MarshalLen())
	if err := msg.MarshalTo(wire); err != nil {
		return err
	}
	return conn.sendResponse(ctx, wire, msg.MessageType(), true)
}

// TS 29.244 V20.2.0 §§4.2.2 and 6.4. Acquire the descriptor before the
// fence. One MSG_DONTWAIT attempt cannot wait for buffer space or another
// Go writer. A failed send leaves delivery ownership with the replay entry.
// Trace output and address preparation stay outside the state locks.
func (conn *PfcpConnection) sendResponse(ctx RequestContext, wire []byte, typ uint8, trace bool) error {
	if ctx.raw == nil || !ctx.peer.IsValid() {
		return net.ErrClosed
	}
	local := ctx.socket.LocalAddr().(*net.UDPAddr).AddrPort()
	ip := ctx.peer.Addr().Unmap()
	var dest unix.Sockaddr
	if local.Addr().Unmap().Is4() {
		if !ip.Is4() {
			return unix.EAFNOSUPPORT
		}
		dest = &unix.SockaddrInet4{Port: int(ctx.peer.Port()), Addr: ip.As4()}
	} else {
		addr := &unix.SockaddrInet6{Port: int(ctx.peer.Port()), Addr: ip.As16()}
		if zone := ip.Zone(); zone != "" {
			if n, err := strconv.ParseUint(zone, 10, 32); err == nil {
				addr.ZoneId = uint32(n)
			} else {
				iface, err := net.InterfaceByName(zone)
				if err != nil {
					return err
				}
				addr.ZoneId = uint32(iface.Index)
			}
		}
		dest = addr
	}
	var sendErr error
	err := ctx.raw.Control(func(fd uintptr) {
		conn.stateMu.RLock()
		defer conn.stateMu.RUnlock()
		if !ctx.currentSocket(conn) {
			sendErr = net.ErrClosed
			return
		}
		entry := ctx.replayEntry
		if entry != nil {
			conn.transport.mu.Lock()
			defer conn.transport.mu.Unlock()
			if conn.transport.responses[ctx.replayKey] != entry || !entry.current(conn) {
				sendErr = net.ErrClosed
				return
			}
		}
		sendErr = unix.Sendto(int(fd), wire, unix.MSG_DONTWAIT, dest)
		if sendErr == nil && entry != nil {
			entry.delivery = usageDelivery{}
		}
	})
	if err != nil {
		return err
	}
	if sendErr != nil {
		return sendErr
	}
	PfcpMessageTx.WithLabelValues(message.MessageTypeName(typ)).Inc()
	if trace && IsMessageTraceable(typ) {
		conn.traceMessageAtLocal(wire, net.UDPAddrFromAddrPort(ctx.peer), local, false)
	}
	return nil
}
