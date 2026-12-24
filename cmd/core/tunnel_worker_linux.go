// SPDX-License-Identifier: Apache-2.0

package core

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"os"
	"time"

	"github.com/cilium/ebpf/ringbuf"
	"github.com/gomaja-labs/go-eupf/cmd/ebpf"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/rs/zerolog/log"
	"golang.org/x/sys/unix"
)

var tunnelFailures = promauto.NewCounter(prometheus.CounterOpts{
	Name: "upf_tunnel_worker_errors_total", Help: "Tunnel queue read, render or transmission errors",
})

type tunnelDrain struct {
	queued int
	done   chan struct{}
}

func (sender *bufferPacketSender) drainTunnels() {
	sender.mu.Lock()
	events, stopped := sender.events, sender.stopped
	sender.mu.Unlock()
	if events == nil {
		return
	}
	select {
	case <-stopped:
		return
	default:
	}
	drain := &tunnelDrain{done: make(chan struct{})}
	sender.drainMu.Lock()
	sender.drains = append(sender.drains, drain)
	sender.drainMu.Unlock()
	_ = events.Flush() // Wake an idle reader. Its deadline also bounds a failed wakeup.
	select {
	case <-drain.done:
	case <-stopped:
	}
}

func (sender *bufferPacketSender) takeDrains() []*tunnelDrain {
	sender.drainMu.Lock()
	defer sender.drainMu.Unlock()
	drains := sender.drains
	sender.drains = nil
	return drains
}

func advanceDrains(drains []*tunnelDrain, handled int) []*tunnelDrain {
	pending := drains[:0]
	for _, drain := range drains {
		drain.queued -= handled
		if drain.queued <= 0 {
			close(drain.done)
		} else {
			pending = append(pending, drain)
		}
	}
	clear(drains[len(pending):])
	return pending
}

// This reader is independent of the BAR reader. Incomplete packets hold no
// rule references. Classification uses the rules live at completion.
func (sender *bufferPacketSender) serveTunnels() {
	defer close(sender.stopped)
	table := newFragmentTable()
	var record ringbuf.Record
	var drains []*tunnelDrain
	var warn time.Time
	for {
		// Only a read started after registration can cover a new drain.
		// Poll immediately if the previous read consumed its wakeup.
		fresh := sender.takeDrains()
		deadline := time.Now().Add(time.Second)
		if len(fresh) != 0 {
			deadline = time.Now()
		}
		sender.events.SetDeadline(deadline)
		err := sender.events.ReadInto(&record)
		if errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, ringbuf.ErrFlushed) {
			advanceDrains(append(drains, fresh...), math.MaxInt)
			drains = nil
			table.expire(time.Now())
			continue
		}
		if errors.Is(err, ringbuf.ErrClosed) {
			return
		}
		if err != nil {
			tunnelFailures.Inc()
			log.Error().Err(err).Msg("Tunnel queue stopped")
			return
		}
		// Snapshot each drain once. Later arrivals from active sessions
		// cannot extend it. Remaining counts ring headers and aligned data.
		size := unix.BPF_RINGBUF_HDR_SZ + (len(record.RawSample)+7)&^7
		for _, drain := range fresh {
			drain.queued = size + record.Remaining
		}
		drains = append(drains, fresh...)
		now := time.Now()
		if err := sender.handleTunnel(table, record.RawSample, now); err != nil {
			tunnelFailures.Inc()
			if !now.Before(warn) {
				log.Warn().Err(err).Msg("Tunnel continuation failed")
				warn = now.Add(time.Second)
			}
		}
		drains = advanceDrains(drains, size)
	}
}

func (sender *bufferPacketSender) handleTunnel(table *fragmentTable, raw []byte, now time.Time) error {
	const header = 16
	if len(raw) < header+14 || int(binary.NativeEndian.Uint32(raw[8:])) != len(raw)-header {
		return errors.New("invalid tunnel record")
	}
	ingress := binary.NativeEndian.Uint32(raw)
	switch kind := binary.NativeEndian.Uint32(raw[4:]); kind {
	case ebpf.TunnelOuterFragment:
		frame := table.accept(ingress, raw[header:], now)
		if frame == nil {
			return nil
		}
		result, err := sender.plane.RenderReassembledPacket(ingress, frame)
		if err != nil || result.Action < 2 {
			return err
		}
		return sender.Send(result)
	case ebpf.TunnelFragment, ebpf.TunnelNeighbour:
		return sender.Send(ebpf.RenderedBuffer{
			Action: 2, IngressIfindex: ingress, Ifindex: binary.NativeEndian.Uint32(raw[12:]),
			TunnelOutput: kind, Frame: raw[header:],
		})
	default:
		return errors.New("unknown tunnel event")
	}
}

// TS 29.281 V19.2.0 §§4.2.4–4.2.5. Pass the finished UDP datagram to
// local output, preserving the selected tunnel addresses, ports, marking
// and checksum. Linux handles the route MTU, fragment IDs, ARP and NDP.
// Fragment only the outer IP packet (RFC 791 §3.2, RFC 6864 §4,
// RFC 8200 §§4.5, 5). Inner DF and the IPv6 minimum MTU are independent
// of this hop. No inner PMTU reduction or synthetic ICMP is required
// (RFC 1191 §4, RFC 4443 §3.2, RFC 8201 §4).
func sendTunnel(frame []byte, egress uint32) error {
	if len(frame) < 14+20+16 {
		return errors.New("short tunnel output")
	}
	ip := frame[14:]
	var src, dst unix.Sockaddr
	var family, level, discover, class, tc, header, end, ttl, hops int
	switch ip[0] >> 4 {
	case 4:
		if ip[0] != 0x45 || ip[9] != 17 {
			return errors.New("invalid IPv4 tunnel")
		}
		family, level, discover, class, tc = unix.AF_INET, unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_TOS, int(ip[1])
		header, end = 20, int(binary.BigEndian.Uint16(ip[2:]))
		ttl, hops = int(ip[8]), unix.IP_TTL
		src = &unix.SockaddrInet4{Addr: [4]byte(ip[12:16])}
		dst = &unix.SockaddrInet4{Addr: [4]byte(ip[16:20])}
	case 6:
		if len(ip) < 56 || ip[6] != 17 {
			return errors.New("invalid IPv6 tunnel")
		}
		family, level, discover, class, tc = unix.AF_INET6, unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER, unix.IPV6_TCLASS, int(ip[0]&15)<<4|int(ip[1]>>4)
		header, end = 40, 40+int(binary.BigEndian.Uint16(ip[4:]))
		ttl, hops = int(ip[7]), unix.IPV6_UNICAST_HOPS
		src = &unix.SockaddrInet6{Addr: [16]byte(ip[8:24])}
		dst = &unix.SockaddrInet6{Addr: [16]byte(ip[24:40])}
	default:
		return errors.New("unknown tunnel IP version")
	}
	if end > len(ip) || end < header+16 || int(binary.BigEndian.Uint16(ip[header+4:])) != end-header {
		return errors.New("invalid tunnel length")
	}
	// Match the forwarding decrement even when Linux generates a fresh
	// outer header (RFC 1812 §5.3.1, RFC 8200 §3).
	if ttl <= 1 {
		return errors.New("tunnel hop limit exceeded")
	}
	if egress == 0 {
		return errors.New("missing tunnel egress interface")
	}
	fd, err := unix.Socket(family, unix.SOCK_RAW|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, unix.IPPROTO_UDP)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	// Local output cannot replay the ingress interface rule used by XDP.
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_BINDTOIFINDEX, int(egress)); err != nil {
		return fmt.Errorf("bind tunnel interface %d: %w", egress, err)
	}
	if err := unix.Bind(fd, src); err != nil {
		return fmt.Errorf("bind tunnel source: %w", err)
	}
	if err := unix.SetsockoptInt(fd, level, hops, ttl-1); err != nil {
		return err
	}
	if err := unix.SetsockoptInt(fd, level, discover, unix.IP_PMTUDISC_DONT); err != nil {
		return err
	}
	if err := unix.SetsockoptInt(fd, level, class, tc); err != nil {
		return err
	}
	return unix.Sendto(fd, ip[header:end], unix.MSG_DONTWAIT, dst)
}
