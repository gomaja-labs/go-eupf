//go:build linux

package core

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"

	"github.com/cilium/ebpf/ringbuf"
	"github.com/gomaja-labs/go-eupf/cmd/ebpf"
	"golang.org/x/sys/unix"
)

type bufferPacketSender struct {
	mu      sync.Mutex
	plane   *ebpf.BpfObjects
	closed  bool
	fd      int
	kernel  *bufferKernelLink
	events  *ringbuf.Reader
	stopped chan struct{}
	drainMu sync.Mutex
	drains  []*tunnelDrain
}

func newBufferPacketSender(plane *ebpf.BpfObjects) (packetBufferSender, error) {
	if err := removeStaleBufferLinks(); err != nil {
		return nil, fmt.Errorf("remove stale kernel continuation links: %w", err)
	}
	return &bufferPacketSender{plane: plane, fd: -1}, nil
}

// Prepare only observes the completed background result. No PFCP caller loads
// a program, creates a link, or retries a failed initialization here.
func (sender *bufferPacketSender) Prepare() error {
	sender.mu.Lock()
	defer sender.mu.Unlock()
	if sender.closed {
		return errors.New("buffer output is closed")
	}
	if sender.fd < 0 {
		return errors.New("buffer output is not initialized")
	}
	return nil
}

func (sender *bufferPacketSender) initialize(ctx context.Context) error {
	program, err := sender.plane.BufferKernelIngressProgram()
	if err != nil {
		return err
	}
	defer func() { _ = program.Close() }()
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		return fmt.Errorf("open buffered packet output: %w", err)
	}
	if err := unix.SetsockoptInt(fd, unix.SOL_PACKET, unix.PACKET_QDISC_BYPASS, 1); err != nil {
		return errors.Join(err, unix.Close(fd))
	}
	kernel, err := newBufferKernelLink(program.FD(), func(resource *bufferKernelLink) error {
		sender.mu.Lock()
		defer sender.mu.Unlock()
		if sender.closed || ctx.Err() != nil {
			return errors.New("buffer output initialization canceled")
		}
		sender.kernel = resource
		return nil
	})
	if err != nil {
		return errors.Join(err, unix.Close(fd))
	}
	sender.mu.Lock()
	defer sender.mu.Unlock()
	if sender.closed || ctx.Err() != nil {
		return errors.Join(errors.New("buffer output initialization canceled"), kernel.Close(), unix.Close(fd))
	}
	sender.fd, sender.kernel = fd, kernel
	reader, err := ringbuf.NewReader(sender.plane.TunnelEvents)
	if err != nil {
		return fmt.Errorf("open tunnel queue: %w", err)
	}
	if err := sender.plane.TunnelWorkerEnabled.Set(uint32(1)); err != nil {
		return errors.Join(err, reader.Close())
	}
	sender.events = reader
	sender.stopped = make(chan struct{})
	go sender.serveTunnels()
	return nil
}

func (sender *bufferPacketSender) Send(packet ebpf.RenderedBuffer) error {
	if len(packet.Frame) < 14 || packet.Action < 2 || packet.Action > 4 {
		return errors.New("buffered packet has no resolved route")
	}
	if packet.TunnelOutput != 0 {
		err := sendTunnel(packet.Frame, packet.Ifindex)
		if err == nil || errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.ENOBUFS) || errors.Is(err, unix.ENOMEM) {
			return err
		}
		// A routed, unassigned tunnel source cannot bind locally. Preserve
		// the original ingress and its reverse path check for neighbour
		// discovery only. Oversize packets require local fragmentation.
		if packet.TunnelOutput != ebpf.TunnelNeighbour || !errors.Is(err, unix.EADDRNOTAVAIL) {
			return &bufferPacketDiscard{reason: "send", err: err}
		}
	}
	if packet.Action == 2 {
		if packet.IngressIfindex == 0 {
			return errors.New("kernel continuation has no ingress interface")
		}
		generic, err := bufferIngressIsGeneric(packet.IngressIfindex)
		if errors.Is(err, unix.ENODEV) {
			return &bufferPacketDiscard{reason: "ingress_removed", err: err}
		}
		if err != nil {
			return fmt.Errorf("inspect kernel continuation ingress: %w", err)
		}
		var frame []byte
		if generic {
			frame, err = sender.plane.BufferKernelEnvelope(packet.Frame, packet.IngressIfindex)
			if err != nil {
				return err
			}
		} else {
			frame = make([]byte, len(packet.Frame)+8)
			copy(frame, packet.Frame[:14])
			binary.NativeEndian.PutUint32(frame[14:], 0x42554646)
			binary.NativeEndian.PutUint32(frame[18:], packet.IngressIfindex)
			copy(frame[22:], packet.Frame[14:])
		}
		packet.Frame = frame
		packet.Ifindex = uint32(sender.kernel.index)
	}
	if packet.Ifindex == 0 {
		return errors.New("buffered packet has no output interface")
	}
	address := unix.SockaddrLinklayer{Ifindex: int(packet.Ifindex), Protocol: binary.NativeEndian.Uint16(packet.Frame[12:14]), Halen: 6}
	copy(address.Addr[:], packet.Frame[:6])
	if err := unix.Sendto(sender.fd, packet.Frame, unix.MSG_DONTWAIT, &address); err != nil {
		return fmt.Errorf("transmit buffered packet on interface %d: %w", packet.Ifindex, err)
	}
	return nil
}
func (sender *bufferPacketSender) Close() error {
	sender.mu.Lock()
	defer sender.mu.Unlock()
	if sender.closed {
		return nil
	}
	sender.closed = true
	var err error
	if sender.events != nil {
		err = errors.Join(sender.plane.TunnelWorkerEnabled.Set(uint32(0)), sender.events.Close())
		<-sender.stopped
	}
	if sender.fd >= 0 {
		err = errors.Join(err, unix.Close(sender.fd))
		sender.fd = -1
	}
	return errors.Join(sender.kernel.Close(), err)
}
