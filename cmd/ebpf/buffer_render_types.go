// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the go-eupf authors

package ebpf

// Match enum tunnel_event in xdp/tunnel_worker.h.
const (
	TunnelOuterFragment uint32 = iota
	TunnelFragment
	TunnelNeighbour
)

// RenderedBuffer is a completed packet rewrite and its resolved egress.
// Rendering alone never transmits a frame.
type RenderedBuffer struct {
	TunnelOutput   uint32
	Frame          []byte
	Ifindex        uint32
	Action         uint32
	IngressIfindex uint32
}
