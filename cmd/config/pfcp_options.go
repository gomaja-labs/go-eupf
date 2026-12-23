// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the go-eupf authors

package config

import (
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// PFCPPeerPrefixes validates the source-address admission policy.
// Addresses mean one host; CIDR prefixes admit that network. IPv4-mapped
// addresses are normalized to the IPv4 form used by the UDP receive path.
func (c *UpfConfig) PFCPPeerPrefixes() ([]netip.Prefix, error) {
	return peerPrefixes(c.PfcpPeerAllowList)
}

func peerPrefixes(addresses []string) ([]netip.Prefix, error) {
	prefixes := make([]netip.Prefix, 0, len(addresses))
	for _, text := range addresses {
		prefix, err := netip.ParsePrefix(text)
		if err != nil {
			addr, parseErr := netip.ParseAddr(text)
			if parseErr != nil {
				return nil, fmt.Errorf("PFCP peer %q: %w", text, parseErr)
			}
			if addr.Zone() != "" {
				return nil, fmt.Errorf("PFCP peer %q cannot have a zone", text)
			}
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		if prefix.Addr().Is4In6() {
			if prefix.Bits() < 96 {
				return nil, fmt.Errorf("PFCP mapped IPv4 prefix %q is too broad", text)
			}
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
		}
		prefixes = append(prefixes, prefix.Masked())
	}
	return prefixes, nil
}

// PFCP host labels may begin with a digit. Keep numeric dotted addresses
// unambiguous and reject a trailing root label (TS 29.244 §8.2.38).
var peerHostname = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)

// PFCPPeerBindings compiles the startup policy once per connection. Node IDs
// are identities, never resolver inputs (TS 29.244 V20.2.0 §§5.8.1, 8.2.38).
func (c *UpfConfig) PFCPPeerBindings() (map[string][]netip.Prefix, error) {
	peers := make(map[string][]netip.Prefix, len(c.PfcpPeers))
	if len(c.PfcpPeers) == 0 {
		return nil, nil
	}
	for _, peer := range c.PfcpPeers {
		id := strings.ToLower(peer.NodeID)
		if ip, err := netip.ParseAddr(id); err == nil {
			unmapped := ip.Unmap()
			if ip.Zone() != "" || unmapped.IsUnspecified() || unmapped.IsMulticast() {
				return nil, fmt.Errorf("pfcp_peers: invalid node_id %q", id)
			}
			id = unmapped.String()
		} else if len(id) > 253 || !peerHostname.MatchString(id) || strings.Trim(id, ".0123456789") == "" {
			return nil, fmt.Errorf("pfcp_peers: invalid node_id %q", id)
		}
		if _, exists := peers[id]; exists {
			return nil, fmt.Errorf("pfcp_peers: duplicate node_id %q", id)
		}
		if len(peer.Addresses) == 0 {
			return nil, fmt.Errorf("pfcp_peers: node %q requires addresses", id)
		}
		prefixes, err := peerPrefixes(peer.Addresses)
		if err != nil {
			return nil, fmt.Errorf("pfcp_peers: node %q: %w", id, err)
		}
		seen := make(map[netip.Prefix]bool, len(prefixes))
		for _, prefix := range prefixes {
			if seen[prefix] {
				return nil, fmt.Errorf("pfcp_peers: node %q has duplicate prefix %s", id, prefix)
			}
			seen[prefix] = true
		}
		peers[id] = prefixes
	}
	return peers, nil
}

// ResolvePFCPListener is also called during locked configuration validation.
// A wildcard or the local loopback alias needs no name-service lookup.
func ResolvePFCPListener(address string, allowOffLoopback bool) (*net.UDPAddr, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return nil, err
	}
	addr := &net.UDPAddr{Port: int(number)}
	if host != "" {
		if strings.EqualFold(host, "localhost") {
			host = "127.0.0.1"
		}
		ip, err := netip.ParseAddr(host)
		if err != nil {
			return nil, fmt.Errorf("PFCP listener requires a literal IP: %w", err)
		}
		addr.IP, addr.Zone = ip.AsSlice(), ip.Zone()
	}
	if !allowOffLoopback && !addr.IP.IsLoopback() {
		return nil, fmt.Errorf("PFCP listener %q requires pfcp_peer_allow_list off loopback or explicit pfcp_allow_any_peer=true", address)
	}
	return addr, nil
}

// ValidatePFCP checks listeners and transport budgets independently of unrelated dataplane
// options. Zero selects the documented default for the new capacity/time fields.
func (c *UpfConfig) ValidatePFCP() error {
	if _, err := c.PFCPPeerPrefixes(); err != nil {
		return err
	}
	if _, err := c.PFCPPeerBindings(); err != nil {
		return err
	}
	allowOffLoopback := len(c.PfcpPeerAllowList) > 0 || c.PfcpAllowAnyPeer
	for _, address := range []string{c.PfcpAddress, c.SxaLocalAddress, c.SxbLocalAddress} {
		if address != "" {
			if _, err := ResolvePFCPListener(address, allowOffLoopback); err != nil {
				return err
			}
		}
	}
	for key, bound := range map[string]struct{ value, max uint32 }{
		"pfcp_request_timeout": {c.PfcpRequestTimeout, 3600}, "pfcp_request_retries": {c.PfcpRequestRetries, 100},
		"heartbeat_timeout": {c.HeartbeatTimeout, 3600}, "heartbeat_retries": {c.HeartbeatRetries, 100},
		"heartbeat_interval": {c.HeartbeatInterval, 3600}, "heartbeat_failure_grace": {c.HeartbeatFailureGrace, 86400},
		"pfcp_response_retention": {c.PfcpResponseRetention, 86400}, "pfcp_max_replay_entries": {c.PfcpMaxReplayEntries, 1048576},
		"pfcp_max_originated_requests": {c.PfcpMaxOriginatedRequests, 65536},
		"pfcp_replay_memory_mib":       {c.PfcpReplayMemoryMiB, 1024},
		"pfcp_max_associations":        {c.PfcpMaxAssociations, 65536},
		"inactivity_release_timeout":   {c.InactivityReleaseTimeout, 86400},
		"restoration_period":           {c.RestorationPeriod, 86400},
	} {
		if bound.value > bound.max {
			return fmt.Errorf("%s must not exceed %d", key, bound.max)
		}
	}

	if c.PfcpReplayMemoryMiB != 0 && c.PfcpReplayMemoryMiB < 16 {
		return fmt.Errorf("pfcp_replay_memory_mib must be between 16 and 1024")
	}
	timeout := c.PfcpRequestTimeout
	if timeout == 0 {
		timeout = 5
	}
	retention := c.PfcpResponseRetention
	if retention == 0 {
		retention = 60
	}
	if retention < 20 {
		return fmt.Errorf("pfcp_response_retention must be at least 20 seconds for the minimum replay window")
	}
	if uint64(retention) < uint64(timeout)*(uint64(c.PfcpRequestRetries)+1) || uint64(retention) < uint64(c.HeartbeatTimeout)*(uint64(c.HeartbeatRetries)+1) {
		return fmt.Errorf("pfcp_response_retention must cover pfcp_request_timeout and heartbeat_timeout retry windows")
	}
	return nil
}
