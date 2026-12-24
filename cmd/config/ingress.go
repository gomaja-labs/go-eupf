// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the go-eupf authors

package config

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
)

// These limits and bits are shared with cmd/ebpf/xdp/ingress.h.
const (
	MaxProtectedPrefixes       = 4096 // per address family
	MaxInterfaceRoles          = 256
	RoleN3               uint8 = 1
	RoleN6               uint8 = 2
	RoleN9               uint8 = 4
)

func decodeInterfaceRoles(from, to reflect.Type, data any) (any, error) {
	if to != reflect.TypeFor[map[string][]string]() || from == to {
		return data, nil
	}
	var raw []byte
	if text, ok := data.(string); ok {
		raw = []byte(text)
	} else {
		var err error
		raw, err = json.Marshal(data)
		if err != nil {
			return nil, err
		}
	}
	var roles map[string][]string
	if err := json.Unmarshal(raw, &roles); err != nil || roles == nil {
		return nil, fmt.Errorf("interface_roles must map interface names to role lists")
	}
	return roles, nil
}

// InterfaceRoleMasks requires a complete assignment once any role is set.
// In particular an interface added over REST must never inherit all roles.
func (c *UpfConfig) InterfaceRoleMasks() (map[string]uint8, error) {
	if len(c.InterfaceRoles) == 0 {
		return nil, nil
	}
	if len(c.InterfaceRoles) > MaxInterfaceRoles || len(c.InterfaceRoles) != len(c.InterfaceName) {
		return nil, fmt.Errorf("interface_roles must cover exactly interface_name (maximum %d interfaces)", MaxInterfaceRoles)
	}
	masks := make(map[string]uint8, len(c.InterfaceName))
	for _, name := range c.InterfaceName {
		roles := c.InterfaceRoles[name]
		if name == "" || len(roles) == 0 || masks[name] != 0 {
			return nil, fmt.Errorf("missing or duplicate interface_roles entry for %q", name)
		}
		for _, role := range roles {
			bit := map[string]uint8{"n3": RoleN3, "n6": RoleN6, "n9": RoleN9}[role]
			if bit == 0 || masks[name]&bit != 0 {
				return nil, fmt.Errorf("unknown or repeated role %q for interface %q", role, name)
			}
			masks[name] |= bit
		}
	}
	return masks, nil
}

func (c *UpfConfig) ProtectedNetworks() ([]netip.Prefix, error) {
	networks := make([]netip.Prefix, 0, len(c.ProtectedPrefixes))
	seen := make(map[netip.Prefix]bool)
	var counts [2]int
	for _, text := range c.ProtectedPrefixes {
		p, err := netip.ParsePrefix(text)
		if err != nil || p.Addr().Is4In6() || p != p.Masked() || seen[p] {
			return nil, fmt.Errorf("invalid or duplicate network in protected_prefixes: %q", text)
		}
		seen[p] = true
		family := 0
		if p.Addr().Is6() {
			family = 1
		}
		counts[family]++
		if counts[family] > MaxProtectedPrefixes {
			return nil, fmt.Errorf("protected_prefixes exceeds %d networks per family", MaxProtectedPrefixes)
		}
		networks = append(networks, p)
	}
	return networks, nil
}

// HasDedicatedN9 identifies a link that can select Core on a shared address.
func (c *UpfConfig) HasDedicatedN9() bool {
	for _, roles := range c.InterfaceRoles {
		if slices.Contains(roles, "n9") && !slices.Contains(roles, "n3") {
			return true
		}
	}
	return false
}
