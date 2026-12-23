// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the go-eupf authors

package ebpf

import (
	"encoding/binary"
	"fmt"

	"github.com/gomaja-labs/go-eupf/cmd/config"
	"github.com/vishvananda/netlink"
)

// Generic XDP sees the bond index, native XDP sees the receiving member.
// Only inherit from bonds. Other masters can join different trust domains.
func ingressIndexes(masks map[string]uint8, links []netlink.Link) (map[uint32]uint8, error) {
	indexes := make(map[uint32]uint8, len(masks))
	bonds := make(map[int]uint8)
	for _, link := range links {
		attr := link.Attrs()
		if mask := masks[attr.Name]; mask != 0 {
			indexes[uint32(attr.Index)] = mask
			if link.Type() == "bond" {
				bonds[attr.Index] = mask
			}
		}
	}
	if len(indexes) != len(masks) {
		return nil, fmt.Errorf("resolved %d of %d configured ingress interfaces", len(indexes), len(masks))
	}
	for _, link := range links {
		attr := link.Attrs()
		if mask := bonds[attr.MasterIndex]; mask != 0 {
			if explicit := masks[attr.Name]; explicit != 0 && explicit != mask {
				return nil, fmt.Errorf("interface %q has conflicting roles with its bond", attr.Name)
			}
			indexes[uint32(attr.Index)] = mask
		}
	}
	if len(indexes) > config.MaxInterfaceRoles {
		return nil, fmt.Errorf("ingress interfaces including bond members exceed %d", config.MaxInterfaceRoles)
	}
	return indexes, nil
}

// ConfigureIngress populates fresh maps before any link is attached. Admission
// and continuation reuse these handles and the same global configuration.
func (b *BpfObjects) ConfigureIngress(c *config.UpfConfig, global *IpEntrypointDataplaneConfig) error {
	masks, err := c.InterfaceRoleMasks()
	if err != nil {
		return err
	}
	networks, err := c.ProtectedNetworks()
	if err != nil {
		return err
	}
	if len(masks) != 0 {
		links, err := netlink.LinkList()
		if err != nil {
			return fmt.Errorf("list ingress interfaces: %w", err)
		}
		indexes, err := ingressIndexes(masks, links)
		if err != nil {
			return err
		}
		for index, mask := range indexes {
			if err := b.InterfaceRoles.Put(index, mask); err != nil {
				return fmt.Errorf("set roles for interface %d: %w", index, err)
			}
		}
	}
	for _, p := range networks {
		if p.Addr().Is4() {
			addr := p.Addr().As4()
			key := IpEntrypointIpv4PrefixKey{PrefixLength: uint32(p.Bits()), Address: binary.NativeEndian.Uint32(addr[:])}
			err = b.ProtectedIp4.Put(key, uint8(1))
		} else {
			key := IpEntrypointIpv6PdrKey{PrefixLength: uint32(p.Bits()), Address: p.Addr().As16()}
			err = b.ProtectedIp6.Put(key, uint8(1))
		}
		if err != nil {
			return fmt.Errorf("protect network %s: %w", p, err)
		}
	}
	if len(masks) != 0 {
		global.RolesConfigured = 1
	}
	return nil
}
