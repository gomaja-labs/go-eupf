// SPDX-License-Identifier: Apache-2.0
// Copyright 2023-2026 Edgecom LLC
// Copyright 2026 the go-eupf authors

package core

import (
	"net"

	"github.com/gomaja-labs/go-eupf/cmd/ebpf"
	"github.com/gomaja-labs/go-pfcp/ie"
)

const flagPresentIPv4 = 2
const flagPresentIPv6 = 1

// UE prefixes on tunnel PDRs remain address constraints and leases.
// Only the TEID participates in the lookup for those rules.
type pdrKeys struct {
	tunnel, v4, v6 ebpf.PDRLookupKey
}

func (keys pdrKeys) lookups() []ebpf.PDRLookupKey {
	if keys.tunnel.TEID() != 0 {
		return []ebpf.PDRLookupKey{keys.tunnel}
	}
	var result []ebpf.PDRLookupKey
	if keys.v4.Prefix().IsValid() {
		result = append(result, keys.v4)
	}
	if keys.v6.Prefix().IsValid() {
		result = append(result, keys.v6)
	}
	return result
}

func applyPDR(info SPDRInfo, maps ebpf.ForwardingPlaneController) error {
	if info.PCCInfo != nil {
		return nil
	}
	for _, key := range info.keys.lookups() {
		if err := maps.PutPDR(key, info.PdrInfo); err != nil {
			return err
		}
	}
	return nil
}

// TS 29.244 V20.2.0 Tables 7.5.3.2-1 and 7.5.5.5-1 require every
// newly allocated resource, including simultaneous F-TEID and UE-IP choices.
func allocatedPDRChildren(pdr SPDRInfo, n3, n9 net.IP) []*ie.IE {
	children := []*ie.IE{ie.NewPDRID(uint16(pdr.PdrID))}
	if pdr.AllocatedTEID {
		address := n3
		if pdr.SourceInterface == ie.SrcInterfaceCore {
			address = n9
		}
		if pdr.LocalFTEIDIPv6 != nil {
			children = append(children, ie.NewFTEID(2, pdr.Teid, nil, cloneIP(pdr.LocalFTEIDIPv6), 0))
		} else {
			children = append(children, ie.NewFTEID(1, pdr.Teid, cloneIP(address), nil, 0))
		}
	}
	if pdr.AllocatedUEIP {
		if pdr.Ipv4 != nil {
			children = append(children, ie.NewUEIPAddress(flagPresentIPv4, pdr.Ipv4.String(), "", 0, 0))
		}
		if pdr.Ipv6 != nil {
			children = append(children, ie.NewUEIPAddress(flagPresentIPv6, "", pdr.Ipv6.String(), 0, 0))
		}
	}
	return children
}
func processCreatedPDRs(pdrs []SPDRInfo, n3, n9 net.IP) []*ie.IE {
	var result []*ie.IE
	for _, pdr := range pdrs {
		if pdr.AllocatedTEID || pdr.AllocatedUEIP {
			result = append(result, ie.NewCreatedPDR(allocatedPDRChildren(pdr, n3, n9)...))
		}
	}
	return result
}
func processUpdatedPDRs(pdrs []SPDRInfo, n3, n9 net.IP) []*ie.IE {
	var result []*ie.IE
	for _, pdr := range pdrs {
		if pdr.AllocatedTEID || pdr.AllocatedUEIP {
			result = append(result, ie.NewUpdatedPDR(allocatedPDRChildren(pdr, n3, n9)...))
		}
	}
	return result
}
