package ebpf

import (
	"fmt"
	"net"
	"net/netip"
)

type lookupKind uint8

const (
	tunnelKey lookupKind = iota + 1
	ipv4Key
	ipv6Key
)

// PDRLookupKey identifies exactly one bucket. The zero value denotes no key.
// TS 29.244 V20.2.0 §8.2.62 excludes the interface identifier from UE matching.
type PDRLookupKey struct {
	prefix netip.Prefix
	teid   uint32
	kind   lookupKind
}

func TunnelKey(teid uint32) PDRLookupKey {
	return PDRLookupKey{kind: tunnelKey, teid: teid}
}

func UEKey(ip net.IP, bits int) (PDRLookupKey, error) {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return PDRLookupKey{}, fmt.Errorf("invalid UE address")
	}
	addr = addr.Unmap()
	kind := ipv6Key
	if addr.Is4() {
		if bits != 32 {
			return PDRLookupKey{}, fmt.Errorf("invalid IPv4 prefix length %d", bits)
		}
		kind = ipv4Key
	}
	prefix := netip.PrefixFrom(addr, bits).Masked()
	if !prefix.IsValid() {
		return PDRLookupKey{}, fmt.Errorf("invalid UE prefix length %d", bits)
	}
	return PDRLookupKey{kind: kind, prefix: prefix}, nil
}

func (key PDRLookupKey) Prefix() netip.Prefix { return key.prefix }
func (key PDRLookupKey) TEID() uint32         { return key.teid }

func (b *BpfObjects) mutationKey(key PDRLookupKey) (pdrMutationKey, error) {
	switch key.kind {
	case tunnelKey:
		return pdrMutationKey{b.PdrMapTeidIp4, key.teid}, nil
	case ipv4Key:
		return pdrMutationKey{b.PdrMapDownlinkIp4, key.prefix.Addr().As4()}, nil
	case ipv6Key:
		return pdrMutationKey{b.PdrMapDownlinkIp6, IpEntrypointIpv6PdrKey{PrefixLength: uint32(key.prefix.Bits()), Address: key.prefix.Addr().As16()}}, nil
	default:
		return pdrMutationKey{}, fmt.Errorf("missing PDR key")
	}
}

func (tx *ruleTransaction) PutPDR(key PDRLookupKey, info PdrInfo) error {
	k, err := tx.objects.mutationKey(key)
	if err != nil {
		return err
	}
	return tx.stagePDR(k.m, k.key, info)
}

func (tx *ruleTransaction) DeletePDR(key PDRLookupKey, owner uint64, id uint32) error {
	k, err := tx.objects.mutationKey(key)
	if err != nil {
		return err
	}
	return tx.stagePDRDelete(k.m, k.key, owner, id)
}

func (b *BpfObjects) PutPDR(key PDRLookupKey, info PdrInfo) error {
	return b.mutatePDR(info.SessionID, func(tx RuleTransaction) error {
		if key.kind == ipv6Key {
			k, err := b.mutationKey(key)
			if err != nil {
				return err
			}
			if err := b.checkIPv6Overlap(k.key.(IpEntrypointIpv6PdrKey), info.SessionID); err != nil {
				return err
			}
		}
		return tx.PutPDR(key, info)
	})
}

func (b *BpfObjects) DeletePDR(key PDRLookupKey, owner uint64, id uint32) error {
	return b.mutatePDR(owner, func(tx RuleTransaction) error { return tx.DeletePDR(key, owner, id) })
}
