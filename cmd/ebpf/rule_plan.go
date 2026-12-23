package ebpf

import (
	"cmp"
	"fmt"
	"slices"

	cilium "github.com/cilium/ebpf"
)

// PDRKey associates one canonical lookup key with its session-local rule.
type PDRKey struct {
	ID     uint32
	Lookup PDRLookupKey
}

// PDRPlanError identifies the PDR whose key cannot be provisioned.
type PDRPlanError struct {
	ID  uint32
	Err error
}

func (e *PDRPlanError) Error() string { return fmt.Sprintf("PDR %d key: %v", e.ID, e.Err) }
func (e *PDRPlanError) Unwrap() error { return e.Err }

// CheckPDRPlan validates ownership, prefix intersections and every key bound
// before slot reservation or map writes. The caller holds the rule transaction.
// TS 29.244 V20.2.0 clauses 5.2.1 and 6.3.3.3.
func (b *BpfObjects) CheckPDRPlan(sessionID uint64, keys []PDRKey) error {
	keys = slices.Clone(keys)
	slices.SortFunc(keys, func(a, b PDRKey) int { return cmp.Compare(a.ID, b.ID) })
	counts := make(map[PDRLookupKey]int)
	type mapPlan struct {
		total  uint64
		lastID uint32
	}
	totals := make(map[*cilium.Map]mapPlan)
	for _, pdr := range keys {
		key := pdr.Lookup
		counts[key]++
		if counts[key] > MaxPDRsPerKey {
			return &PDRPlanError{pdr.ID, ErrRuleCapacity}
		}
		if counts[key] > 1 {
			continue
		}
		k, err := b.mutationKey(key)
		if err != nil {
			return &PDRPlanError{pdr.ID, err}
		}
		if owner, exists := b.ruleKeys.keys[k]; exists && owner != sessionID {
			return &PDRPlanError{pdr.ID, ErrKeyOwned}
		}
		if key.kind == ipv6Key {
			for existing := range counts {
				if existing.kind == ipv6Key && existing != key && existing.prefix.Overlaps(key.prefix) {
					return &PDRPlanError{pdr.ID, ErrUnsupportedRuleContent}
				}
			}
			if tree := b.ruleKeys.prefixes; tree != nil && tree.conflicts(key.prefix.Addr().As16(), key.prefix.Bits(), sessionID) {
				return &PDRPlanError{pdr.ID, ErrKeyOwned}
			}
		}
		totals[k.m] = mapPlan{totals[k.m].total + 1, pdr.ID}
	}
	for _, m := range []*cilium.Map{b.PdrMapTeidIp4, b.PdrMapDownlinkIp4, b.PdrMapDownlinkIp6} {
		plan := totals[m]
		if plan.total == 0 {
			continue
		}
		if err := b.checkPDRMapCapacity(m, sessionID, plan.total); err != nil {
			return &PDRPlanError{plan.lastID, err}
		}
	}
	return nil
}

func (b *BpfObjects) checkPDRMapCapacity(m *cilium.Map, sessionID, total uint64) error {
	own := uint64(0)
	for key := range b.ruleKeys.owners[sessionID] {
		if key.m == m {
			own++
		}
	}
	other := b.ruleKeys.counts[m] - own
	capacity := b.ruleKeys.capacities[m]
	if capacity == 0 {
		info, err := m.Info()
		if err != nil {
			return err
		}
		capacity = uint64(info.MaxEntries)
		if b.ruleKeys.capacities == nil {
			b.ruleKeys.capacities = make(map[*cilium.Map]uint64)
		}
		b.ruleKeys.capacities[m] = capacity
	}
	if other+total > capacity {
		return ErrRuleCapacity
	}
	return nil
}

// Keep the final session plan through Apply and Detach, including keys
// untouched by this transaction.
func (tx *ruleTransaction) CheckPDRPlan(owner uint64, keys []PDRKey) error {
	if owner != tx.sessionID {
		return ErrKeyOwned
	}
	if err := tx.objects.CheckPDRPlan(owner, keys); err != nil {
		return err
	}
	tx.expectedPDRs = slices.Clone(keys)
	return nil
}

// An empty draft is a deletion. Never fall back to its previous image.
func (tx *ruleTransaction) verifyPDRPlan() error {
	for _, expected := range tx.expectedPDRs {
		k, err := tx.objects.mutationKey(expected.Lookup)
		if err != nil {
			return err
		}
		image := tx.objects.ruleImages[k]
		owner, entries := image.owner, image.entries
		if draft := tx.findPDRDraft(k); draft != nil {
			owner, entries = draft.owner, draft.entries
		}
		if owner != tx.sessionID || !slices.ContainsFunc(entries, func(entry IpEntrypointPdrEntry) bool { return entry.PdrId == expected.ID }) {
			return &PDRPlanError{expected.ID, fmt.Errorf("missing session binding before publication")}
		}
	}
	return nil
}
