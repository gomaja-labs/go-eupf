package core

import (
	"fmt"

	"github.com/gomaja-labs/go-eupf/cmd/ebpf"
	"github.com/gomaja-labs/go-pfcp/ie"
)

type ruleKey struct {
	kind uint8
	id   uint32
}

type ruleChange struct {
	key    ruleKey
	create bool
	remove bool
	rule   *ie.IE
}

func readRuleChange(value *ie.IE, views *ruleViews) (ruleChange, error) {
	change := ruleChange{}
	var idType ie.IEType
	switch value.Type {
	case ie.CreatePDR, ie.UpdatePDR, ie.RemovePDR:
		change.key.kind, idType = ie.RuleIDTypePDR, ie.PDRID
		change.create, change.remove = value.Type == ie.CreatePDR, value.Type == ie.RemovePDR
	case ie.CreateFAR, ie.UpdateFAR, ie.RemoveFAR:
		change.key.kind, idType = ie.RuleIDTypeFAR, ie.FARID
		change.create, change.remove = value.Type == ie.CreateFAR, value.Type == ie.RemoveFAR
	case ie.CreateQER, ie.UpdateQER, ie.RemoveQER:
		change.key.kind, idType = ie.RuleIDTypeQER, ie.QERID
		change.create, change.remove = value.Type == ie.CreateQER, value.Type == ie.RemoveQER
	case ie.CreateURR, ie.UpdateURR, ie.RemoveURR:
		change.key.kind, idType = ie.RuleIDTypeURR, ie.URRID
		change.create, change.remove = value.Type == ie.CreateURR, value.Type == ie.RemoveURR
	default:
		return change, fmt.Errorf("unsupported rule IE %d", value.Type)
	}
	change.rule = value
	if views != nil {
		if id, ok := views.ids[value]; ok {
			change.key.id = id
			return change, nil
		}
	}
	children := value.ChildIEs
	if children == nil {
		var err error
		children, err = value.ValueAsGrouped()
		if err != nil {
			return change, err
		}
	}
	for _, child := range children {
		if child.Type != idType {
			continue
		}
		if idType == ie.PDRID {
			id, err := cachedRuleView(views, child, (*ie.IE).PDRID)
			change.key.id = uint32(id)
			return change, err
		}
		id, err := cachedRuleView(views, child, (*ie.IE).ValueAsUint32)
		change.key.id = id
		return change, err
	}
	return change, fmt.Errorf("missing rule ID IE %d: %w", idType, ie.ErrIENotFound)
}

// validateSessionRuleIDs is a read-only preflight. Rule IDs are scoped to a
// session and a rule type, never to global map slots. TS 29.244 V20.2.0 clauses
// 5.2.1 and 6.3.3.2-6.3.3.3 prohibit duplicates and updates of unknown rules.
func validateSessionRuleIDs(session *Session, views *ruleViews, lists ...[]*ie.IE) error {
	known := make(map[ruleKey]bool)
	for id := range session.PDRs {
		known[ruleKey{ie.RuleIDTypePDR, id}] = true
	}
	for id := range session.FARs {
		known[ruleKey{ie.RuleIDTypeFAR, id}] = true
	}
	for id := range session.QERs {
		known[ruleKey{ie.RuleIDTypeQER, id}] = true
	}
	for id := range session.URRs {
		known[ruleKey{ie.RuleIDTypeURR, id}] = true
	}
	seen := make(map[ruleKey]bool)
	count := 0
	for _, list := range lists {
		count += len(list)
	}
	changes := make([]ruleChange, 0, min(count, 4*ebpf.MaxRulesPerSession))
	for _, list := range lists {
		for _, value := range list {
			change, err := readRuleChange(value, views)
			if err != nil {
				return &ruleFailure{change.key.kind, change.key.id, err}
			}
			if err := validateRuleCapability(value, views); err != nil {
				return &ruleFailure{change.key.kind, change.key.id, err}
			}
			key := change.key
			if seen[key] {
				return &ruleFailure{key.kind, key.id, fmt.Errorf("multiple operations for one rule")}
			}
			seen[key] = true
			if change.create == known[key] {
				return &ruleFailure{key.kind, key.id, fmt.Errorf("create=%t, rule exists=%t", change.create, known[key])}
			}
			known[key] = !change.remove
			changes = append(changes, change)
		}
	}
	// A replacement may create its new ID before removing the old one.
	totals := make(map[uint8]int)
	for key, present := range known {
		if present {
			totals[key.kind]++
		}
	}
	for _, kind := range []uint8{ie.RuleIDTypePDR, ie.RuleIDTypeFAR, ie.RuleIDTypeQER, ie.RuleIDTypeURR} {
		if totals[kind] <= ebpf.MaxRulesPerSession {
			continue
		}
		for _, change := range changes {
			if change.key.kind == kind && change.create {
				return &ruleFailure{kind, change.key.id, ebpf.ErrRuleCapacity}
			}
		}
		return &ruleFailure{kind, 0, ebpf.ErrRuleCapacity}
	}
	for _, change := range changes {
		if change.key.kind != ie.RuleIDTypePDR || change.remove {
			continue
		}
		refs, err := readPDRReferences(change.rule, views)
		if err != nil {
			return &ruleFailure{change.key.kind, change.key.id, err}
		}
		check := func(kind uint8, ids []uint32) error {
			for _, id := range ids {
				if !known[ruleKey{kind, id}] {
					return &ruleFailure{change.key.kind, change.key.id, fmt.Errorf("unknown referenced rule type %d ID %d", kind, id)}
				}
			}
			return nil
		}
		// TS 29.244 V20.2.0 §7.6.10 selects the first singular FAR ID.
		if far := refs.far; far != nil && (change.create || !isNullIE(far)) {
			id, err := cachedRuleView(views, far, (*ie.IE).FARID)
			if err != nil {
				return &ruleFailure{change.key.kind, change.key.id, err}
			}
			if err := check(ie.RuleIDTypeFAR, []uint32{id}); err != nil {
				return err
			}
		}
		if err := check(ie.RuleIDTypeQER, refs.qers); err != nil {
			return err
		}
		if err := check(ie.RuleIDTypeURR, refs.urrs); err != nil {
			return err
		}
	}
	return nil
}
