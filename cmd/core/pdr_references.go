package core

import (
	"fmt"
	"slices"

	"github.com/gomaja-labs/go-eupf/cmd/ebpf"
	"github.com/gomaja-labs/go-pfcp/ie"
)

// TS 29.244 V20.2.0 §§5.6.3, 8.1.2. Scan for removal before decoding
// or applying bounds, since a null occurrence anywhere clears the entire list.
func parseReferenceList(operation ie.IEType, fields []*ie.IE, limit int) (ids []uint32, clearList bool, err error) {
	for _, field := range fields {
		if isNullIE(field) {
			if operation != ie.UpdatePDR {
				return nil, false, invalidRequestIE(field.Type, fmt.Errorf("empty rule reference IE %d in Create PDR", field.Type))
			}
			return nil, true, nil
		}
	}
	// The lists are bounded and order matters. XDP selects the first QER with a QFI.
	for _, field := range fields {
		id, err := field.ValueAsUint32()
		if err != nil {
			return nil, false, invalidRequestIE(field.Type, err)
		}
		if slices.Contains(ids, id) {
			continue
		}
		if len(ids) == limit {
			return nil, false, ebpf.ErrRuleCapacity
		}
		ids = append(ids, id)
	}
	return ids, false, nil
}

type pdrReferences struct {
	far                  *ie.IE
	qers, urrs           []uint32
	clearQERs, clearURRs bool
}

func readPDRReferences(pdr *ie.IE, views *ruleViews) (refs pdrReferences, err error) {
	if views != nil {
		if cached, ok := views.references[pdr]; ok {
			return cached, nil
		}
	}
	var qers, urrs []*ie.IE
	switch pdr.Type {
	case ie.CreatePDR:
		f, err := cachedRuleView(views, pdr, (*ie.IE).CreatePDR)
		if err != nil {
			return refs, err
		}
		refs.far, qers, urrs = f.FARID, f.QERID, f.URRID
	case ie.UpdatePDR:
		f, err := cachedRuleView(views, pdr, (*ie.IE).UpdatePDR)
		if err != nil {
			return refs, err
		}
		refs.far, qers, urrs = f.FARID, f.QERID, f.URRID
	default:
		return refs, &ie.InvalidTypeError{Type: pdr.Type}
	}
	refs.qers, refs.clearQERs, err = parseReferenceList(pdr.Type, qers, ebpf.MaxQERsPerPDR)
	if err != nil {
		return refs, err
	}
	refs.urrs, refs.clearURRs, err = parseReferenceList(pdr.Type, urrs, ebpf.MaxURRsPerPDR)
	if err == nil && views != nil {
		if views.references == nil {
			views.references = make(map[*ie.IE]pdrReferences)
		}
		views.references[pdr] = refs
	}
	return refs, err
}
