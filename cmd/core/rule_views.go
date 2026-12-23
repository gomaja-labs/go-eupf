package core

import "github.com/gomaja-labs/go-pfcp/ie"

// The normalizer owns these views until dispatch. Consumers share the resulting
// values read-only. No view or borrowed IE is retained in session state.
type ruleViews struct {
	ids        map[*ie.IE]uint32
	values     map[*ie.IE]any
	references map[*ie.IE]pdrReferences
}

func cachedRuleView[T any](views *ruleViews, value *ie.IE, decode func(*ie.IE) (T, error)) (T, error) {
	if views != nil {
		if cached, ok := views.values[value].(T); ok {
			return cached, nil
		}
	}
	result, err := decode(value)
	if err == nil && views != nil {
		if views.values == nil {
			views.values = make(map[*ie.IE]any)
		}
		views.values[value] = result
	}
	return result, err
}

type bitrates struct{ ul, dl uint64 }

func decodeBitrates(field *ie.IE) (bitrates, error) {
	ul, err := field.MBRUL()
	if err != nil {
		return bitrates{}, err
	}
	dl, err := field.MBRDL()
	return bitrates{ul, dl}, err
}

// Classify the normalized QFI. A vendor QCI selects a marking only.
func (views *ruleViews) qfi(rule *ie.IE, profile PfcpProfile) ParsedQFI {
	field, other, err := views.qerQFI(rule)
	if err != nil {
		return ParsedQFI{}
	}
	if field != nil {
		// TS 29.244 V20.2.0 §5.6.3. An explicit removal takes precedence
		// over a vendor extension in the same update.
		if rule.Type == ie.UpdateQER && isNullIE(field) {
			return ParsedQFI{Kind: QFIClear}
		}
		if value, err := cachedRuleView(views, field, (*ie.IE).QFI); err == nil {
			return ParsedQFI{Value: value, Kind: QFIStandard}
		}
		return ParsedQFI{}
	}
	if len(other) > 0 {
		if vendor, ok := profile.(interface{ extensionQFI([]*ie.IE) (uint8, bool) }); ok {
			if value, ok := vendor.extensionQFI(other); ok {
				return ParsedQFI{Value: value, Kind: QFIVendorQCI}
			}
			return ParsedQFI{}
		}
		// Give other profiles only the extensions. Re-reading the original
		// rule would restore a QFI discarded on Sxb.
		return profile.ParseQFI(ie.NewGroupedIE(rule.Type, other...))
	}
	return ParsedQFI{}
}
