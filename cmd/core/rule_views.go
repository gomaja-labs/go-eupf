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
	return views.classifyQFI(rule.Type, field, other, profile)
}
