package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"reflect"
	"strings"

	"github.com/go-viper/mapstructure/v2"
	"github.com/spf13/viper"
)

// Inspect the decoded file before Viper substitutes flag or environment
// defaults. In particular, an explicit null must never disable peer binding.
type configDecoders struct{ viper.DecoderRegistry }
type configDecoder struct{ viper.Decoder }

func newCommonConfig() *viper.Viper {
	return viper.NewWithOptions(viper.WithDecoderRegistry(configDecoders{viper.NewCodecRegistry()}))
}

func (r configDecoders) Decoder(format string) (viper.Decoder, error) {
	decoder, err := r.DecoderRegistry.Decoder(format)
	if err != nil {
		return nil, err
	}
	return configDecoder{decoder}, nil
}

func (d configDecoder) Decode(data []byte, fields map[string]any) error {
	if err := d.Decoder.Decode(data, fields); err != nil {
		return err
	}
	for key, value := range fields {
		// A typed map keeps Viper from lowercasing interface names or
		// splitting VLAN names at dots during reads and REST persistence.
		if strings.EqualFold(key, "interface_roles") {
			roles, err := decodeInterfaceRoles(reflect.TypeOf(value), reflect.TypeFor[map[string][]string](), value)
			if err != nil {
				return err
			}
			fields[key] = roles
		}
		if strings.EqualFold(key, "protected_prefixes") && value == nil {
			return fmt.Errorf("protected_prefixes must not be null")
		}
		if strings.EqualFold(key, "pfcp_peers") && value == nil {
			return fmt.Errorf("pfcp_peers must be an array, got null")
		}
	}
	return nil
}

// unmarshalConfiguration retains Viper's string/slice hooks while requiring
// unsigned numeric conversions to preserve their value. Domain bounds are
// checked afterwards by the common configuration validation, before startup.
func unmarshalConfiguration(source *viper.Viper, target any) error {
	return source.UnmarshalExact(target, func(options *mapstructure.DecoderConfig) {
		hooks := []mapstructure.DecodeHookFunc{decodePFCPPeers, decodeInterfaceRoles, losslessUnsigned}
		if options.DecodeHook != nil {
			hooks = append(hooks, options.DecodeHook)
		}
		options.DecodeHook = mapstructure.ComposeDecodeHookFunc(hooks...)
	})
}

// Viper enables weak conversion by default, including negative integers and
// booleans to unsigned values. These coercions must not enable release policy
// or change a rule identifier before the application's range checks run.
func losslessUnsigned(from, to reflect.Type, data any) (any, error) {
	if from == nil || to == nil {
		return data, nil
	}
	switch to.Kind() {
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
	default:
		return data, nil
	}
	value := reflect.ValueOf(data)
	invalid := false
	switch value.Kind() {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		signed := value.Int()
		invalid = signed < 0 || reflect.Zero(to).OverflowUint(uint64(signed))
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		invalid = reflect.Zero(to).OverflowUint(value.Uint())
	case reflect.Float32, reflect.Float64:
		number := value.Float()
		invalid = number < 0 || number >= math.Ldexp(1, to.Bits()) || number != math.Trunc(number)
	case reflect.Bool:
		invalid = true
	}
	if invalid {
		return nil, fmt.Errorf("conversion from %s to %s must preserve an unsigned whole number", from, to)
	}
	return data, nil
}

// Decode this nested list before Viper splits comma-separated strings. Use
// the same strict shape for file, environment and command-line inputs.
func decodePFCPPeers(from, to reflect.Type, data any) (any, error) {
	if from == nil || to != reflect.TypeFor[[]PFCPPeerConfig]() {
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
	var peers []PFCPPeerConfig
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&peers); err != nil {
		return nil, fmt.Errorf("pfcp_peers: %w", err)
	}
	if peers == nil || d.InputOffset() != int64(len(bytes.TrimRight(raw, " \t\n\r"))) {
		return nil, fmt.Errorf("pfcp_peers must be a JSON array")
	}
	return peers, nil
}
