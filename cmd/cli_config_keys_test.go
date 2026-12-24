package main_test

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/gomaja-labs/go-eupf/cli/domain"
	"github.com/gomaja-labs/go-eupf/cmd/config"
)

func typesMatch(server, client reflect.Type) bool {
	if server == nil || client == nil {
		return false
	}
	if server == client {
		return true
	}
	if server.Kind() != client.Kind() {
		return false
	}
	switch server.Kind() {
	case reflect.Slice, reflect.Pointer:
		return typesMatch(server.Elem(), client.Elem())
	case reflect.Map:
		return typesMatch(server.Key(), client.Key()) && typesMatch(server.Elem(), client.Elem())
	case reflect.Struct:
		if server.NumField() != client.NumField() {
			return false
		}
		for i := 0; i < server.NumField(); i++ {
			sf := server.Field(i)
			cf, ok := client.FieldByName(sf.Name)
			if !ok {
				return false
			}
			if sf.Tag.Get("json") != cf.Tag.Get("json") {
				return false
			}
			if ms := sf.Tag.Get("mapstructure"); ms != "" && cf.Tag.Get("yaml") != ms {
				return false
			}
			if !typesMatch(sf.Type, cf.Type) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func TestConfigurationJSONKeysMatchServer(t *testing.T) {
	server := reflect.TypeFor[config.UpfConfig]()
	client := reflect.TypeFor[domain.UpfConfig]()
	keys := map[string]reflect.Type{}
	for i := 0; i < client.NumField(); i++ {
		f := client.Field(i)
		keys[f.Tag.Get("json")] = f.Type
	}
	for i := 0; i < server.NumField(); i++ {
		f := server.Field(i)
		key := f.Tag.Get("json")
		if key == "" || key == "-" {
			continue
		}
		clientField, exists := client.FieldByName(f.Name)
		if !exists || clientField.Tag.Get("yaml") != f.Tag.Get("mapstructure") {
			t.Errorf("server key %s has incorrect CLI backup YAML key", key)
		}
		if !typesMatch(f.Type, keys[key]) {
			t.Errorf("server key %s (%v) missing or wrong type in CLI (%v)", key, f.Type, keys[key])
		}
	}
	wire, err := json.Marshal(config.UpfConfig{
		InterfaceRoles:    map[string][]string{"access": {"n3", "n9"}, "data": {"n6"}},
		ProtectedPrefixes: []string{"192.0.2.0/24", "2001:db8::/64"},
		PfcpPeers: []config.PFCPPeerConfig{{
			NodeID:    "smf.example",
			Addresses: []string{"192.0.2.1"},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	var cli domain.UpfConfig
	if err = json.Unmarshal(wire, &cli); err != nil {
		t.Fatal(err)
	}
	roundtrip, err := json.Marshal(cli)
	if err != nil {
		t.Fatal(err)
	}
	var original, restored map[string]json.RawMessage
	if err = json.Unmarshal(wire, &original); err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(roundtrip, &restored); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(original, restored) {
		t.Errorf("configuration JSON keys changed during CLI round trip")
	}
}
