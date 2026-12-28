package xraycfg

import (
	"encoding/json"
	"slices"
	"testing"

	"xraykeeper/internal/model"
)

func strictRulesOf(t *testing.T, change func(*Spec)) []map[string]any {
	t.Helper()
	spec := privateSpec("26.12.22")
	spec.SecurityProfile = SecurityProfileStrict
	if change != nil {
		change(&spec)
	}
	raw, err := RenderServerJSON(spec)
	if err != nil {
		t.Fatal(err)
	}
	var config struct {
		DNS     map[string]any `json:"dns"`
		Routing struct{ Rules []map[string]any }
	}
	if err := json.Unmarshal(raw, &config); err != nil || config.DNS == nil {
		t.Fatalf("%v, %v", config.DNS, err)
	}
	return config.Routing.Rules
}

// The order matters: what Xray knows has its way before the ports of the rest are closed.
func TestStrictProfile(t *testing.T) {
	for name, one := range map[string]struct {
		change func(*Spec)
		ways   []string
		tor    bool
	}{
		"VPN server": {nil, []string{"direct"}, true},
		"entry": {func(s *Spec) {
			s.Role, s.ProxyPreset, s.RealityPublicKey = model.ServerRoleProxy, model.ProxyPresetRU, "pub"
			s.ProxyRelay = &ProxyRelay{Address: "haproxy", Port: 15443, ServiceUUID: "22222222-2222-2222-2222-222222222222", ServerName: "backend.example.com", PublicKey: "pub", ShortID: "beefcafe"}
		}, []string{"direct", "direct", "foreign-pool"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			rules := strictRulesOf(t, one.change)
			var ways []string
			tor, closed := false, -1
			for i, rule := range rules {
				raw, _ := json.Marshal(rule)
				switch {
				case rule["port"] == unknownPorts:
					closed = i
					if rule["outboundTag"] != "block" || rule["network"] != "tcp" || rule["inboundTag"] == nil {
						t.Errorf("%s", raw)
					}
				case rule["protocol"] != nil && rule["outboundTag"] != TorrentOutboundTag:
					if closed >= 0 {
						t.Errorf("after the closed ports: %s", raw)
					}
					ways = append(ways, rule["outboundTag"].(string))
				}
				tor = tor || slices.Contains(anyStrings(rule["ip"]), "geoip:tor")
			}
			if closed < 0 || !slices.Equal(ways, one.ways) || tor != one.tor {
				t.Errorf("closed at %d, ways %v, list of Tor %t", closed, ways, tor)
			}
			minimal := strictRulesOf(t, func(s *Spec) {
				if one.change != nil {
					one.change(s)
				}
				s.SecurityProfile = SecurityProfileMinimal
			})
			for _, rule := range minimal {
				if raw, _ := json.Marshal(rule); !slices.ContainsFunc(rules, func(other map[string]any) bool {
					same, _ := json.Marshal(other)
					return string(same) == string(raw)
				}) {
					t.Errorf("only in minimal: %s", raw)
				}
			}
		})
	}
}

func anyStrings(value any) (out []string) {
	list, _ := value.([]any)
	for _, one := range list {
		text, _ := one.(string)
		out = append(out, text)
	}
	return out
}
