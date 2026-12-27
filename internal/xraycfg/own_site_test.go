package xraycfg

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"xraykeeper/internal/model"
)

// The own site adds parts of its own. What the VPN has stays as it is, except where REALITY sends the
// visitors without a key.
func TestOwnSiteChangesNothingElse(t *testing.T) {
	spec := Spec{Domain: "VPN.example.test", RealityPrivateKey: "priv", RealityPublicKey: "pub", ShortIDs: []string{"abcd"}, RealityServerName: "www.example.net", RealityTarget: "www.example.net:443",
		TLSSelfSNICertFile: DefaultTLSSelfSNICertFile, TLSSelfSNIKeyFile: DefaultTLSSelfSNIKeyFile, TLSSelfSNIFallbackDest: DefaultTLSSelfSNIFallbackDest,
		EnabledProfiles: []string{model.TransportProfileRealityTCPVision, model.TransportProfileXHTTPReality},
		Users:           []model.User{{Username: "alice", Email: "alice@global", UUID: "11111111-1111-1111-1111-111111111111", Enabled: true}}}
	render := func() (raw []byte, config map[string]any) {
		t.Helper()
		raw, err := RenderServerJSON(spec)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, &config); err != nil {
			t.Fatal(err)
		}
		return raw, config
	}
	plain, _ := render()
	spec.OwnSite = true
	raw, config := render()
	if !strings.Contains(string(raw), `"full:vpn.example.test"`) || !strings.Contains(string(raw), DefaultTLSSelfSNICertFile) {
		t.Fatalf("no own site:\n%s", raw)
	}

	own := []any{RealityTargetTag, OwnSiteTag}
	drop := func(list any, key string) []any {
		return slices.DeleteFunc(list.([]any), func(item any) bool {
			value := item.(map[string]any)[key]
			if tags, ok := value.([]any); ok && len(tags) == 1 {
				value = tags[0]
			}
			return slices.Contains(own, value)
		})
	}
	config["inbounds"], config["outbounds"] = drop(config["inbounds"], "tag"), drop(config["outbounds"], "tag")
	routing := config["routing"].(map[string]any)
	routing["rules"] = drop(routing["rules"], "inboundTag")
	rest, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	rest = bytes.ReplaceAll(rest, []byte(`"target":"`+OwnTarget+`"`), []byte(`"target":"www.example.net:443"`))
	var before, after any
	_ = json.Unmarshal(plain, &before)
	_ = json.Unmarshal(rest, &after)
	want, _ := json.Marshal(before)
	got, _ := json.Marshal(after)
	if !bytes.Equal(got, want) {
		t.Errorf("the VPN part changed:\n%s\nbefore:\n%s", got, want)
	}
}

func TestOwnSiteNeedsATargetWithAPort(t *testing.T) {
	for target, want := range map[string]string{"www.example.net:443": "www.example.net 443", "[2001:db8::1]:8443": "2001:db8::1 8443", "8443": "localhost 8443",
		"www.example.net": "", "/run/site.sock": "", "www.example.net:0": "", ":443": ""} {
		host, port, err := splitTarget(target)
		if want == "" {
			if err == nil {
				t.Errorf("%q is accepted", target)
			}
		} else if got, _ := json.Marshal([]any{host, port}); err != nil || string(got) != `["`+strings.Replace(want, " ", `",`, 1)+"]" {
			t.Errorf("%q: %s, %v", target, got, err)
		}
	}
}
