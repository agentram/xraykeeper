package xraycfg

import (
	"encoding/json"
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"xraykeeper/internal/model"
)

func privateSpec(version string) Spec {
	return Spec{Role: model.ServerRoleVPN, XrayVersion: version, RealityPrivateKey: "priv", RealityServerName: "www.example.com", RealityTarget: "www.example.com:443",
		ShortIDs: []string{"abcd1234"}, SecurityProfile: SecurityProfileMinimal, ThreatDNSServers: []string{"9.9.9.9"},
		Users: []model.User{{UUID: "11111111-1111-1111-1111-111111111111", Email: "u@example.com", Enabled: true}}}
}

func renderMap(t *testing.T, spec Spec) map[string]any {
	t.Helper()
	raw, err := RenderServerJSON(spec)
	if err != nil {
		t.Fatal(err)
	}
	var config map[string]any
	if err := json.Unmarshal(raw, &config); err != nil {
		t.Fatal(err)
	}
	return config
}

func outboundSettings(config map[string]any, tag string) map[string]any {
	for _, item := range config["outbounds"].([]any) {
		if outbound := item.(map[string]any); outbound["tag"] == tag {
			settings, _ := outbound["settings"].(map[string]any)
			return settings
		}
	}
	return nil
}

func TestPrivateAddressesAreClosedForEveryXray(t *testing.T) {
	for _, test := range []struct{ version, filter, strategy string }{
		{"26.3.27", "", "IPOnDemand"},
		{"26.4.25", "", "IPOnDemand"},
		{"26.5.3", "finalRules", "AsIs"},
		{"26.7.28", "finalRules", "AsIs"},
		{"26.12.22", "firewall", "AsIs"},
		{"latest", "firewall", "AsIs"},
		{"", "firewall", "AsIs"},
	} {
		config := renderMap(t, privateSpec(test.version))
		routing := config["routing"].(map[string]any)
		rule := routing["rules"].([]any)[1].(map[string]any)
		if len(rule["ip"].([]any)) != len(privateAddresses) || rule["outboundTag"] != "block" || routing["domainStrategy"] != test.strategy {
			t.Errorf("Xray %s: rule %v, names %v", test.version, rule, routing["domainStrategy"])
		}
		direct := outboundSettings(config, "direct")
		for _, name := range []string{"finalRules", "firewall"} {
			if _, ok := direct[name]; ok != (name == test.filter) {
				t.Errorf("Xray %s: outbound has %s: %v", test.version, name, ok)
			}
		}
	}
}

// The presets of an entry server send private addresses directly, and the entry has to reach HAProxy.
func TestPrivateAddressesOnAnEntryServer(t *testing.T) {
	for _, version := range []string{"26.3.27", "26.12.22"} {
		spec := privateSpec(version)
		spec.Role, spec.ProxyPreset, spec.RealityPublicKey = model.ServerRoleProxy, model.ProxyPresetRU, "pub"
		spec.ProxyRelay = &ProxyRelay{Address: "haproxy", Port: 15443, ServiceUUID: "22222222-2222-2222-2222-222222222222", ServerName: "backend.example.com", PublicKey: "pub", ShortID: "beefcafe"}
		config := renderMap(t, spec)
		routing := config["routing"].(map[string]any)
		rules := routing["rules"].([]any)
		first := func(find func(rule map[string]any) bool) int {
			return slices.IndexFunc(rules, func(item any) bool { return find(item.(map[string]any)) })
		}
		closed := first(func(rule map[string]any) bool {
			ips, _ := rule["ip"].([]any)
			return rule["outboundTag"] == "block" && len(ips) == len(privateAddresses)
		})
		direct := first(func(rule map[string]any) bool { return rule["outboundTag"] == "direct" })
		if closed < 0 || direct < 0 || closed > direct || routing["domainStrategy"] != "AsIs" {
			t.Errorf("Xray %s: rule %d closes private addresses and rule %d sends them directly, names %v", version, closed, direct, routing["domainStrategy"])
		}
		if relay := outboundSettings(config, "foreign-pool"); relay == nil || relay["firewall"] != nil || relay["finalRules"] != nil {
			t.Errorf("the way to HAProxy has a filter: %v", relay)
		}
	}
}

func TestPrivateDNSServerStaysReachable(t *testing.T) {
	for server, private := range map[string]bool{"9.9.9.9": false, "10.0.0.53": true, "172.17.0.1": true, "localhost": true, "2620:fe::fe": false, "fd00::53": true,
		"https://9.9.9.9/dns-query": false, "https://10.0.0.53/dns-query": true, "https://dns.example.net/dns-query": true} {
		spec := privateSpec("26.12.22")
		spec.ThreatDNSServers = []string{"9.9.9.9", server}
		config := renderMap(t, spec)
		rule := config["routing"].(map[string]any)["rules"].([]any)[1].(map[string]any)
		settings := outboundSettings(config, dnsTag)
		if tagged := config["dns"].(map[string]any)["tag"] == dnsTag; tagged != private || (rule["outboundTag"] == dnsTag) != private || (settings != nil) != private {
			t.Errorf("%s: tag %v, rule %v, outbound %v", server, tagged, rule, settings)
		}
		if settings["firewall"] != nil {
			t.Errorf("%s: the outbound for DNS has the filter", server)
		}
	}
}

// An entry server blocks what has no route, and its direct sites need names.
func TestEntryServerCanResolveNames(t *testing.T) {
	spec := privateSpec("26.12.22")
	spec.Role, spec.ProxyPreset, spec.RealityPublicKey = model.ServerRoleProxy, model.ProxyPresetRU, "pub"
	spec.ProxyRelay = &ProxyRelay{Address: "haproxy", Port: 15443, ServiceUUID: "22222222-2222-2222-2222-222222222222", ServerName: "backend.example.com", PublicKey: "pub", ShortID: "beefcafe"}
	config := renderMap(t, spec)
	rule := config["routing"].(map[string]any)["rules"].([]any)[1].(map[string]any)
	if config["dns"].(map[string]any)["tag"] != dnsTag || rule["outboundTag"] != dnsTag || outboundSettings(config, dnsTag) == nil {
		t.Errorf("the queries of an entry have no way out: %v, %v", config["dns"], rule)
	}
}

func TestCheckDNSServer(t *testing.T) {
	for server, good := range map[string]bool{
		"9.9.9.9": true, "localhost": true, "https://9.9.9.9/dns-query": true, "https://dns.example.net/dns-query": true,
		"https://dns.example.net:8443/dns-query": true, "https://[2620:fe::fe]/dns-query": true,
		"https://9.9.9.9": false, "https://9.9.9.9/": false, "https:///dns-query": false, "http://9.9.9.9/dns-query": false,
		"tcp://9.9.9.9": false, "https+local://9.9.9.9/dns-query": false, "https://user@9.9.9.9/dns-query": false,
		"https://9.9.9.9:0/dns-query": false, "https://9.9.9.9/dns-query?key=1": false, "https://bad host/dns-query": false,
	} {
		if err := CheckDNSServer(server); (err == nil) != good {
			t.Errorf("%s: %v", server, err)
		}
	}
}

func TestPrivateAddresses(t *testing.T) {
	for address, private := range map[string]bool{"127.0.0.1": true, "172.18.0.1": true, "169.254.169.254": true, "192.0.2.2": true, "100.100.100.200": true, "255.255.255.255": true, "::1": true, "fe80::1": true, "fd00:ec2::254": true,
		"1.1.1.1": false, "192.31.196.3": false, "2606:4700::1111": false} {
		if got := slices.ContainsFunc(privateAddresses, func(p string) bool { return netip.MustParsePrefix(p).Contains(netip.MustParseAddr(address)) }); got != private {
			t.Errorf("%s: %v", address, got)
		}
	}
}

func TestDropPrivate(t *testing.T) {
	for _, version := range []string{"26.3.27", "26.7.28", "26.12.22"} {
		spec := privateSpec(version)
		spec.ThreatDNSServers = []string{"10.0.0.53"}
		config := renderMap(t, spec)
		if !DropPrivate(config) || DropPrivate(config) {
			t.Fatalf("Xray %s: the rules are not found, or found again", version)
		}
		routing := config["routing"].(map[string]any)
		for _, item := range routing["rules"].([]any) {
			if rule := item.(map[string]any); rule["outboundTag"] == dnsTag || reflect.DeepEqual(rule["inboundTag"], []any{"vless-reality"}) && rule["ip"] != nil {
				t.Errorf("Xray %s: rule %v stays", version, rule)
			}
		}
		if len(config["outbounds"].([]any)) != 3 || routing["domainStrategy"] != "AsIs" || config["dns"].(map[string]any)["tag"] != nil || len(outboundSettings(config, "direct")) != 1 {
			t.Errorf("Xray %s: more stays: %v", version, config)
		}
	}
}
