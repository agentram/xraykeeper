package xraycfg

import (
	"net/netip"
	"slices"
	"strings"

	"xraykeeper/internal/defaults"
	"xraykeeper/internal/model"
)

// privateAddresses are closed to people of the VPN: the containers and the host of the server, its
// provider's network with the metadata service, and ranges that are never on the Internet. They are
// written out because an image or a geoip file can have another idea of "private".
var privateAddresses = []string{
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
	"192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
	"224.0.0.0/3",
	"::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
}

// containerNames are names that only the DNS of Docker knows.
var containerNames = []string{`regexp:^[^.]+\.?$`, "domain:xraykeeper_xraykeeper-net"}

// The first Xray versions with a filter in the freedom outbound, which checks an address after its name
// is resolved. An older name of the setting still works later, but gives a warning.
const (
	freedomFinalRules = "26.5.3"
	freedomFirewall   = "26.12.22"
)

func xrayBefore(version, than string) bool {
	order, ok := defaults.CompareVersions(version, than)
	return ok && order < 0
}

// blockPrivate closes the private addresses in a freedom outbound.
func blockPrivate(outbound map[string]any, xrayVersion string) map[string]any {
	name := "firewall"
	switch {
	case xrayBefore(xrayVersion, freedomFinalRules):
		return outbound // there is no such setting; see privateRules
	case xrayBefore(xrayVersion, freedomFirewall):
		name = "finalRules"
	}
	outbound["settings"].(map[string]any)[name] = []any{map[string]any{"action": "block", "ip": privateAddresses}}
	return outbound
}

// privateRules are the routing rules that close the private addresses, and how routing treats names.
// Routing sees the address that a person asked for. A name reaches it unresolved, so the outbound
// checks names. An Xray without that filter resolves them for routing, on a VPN server only: on an
// entry this would also change which sites go directly.
func privateRules(spec Spec) (rules []any, domainStrategy string) {
	tags := profileInboundTags(spec.EnabledProfiles)
	if hasPrivateDNS(spec) {
		rules = append(rules, map[string]any{"type": "field", "inboundTag": []string{dnsTag}, "outboundTag": dnsTag})
	}
	rules = append(rules, map[string]any{"type": "field", "inboundTag": tags, "ip": privateAddresses, "outboundTag": "block"})
	if !xrayBefore(spec.XrayVersion, freedomFinalRules) {
		return rules, "AsIs"
	}
	rules = append(rules, map[string]any{"type": "field", "inboundTag": tags, "domain": containerNames, "outboundTag": "block"})
	if spec.Role == model.ServerRoleProxy {
		return rules, "AsIs"
	}
	return rules, "IPOnDemand"
}

// dnsTag marks the DNS queries of Xray itself and the outbound for them.
const dnsTag = "dns"

// hasPrivateDNS reports whether the operator chose a DNS server that can be on a private address. Xray may
// reach it, so its queries get an outbound without the filter.
func hasPrivateDNS(spec Spec) bool {
	return spec.SecurityProfile == SecurityProfileMinimal && slices.ContainsFunc(spec.ThreatDNSServers, func(server string) bool {
		addr, err := netip.ParseAddr(strings.TrimSpace(server))
		return err != nil || slices.ContainsFunc(privateAddresses, func(private string) bool {
			return netip.MustParsePrefix(private).Contains(addr.Unmap())
		})
	})
}

// DropPrivate takes the parts out of a configuration that close private addresses, and reports whether
// it had them. What stays is what a version before 2.4 writes.
func DropPrivate(config map[string]any) bool {
	found := false
	is := func(value any, want []string) bool {
		list, _ := value.([]any)
		return len(list) == len(want) && slices.EqualFunc(list, want, func(a any, b string) bool { return a == b })
	}
	routing, _ := config["routing"].(map[string]any)
	rules, _ := routing["rules"].([]any)
	if rules != nil {
		routing["rules"] = slices.DeleteFunc(rules, func(item any) bool {
			rule, _ := item.(map[string]any)
			private := is(rule["ip"], privateAddresses) || is(rule["domain"], containerNames)
			found = found || private
			return private || is(rule["inboundTag"], []string{dnsTag})
		})
		if found {
			routing["domainStrategy"] = "AsIs"
		}
	}
	if dns, _ := config["dns"].(map[string]any); dns["tag"] == dnsTag {
		delete(dns, "tag")
	}
	outbounds, _ := config["outbounds"].([]any)
	config["outbounds"] = slices.DeleteFunc(outbounds, func(item any) bool {
		outbound, _ := item.(map[string]any)
		if settings, _ := outbound["settings"].(map[string]any); settings != nil {
			for _, name := range []string{"firewall", "finalRules"} {
				if _, ok := settings[name]; ok {
					found = true
					delete(settings, name)
				}
			}
		}
		return outbound["tag"] == dnsTag
	})
	return found
}
