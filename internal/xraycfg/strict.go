package xraycfg

import (
	"maps"
	"slices"

	"xraykeeper/internal/model"
)

// FiltersTraffic reports whether a security profile blocks something.
func FiltersTraffic(profile string) bool {
	return profile == SecurityProfileMinimal || profile == SecurityProfileStrict
}

// TorrentOutboundTag is where BitTorrent goes that Xray recognized. It blocks like the outbound "block", and its
// own name lets the agent count these connections.
const TorrentOutboundTag = "block-torrent"

// torPorts are the usual ports of Tor relays, and of its proxy and its browser.
const torPorts = "9001,9030,9050,9051,9150"

// unknownPorts are the ports from 1024 on where an unknown protocol goes nowhere. Open stay the ones of messengers
// (4244, 5222, 5223, 5228-5230, 5242), of calls over TCP (3478-3481) and of the remote desktop (3389).
const unknownPorts = "1024-3388,3390-3477,3482-4243,4245-5221,5224-5227,5231-5241,5243-65535"

// HasStrictRules reports whether the rules of a server are the ones of the strict profile.
func HasStrictRules(rules []map[string]any) bool {
	return slices.ContainsFunc(rules, func(rule map[string]any) bool { return rule["port"] == torPorts && rule["outboundTag"] == "block" })
}

// strictRules block Tor and what looks like encrypted BitTorrent: TCP to a bare address and a high port, in which Xray
// finds no HTTP and no TLS. BitTorrent over UDP is found by its header also when it is encrypted. Routes are where the
// traffic goes that Xray knows; without them it goes out directly.
func strictRules(spec Spec, routes []any) []any {
	rules := []any{
		map[string]any{"type": "field", "domain": []string{"domain:torproject.org", `regexp:\.onion\.?$`}, "outboundTag": "block"},
		map[string]any{"type": "field", "network": "tcp", "port": torPorts, "outboundTag": "block"},
	}
	if spec.Role != model.ServerRoleProxy { // the lists of an entry can come from the operator, without this one
		rules = append(rules, map[string]any{"type": "field", "ip": []string{"geoip:tor"}, "outboundTag": "block"})
	}
	if len(routes) == 0 {
		routes = []any{map[string]any{"type": "field", "inboundTag": profileInboundTags(spec.EnabledProfiles), "outboundTag": "direct"}}
	}
	for _, route := range routes {
		known := maps.Clone(route.(map[string]any))
		known["protocol"] = []string{"http", "tls", "quic"}
		rules = append(rules, known)
	}
	return append(rules, map[string]any{
		"type": "field", "inboundTag": profileInboundTags(spec.EnabledProfiles), "network": "tcp", "port": unknownPorts,
		"ip": []string{"0.0.0.0/0"}, "outboundTag": "block",
	})
}
