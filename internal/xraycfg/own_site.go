package xraycfg

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"xraykeeper/internal/model"
)

// The own site behind REALITY. REALITY passes every visitor without a key on to its target. Here the target
// is an inbound of the same Xray, which reads the name that the visitor asks for: the own domain goes to
// an inbound with its certificate and from there to the web service, everything else goes unopened to the
// target of the server. Xray does this and not the web service, because REALITY needs its target for
// every connection of a user: the VPN must not end with the web service.
const (
	// OwnTarget is the REALITY target, on the loopback of the Xray container. A socket file would do
	// without a port, but Xray 26.3 cannot pass its connections on.
	//
	// The port must be the one of REALITY. REALITY asks its target once, when it starts to listen, how it
	// behaves after the handshake, and Xray starts its inbounds in random order. While the target does not
	// listen yet, its address with this port leads to REALITY itself, which listens on all addresses and
	// passes the question on to its target, so the question goes round until the target listens. On
	// another port it is refused, and REALITY copies its target less well until the next start.
	OwnTarget     = "127.0.0.2:443"
	ownTargetHost = "127.0.0.2"
	ownTargetPort = 443
	// RealityTargetTag is the inbound on it. Its settings have the target of the server.
	RealityTargetTag = "reality-target"
	// OwnSiteTag is the inbound with the certificate of the domain.
	OwnSiteTag = "own-site"
	// Nobody outside the Xray container reaches this one either.
	ownSiteAddress = "127.0.0.1"
	ownSitePort    = 8445
)

func checkOwnSite(spec Spec) error {
	if spec.Role == model.ServerRoleProxy || !includesProfile(spec.EnabledProfiles, model.TransportProfileRealityTCPVision) && !includesProfile(spec.EnabledProfiles, model.TransportProfileXHTTPReality) ||
		includesProfile(spec.EnabledProfiles, model.TransportProfileTLSSelfSNIWeb) {
		return errors.New("the own site behind REALITY needs a vpn server with REALITY on 443/tcp")
	}
	if strings.TrimSpace(spec.Domain) == "" || net.ParseIP(strings.TrimSpace(spec.Domain)) != nil {
		return errors.New("the own site behind REALITY requires a server domain")
	}
	if err := CheckNames(spec.Domain, spec.RealityServerName); err != nil {
		return err
	}
	return CheckTarget(spec.RealityTarget)
}

// CheckNames keeps the own site away from the name that REALITY shows: visitors who ask for that name, and
// REALITY itself, have to reach the target.
func CheckNames(domain, realityServerNames string) error {
	for _, name := range strings.Split(realityServerNames, ",") {
		if strings.EqualFold(strings.Trim(domain, " ."), strings.Trim(name, " .")) {
			return errors.New("the domain of the server is also its REALITY server name; choose another site for REALITY")
		}
	}
	return nil
}

// CheckTarget reports whether the own site can stand next to a REALITY target.
func CheckTarget(target string) error {
	_, _, err := splitTarget(target)
	return err
}

// splitTarget reads a REALITY target as Xray does: a port alone is a service on the same machine.
func splitTarget(target string) (string, int, error) {
	target = strings.TrimSpace(target)
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		host, port = "localhost", target
	}
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil || number == 0 || host == "" {
		return "", 0, fmt.Errorf("the REALITY target %q is not host:port, so the server cannot show its own site too", target)
	}
	return host, int(number), nil
}

func ownSiteInbounds(spec Spec) []any {
	host, port, _ := splitTarget(spec.RealityTarget) // checked before
	site := vlessInboundWithSettings(OwnSiteTag, ownSitePort, []map[string]any{}, map[string]any{
		"network":     "tcp",
		"security":    "tls",
		"tlsSettings": tlsSettings(spec, "http/1.1"),
	}, map[string]any{"fallbacks": []any{map[string]any{"dest": spec.TLSSelfSNIFallbackDest}}})
	site["listen"] = ownSiteAddress
	delete(site, "sniffing")
	return []any{
		map[string]any{
			"tag":      RealityTargetTag,
			"listen":   ownTargetHost,
			"port":     ownTargetPort,
			"protocol": "dokodemo-door",
			"settings": map[string]any{"address": host, "port": port, "network": "tcp"},
			"sniffing": map[string]any{"enabled": true, "destOverride": []string{"tls"}, "routeOnly": true},
		},
		site,
	}
}

func ownSiteOutbounds() []any {
	return []any{
		// The name of the target is resolved by the system, as REALITY itself does.
		map[string]any{"protocol": "freedom", "tag": RealityTargetTag},
		map[string]any{"protocol": "freedom", "tag": OwnSiteTag, "settings": map[string]any{"redirect": net.JoinHostPort(ownSiteAddress, strconv.Itoa(ownSitePort))}},
	}
}

func ownSiteRules(spec Spec) []any {
	return []any{
		map[string]any{"type": "field", "inboundTag": []string{RealityTargetTag}, "domain": []string{"full:" + strings.ToLower(strings.TrimSpace(spec.Domain))}, "outboundTag": OwnSiteTag},
		map[string]any{"type": "field", "inboundTag": []string{RealityTargetTag}, "outboundTag": RealityTargetTag},
	}
}
