package xraycfg

import (
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"xraykeeper/internal/model"
)

var dnsHostName = regexp.MustCompile(`^([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z][a-zA-Z0-9-]*$`)

// CheckDNSServer accepts what Xray takes as a DNS server without a scheme, and encrypted DNS over HTTPS such
// as https://9.9.9.9/dns-query.
func CheckDNSServer(server string) error {
	if !strings.Contains(server, "://") {
		return nil
	}
	u, err := url.Parse(server)
	if err != nil || u.Scheme != "https" {
		return fmt.Errorf("DNS server %q must be an address or start with https://", server)
	}
	host := u.Hostname()
	if _, err := netip.ParseAddr(host); err != nil && !dnsHostName.MatchString(host) {
		return fmt.Errorf("DNS server %q has no valid address after https://", server)
	}
	if port := u.Port(); port != "" {
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			return fmt.Errorf("DNS server %q has no valid port", server)
		}
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || len(u.Path) < 2 {
		return fmt.Errorf("DNS server %q must look like https://9.9.9.9/dns-query", server)
	}
	return nil
}

// needsDNSOutbound reports whether the queries of Xray itself need an outbound of their own. The usual one is
// closed to private addresses, and the operator can choose a DNS server on one. On an entry server everything
// without a route is blocked, so there all queries need it.
func needsDNSOutbound(spec Spec) bool {
	if !FiltersTraffic(spec.SecurityProfile) {
		return false
	}
	return spec.Role == model.ServerRoleProxy || slices.ContainsFunc(spec.ThreatDNSServers, func(server string) bool {
		host := strings.TrimSpace(server)
		if u, err := url.Parse(host); err == nil && u.Scheme == "https" {
			host = u.Hostname()
		}
		addr, err := netip.ParseAddr(host)
		return err != nil || slices.ContainsFunc(privateAddresses, func(private string) bool {
			return netip.MustParsePrefix(private).Contains(addr.Unmap())
		})
	})
}
