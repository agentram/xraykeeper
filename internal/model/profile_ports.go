package model

import (
	"cmp"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strconv"
	"strings"
)

// OwnPortsRelease is the first release that knows ports and keys of a single server.
const OwnPortsRelease = "2.7.0"

// mainPort names the port that REALITY, the TLS profile and the XHTTP profiles behind them share, 443/tcp
// without a choice of the operator.
const mainPort = "main"

// ProfilePorts are the ports of a server that differ from the usual ones: "main=8443,vless-xhttp-plain=23517",
// in the order of the names. An empty value stands for the usual ports.
type ProfilePorts string

func (p ProfilePorts) get(key string) int {
	for _, item := range strings.Split(string(p), ",") {
		if name, port, ok := strings.Cut(item, "="); ok && name == key {
			number, _ := strconv.Atoi(port)
			return number
		}
	}
	return 0
}

func (p ProfilePorts) with(key string, port int) ProfilePorts {
	var items []string
	for _, item := range strings.Split(string(p), ",") {
		if name, _, ok := strings.Cut(item, "="); ok && name != key {
			items = append(items, item)
		}
	}
	if port != 0 {
		items = append(items, key+"="+strconv.Itoa(port))
	}
	slices.Sort(items)
	return ProfilePorts(strings.Join(items, ","))
}

// Validate refuses a value that this program did not write.
func (p ProfilePorts) Validate() error {
	if p == "" {
		return nil
	}
	seen := map[string]bool{}
	for _, item := range strings.Split(string(p), ",") {
		name, port, _ := strings.Cut(item, "=")
		number, err := strconv.Atoi(port)
		if (name != mainPort && NormalizeTransportProfile(name) != name) || seen[name] || err != nil || number < 1 || number > 65535 {
			return fmt.Errorf("profile_ports has an unreadable part %q", item)
		}
		seen[name] = true
	}
	return nil
}

// TransportProfilePort returns the public port of a profile on a server with these profiles and ports.
func TransportProfilePort(enabled []string, ports ProfilePorts, profile string) int {
	key, usual := portKey(enabled, profile)
	return cmp.Or(ports.get(key), usual)
}

// portKey returns the name under which the port of a profile is saved, and its usual port.
func portKey(enabled []string, profile string) (string, int) {
	meta, _ := LookupTransportProfile(profile)
	if meta.Name == TransportProfileXHTTPReality && slices.ContainsFunc(enabled, func(name string) bool {
		return strings.TrimSpace(name) != "" && NormalizeTransportProfile(name) == TransportProfileTLSSelfSNIWeb
	}) {
		return meta.Name, xhttpRealityAltPort
	}
	if meta.Port == 443 && meta.Network() == "tcp" {
		return mainPort, meta.Port
	}
	return meta.Name, meta.Port
}

// MainPort returns the port of REALITY or of the TLS profile.
func (s Server) MainPort() int { return cmp.Or(s.ProfilePorts.get(mainPort), 443) }

// SharesMainPort reports whether the profile is on the port of REALITY or of the TLS profile.
func (s Server) SharesMainPort(profile string) bool {
	key, _ := portKey(s.NormalizedEnabledProfiles(), profile)
	return key == mainPort
}

// randomPorts are the ports for a random choice: above those of known services, and below the range that
// Linux takes for outgoing connections (32768-60999, net.ipv4.ip_local_port_range).
const firstRandomPort, lastRandomPort = 10000, 32767

// reservedPorts belong to XrayKeeper itself or are the old common ports of the XHTTP profiles, which tell
// a stranger what runs there.
var reservedPorts = append([]int{13179, 13180}, takenPorts...)

// takenPorts have another use on the server or inside the container of Xray.
var takenPorts = []int{80, 8444, 8445, 10085, 15443}

// RandomPort chooses a port that is not in taken and has no use of its own on a server.
func RandomPort(taken ...int) (int, error) {
	for {
		n, err := rand.Int(rand.Reader, big.NewInt(lastRandomPort-firstRandomPort+1))
		if err != nil {
			return 0, err
		}
		if port := firstRandomPort + int(n.Int64()); !slices.Contains(taken, port) && !slices.Contains(reservedPorts, port) {
			return port, nil
		}
	}
}

// WithRandomPorts gives the XHTTP profiles without REALITY ports of their own. Those in taken stay free.
func (s Server) WithRandomPorts(taken ...int) (Server, error) {
	taken = append(slices.Clone(taken), s.SSHPort, s.MainPort())
	for _, profile := range []string{TransportProfilePlainXHTTP, TransportProfileVLESSEncXHTTP} {
		s.ProfilePorts = s.ProfilePorts.with(profile, 0)
	}
	for _, profile := range []string{TransportProfilePlainXHTTP, TransportProfileVLESSEncXHTTP} {
		port, err := RandomPort(taken...)
		if err != nil {
			return s, err
		}
		taken = append(taken, port)
		s.ProfilePorts = s.ProfilePorts.with(profile, port)
	}
	return s, nil
}

// WithProfilePort moves a profile to another port. The usual port removes the choice.
func (s Server) WithProfilePort(profile string, port int) (Server, error) {
	profile = NormalizeTransportProfile(profile)
	meta, ok := LookupTransportProfile(profile)
	if !ok || profile == "" {
		return s, errors.New("unknown transport profile")
	}
	if port < 1 || port > 65535 {
		return s, errors.New("a port is a number from 1 to 65535")
	}
	if s.IsProxy() {
		return s, errors.New("an entry server of high availability works only on 443/tcp")
	}
	key, usual := portKey(s.NormalizedEnabledProfiles(), profile)
	if key == mainPort && port != 443 && s.Delivers {
		return s, fmt.Errorf("%s delivers subscriptions on 443/tcp, so %s stays there", s.Name, profile)
	}
	if meta.Network() == "tcp" && port != usual && (port == s.SSHPort || slices.Contains(takenPorts, port)) {
		return s, fmt.Errorf("port %d/tcp has another use on the server", port)
	}
	after := s
	after.ProfilePorts = s.ProfilePorts.with(key, port)
	if port == usual {
		after.ProfilePorts = s.ProfilePorts.with(key, 0)
	}
	return after, after.checkPorts()
}

// checkPorts refuses two enabled profiles on one port, unless they share the main port on purpose.
func (s Server) checkPorts() error {
	used := map[string]string{}
	enabled := s.NormalizedEnabledProfiles()
	if s.MainPort() != 443 && slices.Contains(enabled, TransportProfileTLSSelfSNIWeb) {
		// Its website, its certificate and the renewal of it are there.
		return fmt.Errorf("%s works only on 443/tcp, and this server uses port %d: run `xraykeeper server profile port %s %s 443`", TransportProfileTLSSelfSNIWeb, s.MainPort(), s.Name, TransportProfileRealityTCPVision)
	}
	for _, name := range enabled {
		meta, _ := LookupTransportProfile(name)
		key, _ := portKey(enabled, name)
		public := fmt.Sprintf("%d/%s", s.TransportProfilePort(name), meta.Network())
		if other, taken := used[public]; taken && other != key {
			return fmt.Errorf("two profiles cannot use the same port %s", public)
		}
		used[public] = key
	}
	return nil
}

// WithDeployedPorts takes the ports over from the inbounds of a configuration, by profile.
func (s Server) WithDeployedPorts(ports map[string]int) Server {
	s.ProfilePorts = ""
	for _, name := range s.NormalizedEnabledProfiles() {
		// Only the web service reaches the inbound of this one.
		if name == TransportProfileXHTTPTLS {
			continue
		}
		key, usual := portKey(s.NormalizedEnabledProfiles(), name)
		if port := ports[name]; port != 0 && port != usual {
			s.ProfilePorts = s.ProfilePorts.with(key, port)
		}
	}
	return s
}
