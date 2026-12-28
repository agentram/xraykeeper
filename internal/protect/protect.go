package protect

import (
	"cmp"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// Facts is what a server says about its protection. A part that could not be read has Known unset,
// and its other fields mean nothing.
type Facts struct {
	// Root is set when the facts were read with administrator rights.
	Root      bool
	SSH       SSH
	Firewall  Firewall
	Updates   Updates
	Memory    Memory
	Conntrack Conntrack
	System    System
	// Operator is the address of this computer as the server sees it.
	Operator netip.Addr
	// Listeners are the ports in use, sorted by port.
	Listeners      []Listener
	ListenersKnown bool
	// Systemd is set when the server can start a timer that takes a change back.
	Systemd bool
	// Unfinished is empty, Running, Left or Settled.
	Unfinished string
	// SwapFile is set when /swapfile exists, whether it is in use or not.
	SwapFile bool
	// DiskFree is the free space of the root file system in KiB, or 0 when it is not known.
	DiskFree int64
	// Tunnels are the network interfaces of other VPNs, when the server forwards traffic.
	Tunnels []string
}

// The states of an earlier protection that did not end.
const (
	Running = "running"   // the server waits for its end, or takes it back now
	Left    = "left"      // nothing on the server takes it back any more
	Settled = "confirmed" // it stays, and only its saved files are left
)

// SSH is the configuration of sshd, from sshd -T. That reads the files as they are now; a running sshd uses
// what they were at its last start or reload. Match blocks are not part of it.
type SSH struct {
	Known bool
	// Ports are the ports where sshd or its socket unit listens.
	Ports []int
	// SessionPort is the port of the server in the connection that read the facts, or 0. It is known
	// without administrator rights, and differs from Ports behind a port forwarding.
	SessionPort int
	// PasswordLogin is set when a password alone is enough to log in.
	PasswordLogin bool
	// SlowsGuessing is set when sshd itself refuses an address for a while after wrong passwords (OpenSSH 9.8).
	SlowsGuessing bool
	// RootLogin is the value of PermitRootLogin, for example "without-password".
	RootLogin string
	// ConfigPorts are the ports in the settings of sshd, and empty when a socket unit listens instead.
	ConfigPorts []int
	// Unit is the unit of systemd that runs sshd now, or empty.
	Unit string
	// LoadedKnown is set when the server told which files changed after sshd read them, which are in NotLoaded.
	LoadedKnown bool
	NotLoaded   []string
	// PasswordMatches are the Match lines of the blocks that turn a login with a password on.
	MatchesKnown    bool
	PasswordMatches []string
}

// Firewall is the firewall of the server itself, not the one of the provider.
type Firewall struct {
	Known        bool
	UFWInstalled bool
	UFWActive    bool
	// DefaultIncoming is what an active UFW does with a port that no rule names: "deny", "reject" or "allow".
	DefaultIncoming string
	// Ours is set when Protect turned UFW on.
	Ours bool
	// Rules are the rules of UFW in their order, also while UFW is off.
	Rules []Rule
	// Other names a firewall other than UFW that closes the server, or is empty.
	Other string
}

// On reports whether something closes the ports that nobody opened.
func (f Firewall) On() bool {
	return f.Other != "" || f.UFWActive && f.DefaultIncoming != "allow"
}

// Opens reports whether a rule of UFW lets everyone reach the port. The first rule that fits decides.
func (f Firewall) Opens(port int, network string) bool {
	for _, rule := range f.Rules {
		if rule.fits(port, network) {
			return rule.Action == "allow" || rule.Action == "limit"
		}
	}
	return false
}

// Rule is one rule of UFW.
type Rule struct {
	// Text is the rule as `ufw show added` prints it.
	Text   string
	Action string // allow, limit, deny or reject
	Ports  []PortRange
	// Network is "tcp" or "udp", or empty for both.
	Network string
	// Everyone is set when the rule is for incoming connections from every address, to every address
	// and interface of the server. Only such rules count for Opens.
	Everyone bool
	// Narrow is set when the rule names a port for incoming connections, but only for some addresses or
	// interfaces.
	Narrow bool
	// Ours is set for the rules that Protect made.
	Ours bool
}

// PortRange is a range of ports; a single port has the same First and Last.
type PortRange struct{ First, Last int }

func (r Rule) fits(port int, network string) bool { return r.Everyone && r.names(port, network) }

func (r Rule) names(port int, network string) bool {
	if r.Network != "" && r.Network != network {
		return false
	}
	return slices.ContainsFunc(r.Ports, func(p PortRange) bool { return p.First <= port && port <= p.Last })
}

// Updates tells whether security updates install themselves.
type Updates struct {
	Known     bool
	Installed bool // the package unattended-upgrades is there
	Automatic bool // it is there, turned on and started by the timers
	Masked    bool // somebody made sure that a timer cannot start
}

// Memory holds sizes in KiB.
type Memory struct {
	Known       bool
	Total, Swap int64
}

// LittleMemory is the size in KiB below which a server needs swap: updates and the start of all services take
// more for a while. Servers with 1 GB are below it, those with 2 GB are not.
const LittleMemory = 1536 * 1024

// NeedsSwap reports whether the server has little memory and no swap.
func (m Memory) NeedsSwap() bool { return m.Known && m.Total < LittleMemory && m.Swap == 0 }

// Conntrack is the table of tracked connections. New connections are dropped when it is full.
type Conntrack struct {
	Known        bool
	Count, Limit int64
}

// Percent is how full the table is.
func (c Conntrack) Percent() int64 {
	if c.Limit <= 0 {
		return 0
	}
	return c.Count * 100 / c.Limit
}

// Listener is a TCP or UDP port that a program listens on.
type Listener struct {
	Network string // "tcp" or "udp"
	Address string // without brackets and interface; "*" is every address
	Port    int
	// Process is the name of the program, or empty without administrator rights. Ports of containers
	// belong to docker-proxy, and UFW does not filter them.
	Process string
}

// Public reports whether the port can be reached from other computers.
func (l Listener) Public() bool {
	addr, err := netip.ParseAddr(l.Address)
	return err != nil || !addr.IsLoopback()
}

// Parse reads the output of Script. It returns false when the script did not finish.
func Parse(output string) (Facts, bool) {
	one := map[string]string{}
	many := map[string][]string{}
	for line := range strings.Lines(output) {
		key, value, found := strings.Cut(strings.TrimSpace(line), "=")
		if !found {
			continue
		}
		one[key] = printable(value)
		many[key] = append(many[key], one[key])
	}
	if one["END"] != "1" {
		return Facts{}, false
	}
	facts := Facts{
		Root:           one["ROOT"] == "1",
		SSH:            parseSSH(one, many),
		Firewall:       parseFirewall(one, many),
		Updates:        parseUpdates(one, many),
		ListenersKnown: one["LISTEN_READ"] == "1",
		Listeners:      parseListeners(many["LISTEN"]),
		Systemd:        one["SYSTEMD"] == "1",
		Unfinished:     one["UNFINISHED"],
		SwapFile:       one["SWAPFILE"] == "1",
		System:         parseSystem(one, many),
		Operator:       parseOperator(one["SSH_CONNECTION"]),
	}
	facts.DiskFree, _ = number(one["DISK_FREE"])
	if one["IP_FORWARD"] == "1" {
		facts.Tunnels = many["TUNNEL"]
	}
	total, okTotal := number(one["MemTotal"])
	swap, okSwap := number(one["SwapTotal"])
	facts.Memory = Memory{Known: okTotal && okSwap, Total: total, Swap: swap}
	count, okCount := number(one["CONNTRACK_count"])
	limit, okLimit := number(one["CONNTRACK_max"])
	facts.Conntrack = Conntrack{Known: okCount && okLimit && limit > 0, Count: count, Limit: limit}
	return facts, true
}

// printable drops control characters: a program chooses its own name, and it ends up in a terminal.
func printable(s string) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return ' '
		}
		return r
	}, s))
}

func number(s string) (int64, bool) {
	n, err := strconv.ParseInt(s, 10, 64)
	return n, err == nil
}

// socketPort finds the port in a line like "Listen=0.0.0.0:22 (Stream)".
var socketPort = regexp.MustCompile(`:(\d+) \(Stream\)`)

func parseSSH(one map[string]string, many map[string][]string) SSH {
	ssh := SSH{
		Unit:            one["SSH_UNIT"],
		LoadedKnown:     one["SSH_LOADED_READ"] == "1",
		NotLoaded:       many["SSH_NEWER"],
		MatchesKnown:    one["SSH_MATCH_READ"] == "1",
		PasswordMatches: slices.DeleteFunc(slices.Clone(many["SSH_MATCH"]), func(line string) bool { return line == "" }),
	}
	if fields := strings.Fields(one["SSH_CONNECTION"]); len(fields) == 4 {
		ssh.SessionPort, _ = strconv.Atoi(fields[3])
	}
	if one["SSHD_READ"] != "1" {
		return ssh
	}
	addPort := func(text string) {
		if port, err := strconv.Atoi(text); err == nil && !slices.Contains(ssh.Ports, port) {
			ssh.Ports = append(ssh.Ports, port)
		}
	}
	values := map[string]string{}
	for _, line := range many["SSHD"] {
		key, value, _ := strings.Cut(line, " ")
		if key == "listenaddress" {
			// Each address comes with its port; the lines "port" can name one that is not used.
			if _, port, err := net.SplitHostPort(value); err == nil {
				addPort(port)
			}
		}
		if _, seen := values[key]; !seen {
			values[key] = value
		}
	}
	ssh.ConfigPorts = slices.Clone(ssh.Ports)
	for _, line := range many["SSH_SOCKET"] {
		for _, match := range socketPort.FindAllStringSubmatch(line, -1) {
			addPort(match[1])
			// The socket listens, so a port in the settings of sshd means nothing.
			ssh.ConfigPorts = nil
		}
	}
	slices.Sort(ssh.Ports)
	ssh.Known = values["passwordauthentication"] != "" && len(ssh.Ports) > 0
	ssh.RootLogin = values["permitrootlogin"]
	ssh.PasswordLogin = passwordIsEnough(values)
	penalties := values["persourcepenalties"]
	ssh.SlowsGuessing = penalties != "" && penalties != "no"
	return ssh
}

// passwordIsEnough reports whether one of the allowed ways to log in needs nothing but a password. The
// keyboard-interactive way asks for it through PAM.
func passwordIsEnough(sshd map[string]string) bool {
	enabled := map[string]bool{
		"password":             sshd["passwordauthentication"] == "yes",
		"keyboard-interactive": sshd["kbdinteractiveauthentication"] == "yes" && sshd["usepam"] != "no",
	}
	methods := strings.Fields(sshd["authenticationmethods"])
	if len(methods) == 0 || methods[0] == "any" {
		return enabled["password"] || enabled["keyboard-interactive"]
	}
	return slices.ContainsFunc(methods, func(way string) bool {
		for step := range strings.SplitSeq(way, ",") {
			name, _, _ := strings.Cut(step, ":")
			if !enabled[name] {
				return false
			}
		}
		return true
	})
}

func parseFirewall(one map[string]string, many map[string][]string) Firewall {
	f := Firewall{UFWInstalled: one["UFW"] == "1", Ours: one["UFW_OURS"] == "1"}
	ufwRead := !f.UFWInstalled && one["UFW"] == "0"
	if one["UFW_STATUS_READ"] == "1" {
		for _, line := range many["UFW_STATUS"] {
			if state, ok := strings.CutPrefix(line, "Status: "); ok {
				ufwRead, f.UFWActive = true, state == "active"
			}
			if policy, ok := strings.CutPrefix(line, "Default: "); ok {
				f.DefaultIncoming, _, _ = strings.Cut(policy, " ")
			}
		}
	}
	for _, line := range many["UFW_RULE"] {
		if rule, ok := parseRule(line); ok {
			f.Rules = append(f.Rules, rule)
		}
	}
	switch {
	case f.UFWActive:
	case one["FIREWALLD"] == "1":
		f.Other = "firewalld"
	case slices.ContainsFunc(many["IPTABLES"], closesInput):
		f.Other = "iptables"
	case one["NFT_CLOSED"] == "1":
		f.Other = "nftables"
	}
	// Without a look at the rules of the kernel nobody knows whether something else closes the ports.
	kernelRead := one["IPTABLES_READ"] == "1" || one["NFT_READ"] == "1"
	f.Known = f.On() || ufwRead && (f.UFWActive || kernelRead)
	return f
}

// closesInput reports whether a line of `iptables -S INPUT` refuses everything that no rule allowed.
func closesInput(line string) bool {
	fields := strings.Fields(line)
	if len(fields) < 3 || fields[1] != "INPUT" {
		return false
	}
	target := fields[len(fields)-1]
	switch {
	case fields[0] == "-P":
		return target == "DROP"
	case fields[0] == "-A" && fields[2] == "-j" && len(fields) > 3:
		return fields[3] == "DROP" || fields[3] == "REJECT"
	}
	return false
}

// ufwApps are the application names of UFW that open ports of ours. UFW prints a rule with the name.
var ufwApps = map[string]string{"OpenSSH": "22/tcp", "SSH": "22/tcp", "WWW": "80/tcp", "WWW Secure": "443/tcp", "WWW Full": "80,443/tcp"}

// parseRule reads a line of `ufw show added`, for example "ufw allow 22/tcp" or
// "ufw allow in on eth0 from 192.0.2.0/24 to any port 443 proto tcp comment 'office'".
func parseRule(line string) (Rule, bool) {
	text, found := strings.CutPrefix(line, "ufw ")
	if !found {
		return Rule{}, false
	}
	rule := Rule{Text: line, Everyone: true}
	text, comment, _ := strings.Cut(text, " comment '")
	rule.Ours = comment == ruleComment+"'"
	incoming := true
	words := strings.Fields(text)
	if len(words) > 0 && words[0] == "route" {
		// Forwarded traffic, not connections to the server.
		rule.Everyone, incoming, words = false, false, words[1:]
	}
	if len(words) == 0 || !slices.Contains([]string{"allow", "limit", "deny", "reject"}, words[0]) {
		return Rule{}, false
	}
	rule.Action, words = words[0], words[1:]
	target := ""
	full, source := false, false
	for i := 0; i < len(words); i++ {
		next := ""
		if i+1 < len(words) {
			next = words[i+1]
		}
		switch words[i] {
		case "in", "log", "log-all":
		case "out":
			rule.Everyone, incoming = false, false
		case "on":
			rule.Everyone = false
			i++
		case "from", "to":
			full, source = true, words[i] == "from"
			if next != "any" {
				rule.Everyone = false
			}
			i++
		case "port", "app":
			if source {
				rule.Everyone = false // a port of the other side
			} else {
				target = next
			}
			i++
		case "proto":
			rule.Network = next
			i++
		default:
			if !full {
				target = strings.TrimSpace(target + " " + words[i])
			}
		}
	}
	target = cmp.Or(ufwApps[strings.Trim(target, "'\"")], target)
	ports, network, _ := strings.Cut(target, "/")
	rule.Network = cmp.Or(network, rule.Network)
	switch {
	case ports == "" && full:
		rule.Ports = []PortRange{{1, 65535}}
	default:
		for part := range strings.SplitSeq(ports, ",") {
			first, last, isRange := strings.Cut(part, ":")
			from, err := strconv.Atoi(first)
			if err != nil {
				continue // an application that is not known here
			}
			to := from
			if isRange {
				if to, err = strconv.Atoi(last); err != nil {
					continue
				}
			}
			rule.Ports = append(rule.Ports, PortRange{from, to})
		}
		rule.Narrow = incoming && !rule.Everyone
	}
	return rule, true
}

func parseUpdates(one map[string]string, many map[string][]string) Updates {
	periodic := map[string]string{}
	for _, line := range many["PERIODIC"] {
		name, value, _ := strings.Cut(line, " ")
		periodic[name] = value
	}
	on := func(name string) bool { return periodic[name] != "" && periodic[name] != "0" }
	u := Updates{Known: one["APT"] == "1", Installed: one["UNATTENDED"] == "1"}
	u.Automatic = u.Installed && on("Unattended-Upgrade") && on("Update-Package-Lists") && periodic["Enable"] != "0"
	for _, line := range many["TIMER"] {
		// Another answer, or none, says nothing about the timer.
		_, state, _ := strings.Cut(line, " ")
		masked := strings.HasPrefix(state, "masked")
		if state == "disabled" || masked {
			u.Automatic = false
		}
		u.Masked = u.Masked || masked
	}
	return u
}

// processName finds the first program in a line like `users:(("sshd",pid=1,fd=3))`.
var processName = regexp.MustCompile(`users:\(\("([^"]*)"`)

func parseListeners(lines []string) []Listener {
	var listeners []Listener
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) < 6 || fields[0] != "tcp" && fields[0] != "udp" {
			continue
		}
		colon := strings.LastIndex(fields[4], ":")
		if colon < 0 {
			continue
		}
		port, err := strconv.Atoi(fields[4][colon+1:])
		if err != nil {
			continue
		}
		address, _, _ := strings.Cut(strings.Trim(fields[4][:colon], "[]"), "%")
		listener := Listener{Network: fields[0], Address: strings.Trim(address, "[]"), Port: port}
		if match := processName.FindStringSubmatch(line); match != nil {
			listener.Process = match[1]
		}
		if !slices.Contains(listeners, listener) {
			listeners = append(listeners, listener)
		}
	}
	slices.SortStableFunc(listeners, func(a, b Listener) int { return cmp.Compare(a.Port, b.Port) })
	return listeners
}
