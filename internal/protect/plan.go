package protect

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// The parts of a protection, in the order in which a plan shows them.
const (
	PartSSH      = "ssh"
	PartFirewall = "firewall"
	PartUpdates  = "updates"
	PartSwap     = "swap"
	PartSystem   = "system"
)

// Parts lists all of them.
var Parts = []string{PartSSH, PartFirewall, PartUpdates, PartSwap, PartSystem}

// Port is a port that the firewall opens.
type Port struct {
	Number  int    `json:"port"`
	Network string `json:"network"` // tcp or udp
}

func (p Port) String() string { return fmt.Sprintf("%d/%s", p.Number, p.Network) }

// ParsePort reads a port like "8443/tcp".
func ParsePort(text string) (Port, error) {
	number, network, _ := strings.Cut(strings.TrimSpace(text), "/")
	n, err := strconv.Atoi(number)
	if err != nil || n < 1 || n > 65535 || network != "tcp" && network != "udp" {
		return Port{}, fmt.Errorf("%q is not a port; write it like 8443/tcp or 51820/udp", text)
	}
	return Port{n, network}, nil
}

// Options is what the program and the operator add to the facts of a server.
type Options struct {
	SSHPort int    // of the saved server; the port in front of a port forwarding can differ from the one of sshd
	Ports   []Port // of the connection profiles and of the certificate
	Allow   []Port // that the operator wants to keep open
	Skip    []string
	// NoKeyLogin is set when a new connection with nothing but the key did not work.
	NoKeyLogin bool
}

// State says what happens, or happened, to a part.
type State string

const (
	Ready   State = "ready"   // nothing to do
	Planned State = "planned" // changes
	Skipped State = "skipped" // the operator left it out
	Kept    State = "kept"    // cannot be changed safely, so it stays as it is
	Done    State = "done"
	Failed  State = "failed"
)

// Step is one part of a plan.
type Step struct {
	Part  string `json:"part"`
	State State  `json:"state"`
	Text  string `json:"text"`
	// Next is what the operator can do about a part that stays as it is or failed.
	Next string `json:"next,omitempty"`
	// Settings are the single settings of the part "system".
	Settings []Setting `json:"settings,omitempty"`
}

// Closing is a port in use that nobody reaches any more once the firewall is on.
type Closing struct {
	Port
	Process string `json:"process,omitempty"`
}

// Plan is what a protection of one server would do.
type Plan struct {
	Steps  []Step    `json:"steps"`
	Closes []Closing `json:"closes,omitempty"`
	Notes  []string  `json:"notes,omitempty"`

	rules   []Port // to add to UFW
	turnOn  bool   // UFW is off, or lets in everything
	facts   Facts
	options Options
}

// Step returns the step of a part.
func (p Plan) Step(part string) Step {
	i := slices.IndexFunc(p.Steps, func(s Step) bool { return s.Part == part })
	if i < 0 {
		return Step{Part: part}
	}
	return p.Steps[i]
}

// Changes reports whether one of the parts would change; without parts, whether anything would.
func (p Plan) Changes(parts ...string) bool {
	return slices.ContainsFunc(p.Steps, func(s Step) bool {
		return s.State == Planned && (len(parts) == 0 || slices.Contains(parts, s.Part))
	})
}

// Installs reports whether a part needs a package that the server lacks.
func (p Plan) Installs(part string) bool {
	return p.Changes(part) && (part == PartFirewall && !p.facts.Firewall.UFWInstalled || part == PartUpdates && !p.facts.Updates.Installed)
}

// Guarded reports whether the plan can lock the operator out. Such a change needs a timer that takes it
// back and a new connection that stops the timer.
func (p Plan) Guarded() bool { return p.Changes(PartSSH, PartFirewall) }

const noRoot = "reading and changing it needs administrator rights"

// NewPlan compares the facts with a protected server. A part with a fact that is not known stays as it is.
func NewPlan(facts Facts, options Options) Plan {
	plan := Plan{facts: facts, options: options}
	for _, part := range Parts {
		step := Step{State: Kept}
		switch {
		case slices.Contains(options.Skip, part):
			step = Step{State: Skipped, Text: "left out"}
		case !facts.Root:
			step.Text, step.Next = noRoot, "Log in as root, or give the SSH user passwordless sudo."
		case part == PartSSH:
			step = plan.ssh(options)
		case part == PartFirewall:
			step = plan.firewall(options)
		case part == PartUpdates:
			step = plan.updates()
		case part == PartSwap:
			step = plan.swap()
		case part == PartSystem:
			// SSH was judged before: a login with a password that stays on needs somebody who stops guessing.
			stays := facts.SSH.PasswordLogin && plan.Step(PartSSH).State != Planned
			step = plan.system(stays || len(facts.SSH.PasswordMatches) > 0)
		}
		step.Part = part
		plan.Steps = append(plan.Steps, step)
	}
	if note := facts.SSH.matchNote(); note != "" && plan.Step(PartSSH).State != Skipped {
		plan.Notes = append(plan.Notes, note)
	}
	if plan.Step(PartFirewall).State != Planned {
		plan.rules, plan.turnOn, plan.Closes = nil, false, nil
	}
	return plan
}

// Again makes the same plan for newer facts.
func (p Plan) Again(facts Facts) Plan { return NewPlan(facts, p.options) }

func ready(text string) Step      { return Step{State: Ready, Text: text} }
func planned(text string) Step    { return Step{State: Planned, Text: text} }
func kept(text, next string) Step { return Step{State: Kept, Text: text, Next: next} }

// guardProblem says why a change that can lock out is not possible on this server.
func (p *Plan) guardProblem(options Options) (Step, bool) {
	switch {
	case !p.facts.Systemd:
		return kept("the server has no systemd, so nothing there could take back a change that locks you out", "Follow the steps by hand: "+guide), true
	case options.NoKeyLogin:
		return kept("a new connection with nothing but your SSH key did not work, so this could lock you out",
			"Check it with `ssh -o ControlPath=none -o PreferredAuthentications=publickey <user>@<server>`. Add your key with `ssh-copy-id`, save its file with `xraykeeper server set-ssh <server> --ssh-identity <private key>`, then run the command again."), true
	}
	return Step{}, false
}

func (p *Plan) ssh(options Options) Step {
	ssh := p.facts.SSH
	switch {
	case !ssh.Known:
		return kept("the settings of sshd could not be read", "")
	case !ssh.PasswordLogin && len(ssh.NotLoaded) > 0:
		return kept("the settings of sshd turn passwords off, but sshd did not read them since they changed ("+strings.Join(ssh.NotLoaded, ", ")+")", loadSettings)
	case !ssh.PasswordLogin:
		return ready("a password is not enough to log in")
	}
	if step, stop := p.guardProblem(options); stop {
		return step
	}
	if step, stop := p.sshNotLoaded(); stop {
		return step
	}
	who := ""
	if ssh.MatchesKnown && len(ssh.PasswordMatches) == 0 {
		who = ", for every account"
	}
	return planned("turn off logins with a password" + who + "; keys work as before, and the port stays " + portList(sshPorts(p.facts, 0)))
}

const loadSettings = "Look at the settings with `sudo sshd -T`. Load them with `sudo systemctl reload ssh` while a second login stays open, check a new login, then run the command again."

// sshNotLoaded finds settings of sshd that somebody wrote and never loaded. Our reload would make them active,
// and a return of our own file would not take them back.
func (p *Plan) sshNotLoaded() (Step, bool) {
	ssh := p.facts.SSH
	switch {
	case ssh.Unit == "":
		return kept("sshd is not a running service of systemd here, so it could not be told to read its settings again", "Follow the steps by hand: "+guide), true
	case strings.HasSuffix(ssh.Unit, ".service") && !ssh.LoadedKnown:
		return kept("the server does not tell when sshd last read its settings", ""), true
	case len(ssh.NotLoaded) > 0:
		return kept("the settings of sshd changed after it last read them ("+strings.Join(ssh.NotLoaded, ", ")+"), and this command would make that change active, too", loadSettings), true
	case !p.facts.ListenersKnown:
		return kept("the ports in use could not be read, so nobody knows whether sshd uses its settings", ""), true
	}
	for _, port := range ssh.ConfigPorts {
		if !slices.ContainsFunc(p.facts.Listeners, func(l Listener) bool { return l.Network == "tcp" && l.Port == port }) {
			return kept(fmt.Sprintf("the settings of sshd name port %d, but nothing listens there, so sshd does not use them yet", port), loadSettings), true
		}
	}
	return Step{}, false
}

// Unfinished reports whether an earlier change waits to be confirmed or taken back, so that a run is needed
// even when every part is in force.
func (p Plan) Unfinished() bool { return p.facts.Unfinished != "" }

// matchNote tells about passwords that stay on for some logins.
func (s SSH) matchNote() string {
	if len(s.PasswordMatches) == 0 {
		return ""
	}
	return "the settings of sshd turn passwords on for some logins, and that stays: `" + strings.Join(s.PasswordMatches, "`, `") + "`"
}

// sshPorts are all ports that a new SSH connection may need. An unknown one would lock the operator out.
func sshPorts(facts Facts, saved int) []Port {
	var ports []Port
	for _, number := range append(slices.Clone(facts.SSH.Ports), facts.SSH.SessionPort, saved) {
		if port := (Port{number, "tcp"}); number > 0 && !slices.Contains(ports, port) {
			ports = append(ports, port)
		}
	}
	return ports
}

func (p *Plan) firewall(options Options) Step {
	facts, firewall := p.facts, p.facts.Firewall
	switch {
	case !firewall.Known:
		return kept("the server does not tell whether it has a firewall", "")
	case firewall.Other != "":
		return kept("another firewall is on ("+firewall.Other+"), and only ufw is managed here", "Open the ports of the VPN there yourself: "+portList(options.Ports)+".")
	case !facts.SSH.Known:
		return kept("the port of SSH could not be read from sshd, so the firewall could lock you out", "")
	case !firewall.UFWInstalled && !facts.Updates.Known:
		return kept("ufw is not installed, and the server has no apt", "Install ufw and run the command again.")
	}
	p.turnOn = !firewall.On()
	if p.turnOn && !facts.ListenersKnown {
		return kept("the ports in use could not be read, so nobody knows what the firewall would close", "")
	}
	entrances := sshPorts(facts, options.SSHPort)
	for _, port := range entrances {
		allow, deny, narrow := firewall.decides(port)
		switch {
		case allow:
		case p.turnOn && deny != "":
			return kept("a rule of ufw closes the port of SSH, "+port.String()+", so the firewall would lock you out: `"+deny+"`", "Remove the rule and run the command again.")
		case p.turnOn && narrow != "":
			return kept("your rule of ufw opens the port of SSH, "+port.String()+", only for some addresses: `"+narrow+"`", "If that is what you want, turn the firewall on yourself: open the ports "+portList(options.Ports)+", then run `sudo ufw enable`.")
		case deny == "" && narrow == "":
			p.rules = append(p.rules, port)
		}
	}
	for i, port := range append(slices.Clone(options.Ports), options.Allow...) {
		allow, deny, narrow := firewall.decides(port)
		switch {
		case allow || slices.Contains(p.rules, port):
		case deny != "":
			p.Notes = append(p.Notes, port.String()+" stays closed in ufw because of your rule `"+deny+"`")
		case narrow != "" && i < len(options.Ports):
			p.Notes = append(p.Notes, port.String()+" stays open in ufw only as your rule says: `"+narrow+"`")
		default:
			p.rules = append(p.rules, port)
		}
	}
	if !p.turnOn && len(p.rules) == 0 {
		p.dockerNote()
		return ready("ufw is on, and the ports of SSH and of the VPN are open in it")
	}
	if step, stop := p.guardProblem(options); stop {
		return step
	}
	p.dockerNote()
	if !p.turnOn {
		return planned("open these ports in ufw: " + portList(p.rules))
	}
	p.Closes = p.closes()
	p.passingNotes()
	text := "turn on ufw"
	if !firewall.UFWInstalled {
		text = "install ufw, turn it on"
	}
	text += " and let in only what a rule opens"
	if len(p.rules) > 0 {
		text += "; new rules: " + portList(p.rules)
	}
	return planned(text)
}

// passingNotes tells what ufw does to traffic that is not for a program of the server itself.
func (p *Plan) passingNotes() {
	var ports []Port
	for _, listener := range p.facts.Listeners {
		port := Port{listener.Port, listener.Network}
		allow, _, _ := p.facts.Firewall.decides(port)
		six := strings.Contains(listener.Address, ":") || listener.Address == "*"
		if listener.Process == "docker-proxy" && six && listener.Public() && !allow && !slices.Contains(p.rules, port) && !slices.Contains(ports, port) {
			ports = append(ports, port)
		}
	}
	if len(ports) > 0 {
		p.Notes = append(p.Notes, "over IPv6 a program of Docker answers for most containers, and ufw does filter that: "+portList(ports)+" closes for IPv6 and stays open for IPv4. To keep it, use `--allow "+strings.ReplaceAll(portList(ports), " ", "")+"`")
	}
	if len(p.facts.Tunnels) > 0 {
		p.Notes = append(p.Notes, "ufw also stops traffic that the server forwards for other programs. If "+strings.Join(p.facts.Tunnels, ", ")+" serves other devices, let it through after this: `sudo ufw route allow in on "+p.facts.Tunnels[0]+"`")
	}
}

// StayingRules names our rules that a return leaves behind, or is empty. It deletes only the ones in a ufw that
// was on before.
func (p Plan) StayingRules() string {
	if !p.Changes(PartFirewall) || p.facts.Firewall.UFWActive {
		return ""
	}
	return portList(p.rules)
}

func (p *Plan) dockerNote() {
	p.Notes = append(p.Notes, "Docker publishes the ports of the VPN past ufw: a closed port there does not turn a profile off. ufw protects SSH and everything on the server that is not in a container")
}

// decides returns what the rules of UFW do with a port: opened for everyone, or the text of the rule that
// closes it or that opens it only for some.
func (f Firewall) decides(port Port) (allow bool, deny, narrow string) {
	for _, rule := range f.Rules {
		opens := rule.Action == "allow" || rule.Action == "limit"
		switch {
		case rule.fits(port.Number, port.Network):
			if opens {
				return true, "", ""
			}
			return false, rule.Text, narrow
		case opens && rule.Narrow && rule.names(port.Number, port.Network) && narrow == "":
			narrow = rule.Text
		}
	}
	return false, "", narrow
}

// closes lists the ports in use that no rule opens. Ports of containers pass around UFW, and UFW itself
// lets the answers to DHCP in.
func (p *Plan) closes() []Closing {
	var out []Closing
	for _, listener := range p.facts.Listeners {
		port := Port{listener.Port, listener.Network}
		allow, _, _ := p.facts.Firewall.decides(port)
		closing := Closing{port, listener.Process}
		if allow || !listener.Public() || listener.Process == "docker-proxy" || slices.Contains(p.rules, port) ||
			port == (Port{68, "udp"}) || port == (Port{546, "udp"}) || slices.Contains(out, closing) {
			continue
		}
		out = append(out, closing)
	}
	return out
}

func (p *Plan) updates() Step {
	updates := p.facts.Updates
	switch {
	case !updates.Known:
		return kept("only systems with apt are managed here", "Turn on automatic security updates of your system yourself.")
	case updates.Automatic:
		return ready("security updates install themselves")
	case updates.Masked:
		return kept("a timer of apt is masked, so somebody turned the updates off on purpose", "To turn them on, run `sudo systemctl unmask apt-daily.timer apt-daily-upgrade.timer` on the server, then run the command again.")
	case updates.Installed:
		return planned("let security updates install themselves; the server does not restart by itself")
	}
	return planned("install unattended-upgrades and let security updates install themselves; the server does not restart by itself")
}

// swapSpace is what the disk must have free in KiB: 1 GB for the file and 2 GB for the next images.
const swapSpace = 3 * 1024 * 1024

func (p *Plan) swap() Step {
	memory := p.facts.Memory
	switch {
	case !memory.Known:
		return kept("the size of the memory could not be read", "")
	case memory.Swap > 0:
		return ready(fmt.Sprintf("the server has swap, %d MiB", memory.Swap/1024))
	case !memory.NeedsSwap():
		return ready("the server has enough memory without it")
	case p.facts.SwapFile:
		return kept(swapFile+" is there already, but not in use", "Turn it on with `sudo swapon "+swapFile+"`, or remove it and run the command again.")
	case p.facts.DiskFree < swapSpace:
		return kept(fmt.Sprintf("only %d MB of the disk are free", p.facts.DiskFree/1024), "Free 3 GB and run the command again: `xraykeeper server free-space <server>` removes old images.")
	}
	return planned("add a swap file of 1 GB, " + swapFile)
}

// MissingPorts returns the ports that a later change of the profiles has to open. It is empty unless ufw is
// on and Protect turned it on or made rules in it: the firewall of others is theirs to extend.
func (f Firewall) MissingPorts(ports []Port) []Port {
	if !f.UFWActive || !f.Ours && !slices.ContainsFunc(f.Rules, func(r Rule) bool { return r.Ours }) {
		return nil
	}
	return slices.DeleteFunc(slices.Clone(ports), func(port Port) bool {
		allow, deny, narrow := f.decides(port)
		return allow || deny != "" || narrow != ""
	})
}

func portList(ports []Port) string {
	texts := make([]string, len(ports))
	for i, port := range ports {
		texts[i] = port.String()
	}
	return strings.Join(texts, ", ")
}

// ParseParts reads the names of parts, separated by commas.
func ParseParts(text string) ([]string, error) {
	var parts []string
	for _, part := range splitList(text) {
		if _, setting := settingTitles[part]; !setting && !slices.Contains(Parts, part) {
			return nil, fmt.Errorf("%q is not a part; the parts are %s, and the settings of the system %s", part, strings.Join(Parts, ", "), strings.Join(slices.Sorted(maps.Keys(settingTitles)), ", "))
		}
		parts = append(parts, part)
	}
	return parts, nil
}

// ParsePorts reads ports like "8443/tcp,51820/udp".
func ParsePorts(text string) ([]Port, error) {
	var ports []Port
	var problems error
	for _, item := range splitList(text) {
		port, err := ParsePort(item)
		problems = errors.Join(problems, err)
		ports = append(ports, port)
	}
	return ports, problems
}

func splitList(text string) []string {
	return strings.FieldsFunc(text, func(r rune) bool { return r == ',' || r == ' ' })
}
