package protect

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A new server with systemd, a free disk and all facts known.
func fresh(t *testing.T, changes ...string) Facts {
	t.Helper()
	return parse(t, strings.Replace(bare, "ROOT=1", "ROOT=1\nDISK_FREE=9000000", 1), changes...)
}

func states(plan Plan) string {
	var out []string
	for _, step := range plan.Steps {
		out = append(out, string(step.State))
	}
	return strings.Join(out, " ")
}

var vpn = Options{SSHPort: 22, Ports: []Port{{443, "tcp"}, {443, "udp"}}}

func with(change func(*Options)) Options {
	options := vpn
	change(&options)
	return options
}

func TestPlan(t *testing.T) {
	const ufwOff = "UFW=1\nUFW_STATUS_READ=1\nUFW_STATUS=Status: inactive\nUFW_RULE_READ=1"
	ufwOn := strings.Replace(ufwOff, "inactive", "active\nUFW_STATUS=Default: deny (incoming), allow (outgoing), deny (routed)", 1)
	for name, test := range map[string]struct {
		facts   Facts
		options Options
		want    string // SSH, firewall, updates, swap, system
		rules   string
	}{
		"new server":                      {fresh(t), vpn, "planned planned planned planned planned", "22/tcp, 443/tcp, 443/udp"},
		"prepared by the role":            {parse(t, prepared), with(func(o *Options) { o.Ports = o.Ports[:1] }), "ready ready ready ready planned", ""},
		"left out":                        {fresh(t), with(func(o *Options) { o.Skip = []string{PartSSH, PartSwap} }), "skipped planned planned skipped planned", "22/tcp, 443/tcp, 443/udp"},
		"settings of sshd never loaded":   {fresh(t, "SSH_LOADED_READ=1", "SSH_LOADED_READ=1\nSSH_NEWER=/etc/ssh/sshd_config"), vpn, "kept planned planned planned planned", "22/tcp, 443/tcp, 443/udp"},
		"passwords off, but never loaded": {fresh(t, "SSH_LOADED_READ=1", "SSH_LOADED_READ=1\nSSH_NEWER=/etc/ssh/sshd_config", "passwordauthentication yes", "passwordauthentication no"), vpn, "kept planned planned planned planned", "22/tcp, 443/tcp, 443/udp"},
		"nobody knows what sshd loaded":   {fresh(t, "SSH_LOADED_READ=1\n", ""), vpn, "kept planned planned planned planned", "22/tcp, 443/tcp, 443/udp"},
		"a port of sshd without listener": {fresh(t, "0.0.0.0:22", "0.0.0.0:2222"), vpn, "kept planned planned planned planned", "22/tcp, 2222/tcp, 443/tcp, 443/udp"},
		"sshd is not a service":           {fresh(t, "SSH_UNIT=ssh.service", "SSH_UNIT="), vpn, "kept planned planned planned planned", "22/tcp, 443/tcp, 443/udp"},
		"a socket starts sshd":            {fresh(t, "SSH_UNIT=ssh.service\nSSH_LOADED_READ=1", "SSH_UNIT=ssh.socket"), vpn, "planned planned planned planned planned", "22/tcp, 443/tcp, 443/udp"},
		"no rights":                       {fresh(t, "ROOT=1", "ROOT=0"), vpn, "kept kept kept kept kept", ""},
		"no systemd":                      {fresh(t, "SYSTEMD=1\n", ""), vpn, "kept kept planned planned kept", ""},
		"the key does not work": {
			fresh(t), with(func(o *Options) { o.NoKeyLogin = true }), "kept kept planned planned planned", ""},
		"nothing known": {parse(t, "ROOT=1\nSYSTEMD=1\nEND=1\n"), vpn, "kept kept kept kept kept", ""},

		"every port of SSH is opened": {
			fresh(t, "0.0.0.0:22", "0.0.0.0:2222", "LISTEN_READ=1", "LISTEN_READ=1\nLISTEN=tcp LISTEN 0 128 0.0.0.0:2222 0.0.0.0:*", "192.0.2.1 22", "192.0.2.1 2022"),
			with(func(o *Options) { o.SSHPort = 2200 }), "planned planned planned planned planned", "22/tcp, 2222/tcp, 2022/tcp, 2200/tcp, 443/tcp, 443/udp"},
		"port of SSH not known":     {fresh(t, "SSHD_READ=1\n", ""), vpn, "kept kept planned planned planned", ""},
		"ports in use not known":    {fresh(t, "LISTEN_READ=1\n", ""), vpn, "kept kept planned planned planned", ""},
		"another firewall":          {fresh(t, "UFW=0", "UFW=0\nFIREWALLD=1"), vpn, "planned kept planned planned planned", ""},
		"own rules close":           {fresh(t, "-P INPUT ACCEPT", "-P INPUT DROP"), vpn, "planned kept planned planned planned", ""},
		"a rule closes SSH":         {fresh(t, "UFW=0", ufwOff+"\nUFW_RULE=ufw deny 22/tcp"), vpn, "planned kept planned planned planned", ""},
		"a rule opens SSH for some": {fresh(t, "UFW=0", ufwOff+"\nUFW_RULE=ufw allow from 192.0.2.0/24 to any port 22 proto tcp"), vpn, "planned kept planned planned planned", ""},
		"a rule closes a profile":   {fresh(t, "UFW=0", ufwOff+"\nUFW_RULE=ufw deny 443/udp"), vpn, "planned planned planned planned planned", "22/tcp, 443/tcp"},
		"only a port is missing": {
			fresh(t, "UFW=0", ufwOn+"\nUFW_RULE=ufw allow 22/tcp\nUFW_RULE=ufw allow 443/tcp"), vpn, "planned planned planned planned planned", "443/udp"},
		"one more port": {
			fresh(t), with(func(o *Options) { o.Allow = []Port{{8443, "tcp"}, {443, "tcp"}} }), "planned planned planned planned planned", "22/tcp, 443/tcp, 443/udp, 8443/tcp"},

		"timer masked on purpose": {parse(t, prepared, "apt-daily.timer enabled", "apt-daily.timer masked"), with(func(o *Options) { o.Ports = nil }), "ready ready kept ready planned", ""},
		"swap file not in use":    {fresh(t, "ROOT=1", "ROOT=1\nSWAPFILE=1"), vpn, "planned planned planned kept planned", "22/tcp, 443/tcp, 443/udp"},
		"full disk":               {fresh(t, "DISK_FREE=9000000", "DISK_FREE=2000000"), vpn, "planned planned planned kept planned", "22/tcp, 443/tcp, 443/udp"},
		"enough memory":           {fresh(t, "MemTotal=980000", "MemTotal=4000000"), vpn, "planned planned planned ready planned", "22/tcp, 443/tcp, 443/udp"},
	} {
		plan := NewPlan(test.facts, test.options)
		if got := states(plan); got != test.want {
			t.Errorf("%s: %s, want %s", name, got, test.want)
		}
		if test.rules != "" || !plan.Changes(PartFirewall) {
			if got := portList(plan.rules); got != test.rules {
				t.Errorf("%s: opens %q, want %q", name, got, test.rules)
			}
		}
		for _, step := range plan.Steps {
			if step.Text == "" {
				t.Errorf("%s: %s says nothing", name, step.Part)
			}
		}
	}
}

func TestPlanNamesThePortsThatClose(t *testing.T) {
	const listen = "\nLISTEN=tcp LISTEN 0 5 0.0.0.0:8080 0.0.0.0:* users:((\"python3\",pid=9,fd=3))" +
		"\nLISTEN=tcp LISTEN 0 5 [::]:8080 [::]:* users:((\"python3\",pid=9,fd=4))" +
		"\nLISTEN=udp UNCONN 0 0 0.0.0.0:68 0.0.0.0:* users:((\"dhclient\",pid=8,fd=3))" +
		"\nLISTEN=tcp LISTEN 0 5 127.0.0.1:5432 0.0.0.0:* users:((\"postgres\",pid=7,fd=3))" +
		"\nLISTEN=tcp LISTEN 0 5 0.0.0.0:9443 0.0.0.0:* users:((\"docker-proxy\",pid=6,fd=3))"
	facts := fresh(t, "LISTEN_READ=1", "LISTEN_READ=1"+listen)
	if got := NewPlan(facts, vpn).Closes; len(got) != 1 || got[0] != (Closing{Port{8080, "tcp"}, "python3"}) {
		t.Errorf("closes %v", got)
	}
	if got := NewPlan(facts, with(func(o *Options) { o.Allow = []Port{{8080, "tcp"}} })).Closes; len(got) != 0 {
		t.Errorf("a port that the operator keeps closes: %v", got)
	}
	if got := NewPlan(facts, with(func(o *Options) { o.Skip = []string{PartFirewall} })).Closes; len(got) != 0 {
		t.Errorf("closes without a firewall: %v", got)
	}
}

func TestPlanNotes(t *testing.T) {
	notes := func(facts Facts, options Options) string { return strings.Join(NewPlan(facts, options).Notes, "\n") }
	const proxy = "LISTEN_READ=1\nLISTEN=tcp LISTEN 0 5 0.0.0.0:9443 0.0.0.0:* users:((\"docker-proxy\",pid=6,fd=3))"
	const proxy6 = proxy + "\nLISTEN=tcp LISTEN 0 5 [::]:9443 [::]:* users:((\"docker-proxy\",pid=6,fd=4))"
	if got := notes(fresh(t, "LISTEN_READ=1", proxy6), vpn); !strings.Contains(got, "9443/tcp closes for IPv6") || !strings.Contains(got, "--allow 9443/tcp") {
		t.Errorf("a container on IPv6: %s", got)
	}
	if got := notes(fresh(t, "LISTEN_READ=1", proxy), vpn); strings.Contains(got, "IPv6") {
		t.Errorf("a container on IPv4: %s", got)
	}
	if got := notes(fresh(t, "LISTEN_READ=1", proxy6), with(func(o *Options) { o.Allow = []Port{{9443, "tcp"}} })); strings.Contains(got, "IPv6") {
		t.Errorf("a port that the operator keeps: %s", got)
	}
	if got := notes(fresh(t, "ROOT=1", "ROOT=1\nIP_FORWARD=1\nTUNNEL=wg0"), vpn); !strings.Contains(got, "ufw route allow in on wg0") {
		t.Errorf("another VPN: %s", got)
	}
	if got := notes(fresh(t, "ROOT=1", "ROOT=1\nIP_FORWARD=0\nTUNNEL=wg0"), vpn); strings.Contains(got, "wg0") {
		t.Errorf("a server that forwards nothing: %s", got)
	}
	some := NewPlan(fresh(t, "SSH_MATCH=", "SSH_MATCH=Match User backup"), vpn)
	if !strings.Contains(strings.Join(some.Notes, "\n"), "`Match User backup`") || strings.Contains(some.Step(PartSSH).Text, "every account") {
		t.Errorf("a Match block with a password: %+v", some)
	}
	if !strings.Contains(NewPlan(fresh(t), vpn).Step(PartSSH).Text, "every account") {
		t.Error("without such a block every account changes")
	}
}

func TestMissingPorts(t *testing.T) {
	rules := func(on bool, texts ...string) Firewall {
		f := Firewall{UFWActive: on}
		for _, text := range texts {
			rule, _ := parseRule(text)
			f.Rules = append(f.Rules, rule)
		}
		return f
	}
	ports := []Port{{443, "tcp"}, {8443, "tcp"}, {443, "udp"}}
	const ours = "ufw allow 443/tcp comment 'xraykeeper'"
	for name, test := range map[string]struct {
		firewall Firewall
		want     string
	}{
		"ours":               {rules(true, ours), "8443/tcp, 443/udp"},
		"off":                {rules(false, ours), ""},
		"rules of others":    {rules(true, "ufw allow 443/tcp"), ""},
		"turned on by us":    {Firewall{UFWActive: true, Ours: true}, "443/tcp, 8443/tcp, 443/udp"},
		"closed by a rule":   {rules(true, ours, "ufw deny 8443"), "443/udp"},
		"opened for some":    {rules(true, ours, "ufw allow from 192.0.2.7 to any port 8443 proto tcp"), "443/udp"},
		"opened with a list": {rules(true, ours, "ufw allow 8000:9000/tcp"), "443/udp"},
	} {
		if got := portList(test.firewall.MissingPorts(ports)); got != test.want {
			t.Errorf("%s: %q, want %q", name, got, test.want)
		}
	}
}

func TestParsePartsAndPorts(t *testing.T) {
	if parts, err := ParseParts("ssh, swap"); err != nil || strings.Join(parts, " ") != "ssh swap" {
		t.Errorf("%v %v", parts, err)
	}
	if _, err := ParseParts("ssh,docker"); err == nil {
		t.Error("an unknown part was accepted")
	}
	if ports, err := ParsePorts("8443/tcp,51820/udp"); err != nil || portList(ports) != "8443/tcp, 51820/udp" {
		t.Errorf("%v %v", ports, err)
	}
	for _, text := range []string{"8443", "0/tcp", "70000/tcp", "22/sctp", "22;reboot/tcp"} {
		if _, err := ParsePorts(text); err == nil {
			t.Errorf("%q was accepted", text)
		}
	}
}

// The order decides whether a server can be lost: save, start the timer, change.
func TestGuardedScriptOrder(t *testing.T) {
	plan := NewPlan(fresh(t), vpn)
	script := plan.GuardedScript(5 * time.Minute)
	last := -1
	for _, part := range []string{"mkdir \"$d\"", "\"$d/sshd.conf\"", "ufw.default", ">\"$d/undo.sh\"", "enable --quiet " + bootUnit, ": >\"$d/armed\"", "--on-active=300", "is-active --quiet " + undoUnit, "--unit=" + changeUnit} {
		at := strings.LastIndex(script, part)
		if at <= last {
			t.Errorf("%q comes too early or is missing", part)
		}
		last = at
	}
	change := plan.changeScript()
	if strings.Index(change, "ufw allow 22/tcp") > strings.Index(change, "ufw --force enable") {
		t.Error("the firewall starts before the port of SSH is open")
	}
	if strings.Index(change, "sshd -t") > strings.LastIndex(change, "reload_ssh") {
		t.Error("sshd reads the file before it is checked")
	}
	for _, all := range []string{script, change, undoScript, ConfirmScript, UndoScript, plan.PackagesScript(), UpdatesScript, SwapScript, plan.Step(PartSystem).Setting(SettingTime).Script()} {
		for _, never := range []string{"ufw reset", "ufw limit", "daemon.json", "restart ssh", "restart docker"} {
			if strings.Contains(all, never) {
				t.Errorf("a script has %q", never)
			}
		}
		if raw, err := exec.Command("sh", "-n", "-c", path+all).CombinedOutput(); err != nil {
			t.Errorf("not a script: %v %s", err, raw)
		}
	}
	only := NewPlan(fresh(t), with(func(o *Options) { o.Skip = []string{PartFirewall} }))
	if strings.Contains(only.changeScript(), "ufw") {
		t.Error("a firewall that is left out changes")
	}
}

// Whoever renames the file first decides: a confirmation after the return must not claim success.
func TestConfirmAndReturnExcludeEachOther(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	run := func(script string) string {
		t.Helper()
		script = strings.NewReplacer(stateDir, state, "/etc/", dir+"/etc/").Replace(script)
		raw, err := exec.Command("sh", "-c", "systemctl() { :; }; "+script).Output()
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(raw))
	}
	arm := func() {
		t.Helper()
		if err := os.MkdirAll(state, 0o700); err != nil {
			t.Fatal(err)
		}
		undo := strings.NewReplacer(stateDir, state, "/etc/", dir+"/etc/", "systemctl", "true").Replace(undoScript)
		for name, content := range map[string]string{"armed": "", "undo.sh": undo} {
			if err := os.WriteFile(filepath.Join(state, name), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	arm()
	if got := run(ConfirmScript); got != Confirmed {
		t.Errorf("confirm: %q", got)
	}
	arm()
	if got := run(UndoScript); got != TakenBack {
		t.Errorf("return: %q", got)
	}
	if got := run(ConfirmScript); got != TakenBack {
		t.Errorf("a confirmation after the return: %q", got)
	}
	if _, err := os.Stat(state); !os.IsNotExist(err) {
		t.Errorf("the saved files stay: %v", err)
	}
}
