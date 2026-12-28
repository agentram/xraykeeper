//go:build !windows

package protect

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// stubServer is a server in a folder of its own: the scripts run in a real shell, with stand-ins for the
// programs that would change this computer. A file fail-<name> says how often a stand-in fails first.
type stubServer struct {
	t    *testing.T
	root string
}

var stubs = map[string]string{
	"id": `echo 0`,
	// A real lock on the file that the shell opened: it belongs to the shell and stays after perl ends.
	"flock": `wait=2; if [ "$1" = -n ]; then wait=6; fi
for fd; do :; done
exec perl -e 'open(my $f, ">&=", $ARGV[1]) or exit 2; flock($f, $ARGV[0]) or exit 1' "$wait" "$fd"`,
	"sync":  `:`,
	"sleep": `echo "$1" >>"$R/slept"`,
	"date":  `cat "$R/since"`,
	"stat":  `for file; do :; done; if [ "$file" = "$(cat "$R/newer" 2>/dev/null)" ]; then echo 200; else echo 50; fi`,
	"systemctl": `case "$*" in
"is-active --quiet ssh.service") ;;
"is-active --quiet ` + undoUnit + `.timer") [ -e "$R/timer" ] ;;
"is-active --quiet docker.service") [ -e "$R/proc/77/cmdline" ] ;;
"is-active --quiet systemd-journald.service") ;;
"is-active --quiet systemd-timesyncd") [ -e "$R/clock" ] ;;
is-active*) exit 1 ;;
"restart systemd-journald.service") echo "$(cat "$R"/etc/systemd/journald.conf.d/* 2>/dev/null)" >"$R/journald"; if [ -e "$R/cut" ]; then kill "$PPID"; fi; fails journald ;;
"reload docker.service") for is in true false; do if grep -Eqs "^  \"live-restore\": *$is" "$R/etc/docker/daemon.json"; then echo $is >"$R/live"; fi; done; echo reload >>"$R/reloads"; fails docker ;;
"show docker.service -p MainPID") echo MainPID=77 ;;
"show docker.service -p StateChangeTimestamp") echo StateChangeTimestamp=then ;;
"reload ssh.service") fails reload; sshd -T >"$R/loaded" ;;
"stop ` + undoUnit + `.timer") rm -f "$R/timer" ;;
"show ssh.service -p StateChangeTimestamp") echo StateChangeTimestamp=then ;;
esac`,
	"systemd-run": `case "$*" in
*--on-active=*) : >"$R/timer" ;;
*--wait*) while [ "$1" != /bin/sh ]; do shift; done; "$@" ;;
*) : >"$R/retry" ;;
esac`,
	"sshd": `if [ "$1" = -t ]; then fails sshd; exit 0; fi
cat "$R"/etc/ssh/sshd_config.d/*.conf "$R/etc/ssh/sshd_config" | awk '
  { key = tolower($1) }
  key == "match" { exit }
  !seen[key]++ && key ~ /authentication$/ { print key, $2 }'`,
	"ufw": `rules=$R/rules
case "$*" in
status*) if [ -e "$R/active" ]; then echo "Status: active"; else echo "Status: inactive"; fi ;;
"show added") fails show; echo "Added user rules:"; cat "$rules" ;;
"allow "*) fails allow; echo "ufw allow $2 comment '$4'" >>"$rules" ;;
"delete allow "*) fails delete; grep -v "^ufw allow $3 " "$rules" >"$rules.new"; mv "$rules.new" "$rules" ;;
"default deny incoming") sed 's/ACCEPT/DROP/' "$R/etc/default/ufw" >"$R/ufw.new"; cat "$R/ufw.new" >"$R/etc/default/ufw" ;;
"--force enable") fails enable; : >"$R/active"; echo DROP >"$R/forward" ;;
"--force disable") fails disable; rm -f "$R/active"; echo ACCEPT >"$R/forward" ;;
reload) fails ufw-reload ;;
esac`,
	"iptables":  `[ "$1" != -w ] || shift 2; case "$1" in -S) echo "-P FORWARD $(cat "$R/forward")" ;; -P) fails forward; echo "$3" >"$R/forward" ;; esac`,
	"ip6tables": `:`,

	"df":                  `echo header; echo "x $(cat "$R/disk" 2>/dev/null || echo 20000000) 1 9000000 1% /"`,
	"systemd-detect-virt": `exit 1`,
	"systemd-analyze": `case "$3" in
sysctl.d) set -- "$R"/etc/sysctl.d/*.conf ;;
*) set -- "$R/etc/systemd/journald.conf" "$R"/etc/systemd/journald.conf.d/*.conf ;;
esac
for file in "$@"; do if [ -e "$file" ]; then echo "# ${file#"$R"}"; cat "$file"; echo; fi; done`,
	"modprobe": `[ "$1" = -n ] || { mkdir -p "$R/proc/sys/net/netfilter"; cd "$R/proc/sys/net/netfilter" && echo "$(cat "$R/module")" >nf_conntrack_max && echo 432000 >nf_conntrack_tcp_timeout_established && echo 1 >nf_conntrack_count; }`,
	"docker":   `case "$*" in *Swarm*) echo "$(cat "$R/live") inactive" ;; *) if [ -e "$R/fail-deaf" ]; then echo false; else cat "$R/live"; fi ;; esac`,
	"dockerd":  `case "$1" in --help) echo "      --validate" ;; --validate) fails validate; [ -e "${2#*=}" ] ;; esac`,
	"timedatectl": `case "$*" in
show*) if [ -e "$R/ntp" ]; then echo NTP=yes; else echo NTP=no; fi; if [ -e "$R/timesyncd" ]; then echo CanNTP=yes; else echo CanNTP=no; fi; echo NTPSynchronized=no; echo "Timezone=$(cat "$R/zone")" ;;
"set-timezone "*) echo "$2" >"$R/zone"; fails zone ;;
"set-ntp true") : >"$R/ntp"; if [ ! -e "$R/fail-clock" ]; then : >"$R/clock"; fi ;;
"set-ntp false") rm -f "$R/ntp" "$R/clock" ;;
esac`,
	"apt-get": `shift 2; echo "$*" >>"$R/apt"
case "$1" in
install) fails install; case "$*" in *timesyncd*) : >"$R/timesyncd" ;; *fail2ban*) mv "$R/no-fail2ban" "$R/bin/fail2ban-client" ;; esac ;;
purge) mv "$R/bin/fail2ban-client" "$R/no-fail2ban" ;;
esac`,
}

// fail2ban is a program that an installation brings.
const fail2ban = `#!/bin/sh
case "$1" in status) [ ! -e "$R/fail-jail" ] ;; get) [ ! -e "$R/fail-jail" ] && sed -n 's/^ignoreip = //p' "$R"/etc/fail2ban/jail.d/*.local | tr ' ' '\n' | sed 's/^/|- /' ;; esac
`

func newStubServer(t *testing.T, files map[string]string) stubServer {
	t.Helper()
	s := stubServer{t, t.TempDir()}
	const head = `#!/bin/sh
fails() { n=$(cat "$R/fail-$1" 2>/dev/null || echo 0); if [ "$n" -gt 0 ]; then echo $((n - 1)) >"$R/fail-$1"; exit 1; fi; }
`
	for name, body := range stubs {
		s.write("bin/"+name, head+body+"\n")
		if err := os.Chmod(filepath.Join(s.root, "bin", name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, dir := range []string{"run", "var/lib", "etc/systemd/system", "etc/ufw"} {
		if err := os.MkdirAll(filepath.Join(s.root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	s.write("etc/ssh/sshd_config", "PasswordAuthentication yes\nKbdInteractiveAuthentication no\n")
	s.write("etc/ssh/sshd_config.d/50-cloud-init.conf", "PasswordAuthentication yes\n")
	s.write("etc/default/ufw", "DEFAULT_INPUT_POLICY=\"DROP\"\n")
	s.write("forward", "DROP\n") // as Docker sets it
	s.write("rules", "")
	s.write("since", "100\n")
	for name, content := range files {
		s.write(name, content)
	}
	s.run("systemctl reload ssh.service")
	return s
}

func (s stubServer) write(name, content string) {
	s.t.Helper()
	path := filepath.Join(s.root, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		s.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		s.t.Fatal(err)
	}
}

func (s stubServer) read(name string) string {
	raw, err := os.ReadFile(filepath.Join(s.root, name))
	if err != nil {
		return "(none)"
	}
	return string(raw)
}

// run returns what the script prints for the program and whether it succeeded.
func (s stubServer) run(script string) (string, bool) {
	s.t.Helper()
	script = strings.NewReplacer("/etc/", s.root+"/etc/", "/var/lib/", s.root+"/var/lib/", "/run/", s.root+"/run/", "/proc/", s.root+"/proc/", "/sys/module/", s.root+"/sys/module/", "/var/log/", s.root+"/var/log/").Replace(script)
	cmd := exec.Command("/bin/sh", "-c", script)
	cmd.Env = append(os.Environ(), "R="+s.root, "PATH="+s.root+"/bin"+string(os.PathListSeparator)+os.Getenv("PATH"))
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	s.t.Logf("%s(%v) %s", out, err, stderr.String())
	return strings.TrimSpace(string(out)), err == nil
}

// protection is everything that a return has to put back.
func (s stubServer) protection() string {
	var b strings.Builder
	for _, name := range []string{strings.TrimPrefix(SSHFile, "/"), "loaded", "etc/default/ufw", "active", "rules", "forward", strings.TrimPrefix(firewallMark, "/")} {
		b.WriteString(name + ": " + s.read(name) + "\n")
	}
	return b.String()
}

// saved reports whether the server still remembers a change.
func (s stubServer) saved() bool {
	for _, name := range []string{stateDir, "/etc/systemd/system/" + bootUnit + ".service"} {
		if _, err := os.Stat(s.root + name); err == nil {
			return true
		}
	}
	return false
}

const oldSSHFile = "Port 22\n"

var changeCases = map[string]struct {
	files     map[string]string
	facts     []string
	rulesStay bool
}{
	"new server": {rulesStay: true},
	"a file of ours is there": {
		files: map[string]string{SSHFile: oldSSHFile}, rulesStay: true},
	"ufw is on, a rule is missing": {
		files: map[string]string{"active": "", "rules": "ufw allow 22/tcp\nufw allow 443/tcp\n"},
		facts: []string{"UFW=0", "UFW=1\nUFW_STATUS_READ=1\nUFW_STATUS=Status: active\nUFW_STATUS=Default: deny (incoming), allow (outgoing)\nUFW_RULE=ufw allow 22/tcp\nUFW_RULE=ufw allow 443/tcp"}},
	"ufw is on and lets everything in": {
		files: map[string]string{"active": "", "etc/default/ufw": "DEFAULT_INPUT_POLICY=\"ACCEPT\"\n"},
		facts: []string{"UFW=0", "UFW=1\nUFW_STATUS_READ=1\nUFW_STATUS=Status: active\nUFW_STATUS=Default: allow (incoming), allow (outgoing)"}},
}

func eachChange(t *testing.T, check func(t *testing.T, s stubServer, plan Plan, before string, rulesStay bool)) {
	for name, test := range changeCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newStubServer(t, test.files)
			plan := NewPlan(fresh(t, test.facts...), vpn)
			if !plan.Changes(PartSSH) || !plan.Changes(PartFirewall) {
				t.Fatalf("not both parts change: %+v", plan)
			}
			check(t, s, plan, s.protection(), test.rulesStay)
		})
	}
}

// back compares the server with the one before. Rules in a ufw that is off again may stay.
func (s stubServer) back(before string, rulesStay bool) {
	s.t.Helper()
	if rulesStay {
		s.write("rules", "")
	}
	if after := s.protection(); after != before {
		s.t.Errorf("not as before:\n%s\nwant\n%s", after, before)
	}
	if s.saved() {
		s.t.Error("the saved files stay")
	}
}

func TestChangeConfirmAndReturn(t *testing.T) {
	eachChange(t, func(t *testing.T, s stubServer, plan Plan, before string, rulesStay bool) {
		script := plan.GuardedScript(time.Minute)
		if out, ok := s.run(script); !ok || out != "" {
			t.Fatalf("the change: %q %v", out, ok)
		}
		changed := s.protection()
		if !strings.Contains(changed, "loaded: passwordauthentication no") || !strings.Contains(changed, "active: \n") || !strings.Contains(changed, "\"DROP\"") || !strings.Contains(changed, "ufw allow 443/udp comment 'xraykeeper'") {
			t.Fatalf("the change is not in force:\n%s", changed)
		}
		if marked := s.read(strings.TrimPrefix(firewallMark, "/")) != "(none)"; marked != plan.turnOn {
			t.Errorf("turned on %v, marked %v", plan.turnOn, marked)
		}
		if out, ok := s.run(script); ok || out != Busy {
			t.Errorf("a second change at the same time: %q %v", out, ok)
		}
		if out, ok := s.run(UndoScript); !ok || out != TakenBack {
			t.Errorf("the return: %q %v", out, ok)
		}
		s.back(before, rulesStay)

		// Once more, and this time a new connection confirms it.
		s.run(script)
		if out, _ := s.run(ConfirmScript); out != Confirmed {
			t.Errorf("confirm: %q", out)
		}
		if out, _ := s.run(ConfirmScript); out != TakenBack {
			t.Errorf("a second confirmation has nothing to confirm: %q", out)
		}
		if out, _ := s.run(UndoScript); out != TakenBack {
			t.Errorf("a return after the confirmation: %q", out)
		}
		if after := s.protection(); after != changed || s.saved() {
			t.Errorf("a confirmed change does not stay:\n%s", after)
		}
	})
}

// A step that fails ends the change, and the change itself takes back what it did before that.
func TestFailedChangeGoesBack(t *testing.T) {
	eachChange(t, func(t *testing.T, s stubServer, plan Plan, before string, rulesStay bool) {
		for _, step := range []string{"allow", "sshd", "reload"} {
			s.write("fail-"+step, "1\n")
			if out, ok := s.run(plan.GuardedScript(time.Minute)); ok || out != TakenBack {
				t.Errorf("%s fails: %q %v", step, out, ok)
			}
			s.back(before, rulesStay)
		}
	})
}

func TestReturnTriesAgain(t *testing.T) {
	eachChange(t, func(t *testing.T, s stubServer, plan Plan, before string, rulesStay bool) {
		// Without a connection the timer runs undo.sh, and has minutes.
		for script, times := range map[string]string{UndoScript: "1\n", "/bin/sh " + stateDir + "/undo.sh": "8\n"} {
			for _, steps := range [][]string{{"reload", "disable", "forward", "ufw-reload", "delete"}, {"show"}} {
				s.run(plan.GuardedScript(time.Minute))
				for _, step := range steps {
					s.write("fail-"+step, times)
				}
				if out, ok := s.run(script); !ok || steps[0] == "reload" && s.read("slept") == "(none)" {
					t.Errorf("%v: %q %v, waited %q", steps, out, ok, s.read("slept"))
				}
				for _, step := range steps {
					os.Remove(filepath.Join(s.root, "fail-"+step))
				}
				os.Remove(filepath.Join(s.root, "slept"))
				s.back(before, rulesStay)
			}
		}
	})
}

// What worked is not done again: a ufw that somebody turned on after it stays on.
func TestReturnThatFailsGoesOnLater(t *testing.T) {
	t.Parallel()
	s := newStubServer(t, nil)
	before := s.protection()
	s.run(NewPlan(fresh(t), vpn).GuardedScript(time.Minute))
	s.write("fail-reload", "3\n")
	s.run("rm -f \"$R/timer\"") // it is over
	if out, ok := s.run(UndoScript); ok || out != ReturnFailed || !s.saved() || s.read("retry") != "" {
		t.Fatalf("%q %v, goes on: %q", out, ok, s.read("retry"))
	}
	if s.read("active") != "(none)" {
		t.Fatal("the other steps did not run")
	}
	s.run("ufw --force enable")
	if _, ok := s.run("/bin/sh " + stateDir + "/undo.sh"); !ok || s.saved() {
		t.Fatal("the next try did not end it")
	}
	if s.read("active") != "" {
		t.Error("the ufw that somebody turned on is off")
	}
	s.run("ufw --force disable; echo DROP >\"$R/forward\"")
	s.back(before, true)
}

// Only one return works at a time, and a confirmation cannot come between.
func TestReturnsAndConfirmationTakeTurns(t *testing.T) {
	t.Parallel()
	s := newStubServer(t, nil)
	before := s.protection()
	s.run(NewPlan(fresh(t), vpn).GuardedScript(time.Minute))
	changed := s.protection()
	lock, err := os.OpenFile(s.root+undoLock, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.run("/bin/sh " + stateDir + "/undo.sh inside"); !ok || s.protection() != changed {
		t.Fatal("a return started while another one had the lock")
	}
	done := make(chan string)
	go func() {
		out, _ := s.run(UndoScript)
		done <- out
	}()
	for i := 0; s.read(strings.TrimPrefix(stateDir, "/")+"/undoing") == "(none)"; i++ {
		if i > 500 {
			t.Fatal("the return did not start")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if out, _ := s.run(ConfirmScript); out != TakenBack {
		t.Errorf("a confirmation during the return: %q", out)
	}
	time.Sleep(500 * time.Millisecond) // enough for a return that does not wait
	if s.protection() != changed {
		t.Error("the return did not wait for the lock")
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	if out := <-done; out != TakenBack {
		t.Errorf("the return: %q", out)
	}
	s.back(before, true)
}

func TestLeftConfirmedChangeStays(t *testing.T) {
	t.Parallel()
	s := newStubServer(t, nil)
	s.run(NewPlan(fresh(t), vpn).GuardedScript(time.Minute))
	changed := s.protection()
	s.run("mv " + stateDir + "/armed " + stateDir + "/confirmed; rm -f \"$R/timer\"") // the power went off here
	facts := s.facts()
	if facts.Unfinished != Settled {
		t.Errorf("unfinished: %q", facts.Unfinished)
	}
	s.run("/bin/sh " + stateDir + "/undo.sh") // the next start of the server
	if out, ok := s.run(UndoScript); !ok || out != Confirmed || s.saved() || s.protection() != changed {
		t.Errorf("%q %v\n%s", out, ok, s.protection())
	}
}

func (s stubServer) facts() Facts {
	s.t.Helper()
	out, _ := s.run(Script)
	facts, ok := Parse(out)
	if !ok {
		s.t.Fatal("no facts")
	}
	return facts
}

func TestFactsOfSSHSettings(t *testing.T) {
	t.Parallel()
	s := newStubServer(t, map[string]string{
		"etc/ssh/sshd_config":                    "Include /etc/ssh/sshd_config.d/*.conf\nMatch User web\n  PasswordAuthentication no\n",
		"etc/ssh/sshd_config.d/60-backup.conf":   "  match user=backup\n\tpasswordauthentication = \"yes\"\n",
		"etc/ssh/sshd_config.d/70-no-match.conf": "PasswordAuthentication yes\n",
	})
	ssh := s.facts().SSH
	if ssh.Unit != "ssh.service" || !ssh.LoadedKnown || len(ssh.NotLoaded) != 0 || !ssh.MatchesKnown || strings.Join(ssh.PasswordMatches, "|") != "match user=backup" {
		t.Errorf("%+v", ssh)
	}
	file := s.root + "/etc/ssh/sshd_config.d/60-backup.conf"
	s.write("newer", file)
	if ssh := s.facts().SSH; strings.Join(ssh.NotLoaded, " ") != file {
		t.Errorf("a file that sshd did not read: %+v", ssh)
	}
}
