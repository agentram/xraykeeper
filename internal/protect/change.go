package protect

import (
	"fmt"
	"strings"
	"time"
)

const (
	// SSHFile sorts before the files of cloud images and of the playbooks: sshd uses the first value it reads.
	SSHFile = "/etc/ssh/sshd_config.d/00-xraykeeper.conf"

	updatesFile = "/etc/apt/apt.conf.d/99xraykeeper-auto-upgrades"
	swapFile    = "/swapfile"
	// ruleComment marks our rules of UFW, so that a later deploy knows whether it may add one.
	ruleComment = "xraykeeper"

	// stateDir holds what a protection saved before its change. It exists only until the change is confirmed or
	// taken back. The file "armed" in it is renamed by whoever decides first, so that a confirmation and a
	// return at the same moment cannot both win.
	stateDir   = "/var/lib/xraykeeper-protect"
	undoUnit   = "xraykeeper-protect-undo"
	changeUnit = "xraykeeper-protect-change"
	// bootUnit takes the change back at the next start of the server: the timer does not outlive a restart,
	// and a restart is what an operator who is locked out tries first.
	bootUnit  = "xraykeeper-protect-boot"
	bootFiles = "/etc/systemd/system/" + bootUnit + ".service /etc/systemd/system/multi-user.target.wants/" + bootUnit + ".service"
	changeLog = "/run/xraykeeper-protect.log"
)

// Words that the scripts print for the program.
const (
	Busy      = "PROTECT_BUSY"
	Confirmed = "PROTECT_CONFIRMED"
	TakenBack = "PROTECT_TAKEN_BACK"
)

// reloadSSH reloads a running sshd. One that a socket starts for each connection reads the new files itself.
const reloadSSH = `reload_ssh() {
  for unit in ssh.service sshd.service; do
    if systemctl is-active --quiet "$unit"; then systemctl reload "$unit"; return; fi
  done
  systemctl is-active --quiet ssh.socket || systemctl is-active --quiet sshd.socket || {
    echo "sshd is not a service of systemd here" >&2
    return 1
  }
}
`

// undoScript puts back what the change script can change. It runs on the server without a connection, and a
// second time does no harm. "inside" says that the change itself calls it.
const undoScript = `#!/bin/sh
# Written by xraykeeper. It takes back a change of the SSH logins and of the firewall that nobody confirmed.
LC_ALL=C; export LC_ALL
d=` + stateDir + `
if ! mv "$d/armed" "$d/undoing" 2>/dev/null && [ ! -e "$d/undoing" ]; then
  if [ ! -e "$d/confirmed" ]; then rm -rf "$d"; fi
  exit 0
fi
if [ "${1-}" != inside ]; then systemctl stop ` + changeUnit + `.service 2>/dev/null; fi
` + reloadSSH + `ok=1
if [ -e "$d/ssh" ]; then
  if [ -e "$d/sshd.conf" ]; then
    cp -p "$d/sshd.conf" ` + SSHFile + `.new && mv -f ` + SSHFile + `.new ` + SSHFile + ` || ok=0
  else
    rm -f ` + SSHFile + ` ` + SSHFile + `.new || ok=0
  fi
  reload_ssh || ok=0
fi
if [ -e "$d/ufw-off" ]; then ufw --force disable || ok=0; fi
if [ -e "$d/ufw.default" ] && ! cmp -s "$d/ufw.default" /etc/default/ufw; then
  cp -p "$d/ufw.default" /etc/default/ufw || ok=0
  if [ ! -e "$d/ufw-off" ]; then ufw reload || ok=0; fi
fi
if [ "$ok" = 1 ]; then rm -rf "$d" ` + bootFiles + `; fi
systemctl stop ` + undoUnit + `.timer 2>/dev/null
systemctl daemon-reload
exit 0
`

// changeScript is the part that can lock the operator out. It checks the result before sshd reads it, and
// takes everything back when a step fails.
func (p Plan) changeScript() string {
	var b strings.Builder
	b.WriteString(`#!/bin/sh
# Written by xraykeeper.
exec >` + changeLog + ` 2>&1
set -eu
LC_ALL=C; export LC_ALL
trap 'code=$?; if [ "$code" != 0 ]; then /bin/sh ` + stateDir + `/undo.sh inside; fi; exit "$code"' EXIT
` + reloadSSH)
	if p.Changes(PartFirewall) {
		b.WriteString(allowRules(p.rules))
		if p.turnOn {
			b.WriteString("ufw default deny incoming\nufw --force enable\n")
		}
		b.WriteString(`case "$(ufw status)" in "Status: active"*) ;; *) echo "ufw did not start"; exit 1 ;; esac
`)
	}
	if p.Changes(PartSSH) {
		// The lines of a file that is there already stay, for example a port: sshd uses the first value.
		b.WriteString(`umask 022
f=` + SSHFile + `
mkdir -p "$(dirname "$f")"
{
  echo "# Written by xraykeeper server protect: logins only with a key."
  echo "PasswordAuthentication no"
  echo "KbdInteractiveAuthentication no"
  if [ -e "$f" ]; then cat "$f"; fi
} >"$f.new"
mv -f "$f.new" "$f"
sshd -t
sshd -T | awk '
  $1 == "passwordauthentication" { password = $2 }
  $1 == "kbdinteractiveauthentication" { keyboard = $2 }
  END { exit !(password == "no" && keyboard == "no") }' || {
  echo "sshd does not use $f: another file of its settings wins"
  exit 1
}
reload_ssh
sleep 1
`)
	}
	return b.String()
}

func allowRules(ports []Port) string {
	var b strings.Builder
	for _, port := range ports {
		fmt.Fprintf(&b, "ufw allow %s comment '%s'\n", port, ruleComment)
	}
	return b.String()
}

// path is where the administration programs are for a user whose PATH lacks them.
const path = `LC_ALL=C; export LC_ALL; PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"; export PATH
`

// AsRoot returns the command that runs a script as root.
func AsRoot(script string) string { return "sudo -n sh -c " + quote(path+script) }

func quote(v string) string { return "'" + strings.ReplaceAll(v, "'", `'\''`) + "'" }

// GuardedScript saves the state of the SSH logins and of the firewall, starts the timer that takes the change
// back, and only then changes them. The change is a service of the server: it does not stop halfway when
// the connection does.
func (p Plan) GuardedScript(undoAfter time.Duration) string {
	var b strings.Builder
	b.WriteString(`set -eu
umask 077
d=` + stateDir + `
mkdir "$d" 2>/dev/null || { echo ` + Busy + `; exit 1; }
armed=""
trap 'if [ -z "$armed" ]; then rm -rf "$d" ` + bootFiles + `; fi' EXIT
`)
	if p.Changes(PartSSH) {
		b.WriteString(`: >"$d/ssh"
if [ -e ` + SSHFile + ` ]; then cp -p ` + SSHFile + ` "$d/sshd.conf"; fi
`)
	}
	if p.Changes(PartFirewall) {
		b.WriteString(`cp -p /etc/default/ufw "$d/ufw.default"
case "$(ufw status)" in
  "Status: inactive"*) : >"$d/ufw-off" ;;
  "Status: active"*) ;;
  *) echo "ufw does not tell its state" >&2; exit 1 ;;
esac
`)
	}
	fmt.Fprintf(&b, "printf '%%s' %s >\"$d/undo.sh\"\n", quote(undoScript))
	fmt.Fprintf(&b, "printf '%%s' %s >\"$d/change.sh\"\n", quote(p.changeScript()))
	b.WriteString(`cat >/etc/systemd/system/` + bootUnit + `.service <<END
[Unit]
Description=Take back a change of xraykeeper server protect that nobody confirmed
ConditionPathExists=$d/undo.sh
After=ssh.service sshd.service ssh.socket sshd.socket ufw.service
[Service]
Type=oneshot
ExecStart=/bin/sh $d/undo.sh
[Install]
WantedBy=multi-user.target
END
chmod 644 /etc/systemd/system/` + bootUnit + `.service
systemctl enable --quiet ` + bootUnit + `.service >&2
`)
	fmt.Fprintf(&b, `: >"$d/armed"
systemd-run --quiet --collect --unit=%[1]s --on-active=%[2]d --timer-property=AccuracySec=1s /bin/sh "$d/undo.sh" >&2
systemctl is-active --quiet %[1]s.timer
armed=1
rm -f %[4]s
code=0
systemd-run --quiet --collect --wait --unit=%[3]s /bin/sh "$d/change.sh" >&2 || code=$?
if [ "$code" != 0 ]; then
  echo %[5]s
  tail -n 20 %[4]s >&2
fi
rm -f %[4]s
exit "$code"
`, undoUnit, int(undoAfter.Seconds()), changeUnit, changeLog, TakenBack)
	return b.String()
}

// ConfirmScript stops the timer and forgets the saved state. It has to come over a new connection.
const ConfirmScript = `d=` + stateDir + `
if ! mv "$d/armed" "$d/confirmed" 2>/dev/null; then echo ` + TakenBack + `; exit 0; fi
systemctl stop ` + undoUnit + `.timer
rm -rf "$d" ` + bootFiles + `
systemctl daemon-reload
echo ` + Confirmed

// UndoScript takes an unconfirmed change back now.
const UndoScript = `d=` + stateDir + `
if [ -e "$d/confirmed" ]; then rm -rf "$d" ` + bootFiles + `; fi
if [ -e "$d/undo.sh" ]; then /bin/sh "$d/undo.sh" >&2; else rm -rf "$d"; fi
if [ -e "$d" ]; then exit 1; fi
echo ` + TakenBack

// PackagesScript installs what the plan needs, or is empty. Nothing is on after it. A package that would
// remove another one, as ufw does with iptables-persistent, is refused, and no service restarts.
func (p Plan) PackagesScript() string {
	var packages []string
	if p.Installs(PartFirewall) {
		packages = append(packages, "ufw")
	}
	if p.Installs(PartUpdates) {
		packages = append(packages, "unattended-upgrades")
	}
	if len(packages) == 0 {
		return ""
	}
	return `set -e
apt_get() { env DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1 apt-get -o DPkg::Lock::Timeout=300 "$@" </dev/null; }
apt_get update
apt_get install -y --no-remove ` + strings.Join(packages, " ")
}

// UpdatesScript turns the automatic updates on. The package may have done it already.
const UpdatesScript = `set -e
value() { apt-config dump | sed -n "s/^APT::Periodic::$1 \"\(.*\)\";$/\1/p"; }
on() { case "$(value "$1")" in ''|0) return 1 ;; esac; }
off() { ! on Update-Package-Lists || ! on Unattended-Upgrade || [ "$(value Enable)" = 0 ]; }
if off; then
  umask 022
  printf '%s\n' '// Written by xraykeeper server protect.' 'APT::Periodic::Enable "1";' 'APT::Periodic::Update-Package-Lists "1";' 'APT::Periodic::Unattended-Upgrade "1";' >` + updatesFile + `
  if off; then
    rm -f ` + updatesFile + `
    echo "a file in /etc/apt/apt.conf.d that is read later turns the updates off" >&2
    exit 1
  fi
fi
if [ -d /run/systemd/system ]; then systemctl enable --now apt-daily.timer apt-daily-upgrade.timer; fi`

// SwapScript adds the swap file, or leaves nothing behind.
const SwapScript = `set -e
f=` + swapFile + `
if [ -e "$f" ]; then echo "$f is there already" >&2; exit 1; fi
umask 077
trap 'code=$?; if [ "$code" != 0 ]; then swapoff "$f" 2>/dev/null; rm -f "$f"; fi; exit "$code"' EXIT
fallocate -l 1G "$f" 2>/dev/null || dd if=/dev/zero of="$f" bs=1M count=1024 status=none
mkswap "$f" >/dev/null
swapon "$f"
if ! grep -Eqs "^$f[[:space:]]" /etc/fstab; then
  if [ -s /etc/fstab ] && [ -n "$(tail -c 1 /etc/fstab)" ]; then echo >>/etc/fstab; fi
  echo "$f none swap sw 0 0" >>/etc/fstab
fi`

// AllowScript opens ports in a firewall that is on already.
func AllowScript(ports []Port) string { return "set -e\n" + allowRules(ports) }
