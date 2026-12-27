package protect

import (
	"fmt"
	"strings"
	"time"
)

// StateDir is the folder of a change that nobody confirmed yet.
const StateDir = "/var/lib/xraykeeper-protect"

const (
	// SSHFile sorts before the files of cloud images and of the playbooks: sshd uses the first value it reads.
	SSHFile = "/etc/ssh/sshd_config.d/00-xraykeeper.conf"

	updatesFile = "/etc/apt/apt.conf.d/99xraykeeper-auto-upgrades"
	swapFile    = "/swapfile"
	// ruleComment marks our rules of UFW, so that a later deploy knows whether it may add one.
	ruleComment = "xraykeeper"
	// firewallMark says the same about a UFW that we turned on, also when it had all rules already.
	firewallMark = "/etc/ufw/xraykeeper"

	// stateDir holds what a protection saved before its change. It exists only until the change is confirmed or
	// taken back. The file "armed" in it is renamed by whoever decides first, so that a confirmation and a
	// return at the same moment cannot both win.
	stateDir   = StateDir
	undoLock   = "/run/xraykeeper-protect.lock"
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
	Busy         = "PROTECT_BUSY"
	Confirmed    = "PROTECT_CONFIRMED"
	TakenBack    = "PROTECT_TAKEN_BACK"
	ReturnFailed = "PROTECT_RETURN_FAILED"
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
// second time does no harm. Each step forgets its saved file when it worked, so a later try never undoes what
// somebody did by hand after it. The first argument says who calls: "inside" is the change itself and "now"
// the program, which both wait only seconds; the timer and the next start of the server try for minutes.
const undoScript = `#!/bin/sh
# Written by xraykeeper. It takes back a change of the SSH logins and of the firewall that nobody confirmed.
LC_ALL=C; export LC_ALL
d=` + stateDir + `
mode=${1-}
case "$mode" in inside|now) tries=3; pause=2 ;; *) tries=20; pause=15 ;; esac
if command -v flock >/dev/null 2>&1 && touch ` + undoLock + ` 2>/dev/null; then
  exec 9>` + undoLock + `
  case "$mode" in
  inside) flock -n 9 || exit 0 ;;
  now) flock -w 20 9 || exit 1 ;;
  *) flock 9 ;;
  esac
fi
if ! mv "$d/armed" "$d/undoing" 2>/dev/null && [ ! -e "$d/undoing" ]; then
  if [ ! -e "$d/confirmed" ]; then rm -rf "$d"; fi
  exit 0
fi
if [ "$mode" != inside ]; then systemctl stop ` + changeUnit + `.service 2>/dev/null; fi
` + reloadSSH + `back_ssh() {
  if [ -e "$d/sshd.conf" ]; then
    cp -p "$d/sshd.conf" ` + SSHFile + `.new && mv -f ` + SSHFile + `.new ` + SSHFile + `
  else
    rm -f ` + SSHFile + ` ` + SSHFile + `.new
  fi && reload_ssh
}
back_off() { ufw --force disable; }
# ufw lets everything through after it stops, also what Docker stopped before. In one that somebody turned on
# since then the policy is theirs.
back_forward() {
  if [ -e "$d/ufw-off" ]; then return 1; fi
  policy=$(cat "$file") || return 1
  case "$(ufw status)" in "Status: active"*) return 0 ;; esac
  if [ -n "$policy" ]; then "${step%%:*}" -w 10 -P FORWARD "$policy"; fi
}
back_default() { cp -p "$d/ufw.default" /etc/default/ufw && ufw reload; }
back_rules() {
  if [ -e "$d/ufw.default" ]; then return 1; fi
  added=$(ufw show added) || return 1
  while read -r port; do
    if printf '%s\n' "$added" | grep -qxF "ufw allow $port comment '` + ruleComment + `'"; then
      ufw delete allow "$port" </dev/null || return 1
    fi
  done <"$d/rules"
}
back_mark() { rm -f ` + firewallMark + `; }
# The rules go last: before them the firewall has to let in again what it did.
steps="ssh:ssh ufw-off:off iptables:forward ip6tables:forward ufw.default:default rules:rules mark:mark"
while :; do
  failed=""
  for step in $steps; do
    file=$d/${step%%:*}
    if [ -e "$file" ]; then
      if "back_${step#*:}"; then rm -f "$file"; else failed=1; fi
    fi
  done
  if [ -z "$failed" ]; then break; fi
  tries=$((tries - 1))
  if [ "$tries" -le 0 ]; then exit 1; fi
  sleep "$pause"
done
sync
rm -rf "$d" ` + bootFiles + `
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
d=` + stateDir + `
trap 'code=$?; if [ "$code" != 0 ]; then /bin/sh "$d/undo.sh" inside; fi; exit "$code"' EXIT
` + reloadSSH)
	if p.Changes(PartFirewall) {
		b.WriteString(`allow() {
  # A return deletes a new rule only when ufw was on: in one that is off again it does nothing.
  if [ ! -e "$d/ufw-off" ] && ! ufw show added | grep -Eq "^ufw allow $1( comment |$)"; then echo "$1" >>"$d/rules"; fi
  ufw allow "$1" comment '` + ruleComment + `'
}
`)
		for _, port := range p.rules {
			fmt.Fprintf(&b, "allow %s\n", port)
		}
		if p.turnOn {
			b.WriteString(`if [ ! -e ` + firewallMark + ` ]; then
  : >"$d/mark"
  echo "# xraykeeper server protect turned this firewall on. A deploy opens the ports of new profiles in it." >` + firewallMark + `
fi
ufw default deny incoming
ufw --force enable
`)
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
  "Status: inactive"*)
    : >"$d/ufw-off"
    for tables in iptables ip6tables; do
      "$tables" -S FORWARD 2>/dev/null | sed -n 's/^-P FORWARD //p' >"$d/$tables"
    done ;;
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
	// The saved files have to survive a loss of power in the middle of the change.
	fmt.Fprintf(&b, `: >"$d/armed"
sync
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

// ConfirmScript stops the timer and forgets the saved state. It has to come over a new connection. A second one
// can follow when the answer to the first was lost: then the state is gone, and only the facts tell the result.
const ConfirmScript = `d=` + stateDir + `
if ! mv "$d/armed" "$d/confirmed" 2>/dev/null && [ ! -e "$d/confirmed" ]; then echo ` + TakenBack + `; exit 0; fi
systemctl stop ` + undoUnit + `.timer 2>/dev/null
rm -rf "$d" ` + bootFiles + `
systemctl daemon-reload
echo ` + Confirmed

// UndoScript takes an unconfirmed change back now. Of a confirmed one it only removes the saved files. When a
// step of the return fails, the server goes on trying.
const UndoScript = `d=` + stateDir + `
# From here on a confirmation that is still on its way comes too late.
mv "$d/armed" "$d/undoing" 2>/dev/null
if [ -e "$d/confirmed" ]; then rm -rf "$d" ` + bootFiles + ` && echo ` + Confirmed + `; exit; fi
if [ -e "$d/undo.sh" ]; then /bin/sh "$d/undo.sh" now >&2; else rm -rf "$d"; fi
if [ -e "$d" ]; then
  if ! systemctl is-active --quiet ` + undoUnit + `.timer && ! systemctl is-active --quiet ` + undoUnit + `.service; then
    systemd-run --quiet --collect --unit=` + undoUnit + ` /bin/sh "$d/undo.sh" >&2
  fi
  echo ` + ReturnFailed + `
  exit 1
fi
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
func AllowScript(ports []Port) string {
	var b strings.Builder
	b.WriteString("set -e\n")
	for _, port := range ports {
		fmt.Fprintf(&b, "ufw allow %s comment '%s'\n", port, ruleComment)
	}
	return b.String()
}
