package protect

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// timeUnits are the services that can set the clock.
const timeUnits = "systemd-timesyncd chrony chronyd ntp ntpd ntpsec openntpd"

// dockerSettings is an awk program that reads daemon.json and says what it holds without showing a value: the
// file can have a password. It prints true or false for live-restore, unset, empty for {} or broken.
const dockerSettings = `
  { text = text $0 "\n" }
  END {
    size = length(text)
    for (i = 1; i <= size; i++) {
      c = substr(text, i, 1)
      if (quoted) {
        if (c == "\\") { i++; word = word "\\" }
        else if (c == "\"") quoted = 0
        else word = word c
        continue
      }
      if (c ~ /[ \t\r\n]/) continue
      if (closed || !depth && c != "{") { broken = 1; break }
      if (c == "{" || c == "[") { depth++; if (depth == 2) value = value c }
      else if (c == "}" || c == "]") { depth--; if (!depth) closed = 1 }
      else if (c == "\"") { quoted = 1; word = ""; if (depth == 1) value = value c }
      else if (depth == 1 && c == ":") { keys++; key = word; value = "" }
      else if (depth == 1 && c != ",") value = value c
      if (key == "live-restore" && (closed || depth == 1 && c == ",")) { found = value; there = 1 }
      if (depth == 1 && c == ",") key = ""
    }
    if (broken || quoted || !closed || there && found != "true" && found != "false") print "broken"
    else if (there) print found
    else print keys ? "unset" : "empty"
  }`

// systemFacts is the part of Script about the settings of the system. It changes nothing.
var systemFacts = `
if has systemd-detect-virt && systemd-detect-virt -cq 2>/dev/null; then echo CONTAINER=1; fi
# assigned KEY NAMES... reads files of settings, each after a line with its path, and prints KEY=file name value.
assigned() {
  awk -v key="$1" -v names=" $2 " '
    /^# \/[^ ]*$/ { file = $2; next }
    /^[ \t]*[#;]/ { next }
    {
      at = index($0, "=")
      if (!at) next
      name = substr($0, 1, at - 1); value = substr($0, at + 1)
      gsub(/[ \t]/, "", name); sub(/^-/, "", name); gsub("/", ".", name)
      sub(/^[ \t]+/, "", value); sub(/[ \t\r]+$/, "", value)
      if (name == "net.nf_conntrack_max") name = "` + sizeKey + `"
      if (index(names, " " name " ")) print key "=" file " " name " " value
    }'
}
# /etc/sysctl.conf counts last in Debian 12 and Ubuntu, where a link in sysctl.d leads to it. ufw loads its own file.
if out=$(as_root sh -c '
  show() { if [ -e "$1" ]; then printf "\n# %s\n" "$1"; cat "$1"; echo; fi; }
  show /etc/sysctl.conf
  systemd-analyze --no-pager cat-config sysctl.d && show /etc/ufw/sysctl.conf'); then
  echo SYSCTL_READ=1
  printf '%s\n' "$out" | assigned SYSCTL "` + sizeKey + ` ` + timeKey + ` ` + panicKey + ` ` + swapKey + ` ` + paceKey + `"
fi
echo "CONNTRACK_silent=$(cat /proc/sys/net/netfilter/nf_conntrack_tcp_timeout_established 2>/dev/null)"
echo "KERNEL_PANIC=$(cat /proc/sys/kernel/panic 2>/dev/null)"
echo "SWAPPINESS=$(cat /proc/sys/vm/swappiness 2>/dev/null)"
if as_root test -w /proc/sys/vm/swappiness; then echo WRITABLE=` + SettingSwappiness + `; fi
echo "CONGESTION=$(cat /proc/sys/net/ipv4/tcp_congestion_control 2>/dev/null)"
if as_root test -w /proc/sys/net/ipv4/tcp_congestion_control; then echo WRITABLE=` + SettingCongestion + `; fi
# The kernel loads the module itself when somebody chooses it.
if grep -qsw bbr /proc/sys/net/ipv4/tcp_available_congestion_control || as_root modprobe -n tcp_bbr 2>/dev/null; then echo BBR=1; fi
if [ -d /etc/update-motd.d ]; then
  mark=$(sed -n 's/^# Greeting of XrayKeeper, version //p' ` + greetingFile + ` 2>/dev/null)
  echo "GREETING=${mark:-none}"
fi
if grep -qs '^ENABLED=1' ` + newsFile + `; then echo MOTD_NEWS=1; fi
if as_root test -w /proc/sys/net/netfilter/nf_conntrack_max; then echo WRITABLE=` + SettingConntrack + `; fi
if as_root test -w /proc/sys/kernel/panic; then echo WRITABLE=` + SettingPanic + `; fi
# A module without this file is a part of the kernel.
if [ -d /sys/module/nf_conntrack ] && [ ! -e /sys/module/nf_conntrack/initstate ] ||
  grep -qs '/nf_conntrack\.ko' "/lib/modules/$(uname -r)/modules.builtin" ||
  cat /etc/modules /etc/modules-load.d/*.conf /run/modules-load.d/*.conf /usr/local/lib/modules-load.d/*.conf /usr/lib/modules-load.d/*.conf 2>/dev/null | grep -Eq '^[[:space:]]*nf_conntrack[[:space:]]*$'; then
  echo CONNTRACK_BOOT=1
fi
if [ ! -e /proc/sys/net/netfilter/nf_conntrack_max ] && as_root modprobe -n nf_conntrack; then echo CONNTRACK_LOADS=1; fi

if out=$(as_root systemd-analyze --no-pager cat-config systemd/journald.conf); then
  echo JOURNAL_READ=1
  printf '%s\n' "$out" | assigned JOURNAL "SystemMaxUse SystemKeepFree MaxRetentionSec Storage"
fi
echo "JOURNAL_DISK=$(df -Pk /var/log/journal 2>/dev/null | awk 'NR==2 { print $2 }')"

if has docker; then
  echo DOCKER=1
  if active docker.service; then
    echo DOCKER_SERVICE=1
    pid=$(systemctl show docker.service -p MainPID 2>/dev/null)
    # Only the names of the two arguments that matter: others can hold a password.
    if args=$(as_root cat "/proc/${pid#*=}/cmdline" | tr '\0' '\n') && [ -n "$args" ]; then
      echo DOCKER_ARGS_READ=1
      printf '%s\n' "$args" | sed -n -e 's/^--\(live-restore\)$/DOCKER_ARG=\1/p' -e 's/^--\(live-restore\)=.*/DOCKER_ARG=\1/p' -e 's/^--\(config-file\)$/DOCKER_ARG=\1/p' -e 's/^--\(config-file\)=.*/DOCKER_ARG=\1/p'
    fi
    if since=$(loaded_at docker.service) && changed=$(as_root stat -L -c %Z ` + dockerFile + `) && [ "$changed" -gt "$since" ]; then
      echo DOCKER_JSON_NEWER=1
    fi
  fi
  prefixed DOCKER_INFO docker info --format '{{.LiveRestoreEnabled}} {{.Swarm.LocalNodeState}}'
  if as_root test -e ` + dockerFile + `; then
    echo "DOCKER_JSON=$(as_root awk ` + quote(dockerSettings) + ` ` + dockerFile + `)"
  else
    echo DOCKER_JSON=none
  fi
fi

if has timedatectl; then
  as_root timedatectl show -p NTP -p CanNTP -p NTPSynchronized -p Timezone | sed 's/^/TIME=/'
  for unit in ` + timeUnits + `; do
    if active "$unit"; then echo "TIME_KEEPER=$unit"; break; fi
  done
  case "$(systemctl is-enabled systemd-timesyncd 2>/dev/null)" in masked*) echo TIME_MASKED=1 ;; esac
fi

if has fail2ban-client; then
  echo FAIL2BAN=1
  if as_root fail2ban-client status sshd >/dev/null; then echo FAIL2BAN_SSHD=1; fi
  echo "FAIL2BAN_IGNORE=$(as_root sed -n 's/^ignoreip = //p' ` + jailFile + `)"
fi
for unit in sshguard crowdsec denyhosts; do
  if active "$unit"; then echo "GUARD=$unit"; fi
done
`

// settingScript begins every change of a setting. A change names its files, and defines back for the rest: when
// a step fails, the files are as before, and then back runs. The copies are in memory, because one can have a password.
const settingScript = `set -e
umask 022
# One change at a time, also from two computers. The folder itself is the lock, so no file stays.
if command -v flock >/dev/null 2>&1; then
  exec 8</run/
  if ! flock -w 60 8; then echo "another change of this server is running" >&2; exit 1; fi
fi
saved=$(mktemp -d /run/xraykeeper.XXXXXX)
finish() {
  code=$?
  trap - EXIT
  trap '' HUP INT TERM PIPE
  if [ "$code" != 0 ]; then
    set +e
    for file in $files; do
      rm -f "$file.new"
      if [ -e "$saved/${file##*/}" ]; then
        cp -p "$saved/${file##*/}" "$file.new" && mv -f "$file.new" "$file"
      else
        rm -f "$file"
      fi
    done
    back
  fi
  rm -rf "$saved"
  exit "$code"
}
files=""
change() {
  for file in "$@"; do
    case "$file" in *[[:space:]]*) echo "cannot change $file" >&2; exit 1 ;; esac
    mkdir -p "$(dirname "$file")"
    if [ -e "$file" ]; then cp -p "$file" "$saved/"; fi
    files="$files $file"
  done
}
# put replaces a file by its input in one step: on a full disk the old one stays whole.
put() {
  if [ -e "$1" ]; then cp -p "$1" "$1.new"; fi # its owner and rights
  cat >"$1.new"
  mv -f "$1.new" "$1"
}
trap finish EXIT
trap 'exit 1' HUP INT TERM PIPE
head="# Written by xraykeeper server protect. Delete this file to go back."
`

// aptGet waits for another run of apt, and restarts no service.
const aptGet = `apt_get() { env DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1 apt-get -o DPkg::Lock::Timeout=300 "$@" </dev/null; }
`

// conntrackChange is what the table of connections needs. Zero means that a value stays.
type conntrackChange struct {
	size, time           int64 // ours
	theirSize, theirTime int64 // from a file of somebody that is not in force
	keepSize, keepTime   bool  // our file has the line already
	module               bool  // the table has to be there before the server reads its settings
}

func (c conntrackChange) script() string {
	return settingScript + fmt.Sprintf(`size=%d time=%d their_size=%d their_time=%d keep_size=%t keep_time=%t module=%t
f=%s
m=%s
max=/proc/sys/net/netfilter/nf_conntrack_max
silent=/proc/sys/net/netfilter/nf_conntrack_tcp_timeout_established
old_max="" old_silent=""
back() {
  if [ -n "$old_max" ]; then echo "$old_max" >"$max"; fi
  if [ -n "$old_silent" ]; then echo "$old_silent" >"$silent"; fi
}
if [ ! -e "$max" ]; then modprobe nf_conntrack; fi
# cat reads these files at once, as they want it.
was_max=$(cat "$max")
was_silent=$(cat "$silent")
# The kernel can have set a larger table than ours when its module was loaded just now.
if [ "$size" != 0 ] && [ "$was_max" -ge "$size" ]; then size=0; fi
if [ "$was_silent" != %d ]; then time=0; their_time=0; fi
if [ "$their_size" != 0 ] && [ "$was_max" -ge "$their_size" ]; then their_size=0; fi
change "$f" "$m"
lines=""
if [ "$size" != 0 ] || [ "$keep_size" = true ]; then lines="%s = %d
"; fi
if [ "$time" != 0 ] || [ "$keep_time" = true ]; then lines="${lines}%s = %d
"; fi
if [ -n "$lines" ]; then printf '%%s\n%%s' "$head" "$lines" | put "$f"; fi
if [ "$module" = true ]; then printf '%%s\n' "$head" nf_conntrack | put "$m"; fi
for new in "$size" "$their_size"; do
  if [ "$new" != 0 ]; then
    old_max=$was_max
    echo "$new" >"$max"
    if [ "$(cat "$max")" != "$new" ]; then echo "the kernel did not take $new places" >&2; exit 1; fi
  fi
done
for new in "$time" "$their_time"; do
  if [ "$new" != 0 ]; then
    old_silent=$was_silent
    echo "$new" >"$silent"
    if [ "$(cat "$silent")" != "$new" ]; then echo "the kernel did not take $new seconds" >&2; exit 1; fi
  fi
done`, c.size, c.time, c.theirSize, c.theirTime, c.keepSize, c.keepTime, c.module,
		conntrackFile, modulesFile, silentDefault, sizeKey, connections, timeKey, silentTime)
}

// kernelScript writes one value of the kernel into a file of its own and sets it now.
func kernelScript(now, file, key string, value any) string {
	return settingScript + fmt.Sprintf(`now=%s value=%v
old=""
back() { if [ -n "$old" ]; then echo "$old" >"$now"; fi; }
change %s
printf '%%s\n' "$head" "%s = $value" | put %s
old=$(cat "$now")
echo "$value" >"$now"
if [ "$(cat "$now")" != "$value" ]; then echo "the kernel did not take the value" >&2; exit 1; fi`, now, value, file, key, file)
}

var (
	panicScript      = kernelScript("/proc/sys/kernel/panic", panicFile, panicKey, restartAfter)
	swappinessScript = kernelScript("/proc/sys/vm/swappiness", swapFileKey, swapKey, swapLate)
	congestionScript = kernelScript("/proc/sys/net/ipv4/tcp_congestion_control", paceFile, paceKey, pace)
)

const zoneScript = settingScript + `old=$(timedatectl show -p Timezone | sed -n 's/^Timezone=//p')
back() { timedatectl set-timezone "$old"; }
timedatectl set-timezone UTC`

// greeting runs at every login over SSH, also for one command, so it asks nobody and waits for nothing long.
const greeting = `#!/bin/sh
# Written by xraykeeper server protect. Delete this file to go back.
# Greeting of XrayKeeper, version ` + greetingVersion + `
[ -f /opt/xraykeeper/docker-compose.yml ] || exit 0
version=""
if [ -r /opt/xraykeeper/last-change ]; then read -r id at version </opt/xraykeeper/last-change; fi
echo
echo "XrayKeeper${version:+ $version} runs on this server, in /opt/xraykeeper."
if [ -x /usr/local/lib/xraykeeper-monitor/xraykeeper-monitor ]; then
  timeout 2 /usr/local/lib/xraykeeper-monitor/xraykeeper-monitor greeting 2>/dev/null
fi
echo "Change it from your own computer: a deploy replaces what you change here."
echo "  xraykeeper doctor <server>           looks for problems"
echo "  xraykeeper logs <server> --follow    shows what happens"
echo
exit 0
`

var greetingScript = settingScript + `back() { :; }
change ` + greetingFile + ` ` + newsFile + `
cat >"` + greetingFile + `.new" <<'GREETING'
` + greeting + `GREETING
chmod 0755 "` + greetingFile + `.new"
mv -f "` + greetingFile + `.new" "` + greetingFile + `"
if grep -qs '^ENABLED=1' ` + newsFile + `; then
  news=$(sed 's/^ENABLED=1/ENABLED=0/' ` + newsFile + `)
  printf '%s\n' "$news" | put ` + newsFile + `
fi`

// journald deletes what is above the limit when it starts.
const journalScript = settingScript + `back() { systemctl restart systemd-journald.service; }
change ` + journalFile + `
printf '%s\n' "$head" "[Journal]" "SystemMaxUse=200M" | put ` + journalFile + `
systemctl restart systemd-journald.service
if ! systemctl is-active --quiet systemd-journald.service; then echo "the journal did not start again" >&2; exit 1; fi`

// liveRestoreScript adds one line to daemon.json and leaves every other byte. Docker reads the file with a reload,
// which touches no container, and has to say itself that the setting is on.
var liveRestoreScript = settingScript + `moved=""
is_on() { [ "$(docker info --format '{{.LiveRestoreEnabled}}' 2>/dev/null)" = true ]; }
# A reload changes only what the file names, so a file without the line leaves the setting on. A file that turns
# it off does the rest, and then the old one comes back.
back() {
  if [ -z "$moved" ]; then return; fi
  # The old file waits beside the other one, so its way back needs no room. Without room nothing is done: Docker
  # keeps the setting until it starts again.
  was=""
  if [ -e "$f" ]; then
    was="$f.before"
    if ! cp -p "$f" "$was"; then rm -f "$was"; return; fi
  fi
  if ! sed 's/"live-restore": true/"live-restore": false/' "$saved/on" >"$f.new"; then rm -f "$f.new" "$was"; return; fi
  mv -f "$f.new" "$f"
  systemctl reload docker.service
  for try in 1 2 3 4 5; do
    sleep 1 # Docker reads the file only after the reload returned
    if ! is_on; then break; fi
  done
  if [ -n "$was" ]; then mv -f "$was" "$f"; else rm -f "$f"; fi
  systemctl reload docker.service
}
mkdir -p /etc/docker
f=` + dockerFile + `
if [ -L "$f" ]; then f=$(readlink -f "$f"); fi
settings() { awk ` + quote(dockerSettings) + ` "$1"; }
change "$f"
if [ -e "$f" ]; then
  end=","
  case "$(settings "$f")" in
  unset) ;;
  empty) end="
" ;;
  *) echo "` + dockerFile + ` changed meanwhile" >&2; exit 1 ;;
  esac
  at=$(awk '{ i = index($0, "{"); if (i) { print n + i; exit } n += length($0) + 1 }' "$f")
  cp -p "$f" "$f.new" # its owner and rights
  {
    head -c "$at" "$f"
    printf '\n  "live-restore": true%s' "$end"
    tail -c "+$((at + 1))" "$f"
  } >"$f.new"
else
  printf '{\n  "live-restore": true\n}\n' >"$f.new"
fi
if [ "$(settings "$f.new")" != true ]; then echo "` + dockerFile + ` could not be changed" >&2; exit 1; fi
if dockerd --help 2>/dev/null | grep -q -e --validate && ! dockerd --validate --config-file="$f.new" >/dev/null 2>&1; then
  echo "Docker does not accept ` + dockerFile + `; look at it with: dockerd --validate" >&2
  exit 1
fi
cp "$f.new" "$saved/on"
moved=1
mv -f "$f.new" "$f"
systemctl reload docker.service
tries=10
until is_on; do
  tries=$((tries - 1))
  if [ "$tries" -le 0 ]; then echo "Docker did not take live-restore; journalctl -u docker says why" >&2; exit 1; fi
  sleep 1
done`

func timeScript(install bool) string {
	script := settingScript + aptGet + `back() { timedatectl set-ntp false; }
`
	if install {
		script += `apt_get update
apt_get install -y --no-remove systemd-timesyncd
`
	}
	return script + `timedatectl set-ntp true
tries=10
while :; do
  for unit in ` + timeUnits + `; do
    if systemctl is-active --quiet "$unit"; then exit 0; fi
  done
  tries=$((tries - 1))
  if [ "$tries" -le 0 ]; then echo "no service for the time started" >&2; exit 1; fi
  sleep 1
done`
}

// jailScript lets fail2ban watch SSH and never block the operator. The package starts by itself, so the file with
// the address is there before. The limits are the ones of fail2ban. It blocks with iptables, which Docker needs, too:
// Ubuntu 24.04 sets nftables and does not install it, and then an address counts as blocked and is not.
func jailScript(f Facts, install bool) string {
	operator := f.Operator.String()
	script := settingScript + aptGet + "f=" + jailFile + "\noperator=" + operator + "\n"
	if !install {
		script += `back() { fail2ban-client reload; }
change "$f"
sed "s/^ignoreip = .*/& $operator/" "$f" | put "$f"
fail2ban-client reload >/dev/null
`
	} else {
		ports := make([]string, len(f.SSH.Ports))
		for i, port := range f.SSH.Ports {
			ports[i] = strconv.Itoa(port)
		}
		slices.Sort(ports)
		script += `back() { apt_get purge -y fail2ban >/dev/null 2>&1; }
change "$f"
printf '%s\n' "$head" "# The addresses in ignoreip are never blocked." "[sshd]" "enabled = true" "port = ` + strings.Join(ports, ",") + `" "backend = systemd" "banaction = iptables-multiport" "ignoreip = 127.0.0.1/8 ::1 $operator" | put "$f"
apt_get update
apt_get install -y --no-remove fail2ban python3-systemd iptables
systemctl enable --quiet --now fail2ban.service
`
	}
	return script + `tries=10
until fail2ban-client get sshd ignoreip 2>/dev/null | grep -qwF "$operator"; do
  tries=$((tries - 1))
  if [ "$tries" -le 0 ]; then echo "fail2ban does not watch SSH" >&2; exit 1; fi
  sleep 1
done`
}
