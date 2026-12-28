package deploy

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"xraykeeper/internal/model"
	"xraykeeper/internal/monitor"
	"xraykeeper/internal/ssh"
)

const (
	// monitorUser has no rights: the service reads the facts that root writes and nothing else.
	monitorUser    = "xraykeeper-monitor"
	monitorDir     = "/usr/local/lib/xraykeeper-monitor"
	monitorProgram = monitorDir + "/xraykeeper-monitor"
	// monitorMark is the fingerprint of what is installed, so a deploy that brings nothing new copies nothing.
	monitorMark = monitor.ConfigDir + "/installed"
	unitDir     = "/etc/systemd/system"

	monitorService = "xraykeeper-monitor.service"
	factsService   = "xraykeeper-monitor-facts.service"
	factsTimer     = "xraykeeper-monitor-facts.timer"
	repairService  = "xraykeeper-monitor-repair.service"
	repairPath     = "xraykeeper-monitor-repair.path"
	orderService   = "xraykeeper-monitor-order.service"
	orderPath      = "xraykeeper-monitor-order.path"
)

// repairUnits are on a server only while it repairs itself.
var repairUnits = []string{repairService, repairPath}

// orderUnits are on a server only while the buttons in the chat are allowed.
var orderUnits = []string{orderService, orderPath}

// monitorInstallTimeout is for the script after the upload: it cleans the chat, starts
// two units and waits for the first round.
const monitorInstallTimeout = 2 * time.Minute

// The hardening that both units share.
const monitorSandbox = `NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
UMask=0027
Environment=GOMAXPROCS=1
`

var monitorUnits = map[string]string{
	// The group makes the folder and the file of the facts readable for the service.
	factsService: `[Unit]
Description=Write the facts for the XrayKeeper monitor

[Service]
Type=oneshot
ExecStart=` + monitorProgram + ` facts
TimeoutStartSec=30
Group=` + monitorUser + `
RuntimeDirectory=` + filepath.Base(monitor.FactsDir) + `
RuntimeDirectoryMode=0750
RuntimeDirectoryPreserve=yes
ReadWritePaths=-` + monitor.AnswersDir + `
CapabilityBoundingSet=CAP_DAC_READ_SEARCH
RestrictAddressFamilies=AF_UNIX AF_INET
IPAddressDeny=any
IPAddressAllow=localhost
MemoryMax=64M
` + monitorSandbox,
	factsTimer: `[Unit]
Description=Write the facts for the XrayKeeper monitor every minute

[Timer]
OnBootSec=30s
OnUnitActiveSec=60s
AccuracySec=5s

[Install]
WantedBy=timers.target
`,
	// The timer asks for a repair with a file that only root can write. The unit reaches Docker, so it is root in
	// effect; it has no network and no way to the files of XrayKeeper.
	repairPath: `[Unit]
Description=Wait for a service of XrayKeeper that hangs

[Path]
PathExists=` + monitor.RequestFile + `

[Install]
WantedBy=multi-user.target
`,
	repairService: `[Unit]
Description=Restart a service of XrayKeeper that hangs

[Service]
Type=oneshot
ExecStart=` + monitorProgram + ` repair
TimeoutStartSec=5min
Group=` + monitorUser + `
StateDirectory=` + filepath.Base(monitor.LogsDir) + `
StateDirectoryMode=0700
ReadWritePaths=` + monitor.FactsDir + ` ` + monitor.ConfigDir + ` /run/lock
InaccessiblePaths=-` + RemoteDir + ` -` + RemoteBackupDir + `
CapabilityBoundingSet=
PrivateNetwork=yes
RestrictAddressFamilies=AF_UNIX
MemoryMax=64M
` + monitorSandbox,
	// The service orders with a file, and the program does only what is on its own list. It reaches Docker and
	// systemd, so it is root in effect; without links it has no network and no way to the files of XrayKeeper.
	orderPath: `[Unit]
Description=Wait for an order from the chat of the XrayKeeper monitor

[Path]
PathExistsGlob=` + monitor.OrdersDir + `/*.json

[Install]
WantedBy=multi-user.target
`,
	orderService: orderUnit(`InaccessiblePaths=-` + RemoteDir + ` -` + RemoteBackupDir + `
PrivateNetwork=yes
RestrictAddressFamilies=AF_UNIX
`),
	monitorService: `[Unit]
Description=XrayKeeper monitor
After=network.target

[Service]
ExecStart=` + monitorProgram + ` watch
Restart=always
RestartSec=10
User=` + monitorUser + `
Group=` + monitorUser + `
StateDirectory=` + filepath.Base(monitor.StateDir) + `
StateDirectoryMode=0700
RuntimeDirectory=` + filepath.Base(monitor.StateCopyDir) + ` ` + filepath.Base(monitor.OrdersDir) + `
RuntimeDirectoryMode=0700
RuntimeDirectoryPreserve=yes
InaccessiblePaths=-` + RemoteDir + ` -` + RemoteBackupDir + ` -/run/docker.sock -/run/containerd -/run/lock
CapabilityBoundingSet=
RestrictAddressFamilies=AF_INET AF_INET6
MemoryMax=32M
Environment=GOMEMLIMIT=24MiB
TasksMax=32
` + monitorSandbox + `# It only calls out. On a port of its own it could play the agent for the timer. SocketBindDeny is not enough:
# systemd of Debian 12 and Ubuntu 24.04 is built without BPF and ignores it.
SystemCallFilter=~listen

[Install]
WantedBy=multi-user.target
`,
}

// orderUnitWithLinks asks the agent on this computer for the people, and reads their subscriptions.
var orderUnitWithLinks = orderUnit(`InaccessiblePaths=-` + RemoteBackupDir + `
RestrictAddressFamilies=AF_UNIX AF_INET
IPAddressDeny=any
IPAddressAllow=localhost
`)

// orderUnit has one more right than the repair: the folder of the orders belongs to the service. The time is for
// two containers that restart and are started once more.
func orderUnit(access string) string {
	return `[Unit]
Description=Do what somebody ordered in the chat of the XrayKeeper monitor

[Service]
Type=oneshot
ExecStart=` + monitorProgram + ` order
TimeoutStartSec=5min
Group=` + monitorUser + `
StateDirectory=` + filepath.Base(monitor.RootDir) + ` ` + filepath.Base(monitor.LogsDir) + `
StateDirectoryMode=0700
RuntimeDirectory=` + filepath.Base(monitor.AnswersDir) + `
RuntimeDirectoryMode=0750
RuntimeDirectoryPreserve=yes
ReadWritePaths=` + monitor.OrdersDir + ` /run/lock
CapabilityBoundingSet=CAP_DAC_OVERRIDE
MemoryMax=64M
` + access + monitorSandbox
}

// MonitorPackage is what a server gets: one archive that only its owner can read.
type MonitorPackage struct {
	Archive string
	// Mark is the fingerprint of the content.
	Mark string
}

// Remove deletes the archive from this computer.
func (p MonitorPackage) Remove() { _ = os.Remove(p.Archive) }

// PackMonitor makes the archive from the program for the server, its configuration and the token of the bot.
// Without a token the server only looks. server is what links of people need, and only counts with config.Links.
func PackMonitor(program string, config monitor.Config, token string, server model.Server) (MonitorPackage, error) {
	// A limit of a newer version would stop the program after it replaced the one that works.
	if _, err := monitor.NewLimits(config.Set); err != nil {
		return MonitorPackage{}, err
	}
	dir, err := os.MkdirTemp("", "xraykeeper-monitor-")
	if err != nil {
		return MonitorPackage{}, err
	}
	defer os.RemoveAll(dir)
	binary, err := os.ReadFile(program) // #nosec G304 -- the program that ensureMonitorBinary found.
	if err != nil {
		return MonitorPackage{}, err
	}
	settings, err := json.Marshal(config)
	if err != nil {
		return MonitorPackage{}, err
	}
	files := map[string]string{"xraykeeper-monitor": string(binary), "config.json": string(settings)}
	if token != "" {
		files["token"] = token + "\n"
	}
	for name, text := range monitorUnits {
		if config.NoRepair && slices.Contains(repairUnits, name) || !config.Remote && slices.Contains(orderUnits, name) {
			continue
		}
		files[name] = text
	}
	if config.Remote && config.Links {
		public, err := json.Marshal(monitor.LinkServer(server))
		if err != nil {
			return MonitorPackage{}, err
		}
		files[orderService], files["server.json"] = orderUnitWithLinks, string(public)
	}
	mark := monitorFingerprint(files)
	files["installed"] = mark + "\n"
	for name, text := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			return MonitorPackage{}, err
		}
	}
	archive, err := bundleArchive(dir)
	return MonitorPackage{Archive: archive, Mark: mark}, err
}

func monitorFingerprint(files map[string]string) string {
	sum := sha256.New()
	for _, name := range slices.Sorted(maps.Keys(files)) {
		fmt.Fprintf(sum, "%s %d\n%s", name, len(files[name]), files[name])
	}
	return hex.EncodeToString(sum.Sum(nil))
}

// leaveChat cleans the chat with the present token and chat; a program comes before it and leaveChatEnd after it.
// Telegram is perhaps out of reach.
const (
	leaveChat    = "timeout 20 runuser -u " + monitorUser + " -- "
	leaveChatEnd = " leave 2>/dev/null || true"
)

// linkLeft reports whether leaveChat found a link and could not delete it.
func linkLeft(output string) bool {
	return strings.Contains(output, monitor.LinkInChat) && !strings.Contains(output, monitor.ChatClean)
}

// installMonitorScript runs as root with the archive as its first argument. The new program must start before
// it replaces the present one, and the service has to finish a round before the installation counts.
const installMonitorScript = `set -eu
umask 022
if [ ! -d /run/systemd/system ]; then echo "this server does not use systemd" >&2; exit 1; fi
PATH="$PATH:/usr/sbin:/sbin"; export PATH
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
tar --no-same-owner -xzf "$1" -C "$tmp"
if ! getent group ` + monitorUser + ` >/dev/null; then groupadd --system ` + monitorUser + `; fi
if ! getent passwd ` + monitorUser + ` >/dev/null; then
  useradd --system --gid ` + monitorUser + ` --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin ` + monitorUser + `
fi
install -d -m 0755 -o root -g root ` + monitorDir + `
trap 'rm -rf "$tmp" ` + monitorProgram + `.new' EXIT
install -m 0755 -o root -g root "$tmp/xraykeeper-monitor" ` + monitorProgram + `.new
` + monitorProgram + `.new version >/dev/null
install -d -m 0750 -o root -g ` + monitorUser + ` ` + monitor.ConfigDir + `
rm -f ` + monitorMark + `
# Another bot cannot delete what this one left in the chat, for example a link. A new token is still the same bot.
chat() { cut -d: -f1 "$1" 2>/dev/null; grep -o '"chat_id":"[^"]*"' "$2"; }
if [ -e ` + monitor.TokenFile + ` ] && [ "$(chat "$tmp/token" "$tmp/config.json")" != "$(chat ` + monitor.TokenFile + ` ` + monitor.ConfigFile + `)" ]; then
  systemctl stop ` + monitorService + ` 2>/dev/null || true
  ` + leaveChat + monitorProgram + `.new` + leaveChatEnd + `
fi
mv -f ` + monitorProgram + `.new ` + monitorProgram + `
install -m 0640 -o root -g ` + monitorUser + ` "$tmp/config.json" ` + monitor.ConfigFile + `
if [ -e "$tmp/token" ]; then
  install -m 0640 -o root -g ` + monitorUser + ` "$tmp/token" ` + monitor.TokenFile + `
else
  rm -f ` + monitor.TokenFile + `
fi
for unit in ` + factsService + ` ` + factsTimer + ` ` + monitorService + `; do
  install -m 0644 -o root -g root "$tmp/$unit" ` + unitDir + `/$unit
done
if [ -e "$tmp/` + repairPath + `" ]; then
  install -m 0644 -o root -g root "$tmp/` + repairService + `" "$tmp/` + repairPath + `" ` + unitDir + `
else
  systemctl disable --now --quiet ` + repairPath + ` 2>/dev/null || true
  rm -f ` + unitDir + `/` + repairPath + ` ` + unitDir + `/` + repairService + ` ` + monitor.RequestFile + `
fi
if [ -e "$tmp/` + orderPath + `" ]; then
  install -m 0644 -o root -g root "$tmp/` + orderService + `" "$tmp/` + orderPath + `" ` + unitDir + `
  install -d -m 0700 -o root -g root ` + monitor.RootDir + `
  if [ ! -s ` + monitor.KeyFile + ` ]; then
    head -c 36 /dev/urandom >"$tmp/key"
    install -m 0640 -o root -g ` + monitorUser + ` "$tmp/key" ` + monitor.KeyFile + `
  fi
else
  systemctl disable --now --quiet ` + orderPath + ` 2>/dev/null || true
  rm -f ` + unitDir + `/` + orderPath + ` ` + unitDir + `/` + orderService + ` ` + monitor.KeyFile + `
fi
if [ -e "$tmp/server.json" ]; then
  install -m 0600 -o root -g root "$tmp/server.json" ` + monitor.ServerFile + `
else
  rm -rf ` + monitor.ServerFile + ` ` + monitor.AddressesFile + ` ` + monitor.AnswersDir + `
fi
systemctl daemon-reload
if [ -e "$tmp/` + repairPath + `" ]; then
  if [ -d /etc/tmpfiles.d ]; then echo "` + savedLogsRule + `" >` + remoteLogsTmpfiles + `; fi
  systemctl enable --quiet ` + repairPath + `
  systemctl restart ` + repairPath + `
fi
systemctl start ` + factsService + `
systemctl enable --quiet ` + factsTimer + ` ` + monitorService + `
systemctl restart ` + factsTimer + `
touch "$tmp/before"
sleep 1
systemctl restart ` + monitorService + `
tries=0
while [ ! ` + monitor.StateCopy + ` -nt "$tmp/before" ]; do
  tries=$((tries + 1))
  if [ $tries -gt 20 ]; then
    echo "the service did not start" >&2
    journalctl -u ` + monitorService + ` -n 5 --no-pager -o cat >&2 || true
    exit 1
  fi
  sleep 1
done
systemctl is-active --quiet ` + monitorService + `
if [ -e "$tmp/` + orderPath + `" ]; then
  systemctl enable --quiet ` + orderPath + `
  systemctl restart ` + orderPath + `
fi
install -m 0644 -o root -g root "$tmp/installed" ` + monitorMark

// InstallMonitor installs or renews the monitor. Running it again repairs a half of an installation. linkInChat says
// that the bot before this one left a link in its chat.
func InstallMonitor(ctx context.Context, runner Runner, cfg ssh.Config, pkg MonitorPackage) (linkInChat bool, err error) {
	ctx, cancel := ssh.TimeoutCtx(ctx, uploadCopyTimeout+monitorInstallTimeout)
	defer cancel()
	script := "sudo sh -c " + shellQuote(installMonitorScript) + ` sh "$` + ssh.UploadVar + `"`
	res, err := runner.ExecFile(ctx, cfg, pkg.Archive, withRemoteTimeout(monitorInstallTimeout, script))
	if err != nil {
		return false, fmt.Errorf("install the monitor on %s: %w", cfg.Host, err)
	}
	return linkLeft(res.Stdout), nil
}

// monitorUnitNames lists all units in the order in which they stop: first what starts others.
const monitorUnitNames = factsTimer + " " + factsService + " " + repairPath + " " + repairService + " " + orderPath + " " + orderService + " " + monitorService

// removeMonitorScript runs as root and leaves nothing of the monitor. It can run again.
const removeMonitorScript = `PATH="$PATH:/usr/sbin:/sbin"; export PATH
if [ -d /run/systemd/system ]; then
  for unit in ` + monitorUnitNames + `; do
    if [ -e ` + unitDir + `/$unit ]; then systemctl disable --quiet $unit || true; fi
    systemctl stop $unit 2>/dev/null || true
  done
fi
# What is left in the chat, for example a link, while the token is still here.
if [ -e ` + monitor.TokenFile + ` ]; then ` + leaveChat + monitorProgram + leaveChatEnd + `; fi
for unit in ` + monitorUnitNames + `; do rm -f ` + unitDir + `/$unit; done
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload || true
  systemctl reset-failed ` + monitorUnitNames + ` 2>/dev/null || true
fi
rm -rf ` + monitorDir + ` ` + monitor.ConfigDir + ` ` + monitor.FactsDir + ` ` + monitor.StateCopyDir + ` ` + monitor.StateDir + ` ` + monitor.OrdersDir + ` ` + monitor.AnswersDir + ` ` + monitor.RootDir + `
if getent passwd ` + monitorUser + ` >/dev/null; then userdel ` + monitorUser + `; fi
if getent group ` + monitorUser + ` >/dev/null; then groupdel ` + monitorUser + `; fi
for left in ` + monitorDir + ` ` + monitor.ConfigDir + ` ` + monitor.StateDir + ` ` + monitor.RootDir + `; do
  if [ -e "$left" ]; then echo "$left is still there" >&2; exit 1; fi
done`

// RemoveMonitor takes the monitor off the server. linkInChat says that a link stays in the chat.
func RemoveMonitor(ctx context.Context, runner Runner, cfg ssh.Config) (linkInChat bool, err error) {
	ctx, cancel := ssh.TimeoutCtx(ctx, monitorInstallTimeout)
	defer cancel()
	res, err := runner.Exec(ctx, cfg, withRemoteTimeout(monitorInstallTimeout, "sudo sh -c "+shellQuote(removeMonitorScript)))
	if err != nil {
		return false, fmt.Errorf("remove the monitor from %s: %w", cfg.Host, err)
	}
	return linkLeft(res.Stdout), nil
}

// LookAtMonitorCommand prints what is on the server; see ParseMonitorLook. It changes nothing. The state is a
// file of the service, so it is read with the rights of the service and cannot add lines to the answer.
func LookAtMonitorCommand() string {
	script := `if [ -d /run/systemd/system ]; then echo SYSTEMD=1; echo "SERVICE=$(systemctl is-active ` + monitorService + `)"; echo "TIMER=$(systemctl is-active ` + factsTimer + `)"; echo "REPAIR=$(systemctl is-active ` + repairPath + `)"; echo "ORDERS=$(systemctl is-active ` + orderPath + `)"; fi
if [ -e ` + monitor.KeyFile + ` ]; then echo BUTTONS=1; fi
if [ -e ` + monitor.ServerFile + ` ]; then echo LINKS=1; fi
if [ -d ` + RemoteDir + ` ]; then echo DEPLOYED=1; fi
echo "INSTALLED=$(cat ` + monitorMark + ` 2>/dev/null)"
if names=$(docker ps -a ` + ownContainers + ` --format "{{.Names}}" 2>/dev/null); then
  echo "OLD=$(printf "%s\n" "$names" | grep -Ex "` + monitorServices + `" | tr "\n" " ")"
elif [ -e ` + RemoteDir + `/docker-compose.yml ]; then echo NODOCKER=1; fi
echo "NOW=$(date +%s)"
read_state() { timeout 5 runuser -u ` + monitorUser + ` -- head -c 1000000 "$1" 2>/dev/null; }
echo "STATE=$({ read_state ` + monitor.StateCopy + ` || read_state ` + monitor.StateFile + `; } | base64 -w 0)"
echo END=1`
	return "sudo -n sh -c " + shellQuote(script)
}

// RemoveAddressesCommand takes the addresses of subscriptions away from the button for links.
const RemoveAddressesCommand = "sudo rm -f " + monitor.AddressesFile

// SendAddresses gives a server the present addresses of the subscriptions of its people. Only root can read them.
func SendAddresses(ctx context.Context, runner Runner, cfg ssh.Config, file string) error {
	ctx, cancel := ssh.TimeoutCtx(ctx, monitorInstallTimeout)
	defer cancel()
	const script = `set -eu
if [ ! -e ` + monitor.ServerFile + ` ]; then exit 0; fi
install -m 0600 -o root -g root "$1" ` + monitor.AddressesFile + `.new
mv -f ` + monitor.AddressesFile + `.new ` + monitor.AddressesFile
	if _, err := runner.ExecFile(ctx, cfg, file, withRemoteTimeout(30*time.Second, "sudo sh -c "+shellQuote(script)+` sh "$`+ssh.UploadVar+`"`)); err != nil {
		return fmt.Errorf("copy the addresses of subscriptions to %s: %w", cfg.Host, err)
	}
	return nil
}

// TestMonitorCommand sends a message from the server with the rights of the service.
const TestMonitorCommand = "sudo -n runuser -u " + monitorUser + " -- " + monitorProgram + " test"

// MuteMonitorCommand keeps the messages back for a time by the clock of the server; 0 ends the silence.
func MuteMonitorCommand(long time.Duration) string {
	file := monitor.MuteFile
	script := "rm -f " + file
	if long > 0 {
		script = fmt.Sprintf("umask 022; date -d '+%d seconds' +%%s > %s.new && mv -f %s.new %s", int(long.Seconds()), file, file, file)
	}
	return "sudo -n sh -c " + shellQuote("test -d "+monitor.ConfigDir+" && { "+script+"; }")
}

// MonitorLook is the monitor of a server as LookAtMonitorCommand found it.
type MonitorLook struct {
	Systemd  bool
	Deployed bool // XrayKeeper is on the server
	Runs     bool // the service and its timer
	Repairs  bool // it restarts a service that hangs
	Remote   bool // buttons in the chat can restart the VPN and the server
	Links    bool // and send the link of a person
	Buttons  bool // they are turned on, also when they do not work at the moment
	Mark     string
	// OldStack are the containers of `server monitor up`.
	OldStack []string
	NoDocker bool           // Docker does not answer, so OldStack is not known
	State    *monitor.State // nil when the service has not written one
	Now      time.Time      // by the clock of the server
}

// Installed reports whether anything of the monitor is there.
func (l MonitorLook) Installed() bool { return l.Mark != "" || l.State != nil || l.Runs }

// ParseMonitorLook reads the answer of LookAtMonitorCommand.
func ParseMonitorLook(output string) (MonitorLook, error) {
	values := map[string]string{}
	for line := range strings.Lines(output) {
		if name, value, found := strings.Cut(strings.TrimSpace(line), "="); found {
			values[name] = value
		}
	}
	var seconds int64
	if _, err := fmt.Sscan(values["NOW"], &seconds); err != nil || values["END"] != "1" {
		return MonitorLook{}, errors.New("the server did not say how its monitoring is")
	}
	look := MonitorLook{Systemd: values["SYSTEMD"] == "1", Deployed: values["DEPLOYED"] == "1", Mark: values["INSTALLED"],
		Repairs: values["REPAIR"] == "active",
		Remote:  values["ORDERS"] == "active", Links: values["LINKS"] == "1", Buttons: values["BUTTONS"] == "1",
		Runs:     values["SERVICE"] == "active" && values["TIMER"] == "active",
		OldStack: strings.Fields(values["OLD"]), NoDocker: values["NODOCKER"] == "1", Now: time.Unix(seconds, 0).UTC()}
	var state monitor.State
	// The service writes the file, so nothing of a damaged one is repeated here.
	if text, err := base64.StdEncoding.DecodeString(values["STATE"]); err == nil && json.Unmarshal(text, &state) == nil {
		look.State = &state
	}
	return look, nil
}
