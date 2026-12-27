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
)

// monitorInstallTimeout is for the script after the upload: it starts two units and waits for the first round.
const monitorInstallTimeout = 90 * time.Second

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
RuntimeDirectory=` + filepath.Base(monitor.StateCopyDir) + `
RuntimeDirectoryMode=0700
RuntimeDirectoryPreserve=yes
InaccessiblePaths=-` + RemoteDir + ` -` + RemoteBackupDir + ` -/run/docker.sock -/run/containerd
CapabilityBoundingSet=
RestrictAddressFamilies=AF_INET AF_INET6
# It only calls out. On a port of its own it could play the agent for the timer.
SocketBindDeny=1-65535
MemoryMax=32M
Environment=GOMEMLIMIT=24MiB
TasksMax=32
` + monitorSandbox + `
[Install]
WantedBy=multi-user.target
`,
}

// MonitorPackage is what a server gets: one archive that only its owner can read.
type MonitorPackage struct {
	Archive string
	// Mark is the fingerprint of the content.
	Mark string
}

// Remove deletes the archive from this computer.
func (p MonitorPackage) Remove() { _ = os.Remove(p.Archive) }

// PackMonitor makes the archive from the program for the server and its configuration.
func PackMonitor(program string, config monitor.Config) (MonitorPackage, error) {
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
	for name, text := range monitorUnits {
		files[name] = text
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
mv -f ` + monitorProgram + `.new ` + monitorProgram + `
install -m 0640 -o root -g ` + monitorUser + ` "$tmp/config.json" ` + monitor.ConfigFile + `
for unit in ` + factsService + ` ` + factsTimer + ` ` + monitorService + `; do
  install -m 0644 -o root -g root "$tmp/$unit" ` + unitDir + `/$unit
done
systemctl daemon-reload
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
install -m 0644 -o root -g root "$tmp/installed" ` + monitorMark

// InstallMonitor installs or renews the monitor. Running it again repairs a half of an installation.
func InstallMonitor(ctx context.Context, runner Runner, cfg ssh.Config, pkg MonitorPackage) error {
	ctx, cancel := ssh.TimeoutCtx(ctx, uploadCopyTimeout+monitorInstallTimeout)
	defer cancel()
	script := "sudo sh -c " + shellQuote(installMonitorScript) + ` sh "$` + ssh.UploadVar + `"`
	if _, err := runner.ExecFile(ctx, cfg, pkg.Archive, withRemoteTimeout(monitorInstallTimeout, script)); err != nil {
		return fmt.Errorf("install the monitor on %s: %w", cfg.Host, err)
	}
	return nil
}

// removeMonitorScript runs as root and leaves nothing of the monitor. It can run again.
const removeMonitorScript = `PATH="$PATH:/usr/sbin:/sbin"; export PATH
if [ -d /run/systemd/system ]; then
  for unit in ` + factsTimer + ` ` + factsService + ` ` + monitorService + `; do
    if [ -e ` + unitDir + `/$unit ]; then systemctl disable --quiet $unit || true; fi
    systemctl stop $unit 2>/dev/null || true
  done
fi
rm -f ` + unitDir + `/` + factsTimer + ` ` + unitDir + `/` + factsService + ` ` + unitDir + `/` + monitorService + `
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload || true
  systemctl reset-failed ` + factsTimer + ` ` + factsService + ` ` + monitorService + ` 2>/dev/null || true
fi
rm -rf ` + monitorDir + ` ` + monitor.ConfigDir + ` ` + monitor.FactsDir + ` ` + monitor.StateCopyDir + ` ` + monitor.StateDir + `
if getent passwd ` + monitorUser + ` >/dev/null; then userdel ` + monitorUser + `; fi
if getent group ` + monitorUser + ` >/dev/null; then groupdel ` + monitorUser + `; fi
for left in ` + monitorDir + ` ` + monitor.ConfigDir + ` ` + monitor.StateDir + `; do
  if [ -e "$left" ]; then echo "$left is still there" >&2; exit 1; fi
done`

// RemoveMonitor takes the monitor off the server.
func RemoveMonitor(ctx context.Context, runner Runner, cfg ssh.Config) error {
	ctx, cancel := ssh.TimeoutCtx(ctx, monitorInstallTimeout)
	defer cancel()
	if _, err := runner.Exec(ctx, cfg, withRemoteTimeout(monitorInstallTimeout, "sudo sh -c "+shellQuote(removeMonitorScript))); err != nil {
		return fmt.Errorf("remove the monitor from %s: %w", cfg.Host, err)
	}
	return nil
}

// LookAtMonitorCommand prints what is on the server; see ParseMonitorLook. It changes nothing. The state is a
// file of the service, so it is read with the rights of the service and cannot add lines to the answer.
func LookAtMonitorCommand() string {
	script := `if [ -d /run/systemd/system ]; then echo SYSTEMD=1; echo "SERVICE=$(systemctl is-active ` + monitorService + `)"; echo "TIMER=$(systemctl is-active ` + factsTimer + `)"; fi
if [ -d ` + RemoteDir + ` ]; then echo DEPLOYED=1; fi
echo "INSTALLED=$(cat ` + monitorMark + ` 2>/dev/null)"
echo "OLD=$(docker ps -a --format "{{.Names}}" 2>/dev/null | grep -Ex "` + monitorServices + `" | tr "\n" " ")"
echo "NOW=$(date +%s)"
read_state() { timeout 5 runuser -u ` + monitorUser + ` -- head -c 1000000 "$1" 2>/dev/null; }
echo "STATE=$({ read_state ` + monitor.StateCopy + ` || read_state ` + monitor.StateFile + `; } | base64 -w 0)"
echo END=1`
	return "sudo -n sh -c " + shellQuote(script)
}

// MonitorLook is the monitor of a server as LookAtMonitorCommand found it.
type MonitorLook struct {
	Systemd  bool
	Deployed bool // XrayKeeper is on the server
	Runs     bool // the service and its timer
	Mark     string
	// OldStack are the containers of `server monitor up`.
	OldStack []string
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
		Runs:     values["SERVICE"] == "active" && values["TIMER"] == "active",
		OldStack: strings.Fields(values["OLD"]), Now: time.Unix(seconds, 0).UTC()}
	var state monitor.State
	// The service writes the file, so nothing of a damaged one is repeated here.
	if text, err := base64.StdEncoding.DecodeString(values["STATE"]); err == nil && json.Unmarshal(text, &state) == nil {
		look.State = &state
	}
	return look, nil
}
