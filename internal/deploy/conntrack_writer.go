package deploy

import "strings"

// Node-exporter runs in a container and cannot see the table of tracked connections of the host, so
// a timer on the host writes it to a file that node-exporter reads. The names and the contents are
// those of the playbooks that were here until 2.5, so a server prepared with them keeps one writer.
const (
	conntrackScript  = "/usr/local/sbin/xraykeeper-conntrack-metrics.sh"
	conntrackService = "/etc/systemd/system/xraykeeper-conntrack-metrics.service"
	conntrackTimer   = "/etc/systemd/system/xraykeeper-conntrack-metrics.timer"
	conntrackDir     = "/var/lib/xraykeeper-node-exporter-textfile"
)

// A limit of 0 means "not known": the alerts divide by it and stay silent.
const conntrackScriptText = `#!/bin/sh
set -eu

out_dir="` + conntrackDir + `"
out_file="${out_dir}/conntrack.prom"
tmp_file="${out_file}.$$"

mkdir -p "$out_dir"

entries="$(cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null || printf '0')"
limit="$(cat /proc/sys/net/netfilter/nf_conntrack_max 2>/dev/null || printf '0')"

cat > "$tmp_file" <<EOF
# HELP xraykeeper_host_conntrack_entries Host nf_conntrack entries currently in use.
# TYPE xraykeeper_host_conntrack_entries gauge
xraykeeper_host_conntrack_entries ${entries}
# HELP xraykeeper_host_conntrack_entries_limit Host nf_conntrack table limit.
# TYPE xraykeeper_host_conntrack_entries_limit gauge
xraykeeper_host_conntrack_entries_limit ${limit}
EOF

chmod 0644 "$tmp_file"
mv -f "$tmp_file" "$out_file"
`

const conntrackServiceText = `[Unit]
Description=Write XrayKeeper conntrack metrics for node-exporter

[Service]
Type=oneshot
ExecStart=` + conntrackScript + `
`

const conntrackTimerText = `[Unit]
Description=Refresh XrayKeeper conntrack metrics for node-exporter

[Timer]
OnBootSec=30s
OnUnitActiveSec=60s
AccuracySec=5s
Unit=xraykeeper-conntrack-metrics.service

[Install]
WantedBy=timers.target
`

// installConntrackWriter returns the command that installs the writer. It never fails: monitoring
// works without this metric. An existing timer stays, because its interval is a setting of the
// playbooks. Without systemd nothing would refresh the file, so it says "not known" for good.
func installConntrackWriter() string {
	script := `set -e
put() {
  printf '%s' "$3" >"$tmp"
  if ! sudo cmp -s "$tmp" "$2"; then sudo install -m "$1" -o root -g root "$tmp" "$2"; fi
}
tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
if [ ! -e ` + conntrackDir + `/conntrack.prom ]; then
  sudo install -d -m 0755 -o root -g root ` + conntrackDir + `
  put 0644 ` + conntrackDir + `/conntrack.prom 'xraykeeper_host_conntrack_entries 0
xraykeeper_host_conntrack_entries_limit 0
'
fi
if [ ! -d /run/systemd/system ]; then exit 0; fi
put 0755 ` + conntrackScript + ` ` + shellQuote(conntrackScriptText) + `
put 0644 ` + conntrackService + ` ` + shellQuote(conntrackServiceText) + `
if [ ! -e ` + conntrackTimer + ` ]; then put 0644 ` + conntrackTimer + ` ` + shellQuote(conntrackTimerText) + `; fi
sudo systemctl daemon-reload
sudo systemctl start xraykeeper-conntrack-metrics.service
sudo systemctl enable --now xraykeeper-conntrack-metrics.timer`
	return "{ sh -c " + shellQuote(script) + " </dev/null || echo 'warning: the metric of tracked connections was not installed' >&2; }"
}

// removeConntrackWriter returns the command that removes the writer and its file. It never fails.
func removeConntrackWriter() string {
	return strings.Join([]string{
		"if [ -e " + conntrackTimer + " ] && [ -d /run/systemd/system ]; then sudo systemctl disable --now xraykeeper-conntrack-metrics.timer || true; fi",
		"sudo rm -f " + strings.Join([]string{conntrackTimer, conntrackService, conntrackScript, conntrackDir + "/conntrack.prom"}, " ") + " || true",
		"if [ -d " + conntrackDir + " ]; then sudo rmdir " + conntrackDir + " 2>/dev/null || true; fi",
		"if [ -d /run/systemd/system ]; then sudo systemctl daemon-reload || true; fi",
	}, "; ")
}
