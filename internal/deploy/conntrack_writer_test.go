package deploy

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"xraykeeper/internal/ssh"
)

// A server prepared with the playbooks must keep one writer, so names and contents are the same.
func TestConntrackWriterIsTheOneOfThePlaybooks(t *testing.T) {
	t.Parallel()
	defaults := strings.NewReplacer(
		"{{ xraykeeper_node_exporter_textfile_dir | default('"+conntrackDir+"') }}", conntrackDir,
		"{{ xraykeeper_conntrack_metrics_interval | default('60s') }}", "60s",
	)
	for path, text := range map[string]string{conntrackScript: conntrackScriptText, conntrackService: conntrackServiceText, conntrackTimer: conntrackTimerText} {
		raw, err := os.ReadFile("../../ansible/roles/security/templates/" + filepath.Base(path) + ".j2")
		if err != nil {
			t.Fatal(err)
		}
		if want := defaults.Replace(string(raw)); text != want {
			t.Errorf("%s differs from the role:\n%s\nwant:\n%s", path, text, want)
		}
	}
}

func TestConntrackWriterComesWithMonitoringOnly(t *testing.T) {
	t.Parallel()
	install := installConntrackWriter()
	if !strings.Contains(buildMonitoringUpCommand(), install) {
		t.Error("monitoring starts without the writer")
	}
	if !strings.Contains(buildDeployUpCommand(), `if [ -n "$monitor_files" ]; then `+install+"; fi") {
		t.Error("a deploy must install the writer when the server has monitoring, and only then")
	}
	r := &fakeRunner{}
	if err := CleanupRemote(context.Background(), r, ssh.Config{}, CleanupOptions{IncludeMonitoring: true}); err != nil {
		t.Fatal(err)
	}
	all := strings.Join(r.execCmds, "\n")
	for _, want := range []string{"disable --now xraykeeper-conntrack-metrics.timer", conntrackScript, conntrackService, conntrackTimer, conntrackDir + "/conntrack.prom"} {
		if !strings.Contains(all, want) {
			t.Errorf("cleanup does not remove %s", want)
		}
	}
}

// The commands run in a folder that stands for the root of a host.
func TestConntrackWriterOnAHost(t *testing.T) {
	t.Parallel()
	for _, systemd := range []bool{false, true} {
		root, tools := t.TempDir(), t.TempDir()
		for name, script := range map[string]string{
			"sudo":      `exec "$@"`,
			"systemctl": `echo "$@" >> "$ROOT/calls"; exit "$SYSTEMCTL"`,
			// Only root can give files away.
			"install": `for a; do shift; case "$a" in -o|-g|root) ;; *) set -- "$@" "$a" ;; esac; done; exec /usr/bin/install "$@"`,
		} {
			if err := os.WriteFile(filepath.Join(tools, name), []byte("#!/bin/sh\n"+script+"\n"), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		for _, dir := range []string{"usr/local/sbin", "etc/systemd/system", "var/lib"} {
			if err := os.MkdirAll(filepath.Join(root, dir), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		if systemd {
			if err := os.MkdirAll(filepath.Join(root, "run/systemd/system"), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		inRoot := func(path string) string { return filepath.Join(root, path) }
		run := func(command, systemctl string) string {
			t.Helper()
			command = strings.NewReplacer("/usr/local/sbin", inRoot("/usr/local/sbin"), "/etc/systemd", inRoot("/etc/systemd"),
				"/var/lib", inRoot("/var/lib"), "/run/systemd", inRoot("/run/systemd")).Replace(command)
			cmd := exec.Command("sh", "-c", "set -e; "+command+"; echo went on")
			cmd.Env = append(os.Environ(), "PATH="+tools+":"+os.Getenv("PATH"), "ROOT="+root, "SYSTEMCTL="+systemctl)
			out, err := cmd.CombinedOutput()
			if err != nil || !strings.Contains(string(out), "went on") {
				t.Fatalf("systemd %v: %v: %s", systemd, err, out)
			}
			return string(out)
		}
		exists := func(path string) bool {
			_, err := os.Stat(inRoot(path))
			return err == nil
		}

		if out := run(installConntrackWriter(), "0"); strings.Contains(out, "warning") {
			t.Fatalf("systemd %v: %s", systemd, out)
		}
		metric, err := os.ReadFile(inRoot(conntrackDir + "/conntrack.prom"))
		if err != nil || !strings.Contains(string(metric), "xraykeeper_host_conntrack_entries_limit 0") {
			t.Fatalf("systemd %v: the metric must be there from the start: %v: %s", systemd, err, metric)
		}
		for _, path := range []string{conntrackScript, conntrackService, conntrackTimer} {
			if exists(path) != systemd {
				t.Errorf("systemd %v: %s is there: %v", systemd, path, exists(path))
			}
		}
		if !systemd {
			continue
		}
		// The interval of the playbooks stays, and a systemd that refuses does not stop the deploy.
		if err := os.WriteFile(inRoot(conntrackTimer), []byte("own interval"), 0o600); err != nil {
			t.Fatal(err)
		}
		if out := run(installConntrackWriter(), "1"); !strings.Contains(out, "warning") {
			t.Errorf("a failed installation is silent: %s", out)
		}
		if timer, _ := os.ReadFile(inRoot(conntrackTimer)); string(timer) != "own interval" {
			t.Error("an existing timer was replaced")
		}
		run(removeConntrackWriter(), "1")
		for _, path := range []string{conntrackScript, conntrackService, conntrackTimer, conntrackDir} {
			if exists(path) {
				t.Errorf("%s is still there", path)
			}
		}
	}
}
