package cli

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"xraykeeper/internal/doctor"
	"xraykeeper/internal/errtext"
	"xraykeeper/internal/model"
	"xraykeeper/internal/monitor"
)

const monitorInstallCommand = "xraykeeper-monitor.new version"

// monitorFixture answers how the monitoring of main is.
func monitorFixture(t *testing.T) (*updateFixture, *string) {
	t.Helper()
	f := newUpdateFixture(t).installed()
	program := filepath.Join(t.TempDir(), "xraykeeper-monitor")
	if err := os.WriteFile(program, []byte("program"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XRAYKEEPER_MONITOR_BINARY", program)
	look := "SYSTEMD=1\nDEPLOYED=1\nINSTALLED=\nOLD=\nSTATE=\n"
	previous := f.exec
	f.exec = func(server, cmd string) (string, bool) {
		if strings.Contains(cmd, "echo \"INSTALLED=") {
			return look + fmt.Sprintf("NOW=%d\nEND=1\n", time.Now().Unix()), true
		}
		if previous != nil {
			return previous(server, cmd)
		}
		return "", false
	}
	return f, &look
}

func monitorState(t *testing.T, saved time.Time, problems ...monitor.Problem) string {
	t.Helper()
	return monitorStateOf(t, monitor.State{Saved: saved, Problems: problems})
}

func monitorStateOf(t *testing.T, state monitor.State) string {
	t.Helper()
	raw, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	return "SYSTEMD=1\nDEPLOYED=1\nSERVICE=active\nTIMER=active\nREPAIR=active\nINSTALLED=older\nOLD=\nSTATE=" + base64.StdEncoding.EncodeToString(raw) + "\n"
}

func TestMonitorOnKeepsItsLimitsAndOffForgetsThem(t *testing.T) {
	f, _ := monitorFixture(t)
	if out, err := f.run(t, "monitor", "on", "main", "--set", "disk=20", "--set", "xray-for=5m"); err != nil || !strings.Contains(out, "main: the monitoring is on") {
		t.Fatalf("%s, %v", out, err)
	}
	if n := f.commands(t, f.main, monitorInstallCommand); n != 1 {
		t.Fatalf("%d installations", n)
	}
	if _, err := f.run(t, "monitor", "on", "main", "--set", "disk=default"); err != nil {
		t.Fatal(err)
	}
	settings, err := f.app.store.MonitorSettings(t.Context(), f.main.ID)
	if err != nil || !settings.On || len(settings.Limits) != 1 || settings.Limits["xray-for"] != "5m" {
		t.Fatalf("%+v, %v", settings, err)
	}
	if _, err := f.run(t, "server", "monitor", "up", "main"); errtext.Code(err) != codeMonitorOn {
		t.Fatalf("both kinds of monitoring at once: %v", err)
	}
	if _, err := f.run(t, "monitor", "off", "main"); err != nil {
		t.Fatal(err)
	}
	if settings, err := f.app.store.MonitorSettings(t.Context(), f.main.ID); err != nil || settings.On || f.commands(t, f.main, "userdel") != 1 {
		t.Fatalf("%+v, %v", settings, err)
	}
}

func TestMonitorOnRefuses(t *testing.T) {
	f, look := monitorFixture(t)
	for text, code := range map[string]string{
		"INSTALLED=\nDEPLOYED=1\n":                                codeMonitorNoSystemd,
		"SYSTEMD=1\nINSTALLED=\n":                                 codeMonitorNotDeployed,
		"SYSTEMD=1\nDEPLOYED=1\nOLD=xraykeeper-grafana\nSTATE=\n": codeMonitorOldStack,
	} {
		*look = text
		if _, err := f.run(t, "monitor", "on", "main"); errtext.Code(err) != code {
			t.Errorf("%q: %v", text, err)
		}
	}
	for _, set := range []string{"disk", "disk=300", "nothing=1", "nothing=default", "disk-critical=50"} {
		if _, err := f.run(t, "monitor", "on", "main", "--set", set); err == nil {
			t.Errorf("--set %s was accepted", set)
		}
	}
	if f.commands(t, f.main, monitorInstallCommand) != 0 {
		t.Fatal("something was installed")
	}
}

func TestMonitorStatusAndDoctor(t *testing.T) {
	f, look := monitorFixture(t)
	if out, err := f.run(t, "monitor", "status", "main"); err != nil || !strings.Contains(out, "main: the monitoring is off") {
		t.Fatalf("%s, %v", out, err)
	}
	started := time.Now().Add(-time.Hour).UTC()
	*look = monitorState(t, time.Now(), monitor.Problem{ID: "disk", Level: monitor.Critical, Text: "disk almost full,\x1b[2J 4% free on /", Next: "xraykeeper server free-space <server>", Started: started})
	out, err := f.run(t, "monitor", "status", "main")
	want := "main: open problems: 1\n  critical since " + started.Format("2006-01-02 15:04 UTC") + ": disk almost full,[2J 4% free on /\n    Next: xraykeeper server free-space main\n  No messages; connect a Telegram bot with `xraykeeper monitor token --all`.\n"
	if err != nil || out != want {
		t.Fatalf("%q, %v", out, err)
	}
	if out, err = f.run(t, "monitor", "status", "main", "--json"); err != nil || !strings.Contains(out, `"check": "disk"`) || !strings.Contains(out, `"level": "critical"`) {
		t.Fatalf("%s, %v", out, err)
	}
	check := func() doctor.Check {
		t.Helper()
		checks := f.app.checkMonitor(f.app.newRunner("doctor"), sshFromServer(*f.main), *f.main)
		if len(checks) != 1 {
			t.Fatalf("checks %+v", checks)
		}
		return checks[0]
	}
	// Only a warning: a deploy and an update must not stop because of it.
	if c := check(); c.Status != doctor.StatusWarn || !strings.Contains(c.Hint, "server free-space main") {
		t.Fatalf("%+v", c)
	}
	*look = monitorState(t, time.Now().Add(-6*time.Minute))
	if c := check(); c.Status != doctor.StatusWarn || !strings.Contains(c.Hint, "monitor on main") {
		t.Fatalf("%+v", c)
	}
	*look = monitorState(t, time.Now())
	if c := check(); c.Status != doctor.StatusPass {
		t.Fatalf("%+v", c)
	}
}

func TestDeployRenewsTheMonitorOnlyWhereItIsOn(t *testing.T) {
	f, look := monitorFixture(t)
	if _, err := f.run(t, "deploy", "main"); err != nil || f.commands(t, f.main, monitorInstallCommand) != 0 {
		t.Fatalf("a deploy turned the monitoring on, %v", err)
	}
	if _, err := f.run(t, "monitor", "on", "main"); err != nil {
		t.Fatal(err)
	}
	*look = monitorState(t, time.Now())
	if _, err := f.run(t, "deploy", "main"); err != nil || f.commands(t, f.main, monitorInstallCommand) != 2 {
		t.Fatalf("%d installations, %v", f.commands(t, f.main, monitorInstallCommand), err)
	}
	// It says so when that fails, and the deploy still counts.
	f.failOnce(t, monitorInstallCommand)
	if out, err := f.run(t, "deploy", "main"); err != nil || !strings.Contains(out, "the monitoring was not renewed") {
		t.Fatalf("%s, %v", out, err)
	}
}

func TestMonitorKeepsNoRepairAndShowsRepairs(t *testing.T) {
	f, look := monitorFixture(t)
	noRepair := func() bool {
		t.Helper()
		settings, err := f.app.store.MonitorSettings(t.Context(), f.main.ID)
		if err != nil {
			t.Fatal(err)
		}
		return settings.NoRepair
	}
	for _, step := range []struct {
		flag string
		want bool
	}{{"--no-repair", true}, {"--set=disk=20", true}, {"--repair", false}, {"--set=disk=default", false}} {
		if _, err := f.run(t, "monitor", "on", "main", step.flag); err != nil || noRepair() != step.want {
			t.Fatalf("%s: %v, %v", step.flag, noRepair(), err)
		}
	}
	if _, err := f.run(t, "monitor", "on", "main", "--repair", "--no-repair"); err == nil {
		t.Fatal("both flags at once")
	}

	now := time.Now().UTC().Truncate(time.Second)
	raw, err := json.Marshal(monitor.State{Saved: now, People: &monitor.People{Blocked: 1, Ending: 2}, Repairs: []monitor.Repair{{At: now, Service: "xray", Result: monitor.Repaired}}})
	if err != nil {
		t.Fatal(err)
	}
	*look = "SYSTEMD=1\nDEPLOYED=1\nSERVICE=active\nTIMER=active\nREPAIR=inactive\nINSTALLED=older\nOLD=\nSTATE=" + base64.StdEncoding.EncodeToString(raw) + "\n"
	out, err := f.run(t, "monitor", "status", "main")
	want := "main: no problems\n  repair at " + now.Format("2006-01-02 15:04 UTC") + ": Xray did not answer, so the server restarted it\n" +
		"  A service that hangs is not restarted; `xraykeeper monitor on main --repair` changes that.\n" +
		"  No messages; connect a Telegram bot with `xraykeeper monitor token --all`.\n" +
		"  1 person blocked by the traffic limit, 2 people with an access that ends within 2 days\n    Next: xraykeeper user list --server main\n"
	if err != nil || out != want {
		t.Fatalf("%q, %v", out, err)
	}
}

func TestMonitorLabelHidesAddresses(t *testing.T) {
	for name, want := range map[string]string{"main": "main", "192.0.2.1": "server 7", "2001:db8::1": "server 7", "vpn.example.com": "server 7"} {
		if got := monitorLabel(model.Server{ID: 7, Name: name}); got != want {
			t.Errorf("%s: %s", name, got)
		}
	}
}
