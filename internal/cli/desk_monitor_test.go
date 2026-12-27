package cli

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"xraykeeper/internal/errtext"
	"xraykeeper/internal/monitor"
	"xraykeeper/internal/operations"
	"xraykeeper/internal/ssh"
)

// deskAction plans and applies an action as the worker of Desk does.
func deskAction(t *testing.T, f *updateFixture, request operations.Request) (operations.Plan, operations.Result, error) {
	t.Helper()
	control := &deskControl{dataDir: filepath.Join(f.app.dataDir, "data"), template: f.app, interactive: true}
	plan, err := control.Prepare(t.Context(), request)
	if err != nil {
		return plan, operations.Result{}, err
	}
	var result operations.Result
	for _, target := range plan.Targets {
		if result, err = control.Apply(t.Context(), plan, target, false); err != nil {
			break
		}
	}
	return plan, result, err
}

func TestDeskGetsTheLogsOfServersThatAnswer(t *testing.T) {
	f := newUpdateFixture(t)
	long := strings.Repeat("x", 1000)
	lines := 1
	f.app.remoteExecHook = func(cfg ssh.Config, _ time.Duration, _ string) (ssh.Result, error) {
		if cfg.Host != f.main.Host {
			return ssh.Result{}, errors.New("ssh: connect to host 198.51.100.4 port 22: Connection refused")
		}
		var out strings.Builder
		at := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
		for i := range lines {
			out.WriteString("xray " + at.Add(time.Duration(i)*time.Second).Format("2006-01-02T15:04:05.000000000Z") + " [Error] email: alice@example.test " + long + "\n")
		}
		return ssh.Result{Stdout: out.String()}, nil
	}
	read := func(values map[string]string) sharedLogs {
		t.Helper()
		plan, result, err := deskAction(t, f, operations.Request{Action: "logs", Values: values})
		if err != nil || plan.Mutation {
			t.Fatalf("%+v, %v", plan, err)
		}
		var got sharedLogs
		if err := json.Unmarshal(result.Data, &got); err != nil || len(result.Data) > maxSharedLogs+1000 {
			t.Fatalf("%d bytes, %v", len(result.Data), err)
		}
		return got
	}
	got := read(nil)
	if len(got.Lines) != 1 || got.Lines[0].Server != "main" || got.Lines[0].Service != "xray" || !got.Lines[0].Error || strings.Contains(got.Lines[0].Text, "alice") || got.Older {
		t.Fatalf("%+v", got)
	}
	if len(got.Failed) == 0 || got.Failed[0].Server == "main" || strings.Contains(got.Failed[0].Text, "198.51.100") {
		t.Fatalf("%+v", got.Failed)
	}
	// Too many lines: the newest stay.
	lines = 2000
	got = read(map[string]string{"errors": "true"})
	if n := len(got.Lines); n < 100 || n >= lines || !got.Older || got.Lines[n-1].At != "2026-12-27T10:33:19.000Z" {
		t.Fatalf("%d lines, older %t, last %q", n, got.Older, got.Lines[n-1].At)
	}
}

func TestDeskTurnsTheMonitoringOnAndOff(t *testing.T) {
	f, look := monitorFixture(t)
	asked := false
	previous := canAsk
	t.Cleanup(func() { canAsk = previous })
	canAsk = func() bool { asked = true; return true }

	status := func() monitorStatus {
		t.Helper()
		_, result, err := deskAction(t, f, operations.Request{Action: "monitor.status", Arguments: []string{"main"}})
		var got struct{ Servers []monitorStatus }
		if err := errors.Join(err, json.Unmarshal(result.Data, &got)); err != nil || len(got.Servers) != 1 {
			t.Fatalf("%s, %v", result.Data, err)
		}
		return got.Servers[0]
	}
	if got := status(); got.State != "off" || got.OldStack {
		t.Fatalf("%+v", got)
	}
	plan, _, err := deskAction(t, f, operations.Request{Action: "monitor.on", Arguments: []string{"main"}})
	if err != nil || asked || !plan.Mutation || len(plan.Targets) != 1 || f.commands(t, f.main, monitorInstallCommand) != 1 {
		t.Fatalf("%+v, asked %t, %v", plan, asked, err)
	}
	*look = monitorState(t, time.Now(), monitor.Problem{ID: "disk", Text: "the disk is full"})
	if got := status(); got.State != "works" || len(got.Problems) != 1 {
		t.Fatalf("%+v", got)
	}
	if _, _, err := deskAction(t, f, operations.Request{Action: "monitor.off", Arguments: []string{"main"}}); err != nil {
		t.Fatal(err)
	}
	if settings, err := f.app.store.MonitorSettings(t.Context(), f.main.ID); err != nil || settings.On {
		t.Fatalf("%+v, %v", settings, err)
	}
	*look = strings.Replace(*look, "OLD=\n", "OLD=xraykeeper-grafana \n", 1)
	if got := status(); !got.OldStack {
		t.Fatalf("%+v", got)
	}
	if _, _, err := deskAction(t, f, operations.Request{Action: "monitor.on", Arguments: []string{"main"}}); errtext.Code(err) != codeMonitorOldStack {
		t.Fatalf("err = %v", err)
	}

	// Neither a token nor several servers get into a plan, and the bot and the rights of the phone stay with the terminal.
	for _, request := range []operations.Request{
		{Action: "monitor.on", Arguments: []string{"main"}, Values: map[string]string{"token-file": "x"}},
		{Action: "monitor.on", Arguments: []string{"main", f.entry.Name}},
		{Action: "monitor.off", Values: map[string]string{"all": "true"}},
		{Action: "monitor.token", Arguments: []string{"main"}},
		{Action: "monitor.on", Arguments: []string{"main"}, Values: map[string]string{"remote": "true"}},
		{Action: "monitor.on", Arguments: []string{"main"}, Values: map[string]string{"links": "true"}},
		{Action: "monitor.mute", Values: map[string]string{"all": "true", "for": "2h"}},
	} {
		if _, _, err := deskAction(t, f, request); !errors.Is(err, operations.ErrInvalid) {
			t.Errorf("%+v: %v", request, err)
		}
	}
	control := &deskControl{}
	i := slices.IndexFunc(control.Catalog(), func(a operations.Action) bool { return a.ID == "monitor.on" })
	if i < 0 || len(control.Catalog()[i].Fields) != 0 {
		t.Fatalf("catalog %d", i)
	}
}

func TestDeskTestsAndSilencesTheMessages(t *testing.T) {
	f, look := monitorFixture(t)
	var sent []string
	previous := f.exec
	f.exec = func(server, cmd string) (string, bool) {
		if strings.Contains(cmd, monitor.MuteFile) && !strings.Contains(cmd, "INSTALLED=") {
			sent = append(sent, cmd)
		}
		return previous(server, cmd)
	}
	do := func(action string, values map[string]string) error {
		t.Helper()
		_, _, err := deskAction(t, f, operations.Request{Action: action, Arguments: []string{"main"}, Values: values})
		return err
	}
	if err := do("monitor.mute", map[string]string{"for": "2h"}); errtext.Code(err) != codeMonitorOff || len(sent) != 0 {
		t.Fatalf("%v, sent %q", err, sent)
	}
	if err := do("monitor.on", nil); err != nil {
		t.Fatal(err)
	}
	*look = monitorState(t, time.Now())
	if err := do("monitor.test", nil); errtext.Code(err) != codeMonitorNoBot {
		t.Fatal(err)
	}
	if err := errors.Join(do("monitor.mute", map[string]string{"for": "2h"}), do("monitor.mute", map[string]string{"end": "true"})); err != nil {
		t.Fatal(err)
	}
	if len(sent) != 2 || !strings.Contains(sent[0], "+7200 seconds") || !strings.Contains(sent[1], "rm -f") {
		t.Fatalf("sent %q", sent)
	}
	if err := do("monitor.mute", map[string]string{"for": "8d"}); err == nil || len(sent) != 2 {
		t.Fatalf("%v, sent %q", err, sent)
	}
}
