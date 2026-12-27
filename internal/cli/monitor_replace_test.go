package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"xraykeeper/internal/deploy"
	"xraykeeper/internal/doctor"
	"xraykeeper/internal/errtext"
	"xraykeeper/internal/model"
	"xraykeeper/internal/ssh"
	"xraykeeper/internal/store/local"
)

// oldServer is a stand-in for a server with the old monitoring. It does what the commands of deploy do.
type oldServer struct {
	srv        *model.Server
	containers []string
	images     map[string]string // letter of the ID to state
	history    bool
	token      bool
	xray       string // ID of a container of the VPN
	fail       string // the step that fails: remove, left, vpn, images, history
	steps      []string
}

func (o *oldServer) text() string {
	id := func(letter string) string { return "sha256:" + strings.Repeat(letter, 64) }
	out := "OTHER xraykeeper-xray " + o.xray + "\n"
	for _, name := range o.containers {
		out += "CONTAINER " + name + "\nMEMORY " + name + " 100MiB / 512MiB\n"
	}
	for _, letter := range sortedKeys(o.images) {
		out += "IMAGE " + id(letter) + " 500000000 " + o.images[letter] + " example.test/" + letter + ":1@" + id("0") + "\n"
	}
	if o.history {
		out += "VOLUME xraykeeper_xraykeeper-prometheus-data " + time.Now().Add(-100*24*time.Hour).Format(time.RFC3339) + " 300\n"
	}
	if o.token {
		out += "TOKEN\n"
	}
	return out + "END\n"
}

func (o *oldServer) exec(cmd string) (string, error) {
	broken := errors.New("ssh: connection lost")
	switch {
	case strings.Contains(cmd, "docker stats --no-stream"):
		return o.text(), nil
	case strings.Contains(cmd, "docker stop $present"):
		o.steps = append(o.steps, "remove")
		switch o.fail {
		case "remove":
			o.containers = o.containers[:1]
			return "", broken
		case "left":
			return "", nil
		case "vpn":
			o.xray = "another"
		}
		o.containers = nil
	case strings.Contains(cmd, `docker image rm "$id"`):
		o.steps = append(o.steps, "images")
		if o.fail == "images" {
			return "", broken
		}
		out := ""
		for letter, state := range o.images {
			if id := "sha256:" + strings.Repeat(letter, 64); strings.Contains(cmd, id) {
				if state != deploy.ImageGoes {
					return "", errors.New("an image that stays: " + state)
				}
				delete(o.images, letter)
				out += "GONE " + id + "\n"
			}
		}
		return out, nil
	case strings.Contains(cmd, "docker volume rm"):
		o.steps = append(o.steps, "history")
		if o.fail == "history" {
			return "", broken
		}
		o.history = false
	}
	return "", nil
}

// oldMonitoringFixture has the old monitoring on the named servers, with a saved bot.
func oldMonitoringFixture(t *testing.T, names ...func(*updateFixture) *model.Server) (*updateFixture, *falseBot, []*oldServer) {
	t.Helper()
	f, _ := monitorFixture(t)
	b := newFalseBot(t, f)
	ask = func(io.Writer, string) string { return "yes" }
	var servers []*oldServer
	for _, name := range names {
		srv := name(f)
		servers = append(servers, &oldServer{srv: srv, containers: []string{"xraykeeper-grafana", "xraykeeper-telegram-bot"}, history: true, token: true, xray: "same",
			images: map[string]string{"a": deploy.ImageGoes, "b": deploy.ImageUsed, "c": deploy.ImageFound}})
		if err := f.app.store.SaveDeploySettings(t.Context(), srv.ID, local.DeploySettings{Values: map[string]string{setBotToken: botToken, setNotifyChatIDs: "42,43"}}); err != nil {
			t.Fatal(err)
		}
	}
	f.app.remoteExecHook = func(cfg ssh.Config, long time.Duration, cmd string) (ssh.Result, error) {
		i := slices.IndexFunc(servers, func(o *oldServer) bool { return o.srv.Host == cfg.Host })
		if i < 0 {
			return f.remoteExec(cfg, long, cmd)
		}
		o := servers[i]
		switch {
		case strings.Contains(cmd, "echo \"INSTALLED="):
			mark := ""
			if f.commands(t, o.srv, monitorInstallCommand) > f.commands(t, o.srv, "userdel") {
				mark = "SERVICE=active\nTIMER=active\nREPAIR=active\nINSTALLED=older\n"
			}
			return ssh.Result{Stdout: "SYSTEMD=1\nDEPLOYED=1\n" + mark + "OLD=" + strings.Join(o.containers, " ") + "\n" + fmt.Sprintf("NOW=%d\nEND=1\n", time.Now().Unix())}, nil
		case strings.Contains(cmd, "xraykeeper-monitor test"):
			o.steps = append(o.steps, "test")
		case strings.Contains(cmd, "docker"):
			for _, part := range []string{"docker stats --no-stream", "docker stop $present", `docker image rm "$id"`, "docker volume rm"} {
				if strings.Contains(cmd, part) {
					out, err := o.exec(cmd)
					return ssh.Result{Stdout: out}, err
				}
			}
		}
		return f.remoteExec(cfg, long, cmd)
	}
	return f, b, servers
}

func onMain(f *updateFixture) *model.Server  { return f.main }
func onFirst(f *updateFixture) *model.Server { return f.first }

func (o *oldServer) untouched(t *testing.T) {
	t.Helper()
	if len(o.containers) != 2 || len(o.images) != 3 || !o.history || slices.Contains(o.steps, "remove") || slices.Contains(o.steps, "images") || slices.Contains(o.steps, "history") {
		t.Fatalf("the old monitoring was touched: %+v", o)
	}
}

func TestTheNewMonitoringReplacesTheOldOne(t *testing.T) {
	f, b, servers := oldMonitoringFixture(t, onMain)
	o := servers[0]
	var questions []string
	ask = func(_ io.Writer, question string) string { questions = append(questions, question); return "yes" }
	out, err := f.run(t, "monitor", "on", "main", "--no-remote")
	if err != nil {
		t.Fatalf("%s, %v", out, err)
	}
	for _, part := range []string{"grafana, telegram-bot (210 MB of memory now)", "images example.test/a:1 (500 MB)", "image example.test/b:1: another container uses it", "image example.test/c:1: it was there before XrayKeeper",
		"the history, 300 MB, begun on", "through @test_bot to the chat 42", "writes to 2 chats", "xraykeeper server monitor up", "1 of 1 images"} {
		if !strings.Contains(out, part) {
			t.Errorf("no %q in %s", part, out)
		}
	}
	if strings.Contains(out, botToken) || len(questions) != 1 {
		t.Fatalf("%s, %q", out, questions)
	}
	if got := strings.Join(o.steps, " "); got != "test remove images" || !o.history || f.commands(t, f.main, monitorInstallCommand) != 1 {
		t.Fatalf("%s, %+v", got, o)
	}
	// The old bot waits for messages of the same bot, so nobody else may ask for them.
	if slices.ContainsFunc(b.asked, func(s string) bool { return strings.Contains(s, "getUpdates") }) {
		t.Fatalf("%v", b.asked)
	}
	shared, _ := bots(t, f, f.main.ID)
	if settings, err := f.app.store.MonitorSettings(t.Context(), f.main.ID); err != nil || !settings.On || shared == nil || *shared != (local.MonitorBot{Token: botToken, ChatID: "42", Name: "test_bot"}) {
		t.Fatalf("%+v %+v, %v", settings, shared, err)
	}

	// The history later, with a question of its own that can be answered with no.
	ask = func(_ io.Writer, question string) string { questions = append(questions, question); return "no" }
	if out, err := f.run(t, "monitor", "on", "main", "--delete-data"); err != nil || !o.history || !strings.Contains(questions[1], "Nothing brings it back") || !strings.Contains(questions[1], "(100 days ago)") {
		t.Fatalf("%s, %q, %v", out, questions, err)
	}
	ask = func(io.Writer, string) string { return "yes" }
	if out, err := f.run(t, "monitor", "on", "main", "--delete-data", "--no-remote"); err != nil || o.history || !strings.Contains(out, "is deleted") {
		t.Fatalf("%s, %v", out, err)
	}
}

func TestEachStepOfTheReplacementCanFail(t *testing.T) {
	for _, test := range []struct {
		step, code string
		// after is what is left of the old monitoring: containers, images, history.
		containers, images int
		on, again          bool
	}{
		{"install", "", 2, 3, false, true},
		{"test", codeMonitorNoTelegram, 2, 3, false, true},
		{"remove", "", 1, 3, true, true},
		{"left", "", 2, 3, true, true},
		{"vpn", "", 0, 3, true, false},
		{"images", "", 0, 3, true, true},
		{"history", "", 0, 2, true, true},
	} {
		t.Run(test.step, func(t *testing.T) {
			f, b, servers := oldMonitoringFixture(t, onMain)
			o := servers[0]
			o.fail = test.step
			switch test.step {
			case "install":
				f.failOnce(t, monitorInstallCommand)
			case "test":
				b.answer["test"] = `{"sent":false,"reason":"unreachable"}`
			}
			run := func() (string, error) {
				return f.run(t, "monitor", "on", "main", "--replace", "--delete-data", "--no-remote")
			}
			out, err := run()
			if err == nil || errtext.Code(err) != test.code || strings.Contains(out+err.Error(), botToken) {
				t.Fatalf("%s, %v", out, err)
			}
			if len(o.containers) != test.containers || len(o.images) != test.images || !o.history {
				t.Fatalf("%+v", o)
			}
			settings, serr := f.app.store.MonitorSettings(t.Context(), f.main.ID)
			shared, _ := bots(t, f, f.main.ID)
			if serr != nil || settings.On != test.on || (shared != nil) != test.on {
				t.Fatalf("%+v %+v, %v", settings, shared, serr)
			}
			if test.on {
				if exitStatus(err) != exitPartial || !strings.Contains(err.Error(), "`xraykeeper monitor on main --replace --delete-data`") {
					t.Fatalf("%v", err)
				}
			} else {
				o.untouched(t)
				if f.commands(t, f.main, "userdel") != 1 || !strings.Contains(err.Error(), "the old one goes on") {
					t.Fatalf("the new one is still there: %v", err)
				}
			}
			// The same command goes on.
			o.fail, b.answer["test"] = "", ""
			if out, err := run(); err != nil || len(o.containers) != 0 || o.images["a"] != "" || o.history || len(o.images) != 2 {
				t.Fatalf("%s, %+v, %v", out, o, err)
			}
		})
	}
}

func TestReplaceOnlyWithAnAnswer(t *testing.T) {
	f, b, servers := oldMonitoringFixture(t, onMain)
	o := servers[0]
	unchanged := func(when string) {
		t.Helper()
		o.untouched(t)
		shared, _ := bots(t, f, f.main.ID)
		if settings, err := f.app.store.MonitorSettings(t.Context(), f.main.ID); err != nil || settings.On || shared != nil || f.commands(t, f.main, monitorInstallCommand) != 0 {
			t.Fatalf("%s: %+v %+v, %v", when, settings, shared, err)
		}
	}
	out, err := f.run(t, "monitor", "on", "main", "--dry-run", "--delete-data")
	if err != nil || !strings.Contains(out, "through @test_bot") || !strings.Contains(out, "Asked separately: the history") || !strings.Contains(out, "Nothing was changed.") {
		t.Fatalf("%s, %v", out, err)
	}
	unchanged("dry run")
	ask = func(io.Writer, string) string { return "" }
	if out, err := f.run(t, "monitor", "on", "main"); err != nil || !strings.Contains(out, "Nothing was changed.") {
		t.Fatalf("%s, %v", out, err)
	}
	unchanged("no")

	canAsk = func() bool { return false }
	if _, err := f.run(t, "monitor", "on", "main"); errtext.Code(err) != codeMonitorOldStack || !strings.Contains(err.Error(), "--replace") {
		t.Fatalf("%v", err)
	}
	if _, err := f.run(t, "monitor", "on", "main", "--replace", "--delete-data"); exitStatus(err) != exitUsage {
		t.Fatalf("%v", err)
	}
	unchanged("no terminal")

	// A token that only the server has is not read, and without one the messages would end.
	if err := f.app.store.SaveDeploySettings(t.Context(), f.main.ID, local.DeploySettings{Values: map[string]string{setNotifyChatIDs: "42"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.run(t, "monitor", "on", "main", "--replace"); errtext.Code(err) != codeMonitorNoBot {
		t.Fatalf("%v", err)
	}
	unchanged("no bot")
	// The operator gives the token of the old bot, which the old service still uses.
	b.answer["getUpdates"] = `{"ok":false,"error_code":409,"description":"Conflict"}`
	file := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(file, []byte(botToken), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := f.run(t, "monitor", "on", "main", "--replace", "--token-file", file); err != nil || len(o.containers) != 0 {
		t.Fatalf("%s, %v", out, err)
	}
	if shared, _ := bots(t, f, f.main.ID); shared == nil || shared.ChatID != "42" || shared.Name != "test_bot" {
		t.Fatalf("%+v", shared)
	}
}

func TestReplaceWithoutMessagesOnBothSides(t *testing.T) {
	f, _, servers := oldMonitoringFixture(t, onMain)
	canAsk = func() bool { return false }
	servers[0].token = false
	if err := f.app.store.SaveDeploySettings(t.Context(), f.main.ID, local.DeploySettings{}); err != nil {
		t.Fatal(err)
	}
	if out, err := f.run(t, "monitor", "on", "main", "--replace"); err != nil || strings.Join(servers[0].steps, " ") != "remove images" {
		t.Fatalf("%s, %v, %v", out, servers[0].steps, err)
	}
}

func TestReplaceOnAllServersWithOneThatFails(t *testing.T) {
	f, _, servers := oldMonitoringFixture(t, onMain, onFirst)
	if err := f.app.store.SaveDeploySettings(t.Context(), f.first.ID, local.DeploySettings{Values: map[string]string{setBotToken: otherToken, setNotifyChatIDs: "7"}}); err != nil {
		t.Fatal(err)
	}
	named := askTelegramFrom
	askTelegramFrom = func(a *App, srv model.Server, config string) (string, error) {
		if strings.Contains(config, otherToken) {
			return `{"ok":true,"result":{"username":"other_bot"}}`, nil
		}
		return named(a, srv, config)
	}
	servers[0].fail = "remove"
	out, err := f.run(t, "monitor", "on", "main", f.first.Name, "--replace", "--no-remote")
	if exitStatus(err) != exitPartial || !strings.Contains(err.Error(), "main: ") || !strings.Contains(out, "Nothing here needs @other_bot any more") {
		t.Fatalf("%s, %v", out, err)
	}
	if len(servers[0].containers) != 1 || len(servers[1].containers) != 0 {
		t.Fatalf("%+v %+v", servers[0], servers[1])
	}
}

// Telegram gives the presses to only one program, so the buttons wait until the old bot is gone.
func TestButtonsComeAfterTheOldBot(t *testing.T) {
	f, _, servers := oldMonitoringFixture(t, onMain)
	servers[0].fail = "remove"
	_, err := f.run(t, "monitor", "on", "main", "--replace", "--remote", "--links")
	settings, serr := f.app.store.MonitorSettings(t.Context(), f.main.ID)
	if err == nil || !strings.Contains(err.Error(), "--replace --remote --links`") || serr != nil || settings.Remote || settings.Links {
		t.Fatalf("%+v, %v, %v", settings, err, serr)
	}
	servers[0].fail = ""
	before := f.commands(t, f.main, monitorInstallCommand)
	if out, err := f.run(t, "monitor", "on", "main", "--replace", "--remote", "--links"); err != nil {
		t.Fatalf("%s, %v", out, err)
	}
	if settings, err := f.app.store.MonitorSettings(t.Context(), f.main.ID); err != nil || !settings.Remote || !settings.Links || f.commands(t, f.main, monitorInstallCommand) != before+2 {
		t.Fatalf("%+v, %v", settings, err)
	}
}

func TestDoctorNotesTheOldMonitoring(t *testing.T) {
	f, _, servers := oldMonitoringFixture(t, onMain)
	checks := f.app.checkMonitor(f.app.newRunner("doctor"), sshFromServer(*f.main), *f.main)
	if len(checks) != 1 || checks[0].Status != doctor.StatusPass || !strings.Contains(checks[0].Message, "uses 210 MB of memory; `xraykeeper monitor on main`") {
		t.Fatalf("%+v", checks)
	}
	if out, err := f.run(t, "monitor", "status", "main"); err != nil || !strings.Contains(out, "`xraykeeper monitor on main`") {
		t.Fatalf("%s, %v", out, err)
	}
	servers[0].untouched(t)
	if _, err := f.run(t, "deploy", "main"); err != nil {
		t.Fatal(err)
	}
	servers[0].untouched(t)
}

// A monitoring that worked beside a rest of the old one is not removed because a change of it failed.
func TestAFailedReplacementKeepsWhatWasOnBefore(t *testing.T) {
	f, b, servers := oldMonitoringFixture(t, onMain)
	canAsk = func() bool { return false }
	o := servers[0]
	o.token = false
	if err := f.app.store.SaveDeploySettings(t.Context(), f.main.ID, local.DeploySettings{}); err != nil {
		t.Fatal(err)
	}
	if err := f.app.store.SaveMonitorSettings(t.Context(), f.main.ID, local.MonitorSettings{On: true, Limits: map[string]string{"disk": "20"}}); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(file, []byte(botToken), 0o600); err != nil {
		t.Fatal(err)
	}
	b.answer["test"] = `{"sent":false,"reason":"chat"}`
	_, err := f.run(t, "monitor", "on", "main", "--replace", "--set", "disk=30", "--token-file", file, "--chat-id", "42")
	if errtext.Code(err) != codeMonitorTestFailed {
		t.Fatalf("%v", err)
	}
	o.untouched(t)
	settings, err := f.app.store.MonitorSettings(t.Context(), f.main.ID)
	shared, _ := bots(t, f, f.main.ID)
	if err != nil || !settings.On || settings.Limits["disk"] != "20" || shared != nil {
		t.Fatalf("%+v %+v, %v", settings, shared, err)
	}
	// Installed with the bot, removed, and installed as before without it.
	if on, off := f.commands(t, f.main, monitorInstallCommand), f.commands(t, f.main, "userdel"); on != 2 || off != 1 {
		t.Fatalf("%d installations, %d removals", on, off)
	}
}
