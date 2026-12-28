package cli

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"xraykeeper/internal/clientprofile"
	"xraykeeper/internal/deploy"
	"xraykeeper/internal/errtext"
	"xraykeeper/internal/model"
	"xraykeeper/internal/monitor"
	"xraykeeper/internal/operations"
	"xraykeeper/internal/store/local"
	"xraykeeper/internal/subscription"
)

const addressesCommand = monitor.AddressesFile + ".new"

func buttonsOf(t *testing.T, f *updateFixture, srv *model.Server) (remote, links bool) {
	t.Helper()
	settings, err := f.app.store.MonitorSettings(t.Context(), srv.ID)
	if err != nil {
		t.Fatal(err)
	}
	return settings.Remote, settings.Links
}

func TestMonitorOnOffersTheButtonsOnce(t *testing.T) {
	f, _ := monitorFixture(t)
	b := newFalseBot(t, f)
	offered, answer := 0, "no"
	ask = func(_ io.Writer, question string) string {
		if strings.Contains(question, "A menu in the chat") {
			offered++
			return answer
		}
		return ""
	}
	if out, err := f.run(t, "monitor", "on", "main"); err != nil {
		t.Fatalf("%s, %v", out, err)
	}
	if remote, links := buttonsOf(t, f, f.main); remote || links || offered != 1 {
		t.Fatalf("off by default: %t %t, offered %d times", remote, links, offered)
	}
	if _, err := f.run(t, "monitor", "on", "main", "--set", "disk=20"); err != nil || offered != 1 {
		t.Fatalf("offered %d times, %v", offered, err)
	}
	answer = "yes"
	if out, err := f.run(t, "monitor", "on", f.first.Name); err != nil || !strings.Contains(out, "the message with the buttons") {
		t.Fatalf("%s, %v", out, err)
	}
	if remote, links := buttonsOf(t, f, f.first); !remote || links {
		t.Fatalf("%t %t", remote, links)
	}
	if _, err := f.run(t, "monitor", "on", "main", "--links"); exitStatus(err) != exitUsage {
		t.Fatalf("links without the buttons: %v", err)
	}
	if _, err := f.run(t, "monitor", "on", "main", "--remote", "--no-remote"); exitStatus(err) != exitUsage {
		t.Fatalf("%v", err)
	}
	if out, err := f.run(t, "monitor", "on", "main", "--remote", "--links"); err != nil {
		t.Fatalf("%s, %v", out, err)
	}
	// Another change keeps them.
	if _, err := f.run(t, "monitor", "on", "main", "--no-repair"); err != nil {
		t.Fatal(err)
	}
	if remote, links := buttonsOf(t, f, f.main); !remote || !links || offered != 2 {
		t.Fatalf("%t %t, offered %d times", remote, links, offered)
	}

	// The servers ask this bot for presses, so it cannot be asked for the message of a new chat.
	b.asked = nil
	if _, err := f.run(t, "monitor", "token", "--all"); errtext.Code(err) != codeMonitorButtonsOn || len(b.asked) != 0 {
		t.Fatalf("%v, %q", err, b.asked)
	}
	// Another bot in a group: no buttons there, and nothing is changed.
	file := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(file, []byte(otherToken), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := f.run(t, "monitor", "token", "--all", "--token-file", file, "--chat-id", "-1001"); errtext.Code(err) != codeMonitorNotPrivate {
		t.Fatalf("%v", err)
	}
	if shared, _ := bots(t, f, f.main.ID); shared.Token != botToken {
		t.Fatal("the bot was changed")
	}

	if _, err := f.run(t, "monitor", "on", "main", "--no-links"); err != nil {
		t.Fatal(err)
	}
	if remote, links := buttonsOf(t, f, f.main); !remote || links {
		t.Fatalf("%t %t", remote, links)
	}
	if _, err := f.run(t, "monitor", "on", "main", "--no-remote"); err != nil {
		t.Fatal(err)
	}
	if remote, _ := buttonsOf(t, f, f.main); remote {
		t.Fatal("still on")
	}
}

func TestButtonsNeedTheChatOfOnePerson(t *testing.T) {
	f, look := monitorFixture(t)
	newFalseBot(t, f)
	canAsk = func() bool { return false }
	if _, err := f.run(t, "monitor", "on", "main", "--remote"); errtext.Code(err) != codeMonitorNoBot || f.commands(t, f.main, monitorInstallCommand) != 0 {
		t.Fatalf("%v", err)
	}
	if err := f.app.saveSharedBot(&local.MonitorBot{Token: botToken, ChatID: "-1001", Name: "test_bot"}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.run(t, "monitor", "on", "main", "--remote"); errtext.Code(err) != codeMonitorNotPrivate || f.commands(t, f.main, monitorInstallCommand) != 0 {
		t.Fatalf("%v", err)
	}
	if remote, _ := buttonsOf(t, f, f.main); remote {
		t.Fatal("saved although it was refused")
	}
	state := monitor.State{Saved: time.Now(), Phone: &monitor.PhoneState{Problem: monitor.PressesWebhook}}
	*look = strings.Replace(monitorStateOf(t, state), "SYSTEMD=1\n", "SYSTEMD=1\nORDERS=active\nLINKS=1\n", 1)
	if out, err := f.run(t, "monitor", "status", "main"); err != nil || !strings.Contains(out, "restart the VPN and the server, and show people and send their links") || !strings.Contains(out, "(a webhook)") {
		t.Fatalf("%s, %v", out, err)
	}
	if out, err := f.run(t, "monitor", "status", "main", "--json"); err != nil || !strings.Contains(out, `"remote": true`) || !strings.Contains(out, `"links": true`) || !strings.Contains(out, `"buttons_problem": "webhook"`) {
		t.Fatalf("%s, %v", out, err)
	}
}

// Without a way to Telegram the server still looks and repairs, also when somebody wanted the buttons.
func TestMonitorOnWithButtonsAndWithoutTelegram(t *testing.T) {
	f, _ := monitorFixture(t)
	newFalseBot(t, f).answer["getMe"] = ""
	if _, err := f.run(t, "monitor", "on", "main", "--remote", "--links"); errtext.Code(err) != codeMonitorNoTelegram {
		t.Fatalf("%v", err)
	}
	settings, err := f.app.store.MonitorSettings(t.Context(), f.main.ID)
	if err != nil || !settings.On || settings.Remote || settings.Links {
		t.Fatalf("%+v, %v", settings, err)
	}
}

// What a server gets is enough for the same link as here, and has no private key.
func TestLinkOfTheButtonIsTheOneOfUserLink(t *testing.T) {
	f, _ := monitorFixture(t)
	if err := f.app.store.SetServerCountry(t.Context(), f.main.ID, "DE", true); err != nil {
		t.Fatal(err)
	}
	srv := f.server(t, f.main.ID)
	srv.EnabledProfiles += "," + model.TransportProfileHysteria2
	srv.PrimaryProfile, srv.Domain, srv.XrayVersion, srv.Hysteria2Obfs = model.TransportProfileHysteria2, "vpn.example.test", "26.12.22", "synthetic"
	if err := f.app.store.UpdateServer(t.Context(), &srv); err != nil {
		t.Fatal(err)
	}
	users, err := f.app.store.ListUsers(t.Context(), srv.ID)
	if err != nil || len(users) == 0 {
		t.Fatalf("%v, %v", users, err)
	}
	out, err := f.run(t, "user", "link", "--server", "main", "--username", users[0].Username, "--qr=false")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(monitor.LinkServer(srv))
	if err != nil {
		t.Fatal(err)
	}
	var sent model.Server
	if err := json.Unmarshal(raw, &sent); err != nil {
		t.Fatal(err)
	}
	link, err := clientprofile.Link(sent, model.User{Username: users[0].Username, UUID: users[0].UUID}, "")
	if err != nil || link != strings.TrimSpace(out) {
		t.Fatalf("%q\n%q, %v", link, out, err)
	}
	if srv.RealityPrivateKey == "" || sent.RealityPrivateKey != "" || sent.VLESSServerDecryption != "" || sent.SSHUser != "" {
		t.Fatal("the private key of the server")
	}
}

func TestAddressesGoToTheServerThatDelivers(t *testing.T) {
	f, _ := monitorFixture(t)
	if err := f.app.saveSharedBot(&local.MonitorBot{Token: botToken, ChatID: "42", Name: "test_bot"}); err != nil {
		t.Fatal(err)
	}
	newFalseBot(t, f)
	canAsk = func() bool { return false }
	on := func(want int, flags ...string) {
		t.Helper()
		before := f.commands(t, f.main, addressesCommand)
		if out, err := f.run(t, append([]string{"monitor", "on", "main"}, flags...)...); err != nil {
			t.Fatalf("%s, %v", out, err)
		}
		if got := f.commands(t, f.main, addressesCommand) - before; got != want {
			t.Fatalf("%q: the addresses went %d times", flags, got)
		}
	}
	on(0, "--remote", "--links") // it delivers nothing
	f.deliverFromMain(t)
	on(1)
	on(0, "--no-links")
	on(1, "--remote", "--links")

	users, err := f.app.store.ListUsers(t.Context(), f.main.ID)
	if err != nil || len(users) == 0 {
		t.Fatalf("%v, %v", users, err)
	}
	if err := os.MkdirAll(f.app.managedBundleDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := subscription.Open(f.app.managedBundleDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	srv := f.server(t, f.main.ID)
	link, err := buildUserProfileLink(srv, users[0], "")
	if err != nil {
		t.Fatal(err)
	}
	publish := func(owner, uuid string) (id, token string) {
		t.Helper()
		id, token, err := store.PublishManaged("", owner, subscriptionIdentity(uuid), []subscription.Entry{{Link: link}}, nil, false, false)
		if err != nil {
			t.Fatal(err)
		}
		return id, token
	}
	id, token := publish(users[0].Username, users[0].UUID)
	publish("somebody-else", "00000000-0000-4000-8000-0000000000aa")
	key := monitor.PersonKey(users[0].UUID)
	got, err := f.app.subscriptionAddresses(srv)
	if address, known := got[key]; err != nil || !known || address != "" || len(got) != 1 {
		t.Fatalf("an address that nobody saved: %v, %v", got, err)
	}
	if err := f.app.store.SaveSubscriptionToken(t.Context(), id, token); err != nil {
		t.Fatal(err)
	}
	if got, err = f.app.subscriptionAddresses(srv); err != nil || got[key] != "https://vpn.example.test/sub/"+id+"/"+token {
		t.Fatalf("%v, %v", got, err)
	}
	// A copy of the subscriptions counts also when the addresses do not get there.
	f.failOnce(t, addressesCommand)
	if out, _, err := captureStdoutStderr(t, f.app.pushConfirmedDelivery); err != nil || !strings.Contains(out, "does not have the present addresses") {
		t.Fatalf("%s, %v", out, err)
	}
	// Every copy of the subscriptions brings them along, and no command has them in its text.
	before := f.commands(t, f.main, addressesCommand)
	if err := f.app.pushConfirmedDelivery(); err != nil {
		t.Fatal(err)
	}
	if f.commands(t, f.main, addressesCommand) != before+1 {
		t.Fatal("the addresses did not go with the subscriptions")
	}
	if log, err := os.ReadFile(f.log); err != nil || strings.Contains(string(log), token) {
		t.Fatalf("a secret in a command: %v", err)
	}
	// The server delivers no more, so it does not keep the addresses.
	gone, previous := 0, f.exec
	f.exec = func(host, cmd string) (string, bool) {
		if host == f.main.Host && strings.Contains(cmd, deploy.RemoveAddressesCommand) {
			gone++
			return "", true
		}
		return previous(host, cmd)
	}
	if out, err := f.run(t, "server", "delivery", "main", "--disable"); err != nil {
		t.Fatalf("%s, %v", out, err)
	}
	if gone != 1 {
		t.Fatal("the addresses stay on the server")
	}
	if on(0); gone != 2 {
		t.Fatal("after --offline nobody removes the addresses")
	}
}

// Two computers with the same server: what one of them turned off, the other one must not turn on by the way.
func TestButtonsThatAnotherComputerTurnedOff(t *testing.T) {
	f, look := monitorFixture(t)
	if err := f.app.saveSharedBot(&local.MonitorBot{Token: botToken, ChatID: "42", Name: "test_bot"}); err != nil {
		t.Fatal(err)
	}
	newFalseBot(t, f)
	canAsk = func() bool { return false }
	change := "" // the server has no record, as before this version
	f.lastChange(f.main, &change)
	if out, err := f.run(t, "monitor", "on", "main", "--remote", "--links"); err != nil {
		t.Fatalf("%s, %v", out, err)
	}
	if known, err := f.app.store.KnowsChange(t.Context(), changeID(change)); err != nil || !known {
		t.Fatalf("the server does not know about the change: %q, %v", change, err)
	}
	sent := keepsMonitor(t, f)
	// The server has both: a deploy keeps them. None or only one: the rest stays off, and a warning says it.
	for state, want := range map[string][2]bool{
		"ORDERS=active\nBUTTONS=1\nLINKS=1\n": {true, true},
		"ORDERS=failed\nBUTTONS=1\nLINKS=1\n": {true, true}, // turned on, and it does not work
		"ORDERS=active\nBUTTONS=1\n":          {true, false},
		"ORDERS=inactive\n":                   {false, false},
	} {
		*look = strings.Replace(monitorState(t, time.Now()), "SYSTEMD=1\n", "SYSTEMD=1\n"+state, 1)
		out, err := f.run(t, "deploy", "main")
		if err != nil || strings.Contains(out, "so they stay off") == (want == [2]bool{true, true}) {
			t.Fatalf("%q: %s, %v", state, out, err)
		}
		if got := sent(); got.Remote != want[0] || got.Links != want[1] {
			t.Errorf("%q: a deploy turned on %t %t", state, got.Remote, got.Links)
		}
	}
	// Settings that wait for a deploy: the bot must not send links with them.
	*look = strings.Replace(monitorState(t, time.Now()), "SYSTEMD=1\n", "SYSTEMD=1\nORDERS=active\nBUTTONS=1\nLINKS=1\n", 1)
	if out, err := f.run(t, "server", "set-domain", "main", "new.example.test"); err != nil {
		t.Fatalf("%s, %v", out, err)
	}
	for _, step := range []struct {
		command string
		waits   bool
	}{{"monitor on main", true}, {"deploy main", false}} {
		if out, err := f.run(t, strings.Fields(step.command)...); err != nil {
			t.Fatalf("%s: %s, %v", step.command, out, err)
		}
		if got := sent(); got.Undeployed != step.waits || !got.Links {
			t.Errorf("%s: %+v", step.command, got)
		}
	}
	// The other computer changed the server, so this one stops, from the terminal and from the desktop app.
	installed, removed := f.commands(t, f.main, monitorInstallCommand), f.commands(t, f.main, "userdel")
	change = otherChange
	if _, err := f.run(t, "monitor", "on", "main"); errtext.Code(err) != stateOutdated {
		t.Fatalf("%v", err)
	}
	if _, err := f.run(t, "monitor", "off", "main"); errtext.Code(err) != stateOutdated {
		t.Fatalf("%v", err)
	}
	if _, _, err := deskAction(t, f, operations.Request{Action: "monitor.on", Arguments: []string{"main"}}); errtext.Code(err) != stateOutdated {
		t.Fatalf("%v", err)
	}
	if change != otherChange || f.commands(t, f.main, monitorInstallCommand) != installed || f.commands(t, f.main, "userdel") != removed {
		t.Fatal("the server was changed")
	}
	// Going on from here takes over what is off there.
	works := monitorState(t, time.Now())
	for i, test := range []struct {
		look string
		want local.MonitorSettings
	}{
		{strings.Replace(works, "REPAIR", "ORDERS=active\nBUTTONS=1\nREPAIR", 1), local.MonitorSettings{On: true, Remote: true}},
		{works, local.MonitorSettings{On: true}},
		{strings.Replace(works, "REPAIR=active", "REPAIR=inactive", 1), local.MonitorSettings{On: true, NoRepair: true}},
		{"SYSTEMD=1\nDEPLOYED=1\nINSTALLED=\nOLD=\nSTATE=\n", local.MonitorSettings{}},
	} {
		if err := f.app.store.SaveMonitorSettings(t.Context(), f.main.ID, local.MonitorSettings{On: true, Remote: true, Links: true}); err != nil {
			t.Fatal(err)
		}
		*look = test.look
		change = fmt.Sprintf("%d%s", i, otherChange)
		if out, err := f.run(t, "server", "take-over", "main", "--confirm", "main"); err != nil {
			t.Fatalf("%d: %s, %v", i, out, err)
		}
		got, err := f.app.store.MonitorSettings(t.Context(), f.main.ID)
		if err != nil || got.On != test.want.On || got.Remote != test.want.Remote || got.Links != test.want.Links || got.NoRepair != test.want.NoRepair {
			t.Errorf("%d: %+v, %v", i, got, err)
		}
	}
	*look = works
	// A server without a record is nobody's reason to stop.
	change = ""
	if _, _, err := deskAction(t, f, operations.Request{Action: "monitor.on", Arguments: []string{"main"}}); err != nil || change == "" {
		t.Fatalf("%q, %v", change, err)
	}
	change = ""
	// Telegram did not answer, so a link stays in the chat.
	f.onSSH(t, "userdel", "echo "+monitor.LinkInChat)
	if out, err := f.run(t, "monitor", "off", "main"); err != nil || change == "" || !strings.Contains(out, "Delete that message") {
		t.Fatalf("%q, %s, %v", change, out, err)
	}
}

// onSSH makes the false server do something for a command with this text.
func (f *updateFixture) onSSH(t *testing.T, text, do string) {
	t.Helper()
	program := filepath.Join(filepath.Dir(f.log), "ssh")
	script, err := os.ReadFile(program)
	if err != nil {
		t.Fatal(err)
	}
	more := "case \"$*\" in *\"" + text + "\"*) " + do + "; printf '%s\\n' \"$*\" >> '" + f.log + "'; exit 0;; esac\n"
	if err := os.WriteFile(program, []byte(strings.Replace(string(script), "#!/bin/sh\n", "#!/bin/sh\n"+more, 1)), 0o755); err != nil {
		t.Fatal(err)
	}
}

// keepsMonitor lets the false server keep the archive of an installation, and returns its configuration.
func keepsMonitor(t *testing.T, f *updateFixture) func() monitor.Config {
	t.Helper()
	archive := f.log + ".monitor"
	f.onSSH(t, monitorInstallCommand, "cat > '"+archive+"'")
	return func() (config monitor.Config) {
		t.Helper()
		file, err := os.Open(archive)
		if err != nil {
			t.Fatal(err)
		}
		defer os.Remove(archive)
		defer file.Close()
		unzipped, err := gzip.NewReader(file)
		if err != nil {
			t.Fatal(err)
		}
		for files := tar.NewReader(unzipped); ; {
			one, err := files.Next()
			if err != nil {
				t.Fatal(err)
			}
			if filepath.Base(one.Name) == "config.json" {
				if err := json.NewDecoder(files).Decode(&config); err != nil {
					t.Fatal(err)
				}
				return config
			}
		}
	}
}
