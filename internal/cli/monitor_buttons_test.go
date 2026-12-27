package cli

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"xraykeeper/internal/clientprofile"
	"xraykeeper/internal/errtext"
	"xraykeeper/internal/model"
	"xraykeeper/internal/monitor"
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
		if strings.Contains(question, "Buttons in the chat") {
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
	*look = strings.Replace(monitorState(t, time.Now()), "SYSTEMD=1\n", "SYSTEMD=1\nORDERS=active\nLINKS=1\n", 1)
	if out, err := f.run(t, "monitor", "status", "main"); err != nil || !strings.Contains(out, "restart the VPN and the server and send links of people") {
		t.Fatalf("%s, %v", out, err)
	}
	if out, err := f.run(t, "monitor", "status", "main", "--json"); err != nil || !strings.Contains(out, `"remote": true`) || !strings.Contains(out, `"links": true`) {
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
}
