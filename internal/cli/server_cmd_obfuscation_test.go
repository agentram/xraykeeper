package cli

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	"xraykeeper/internal/model"
	"xraykeeper/internal/ssh"
)

func TestObfuscationCommand(t *testing.T) {
	app := newTestAppWithNewXray(t)
	server := func() model.Server {
		t.Helper()
		srv, err := app.store.GetServerByName(app.ctx, "main")
		if err != nil {
			t.Fatal(err)
		}
		return *srv
	}
	run := func(value string) error {
		cmd := app.serverCmd()
		cmd.SilenceErrors, cmd.SilenceUsage = true, true
		cmd.SetArgs([]string{"profile", "obfuscation", "main", value})
		return cmd.Execute()
	}
	if err := run("on"); err == nil || !strings.Contains(err.Error(), "profile enable main hysteria2") {
		t.Fatalf("without the profile: %v", err)
	}
	profileCommand(t, app, "enable", "main", "hysteria2")
	if srv := server(); srv.Hysteria2Obfs != "" {
		t.Fatal("the profile turned the obfuscation on by itself")
	}
	if err := run("maybe"); err == nil {
		t.Fatal("accepted another value")
	}
	out := profileCommand(t, app, "obfuscation", "main", "on")
	first := server()
	if !regexp.MustCompile(`^[A-Z2-7]{26}$`).MatchString(first.Hysteria2Obfs) || !adoptedObfsForm.MatchString(first.Hysteria2Obfs) {
		t.Fatalf("password %q", first.Hysteria2Obfs)
	}
	if strings.Contains(out, first.Hysteria2Obfs) {
		t.Errorf("%s", out)
	}
	if out := profileCommand(t, app, "obfuscation", "main", "on"); !strings.Contains(out, "already on") || server().Hysteria2Obfs != first.Hysteria2Obfs {
		t.Errorf("a second time changed the password:\n%s", out)
	}
	if out := profileCommand(t, app, "list", "main"); !strings.Contains(out, "yes, obfuscated") || strings.Contains(out, first.Hysteria2Obfs) {
		t.Errorf("%s", out)
	}
	snap := controlSnapshot{Servers: []model.Server{first}}
	if !redactSnapshotSecrets(&snap) || strings.Contains(snap.Servers[0].Hysteria2Obfs, first.Hysteria2Obfs) {
		t.Error("the journal keeps the password")
	}
	profileCommand(t, app, "obfuscation", "main", "off")
	if server().Hysteria2Obfs != "" || server().Waiting != nil {
		t.Error("off left something on a server without a deploy")
	}

	// On a deployed server people keep what works until the next deploy.
	srv := server()
	deploy := func(srv model.Server) {
		t.Helper()
		next := srv.AfterDeploy()
		hash, err := app.store.DeploySettingsHash(app.ctx, next)
		if err != nil {
			t.Fatal(err)
		}
		rev := &model.DeployRevision{ServerID: srv.ID, Revision: rand.Text(), Status: "ok", Description: "core=2.7.0" + deployedProfilesText(next)}
		if err := app.store.RecordDeployOf(app.ctx, next, srv.Waiting, rev, hash); err != nil {
			t.Fatal(err)
		}
	}
	state := func() string {
		t.Helper()
		state, err := app.store.ServerDeployState(app.ctx, srv.ID)
		if err != nil {
			t.Fatal(err)
		}
		return state.Deploy
	}
	deploy(srv)
	out = profileCommand(t, app, "obfuscation", "main", "on")
	if !strings.Contains(out, "xraykeeper deploy main") || !strings.Contains(out, "stop working") {
		t.Errorf("%s", out)
	}
	waiting := server()
	if waiting.Hysteria2Obfs != "" || waiting.AfterDeploy().Hysteria2Obfs == "" || state() != model.DeployPending {
		t.Fatalf("the links changed before the deploy, or nothing waits: %s", state())
	}
	deploy(waiting)
	if now := server(); now.Hysteria2Obfs != waiting.AfterDeploy().Hysteria2Obfs || now.Waiting != nil || state() != model.DeployCurrent {
		t.Fatalf("the deploy did not bring the password: %s", state())
	}
	profileCommand(t, app, "obfuscation", "main", "off")
	if now := server(); now.Hysteria2Obfs == "" || now.AfterDeploy().Hysteria2Obfs != "" || state() != model.DeployPending {
		t.Fatalf("off does not wait: %s", state())
	}
	profileCommand(t, app, "obfuscation", "main", "on")
	if now := server(); now.Hysteria2Obfs != waiting.AfterDeploy().Hysteria2Obfs || now.Waiting != nil || state() != model.DeployCurrent {
		t.Fatalf("off and on again changed the password: %s", state())
	}
}

// Until the deploy the server runs with the old password, and a user change must write that one.
func TestDeployedServerKeepsTheRunningObfuscation(t *testing.T) {
	const profiles = model.TransportProfileRealityTCPVision + "," + model.TransportProfileHysteria2
	app := newTestAppWithNewXray(t)
	srv := profilesSavedAfterDeploy(t, app, profiles)
	asked, fails := 0, false
	app.remoteExecHook = func(ssh.Config, time.Duration, string) (ssh.Result, error) {
		asked++
		if fails {
			return ssh.Result{}, errors.New("no connection")
		}
		config, err := json.Marshal(map[string]any{"inbounds": []any{
			map[string]any{"tag": "vless-reality", "settings": map[string]any{"clients": []any{}}},
			map[string]any{"tag": "hysteria2", "settings": map[string]any{"clients": []any{}}, "streamSettings": map[string]any{
				"finalmask": map[string]any{"udp": []any{map[string]any{"type": "salamander", "settings": map[string]any{"password": "running"}}}}}},
		}})
		return ssh.Result{Stdout: string(config) + "\n" + serverConfigEnd}, err
	}
	deployed := func(password string) {
		t.Helper()
		was := srv
		was.Hysteria2Obfs = password
		if err := app.store.AddDeployRevision(app.ctx, &model.DeployRevision{ServerID: srv.ID, Revision: "r-" + password, Status: "ok", Description: "core=2.7.0" + deployedProfilesText(was)}); err != nil {
			t.Fatal(err)
		}
	}
	save := func(password string) {
		t.Helper()
		srv.Hysteria2Obfs = password
		if err := app.store.UpdateServer(app.ctx, &srv); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name, deployed, saved, want string
		asked                       int
	}{
		{"turned on", "", "new", "", 0},
		{"another change", "running", "running", "running", 0},
		{"another password", "running", "new", "running", 1},
		{"turned off", "running", "", "running", 1},
	} {
		asked = 0
		deployed(tc.deployed)
		save(tc.saved)
		live, err := app.deployedServer(srv)
		if err != nil || live.Hysteria2Obfs != tc.want || asked != tc.asked || live.EnabledProfilesCSV() != profiles {
			t.Errorf("%s: %q, asked %d times, %v", tc.name, live.Hysteria2Obfs, asked, err)
		}
	}
	fails = true
	if _, err := app.deployedServer(srv); err == nil {
		t.Error("an unknown password was taken for a known one")
	}
}
