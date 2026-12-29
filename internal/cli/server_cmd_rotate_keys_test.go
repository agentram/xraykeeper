package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"xraykeeper/internal/app"
	"xraykeeper/internal/model"
	"xraykeeper/internal/operations"
	"xraykeeper/internal/operations/api"
	"xraykeeper/internal/ssh"
)

func (f *adoptFixture) command(args ...string) (string, error) {
	f.t.Helper()
	st := f.open(f.old)
	defer st.Close()
	out := &bytes.Buffer{}
	app := &App{ctx: f.t.Context(), dataDir: f.old, store: st, writer: out}
	cmd := app.serverCmd()
	cmd.SetArgs(args)
	cmd.SilenceUsage, cmd.SilenceErrors = true, true
	cmd.SetOut(io.Discard)
	err := cmd.Execute()
	return out.String(), err
}

func (f *adoptFixture) state() (model.Server, model.ServerDeployState) {
	f.t.Helper()
	st := f.open(f.old)
	defer st.Close()
	srv, err := st.GetServerByName(f.t.Context(), "old-name")
	if err != nil {
		f.t.Fatal(err)
	}
	state, err := st.ServerDeployState(f.t.Context(), srv.ID)
	if err != nil {
		f.t.Fatal(err)
	}
	return *srv, state
}

func (f *adoptFixture) live() (model.Server, error) {
	f.t.Helper()
	st := f.open(f.old)
	defer st.Close()
	srv, err := st.GetServerByName(f.t.Context(), "old-name")
	if err != nil {
		f.t.Fatal(err)
	}
	app := &App{ctx: f.t.Context(), dataDir: f.old, store: st, writer: io.Discard, remoteExecHook: func(_ ssh.Config, _ time.Duration, command string) (ssh.Result, error) {
		if command != serverConfigCommand() {
			return ssh.Result{}, errors.New("not expected")
		}
		return ssh.Result{Stdout: f.server.files["xray/config.json"] + "\n" + serverConfigEnd + "\n"}, nil
	}}
	return app.deployedServer(*srv)
}

// TestNewKeysComeWithTheNextDeploy: until then everything that people get has the keys of the server.
func TestNewKeysComeWithTheNextDeploy(t *testing.T) {
	f := newAdoptFixture(t)
	f.install()
	was, _ := f.state()
	out, err := f.command("rotate-keys", "old-name")
	if err != nil || !strings.Contains(out, "need a new link: active, ") || !strings.Contains(out, "xraykeeper deploy old-name") {
		t.Fatalf("%v\n%s", err, out)
	}
	f.noSecrets(out)
	waits, state := f.state()
	if waits.RealityPrivateKey != was.RealityPrivateKey || waits.AgentToken != was.AgentToken || !waits.Waiting.Keys() || state.Deploy != model.DeployPending {
		t.Fatalf("the record does not fit the server before the deploy: %v", state.Deploy)
	}
	if live, err := f.live(); err != nil || live.RealityPrivateKey != was.RealityPrivateKey {
		t.Fatalf("a change of users would write other keys: %v", err)
	}
	if out, err := f.command("rotate-keys", "old-name", "--cancel"); err != nil || !strings.Contains(out, "keeps its present keys") {
		t.Fatalf("%v\n%s", err, out)
	}
	if srv, state := f.state(); srv.Waiting != nil || state.Deploy != model.DeployCurrent {
		t.Fatalf("after the cancel: %v", state.Deploy)
	}

	if out, err := f.command("rotate-keys", "old-name"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	next, _ := f.state()
	next = next.AfterDeploy()
	if err := f.deploy(f.old); err != nil {
		t.Fatal(err)
	}
	is, state := f.state()
	if is.Waiting != nil || state.Deploy != model.DeployCurrent || is.RealityPrivateKey == was.RealityPrivateKey ||
		is.RealityPrivateKey != next.RealityPrivateKey || is.RealityPublicKey != next.RealityPublicKey || is.RealityShortIDs != next.RealityShortIDs || is.AgentToken != next.AgentToken {
		t.Fatalf("after the deploy: %v, waiting %v", state.Deploy, is.Waiting != nil)
	}
	config, env := f.server.files["xray/config.json"], f.server.files[".env"]
	if strings.Contains(config, was.RealityPrivateKey) || !strings.Contains(config, is.RealityPrivateKey) || !strings.Contains(config, is.RealityShortIDs) || !strings.Contains(env, "XRAYKEEPER_AGENT_TOKEN="+is.AgentToken+"\n") {
		t.Error("the server does not have the new keys")
	}
}

// TestInterruptedNewKeys: the connection ended after the server got the new keys, and nobody recorded it.
func TestInterruptedNewKeys(t *testing.T) {
	f := newAdoptFixture(t)
	f.install()
	if out, err := f.command("rotate-keys", "old-name"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	st := f.open(f.old)
	srv, _ := f.state()
	if err := st.ClearDeploySettings(t.Context(), srv.ID); err != nil {
		t.Fatal(err)
	}
	st.Close()
	if _, err := f.live(); err != nil {
		t.Fatalf("the server still has the old keys: %v", err)
	}
	next := srv.AfterDeploy()
	before := f.server.files["xray/config.json"]
	f.server.files["xray/config.json"] = strings.ReplaceAll(before, srv.RealityShortIDs, next.RealityShortIDs)
	if _, err := f.live(); err == nil {
		t.Error("another short ID is not noticed")
	}
	f.server.files["xray/config.json"] = before
	f.server.files["xray/config.json"] = strings.ReplaceAll(f.server.files["xray/config.json"], srv.RealityPrivateKey, next.RealityPrivateKey)
	if _, err := f.live(); err == nil || !strings.Contains(err.Error(), "other keys than this workspace") {
		t.Fatalf("a change of users would bring the old keys back: %v", err)
	}
	if out, err := f.command("rotate-keys", "old-name", "--cancel"); err == nil || !strings.Contains(err.Error(), "run `xraykeeper deploy old-name`") {
		t.Fatalf("%v\n%s", err, out)
	}
	if err := f.deploy(f.old); err != nil {
		t.Fatal(err)
	}
	if is, state := f.state(); is.RealityPrivateKey != next.RealityPrivateKey || is.Waiting != nil || state.Deploy != model.DeployCurrent {
		t.Errorf("after the second deploy: %v", state.Deploy)
	}
}

func TestKeysOfAPool(t *testing.T) {
	app := newTestAppWithoutServers(t, false)
	entry := backendCommandServer("entry", model.ServerRoleProxy)
	entry.ProxyPreset = model.ProxyPresetRU
	add := func(srv *model.Server) {
		t.Helper()
		if err := app.store.AddServer(app.ctx, srv); err != nil {
			t.Fatal(err)
		}
	}
	add(&entry)
	keys := map[string]string{}
	for _, name := range []string{"one", "fresh", "deployed"} {
		srv := backendCommandServer(name, model.ServerRoleVPN)
		private, public, err := generateX25519Pair()
		if err != nil {
			t.Fatal(err)
		}
		srv.RealityPrivateKey, srv.RealityPublicKey, srv.RealityShortIDs = private, public, randomShortID()
		keys[name] = private
		add(&srv)
		if name != "fresh" {
			if err := app.store.RecordDeploy(app.ctx, srv.ID, "hash"); err != nil {
				t.Fatal(err)
			}
		}
	}
	run := func(args ...string) (string, error) {
		out, _, err := captureStdoutStderr(t, func() error {
			cmd := app.serverCmd()
			cmd.SetArgs(args)
			return cmd.Execute()
		})
		return out, err
	}
	attach := func(name string) error {
		_, err := run("backend", "attach", "--proxy", "entry", "--backend", name)
		return err
	}
	saved := func(name string) model.Server {
		t.Helper()
		srv, err := app.store.GetServerByName(app.ctx, name)
		if err != nil {
			t.Fatal(err)
		}
		return *srv
	}
	for _, name := range []string{"one", "fresh"} {
		if err := attach(name); err != nil {
			t.Fatal(err)
		}
	}
	// A server that was in a pool before has the service user already.
	if err := errors.Join(app.store.DeleteProxyBackend(app.ctx, entry.ID, saved("fresh").ID), func() error {
		again := saved("fresh")
		again.RealityPrivateKey = "another"
		return app.store.UpdateServer(app.ctx, &again)
	}(), attach("fresh")); err != nil {
		t.Fatal(err)
	}
	if saved("fresh").RealityPrivateKey != keys["one"] {
		t.Error("a new server did not take the key of the pool")
	}
	if err := attach("deployed"); err == nil || !strings.Contains(err.Error(), "rotate-keys deployed --same-as one") {
		t.Errorf("a server with links of its own: %v", err)
	}
	if out, err := run("rotate-keys", "deployed", "--same-as", "one"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	srv := saved("deployed")
	if srv.RealityPrivateKey != keys["deployed"] || srv.Waiting == nil || srv.Waiting.RealityPrivateKey != keys["one"] || srv.Waiting.AgentToken != "" {
		t.Error("the key of the pool does not wait for the deploy")
	}
	if err := attach("deployed"); err == nil {
		t.Error("attached before the deploy brought the key")
	}
	if _, err := run("rotate-keys", "one"); err == nil || !strings.Contains(err.Error(), "docs/ha.md") {
		t.Errorf("one server of a pool: %v", err)
	}
	if _, err := run("rotate-keys", "deployed", "--same-as", "deployed"); err == nil {
		t.Error("a server like itself")
	}
}

// TestPortsWaitForTheDeploy: a link has the port on which the server listens now.
func TestPortsWaitForTheDeploy(t *testing.T) {
	f := newAdoptFixture(t)
	f.install()
	if out, err := f.command("profile", "enable", "old-name", model.TransportProfilePlainXHTTP, "--port", "20001"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if srv, _ := f.state(); srv.Waiting != nil || srv.TransportProfilePort(model.TransportProfilePlainXHTTP) != 20001 {
		t.Error("nobody uses the profile yet, so its port has nothing to wait for")
	}
	if err := f.deploy(f.old); err != nil {
		t.Fatal(err)
	}
	if out, err := f.command("profile", "port", "old-name", model.TransportProfilePlainXHTTP, "20002"); err != nil || !strings.Contains(out, "moves from 20001/tcp to 20002/tcp") {
		t.Fatalf("%v\n%s", err, out)
	}
	srv, state := f.state()
	if srv.TransportProfilePort(model.TransportProfilePlainXHTTP) != 20001 || srv.AfterDeploy().TransportProfilePort(model.TransportProfilePlainXHTTP) != 20002 || state.Deploy != model.DeployPending {
		t.Errorf("before the deploy: %s, %v", srv.ProfilePorts, state.Deploy)
	}
	if err := f.deploy(f.old); err != nil {
		t.Fatal(err)
	}
	srv, state = f.state()
	if srv.Waiting != nil || srv.TransportProfilePort(model.TransportProfilePlainXHTTP) != 20002 || state.Deploy != model.DeployCurrent || !strings.Contains(f.server.files["xray/config.json"], "20002") {
		t.Errorf("after the deploy: %s, %v", srv.ProfilePorts, state.Deploy)
	}
	// Back before a deploy: nothing waits any more.
	for _, port := range []string{"20003", "20002"} {
		if out, err := f.command("profile", "port", "old-name", model.TransportProfilePlainXHTTP, port); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
	}
	if srv, state := f.state(); srv.Waiting != nil || state.Deploy != model.DeployCurrent {
		t.Errorf("after the way back: %v", state.Deploy)
	}
	if _, err := f.command("profile", "port", "old-name", model.TransportProfileRealityTCPVision, "8443"); err != nil {
		t.Errorf("REALITY on another port: %v", err)
	}
}

// TestDeskKnowsWhatWaits: the page gets the ports of the next deploy, what waits and who needs a new link,
// and no key.
func TestDeskKnowsWhatWaits(t *testing.T) {
	f := newAdoptFixture(t)
	f.install()
	control := &deskControl{dataDir: f.old, template: &App{ctx: t.Context(), dataDir: f.old, writer: io.Discard}}
	notes := func(request operations.Request) map[string][]string {
		t.Helper()
		plan, err := control.Prepare(t.Context(), request)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string][]string{}
		if plan.Access != nil {
			for _, note := range plan.Access.NoteDetails {
				out[note.Code] = note.People
			}
		}
		return out
	}
	was, _ := f.state()
	port := operations.Request{Action: "server.profile.port", Arguments: []string{"old-name", was.NormalizedPrimaryProfile(), "23517"}}
	for _, request := range []operations.Request{port, {Action: "server.rotate-keys", Arguments: []string{"old-name"}}} {
		if got := notes(request); !slices.Contains(got[api.NoteLinksEnd], "active") {
			t.Errorf("%s: %v", request.Action, got)
		}
	}
	// XHTTP + REALITY is off, and REALITY moves with it.
	if got := notes(operations.Request{Action: "server.profile.port", Arguments: []string{"old-name", model.TransportProfileXHTTPReality, "23517"}}); !slices.Contains(got[api.NoteLinksEnd], "active") {
		t.Errorf("the port of a profile that is off moves REALITY too: %v", got)
	}
	if got := notes(operations.Request{Action: "server.profile.obfuscation", Arguments: []string{"old-name", "on"}}); len(got[api.NoteLinksEnd]) > 0 {
		t.Errorf("nobody has a link of a profile that is off: %v", got)
	}
	if got := notes(operations.Request{Action: "server.rotate-keys", Values: map[string]string{"cancel": "true"}, Arguments: []string{"old-name"}}); len(got) > 0 {
		t.Errorf("taking keys back changes nothing for people: %v", got)
	}
	deploy := operations.Request{Action: "deploy", Arguments: []string{"old-name"}}
	if got := notes(deploy); len(got) > 0 {
		t.Errorf("nothing waits, so the deploy changes no link: %v", got)
	}
	if out, err := f.command("rotate-keys", "old-name"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	// The keys come with every deploy now, also with the one after a change that no link has.
	for _, request := range []operations.Request{deploy, {Action: "server.profile.obfuscation", Arguments: []string{"old-name", "on"}}} {
		if got := notes(request); !slices.Contains(got[api.NoteLinksEnd], "active") {
			t.Errorf("%s with waiting keys: %v", request.Action, got)
		}
	}
	st := f.open(f.old)
	srv, _ := f.state()
	srv = srv.WaitForPorts("vless-xhttp-vlessenc=23517")
	if err := st.UpdateServer(t.Context(), &srv); err != nil {
		t.Fatal(err)
	}
	st.Close()
	page, err := app.ReadService{DataDir: f.old}.Servers(t.Context(), "", 0)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(page)
	f.noSecrets(string(raw))
	got := page.Items[0]
	if got.ProfilePorts != "vless-xhttp-vlessenc=23517" || !slices.Equal(got.WaitsFor, []string{"ports", "keys"}) || got.Obfuscated || got.Deploy != model.DeployPending {
		t.Errorf("%+v", got)
	}
	for _, profile := range got.Deployed.Profiles {
		if profile.Port == 23517 {
			t.Errorf("the port is there before the deploy: %+v", got.Deployed)
		}
	}
}
