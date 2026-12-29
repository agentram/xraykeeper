package cli

import (
	"errors"
	"strings"
	"testing"

	"xraykeeper/internal/model"
)

// newKeysWait prepares new keys for a server and returns it as it is now.
func (f *updateFixture) newKeysWait(t *testing.T, id int64) model.Server {
	t.Helper()
	srv := f.server(t, id)
	waits := srv.WaitForKeys(model.WaitingSettings{RealityPrivateKey: "private-two", RealityPublicKey: "public-two", RealityShortIDs: "abcd0002", AgentToken: "token-two"})
	if err := f.app.store.UpdateServer(f.app.ctx, &waits); err != nil {
		t.Fatal(err)
	}
	return srv
}

func (f *updateFixture) stillWaits(t *testing.T, was model.Server) {
	t.Helper()
	is := f.server(t, was.ID)
	if is.RealityPrivateKey != was.RealityPrivateKey || is.AgentToken != was.AgentToken || !is.Waiting.Keys() {
		t.Errorf("the keys moved: new ones wait %v", is.Waiting.Keys())
	}
}

// TestOnlyADeployBringsNewKeys: people lose their links by it, so other commands leave the new keys alone.
func TestOnlyADeployBringsNewKeys(t *testing.T) {
	clearSettingVariables(t)
	f := newUpdateFixture(t).installed()
	was := f.newKeysWait(t, f.main.ID)
	if _, err := f.run(t, "update", "apply", "main"); err == nil || f.commands(t, f.main, upCommand) != 0 {
		t.Fatalf("the update brought what waits: %v", err)
	}
	// The same when nobody knows with which settings the server was deployed, as after an older version.
	recorded, err := f.app.store.DeployRecord(f.app.ctx, was.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.app.store.ClearDeploySettings(f.app.ctx, was.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.run(t, "update", "apply", "main"); err == nil || f.commands(t, f.main, upCommand) != 0 {
		t.Fatalf("the update of a server from before brought what waits: %v", err)
	}
	if err := f.app.store.RestoreDeployRecord(f.app.ctx, was.ID, recorded); err != nil {
		t.Fatal(err)
	}
	f.app.remoteHTTPHook = func(srv model.Server, method, url string, body any) ([]byte, error) {
		if srv.ID == was.ID && strings.Contains(url, "/runtime/user/") {
			return nil, errors.New("xray refuses the user")
		}
		return f.remoteHTTP(srv, method, url, body)
	}
	ups := f.commands(t, f.main, upCommand)
	out, err := f.run(t, "user", "add", "--username", "newcomer")
	if f.commands(t, f.main, upCommand) == ups {
		t.Fatalf("no deploy after the refusal: %v\n%s", err, out)
	}
	f.stillWaits(t, was)
	if state, _ := f.state(t, was.ID); state != model.DeployPending {
		t.Errorf("after the change of a user: %s", state)
	}

	f.app.remoteHTTPHook = f.remoteHTTP
	if out, err := f.run(t, "deploy", "main"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if is := f.server(t, was.ID); is.RealityPrivateKey != "private-two" || is.Waiting != nil {
		t.Error("the deploy did not bring the new keys")
	}
}

// TestReturnThatFailsKeepsTheFormerKeys: the deploy was recorded, its check failed, and the server did not
// answer after the return to the backup.
func TestReturnThatFailsKeepsTheFormerKeys(t *testing.T) {
	clearSettingVariables(t)
	f := newUpdateFixture(t).installed()
	was := f.newKeysWait(t, f.main.ID)
	f.broken[f.main.Host] = true
	f.app.remoteHTTPHook = func(srv model.Server, method, url string, body any) ([]byte, error) {
		if srv.ID == was.ID && f.commands(t, f.main, "sudo tar -xzf") > 0 {
			return nil, errors.New("the agent does not answer")
		}
		return f.remoteHTTP(srv, method, url, body)
	}
	if _, err := f.run(t, "deploy", "main"); err == nil || !strings.Contains(err.Error(), "the return to the backup failed too") {
		t.Fatalf("err = %v", err)
	}
	f.stillWaits(t, was)
	if state, _ := f.state(t, was.ID); state != model.DeployUnknown {
		t.Errorf("nobody knows what the server runs, and the state is %s", state)
	}
	users, err := f.app.store.ListUsers(f.app.ctx, was.ID)
	if err != nil || len(users) == 0 {
		t.Fatal(users, err)
	}
	_, stderr, err := captureStdoutStderr(t, func() error {
		_, err := f.app.store.GetServerByID(f.app.ctx, was.ID)
		f.app.noteInterrupted(f.server(t, was.ID))
		return err
	})
	if err != nil || !strings.Contains(stderr, "it is not known what main runs") {
		t.Errorf("no warning beside a link: %q, %v", stderr, err)
	}
}

// TestPoolOperationLeavesNewKeysOfTheEntry: `ha-apply` is about routes, and every link of the entry would stop.
func TestPoolOperationLeavesNewKeysOfTheEntry(t *testing.T) {
	clearSettingVariables(t)
	f := newUpdateFixture(t).installed()
	was := f.newKeysWait(t, f.entry.ID)
	out, err := f.run(t, "server", "ha-apply", f.entry.Name)
	if err != nil || f.commands(t, f.entry, upCommand) == 0 || !strings.Contains(out, "keys still wait for `xraykeeper deploy "+f.entry.Name+"`") {
		t.Fatalf("%v\n%s", err, out)
	}
	f.stillWaits(t, was)
}

// TestKeysOfADeployThatFailedItsCheckStay: the server has them, so "--cancel" must not say that all is as before.
func TestKeysOfADeployThatFailedItsCheckStay(t *testing.T) {
	clearSettingVariables(t)
	f := newUpdateFixture(t).installed()
	was := f.newKeysWait(t, f.main.ID)
	if out, err := f.run(t, "deploy", "main"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if out, err := f.run(t, "server", "rotate-keys", "main", "--cancel"); err != nil || !strings.Contains(out, "no new keys wait") {
		t.Fatalf("%v\n%s", err, out)
	}
	// What Desk does when the check after the deploy fails.
	if err := f.app.store.ClearDeploySettings(f.app.ctx, was.ID); err != nil {
		t.Fatal(err)
	}
	if out, err := f.run(t, "server", "rotate-keys", "main", "--cancel"); err == nil || !strings.Contains(err.Error(), "cannot be taken back") {
		t.Fatalf("%v\n%s", err, out)
	}
	// Nothing waits, but a link can still differ from the server.
	if _, stderr, err := captureStdoutStderr(t, func() error { f.app.noteInterrupted(f.server(t, was.ID)); return nil }); err != nil || !strings.Contains(stderr, "it is not known what main runs") {
		t.Errorf("no warning beside a link: %q, %v", stderr, err)
	}
}
