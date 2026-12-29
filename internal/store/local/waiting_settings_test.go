package local

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"xraykeeper/internal/model"
)

func TestWaitingSettingsMoveWithTheRecordOfTheDeploy(t *testing.T) {
	t.Setenv("XRAYKEEPER_SECRET_KEY", strings.Repeat("ab", 32))
	resetSecretKeyCacheForTests()
	t.Cleanup(resetSecretKeyCacheForTests)
	ctx := t.Context()
	s, err := Open(ctx, filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	srv := addTestServer(t, s, "main", "192.0.2.1")
	srv.AgentToken = "token-one"
	if err := s.RecordDeploy(ctx, srv.ID, "hash"); err != nil {
		t.Fatal(err)
	}
	read := func() model.Server {
		t.Helper()
		got, err := s.GetServerByID(ctx, srv.ID)
		if err != nil {
			t.Fatal(err)
		}
		return *got
	}
	now := read()
	now.AgentToken = "token-one"
	wanted := now.WaitForKeys(model.WaitingSettings{RealityPrivateKey: "private-two", RealityPublicKey: "public-two", RealityShortIDs: "abcd0002", AgentToken: "token-two"}).WaitForPorts("vless-xhttp-plain=20001")
	if err := s.UpdateServer(ctx, &wanted); err != nil {
		t.Fatal(err)
	}
	var token, waiting string
	if err := s.db.QueryRow(`SELECT agent_token, waiting_settings FROM servers`).Scan(&token, &waiting); err != nil || !strings.HasPrefix(token, encryptedFieldPrefix) || !strings.HasPrefix(waiting, encryptedFieldPrefix) {
		t.Fatalf("stored open: %v", err)
	}
	if raw, err := json.Marshal(read()); err != nil || strings.Contains(string(raw), "token-") || strings.Contains(string(raw), "-two") {
		t.Fatalf("a listing shows secrets: %v", err)
	}

	before, err := s.DeployRecord(ctx, srv.ID)
	if err != nil {
		t.Fatal(err)
	}
	deployed, used := read().AfterDeploy(), read().Waiting
	if err := s.RecordDeployOf(ctx, deployed, used, &model.DeployRevision{ServerID: srv.ID, Status: "ok"}, "hash"); err != nil {
		t.Fatal(err)
	}
	if got := read(); got.Waiting != nil || got.RealityPrivateKey != "private-two" || got.RealityPublicKey != "public-two" || got.RealityShortIDs != "abcd0002" || got.AgentToken != "token-two" || got.ProfilePorts != "vless-xhttp-plain=20001" {
		t.Error("the new keys are not in place")
	}

	// A return to the backup brings the old keys back, and the new ones wait again.
	if err := s.RestoreDeployRecord(ctx, srv.ID, before); err != nil {
		t.Fatal(err)
	}
	got := read()
	if got.RealityPrivateKey != now.RealityPrivateKey || got.AgentToken != "token-one" || got.ProfilePorts != "" || got.Waiting.Encode() != used.Encode() {
		t.Error("the keys of the server did not come back")
	}

	// What began to wait during the deploy goes on waiting.
	later := got.WaitForPorts("vless-xhttp-plain=20002")
	if err := s.UpdateServer(ctx, &later); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordDeployOf(ctx, deployed, used, &model.DeployRevision{ServerID: srv.ID, Status: "ok"}, "hash"); err != nil {
		t.Fatal(err)
	}
	if got := read(); got.Waiting == nil || *got.Waiting.Ports != "vless-xhttp-plain=20002" || got.ProfilePorts != "vless-xhttp-plain=20001" {
		t.Error("a later wish was lost")
	}
}

func TestTheSecretKeyMustOpenTheObfuscation(t *testing.T) {
	t.Setenv("XRAYKEEPER_SECRET_KEY", "")
	resetSecretKeyCacheForTests()
	t.Cleanup(resetSecretKeyCacheForTests)
	s, err := Open(t.Context(), filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	srv := addTestServer(t, s, "main", "192.0.2.1")
	if err := s.CheckSecrets(t.Context(), ""); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE servers SET hysteria2_obfs=? WHERE id=?`, encryptedFieldPrefix+"x", srv.ID); err != nil {
		t.Fatal(err)
	}
	if s.CheckSecrets(t.Context(), "") == nil {
		t.Error("an encrypted password passes without a key")
	}
}
