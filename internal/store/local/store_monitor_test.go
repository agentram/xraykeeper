package local

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

func TestMonitorSettingsAreEncryptedAndGoWithTheServer(t *testing.T) {
	t.Setenv("XRAYKEEPER_SECRET_KEY", strings.Repeat("ab", 32))
	resetSecretKeyCacheForTests()
	t.Cleanup(resetSecretKeyCacheForTests)
	ctx := context.Background()
	s, err := Open(ctx, filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatal(err)
	}
	srv := addTestServer(t, s, "main", "192.0.2.1")
	if got, err := s.MonitorSettings(ctx, srv.ID); err != nil || got.On {
		t.Fatalf("%+v, %v", got, err)
	}
	if err := s.SaveMonitorSettings(ctx, srv.ID, MonitorSettings{On: true, Limits: map[string]string{"disk": "20"}}); err != nil {
		t.Fatal(err)
	}
	var raw string
	if err := s.db.QueryRow(`SELECT settings FROM monitor_channels`).Scan(&raw); err != nil || !strings.HasPrefix(raw, encryptedFieldPrefix) {
		t.Fatalf("stored as %q, %v", raw, err)
	}
	if got, err := s.MonitorSettings(ctx, srv.ID); err != nil || !got.On || got.Limits["disk"] != "20" {
		t.Fatalf("%+v, %v", got, err)
	}
	// The table alone must not keep an older program out of the workspace.
	var number int
	if err := s.db.QueryRow(`PRAGMA user_version`).Scan(&number); err != nil || number != schemaVersion {
		t.Fatalf("the workspace has the number %d, %v", number, err)
	}
	if err := s.DeleteServerByName(ctx, srv.Name); err != nil {
		t.Fatal(err)
	}
	if got, err := s.MonitorSettings(ctx, srv.ID); err != nil || got.On {
		t.Fatalf("the settings of a removed server stay: %+v, %v", got, err)
	}
}
