package local

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"xraykeeper/internal/model"
)

func TestObfuscationPasswordIsEncryptedAndKeepsOlderProgramsAway(t *testing.T) {
	ctx, dir := t.Context(), filepath.Join(t.TempDir(), "data")
	secretKeyOnce.Do(func() {})
	key, keyErr := cachedSecretKey, cachedSecretKeyErr
	cachedSecretKey, cachedSecretKeyErr = bytes.Repeat([]byte("k"), 32), nil
	t.Cleanup(func() { cachedSecretKey, cachedSecretKeyErr = key, keyErr })
	s, err := Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	addTestServer(t, s, "main", "192.0.2.1")
	srv, err := s.GetServerByName(ctx, "main")
	if err != nil || srv.Hysteria2Obfs != "" || userVersion(t, s) != schemaVersion {
		t.Fatalf("a present server changed: %+v, %v", srv, err)
	}
	srv.Hysteria2Obfs = "synthetic-password"
	if release, err := s.ClosesToOlder(ctx, *srv); err != nil || release != model.OwnPortsRelease {
		t.Fatalf("%q, %v", release, err)
	}
	if err := s.UpdateServer(ctx, srv); err != nil {
		t.Fatal(err)
	}
	if release, err := s.ClosesToOlder(ctx, *srv); err != nil || release != "" || userVersion(t, s) != ownPortsSchemaVersion {
		t.Fatalf("%q, %v", release, err)
	}
	var raw string
	if err := s.db.QueryRow(`SELECT hysteria2_obfs FROM servers`).Scan(&raw); err != nil || !strings.HasPrefix(raw, encryptedFieldPrefix) {
		t.Fatalf("the password is saved as %q, %v", raw, err)
	}
	reader, err := OpenReadOnly(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	for _, st := range []*Store{s, reader} {
		whole, err := st.GetServerByName(ctx, "main")
		if err != nil || whole.Hysteria2Obfs != srv.Hysteria2Obfs {
			t.Fatalf("%+v, %v", whole, err)
		}
		client, err := st.GetClientServer(ctx, srv.ID)
		if err != nil || client.Hysteria2Obfs != srv.Hysteria2Obfs {
			t.Fatalf("%+v, %v", client, err)
		}
	}
}

func TestReadOnlyWorkspaceBeforeObfuscation(t *testing.T) {
	ctx, dir := t.Context(), filepath.Join(t.TempDir(), "data")
	s, err := Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	srv := addTestServer(t, s, "main", "192.0.2.1")
	if _, err := s.db.Exec(`ALTER TABLE servers DROP COLUMN hysteria2_obfs; ALTER TABLE servers DROP COLUMN waiting_settings`); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	reader, err := OpenReadOnly(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if got, err := reader.GetServerByName(ctx, "main"); err != nil || got.Hysteria2Obfs != "" {
		t.Fatalf("%+v, %v", got, err)
	}
	if got, err := reader.GetClientServer(ctx, srv.ID); err != nil || got.Hysteria2Obfs != "" {
		t.Fatalf("%+v, %v", got, err)
	}
}
