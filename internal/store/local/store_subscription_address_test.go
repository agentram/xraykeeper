package local

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

func TestASecretKeyEncryptsTheSavedAddresses(t *testing.T) {
	t.Setenv("XRAYKEEPER_SECRET_KEY", "")
	resetSecretKeyCacheForTests()
	t.Cleanup(resetSecretKeyCacheForTests)
	ctx := context.Background()
	s, err := Open(ctx, filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatal(err)
	}
	srv := addTestServer(t, s, "main", "192.0.2.1")
	check := func(step string, encrypted bool) {
		t.Helper()
		for _, id := range []string{"one", "two"} {
			var raw string
			if err := s.db.QueryRow(`SELECT token FROM subscription_addresses WHERE subscription_id=?`, id).Scan(&raw); err != nil || strings.HasPrefix(raw, encryptedFieldPrefix) != encrypted {
				t.Fatalf("%s: stored as %q, %v", step, raw, err)
			}
			if token, err := s.SubscriptionToken(ctx, id); err != nil || token != "token of "+id {
				t.Fatalf("%s: %q, %v", step, token, err)
			}
		}
	}
	for _, id := range []string{"one", "two"} {
		if err := s.SaveSubscriptionToken(ctx, id, "token of "+id); err != nil {
			t.Fatal(err)
		}
	}
	check("without a key", false)

	t.Setenv("XRAYKEEPER_SECRET_KEY", strings.Repeat("ab", 32))
	resetSecretKeyCacheForTests()
	if err := s.UpdateServer(ctx, srv); err != nil {
		t.Fatal(err)
	}
	check("with a key", true)
	for key, opens := range map[string]bool{strings.Repeat("ab", 32): true, strings.Repeat("cd", 32): false, "": false} {
		if err := s.CheckSecrets(ctx, key); (err == nil) != opens {
			t.Fatalf("key %q: %v", key, err)
		}
	}
}
