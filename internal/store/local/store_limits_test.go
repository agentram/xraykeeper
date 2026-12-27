package local

import (
	"path/filepath"
	"testing"
	"time"

	"xraykeeper/internal/model"
)

func TestRenewalAndTrafficMonthAreSaved(t *testing.T) {
	ctx, dir := t.Context(), filepath.Join(t.TempDir(), "data")
	st, err := Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	srv := mustAddStoreTestServer(t, ctx, st, storeCRUDServer("edge-a", model.ServerRoleVPN))
	version := func() (n int) {
		t.Helper()
		if err := st.db.QueryRow(`PRAGMA user_version`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	plain := &model.User{ServerID: srv.ID, Username: "bob", UUID: "22222222-2222-4222-8222-222222222222", Email: "bob@global", Enabled: true, QuotaEnabled: true}
	if err := st.AddUser(ctx, plain); err != nil {
		t.Fatal(err)
	}
	if version() >= groupsSchemaVersion {
		t.Fatal("an older release must still open a workspace without a renewal")
	}
	past := time.Date(2020, 2, 1, 0, 0, 0, 0, time.UTC)
	u := &model.User{ServerID: srv.ID, Username: "alice", UUID: "11111111-1111-4111-8111-111111111111", Email: "alice@global", Enabled: true, QuotaEnabled: true, QuotaDay: 7, Renewal: "1m from 2020-01-31", ExpiryDate: &past}
	if err := st.AddUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	if version() != groupsSchemaVersion {
		t.Fatalf("an older release would cut off a person whose access renews itself: schema %d", version())
	}
	now := time.Now().UTC()
	check := func(what string) {
		t.Helper()
		got, err := st.GetUser(ctx, srv.ID, "alice")
		if err != nil {
			t.Fatal(err)
		}
		if got.QuotaDay != 7 || got.Renewal != u.Renewal || !got.ExpiryDate.After(now) {
			t.Fatalf("%s: %+v", what, got)
		}
		// Saving what was read must not move the first end date.
		if err := st.UpdateUser(ctx, got); err != nil {
			t.Fatal(err)
		}
		var saved string
		if err := st.db.QueryRow(`SELECT expiry_date FROM users WHERE username='alice'`).Scan(&saved); err != nil || saved != "2020-02-01T00:00:00Z" {
			t.Fatalf("%s: saved %s, %v", what, saved, err)
		}
	}
	check("added")
	check("saved again")

	people, err := st.ListUserInventory(ctx, "", 10, now)
	if err != nil || len(people) != 2 {
		t.Fatalf("%v, %v", people, err)
	}
	if a := people[0]; a.ExpiredNodes != 0 || a.EligibleNodes != 1 || a.PolicyDiff || a.EarliestExpiry <= now.Format(time.RFC3339) {
		t.Fatalf("the list for Desk says that alice has no access: %+v", a)
	}
	if names, err := st.ListCheckUsernames(ctx, srv.ID, "", 10, now); err != nil || len(names) != 2 {
		t.Fatalf("checks leave alice out: %v, %v", names, err)
	}
	targets, _, _, _, err := st.UserPlanSnapshot(ctx, "alice")
	if err != nil || len(targets) != 1 || targets[0].Before.ExpiresAt <= now.Format(time.RFC3339) {
		t.Fatalf("plan: %+v, %v", targets, err)
	}
	for _, bad := range []*model.User{
		{ServerID: srv.ID, Username: "x", UUID: "x", Email: "x@global", QuotaDay: 31},
		{ServerID: srv.ID, Username: "x", UUID: "x", Email: "x@global", Renewal: "1m"},
	} {
		if err := st.AddUser(ctx, bad); err == nil {
			t.Fatalf("saved %+v", bad)
		}
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
}

// Desk and previews open a workspace of an older release without changing it.
func TestOlderWorkspaceIsReadWithoutRenewals(t *testing.T) {
	ctx, dir := t.Context(), filepath.Join(t.TempDir(), "data")
	st, err := Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	srv := mustAddStoreTestServer(t, ctx, st, storeCRUDServer("edge-a", model.ServerRoleVPN))
	if err := st.AddUser(ctx, &model.User{ServerID: srv.ID, Username: "bob", UUID: "22222222-2222-4222-8222-222222222222", Email: "bob@global", Enabled: true, QuotaEnabled: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(`ALTER TABLE users DROP COLUMN quota_day; ALTER TABLE users DROP COLUMN renewal`); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	reader, err := OpenReadOnly(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if users, err := reader.ListUsers(ctx, srv.ID); err != nil || len(users) != 1 {
		t.Fatalf("%v, %v", users, err)
	}
	if people, err := reader.ListUserInventory(ctx, "", 10, time.Now()); err != nil || len(people) != 1 || people[0].EligibleNodes != 1 {
		t.Fatalf("%v, %v", people, err)
	}
	if names, err := reader.ListCheckUsernames(ctx, srv.ID, "", 10, time.Now()); err != nil || len(names) != 1 {
		t.Fatalf("%v, %v", names, err)
	}
	if _, _, _, _, err := reader.UserPlanSnapshot(ctx, "bob"); err != nil {
		t.Fatal(err)
	}
}
