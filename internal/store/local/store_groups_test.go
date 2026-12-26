package local

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"xraykeeper/internal/model"
)

func TestGroupsComeWithTheFirstGroup(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	number := func() (n int) {
		t.Helper()
		if err := st.db.QueryRow(`PRAGMA user_version`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	srv := addTestServer(t, st, "main", "192.0.2.1")
	alice := model.User{ServerID: srv.ID, Username: "alice", UUID: "11111111-1111-4111-8111-111111111111", Email: "alice@global", Enabled: true, QuotaEnabled: true}
	if err := st.SaveUserChanges(ctx, UserChanges{Add: []*model.User{&alice}, Forget: []string{"nobody"}}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveUserChanges(ctx, UserChanges{SetGroups: false, WithoutServer: nil, DisableServer: srv.ID}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveUserChanges(ctx, UserChanges{EnableServer: srv.ID}); err != nil {
		t.Fatal(err)
	}
	if exists, err := st.hasGroups(ctx); err != nil || exists || number() != schemaVersion {
		t.Fatalf("a workspace without groups changed: tables %t, schema %d, %v", exists, number(), err)
	}
	if groups, err := st.ListGroups(ctx); err != nil || groups != nil {
		t.Fatalf("got %v %v", groups, err)
	}

	if closes, err := st.GroupsCloseToOlder(ctx); err != nil || !closes {
		t.Fatalf("the first group must close the workspace to older programs: %v", err)
	}
	wanted := []model.Group{{Name: "office", Servers: []int64{srv.ID}, People: []string{"alice", "bob"}}, {Name: "Empty"}}
	if err := st.SaveUserChanges(ctx, UserChanges{Groups: wanted, SetGroups: true}); err != nil {
		t.Fatal(err)
	}
	if number() != groupsSchemaVersion {
		t.Fatalf("schema %d after the first group", number())
	}
	if release, err := st.meta(ctx, "min_release"); err != nil || release != model.GroupsRelease {
		t.Fatalf("min_release %q %v", release, err)
	}
	got, err := st.ListGroups(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := []model.Group{{ID: 2, Name: "Empty", Servers: []int64{}, People: []string{}}, {ID: 1, Name: "office", Servers: []int64{srv.ID}, People: []string{"alice", "bob"}}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}

	// Renamed groups keep their number; a group that is left out is gone.
	if err := st.SaveUserChanges(ctx, UserChanges{Groups: []model.Group{{ID: 1, Name: "Office 2", Servers: []int64{srv.ID}, People: []string{"bob"}}}, SetGroups: true, Forget: []string{"bob"}}); err != nil {
		t.Fatal(err)
	}
	if got, err = st.ListGroups(ctx); err != nil || len(got) != 1 || got[0].ID != 1 || got[0].Name != "Office 2" || len(got[0].People) != 0 {
		t.Fatalf("got %+v %v", got, err)
	}
	if err := st.DeleteServerByName(ctx, "main"); err != nil {
		t.Fatal(err)
	}
	if got, err = st.ListGroups(ctx); err != nil || len(got[0].Servers) != 0 {
		t.Fatalf("a removed server stays in a group: %+v %v", got, err)
	}
	if err := st.SaveUserChanges(ctx, UserChanges{SetGroups: true}); err != nil {
		t.Fatal(err)
	}
	if got, err = st.ListGroups(ctx); err != nil || len(got) != 0 || number() != groupsSchemaVersion {
		t.Fatalf("got %+v %v, schema %d", got, err, number())
	}
}

func TestPeopleWithoutAServerKeepTheirIdentity(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv := addTestServer(t, st, "main", "192.0.2.1")
	end, limit := time.Date(2099, 5, 1, 0, 0, 0, 0, time.UTC), int64(4096)
	alice := model.User{ServerID: srv.ID, Username: "alice", UUID: "11111111-1111-4111-8111-111111111111", Email: "alice@global", Enabled: true, QuotaEnabled: true, ExpiryDate: &end, TrafficLimitByte: &limit, Notes: "first floor", TagsCSV: "home"}
	if err := st.AddUser(ctx, &alice); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveUserChanges(ctx, UserChanges{SetGroups: true, Groups: []model.Group{{Name: "none", People: []string{"alice"}}}, Delete: []model.User{alice}, WithoutServer: []model.User{alice}}); err != nil {
		t.Fatal(err)
	}
	people, err := st.ListPeopleWithoutServer(ctx)
	if err != nil || len(people) != 1 {
		t.Fatalf("got %+v %v", people, err)
	}
	kept := people[0]
	kept.CreatedAt, kept.UpdatedAt = time.Time{}, time.Time{}
	want := alice
	want.ID, want.ServerID, want.CreatedAt, want.UpdatedAt = 0, 0, time.Time{}, time.Time{}
	if !reflect.DeepEqual(kept, want) {
		t.Fatalf("got %+v, want %+v", kept, want)
	}
	if _, err := st.GetUser(ctx, srv.ID, "alice"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("alice still has the server: %v", err)
	}
	back := alice
	back.ID = 0
	if err := st.SaveUserChanges(ctx, UserChanges{Add: []*model.User{&back}}); err != nil {
		t.Fatal(err)
	}
	if people, err = st.ListPeopleWithoutServer(ctx); err != nil || len(people) != 0 {
		t.Fatalf("alice has a server again: %+v %v", people, err)
	}
}
