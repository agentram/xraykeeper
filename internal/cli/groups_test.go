package cli

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"xraykeeper/internal/app"
	"xraykeeper/internal/app/dto"
	"xraykeeper/internal/deploy"
	"xraykeeper/internal/errtext"
	"xraykeeper/internal/model"
	"xraykeeper/internal/operations"
	"xraykeeper/internal/store/local"
	"xraykeeper/internal/subscription"
)

func wantText(t *testing.T, text string, parts ...string) {
	t.Helper()
	for _, part := range parts {
		if !strings.Contains(text, part) {
			t.Fatalf("the text misses %q:\n%s", part, text)
		}
	}
}

func (f *fleet) failRun(parts []string, args ...string) {
	f.t.Helper()
	out, err := f.run(args...)
	if err == nil {
		f.t.Fatalf("xraykeeper %s succeeded:\n%s", strings.Join(args, " "), out)
	}
	wantText(f.t, out+"\n"+err.Error(), parts...)
}

// onServer checks the record, the policy of the agent and the user of Xray.
func (f *fleet) onServer(server, name string, want bool) {
	f.t.Helper()
	record, policy := f.user(server, name) != nil, f.status(server, name).UUID != ""
	served := false
	for _, user := range f.serves(server) {
		served = served || user == name
	}
	if record != want || policy != want || served != want {
		f.t.Fatalf("%s on %s: record %t, policy %t, served %t, want %t", name, server, record, policy, served, want)
	}
}

// deploy deploys the server and gives the fake Xray the users of the configuration that it got.
func (f *fleet) deploy(server string) string {
	f.t.Helper()
	out := f.mustRun("deploy", server)
	st := f.open()
	defer st.Close()
	srv, err := st.GetServerByName(context.Background(), server)
	if err != nil {
		f.t.Fatal(err)
	}
	bundle, _, err := f.app(st).renderDeployBundle(*srv, "", "")
	if err != nil {
		f.t.Fatal(err)
	}
	defer deploy.CleanupBundle(bundle)
	var config struct {
		Inbounds []struct {
			Settings struct {
				Clients []struct{ ID, Email string }
			}
		}
	}
	if err := json.Unmarshal(bundle.ConfigRaw, &config); err != nil {
		f.t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	clear(f.xray[server])
	for _, inbound := range config.Inbounds {
		for _, client := range inbound.Settings.Clients {
			if strings.HasSuffix(client.Email, "@global") {
				f.xray[server][client.Email] = client.ID
			}
		}
	}
	return out
}

func TestGroupChangesGiveAndTakeServers(t *testing.T) {
	f := newFleet(t)
	id := f.user("main", "alice").UUID

	out := f.mustRun("group", "create", "Friends", "--servers", "main", "--users", "alice", "--dry-run")
	wantText(t, out, "opens only in XrayKeeper 2.4.0 or later", "lose access:\n  second: alice", "dry-run")
	if tables, number := tablesOf(t, f.dir); number != 0 && number > 3 || strings.Contains(strings.Join(tables, " "), "access_groups") {
		t.Fatalf("a dry run made groups: schema %d, %v", number, tables)
	}
	f.onServer("second", "alice", true)

	out = f.mustRun("group", "create", "Friends", "--servers", "main", "--users", "alice")
	wantText(t, out, "opens only in XrayKeeper 2.4.0 or later", "lose access:\n  second: alice", "group Friends: 1 user; servers: main")
	if _, number := tablesOf(t, f.dir); number != 4 {
		t.Fatalf("the schema number is %d after the first group", number)
	}
	f.onServer("main", "alice", true)
	f.onServer("second", "alice", false)
	f.onServer("second", "bob", true)
	wantNames(t, "waiting on second", f.waiting("second"))

	var result struct {
		Data struct {
			Groups []dto.Group `json:"groups"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(f.mustRun("group", "list", "--json")), &result); err != nil {
		t.Fatal(err)
	}
	list := result.Data.Groups
	if len(list) != 1 || list[0].Name != "Friends" || list[0].PeopleTotal != 1 || len(list[0].Servers) != 1 || list[0].Servers[0].Name != "main" {
		t.Fatalf("group list: %+v", list)
	}
	wantText(t, f.mustRun("group", "list"), "Friends", "main")
	wantText(t, f.mustRun("group", "show", "friends"), "people (1): alice")

	// Everything that happens later respects the group.
	f.deploy("second")
	f.deploy("main")
	f.mustRun("user", "expiry-set", "--username", "alice", "--date", "2099-01-02")
	f.onServer("second", "alice", false)
	f.failRun([]string{"there is a group"}, "group", "create", "FRIENDS")
	f.failRun([]string{"there is no group"}, "group", "show", "other")
	f.failRun([]string{"no server in use has these users: nobody"}, "group", "users", "Friends", "--add", "nobody")
	f.failRun([]string{"not in the group", "bob"}, "group", "users", "Friends", "--remove", "bob")

	out = f.mustRun("group", "rename", "Friends", "Family")
	wantText(t, out, "group Family: 1 user")

	out = f.mustRun("group", "servers", "Family", "--add", "second", "--remove", "main")
	wantText(t, out, "get access:\n  second: alice", "lose access:\n  main: alice")
	f.onServer("main", "alice", false)
	f.onServer("second", "alice", true)
	if u := f.user("second", "alice"); u.UUID != id || model.ExpiryDateString(u.ExpiryDate) != "2099-01-02" {
		t.Fatalf("alice is not the same person: %+v", u)
	}

	out = f.mustRun("group", "users", "Family", "--add", "bob", "--remove", "alice")
	wantText(t, out, "get access:\n  main: alice", "lose access:\n  main: bob")
	f.onServer("main", "alice", true)
	f.onServer("main", "bob", false)

	out = f.mustRun("group", "remove", "Family")
	wantText(t, out, "get access:\n  main: bob", "group Family removed")
	f.onServer("main", "bob", true)
	f.onServer("second", "bob", true)
	wantText(t, f.mustRun("group", "list"), "no groups")
}

func TestAccessIsTakenAwayFromAServerThatWasDown(t *testing.T) {
	f := newFleet(t)
	f.mode("second", "down")
	f.failRun([]string{"still waits: second", "xraykeeper deploy second"}, "group", "create", "g", "--servers", "main", "--users", "alice")
	wantNames(t, "waiting on second", f.waiting("second"), "alice")
	if f.user("second", "alice") != nil {
		t.Fatal("the record stays on the server that alice loses")
	}
	wantText(t, func() string { out, _ := f.run("doctor", "second"); return out }(), "saved user changes wait for this server", "alice")
	f.deploy("main")
	f.mode("second", "")
	f.deploy("second")
	wantNames(t, "waiting on second", f.waiting("second"))
	f.onServer("second", "alice", false)
	f.onServer("second", "bob", true)
}

func TestAnotherChangeFinishesALossThatWaits(t *testing.T) {
	f := newFleet(t)
	f.mode("second", "down")
	f.failRun([]string{"still waits: second"}, "group", "create", "g", "--servers", "main", "--users", "alice")
	f.mode("second", "")
	// A change of the same group brings the waiting server up to date.
	f.mustRun("group", "rename", "g", "h")
	wantNames(t, "waiting on second", f.waiting("second"))
	f.onServer("second", "alice", false)
}

func TestNothingGivesAccessBack(t *testing.T) {
	f := newFleet(t)
	f.mustRun("group", "create", "g", "--servers", "main", "--users", "alice")

	f.mustRun("user", "reconcile", "--from-server", "main", "--all", "--apply")
	f.deploy("second")
	f.onServer("second", "alice", false)
	f.mustRun("user", "reconcile", "--from-server", "second", "--all", "--apply")
	f.deploy("main")
	f.onServer("main", "alice", true)

	f.mustRun("server", "disable", "second")
	f.mustRun("server", "enable", "second")
	f.deploy("second")
	f.onServer("second", "alice", false)
	f.onServer("second", "bob", true)

	// A record that is there all the same, for example from an old program, goes with the next deploy.
	st := f.open()
	alice := *f.user("main", "alice")
	alice.ID, alice.ServerID = 0, f.servers["second"]
	if err := st.AddUser(context.Background(), &alice); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	out, _ := f.run("doctor", "second")
	wantText(t, out, "alice: on second, which no group of this user has")
	wantText(t, f.deploy("second"), "users taken off second, because their groups do not have it: alice")
	f.onServer("second", "alice", false)
}

func TestServerOutOfUseLosesPeopleToo(t *testing.T) {
	f := newFleet(t)
	f.mustRun("server", "disable", "second")
	out := f.mustRun("group", "create", "g", "--servers", "main", "--users", "alice")
	wantText(t, out, "second (out of use): alice")
	if f.user("second", "alice") != nil {
		t.Fatal("the server out of use keeps the record")
	}
	f.mustRun("server", "enable", "second")
	f.deploy("second")
	f.onServer("second", "alice", false)
}

func TestPersonWithoutAServer(t *testing.T) {
	f := newFleet(t)
	f.mustRun("user", "quota-set", "--username", "alice", "--monthly-bytes", "4096")
	id := f.user("main", "alice").UUID
	f.failRun([]string{"alice would have no server in use", "--allow-no-server"}, "group", "create", "g", "--users", "alice")
	if f.user("main", "alice") == nil {
		t.Fatal("a refused change took the access away")
	}
	out := f.mustRun("group", "create", "g", "--users", "alice", "--allow-no-server")
	wantText(t, out, "have no server in use after this: alice", "servers: none")
	f.onServer("main", "alice", false)
	f.onServer("second", "alice", false)

	// The person exists, can be changed, and nobody else can take the name.
	f.failRun([]string{"alice already exists"}, "user", "add", "--username", "alice")
	f.failRun([]string{"without a server"}, "user", "add", "--username", "Alice")
	f.mustRun("user", "expiry-set", "--username", "alice", "--date", "2099-01-02")
	f.failRun([]string{"has no server in use"}, "user", "quota-reset", "--username", "alice")

	f.mustRun("group", "servers", "g", "--add", "second")
	u := f.user("second", "alice")
	if u == nil || u.UUID != id || u.TrafficLimitByte == nil || *u.TrafficLimitByte != 4096 || model.ExpiryDateString(u.ExpiryDate) != "2099-01-02" {
		t.Fatalf("alice came back as somebody else: %+v", u)
	}
	f.onServer("second", "alice", true)
	f.onServer("main", "alice", false)

	// Taking the only server out of use needs the same word.
	f.failRun([]string{"alice would have no server in use"}, "server", "disable", "second")
	f.mustRun("server", "disable", "second", "--allow-no-server")
	f.mustRun("server", "enable", "second")
	if u := f.user("second", "alice"); u == nil || u.UUID != id {
		t.Fatalf("enabling the server lost alice: %+v", u)
	}

	f.mustRun("group", "servers", "g", "--remove", "second", "--allow-no-server")
	f.mustRun("user", "rm", "--username", "alice")
	wantText(t, f.mustRun("group", "show", "g"), "people (0)")
	f.mustRun("user", "add", "--username", "alice")
	if u := f.user("main", "alice"); u == nil || u.UUID == id {
		t.Fatalf("a removed person came back: %+v", u)
	}
}

// The end of a subscription disables the person also while no server in use has them.
func TestEndOfASubscriptionWithoutAServer(t *testing.T) {
	f := newFleet(t)
	f.mustRun("group", "create", "g", "--servers", "second", "--users", "alice")
	f.mustRun("group", "servers", "g", "--remove", "second", "--allow-no-server")

	plan := f.mustPlan(disableSubscription, map[string]string{"username": "alice"})
	st := f.open()
	defer st.Close()
	d := &deskControl{dataDir: f.dir, template: f.app(st), interactive: true}
	if err := d.BeforeApply(context.Background(), plan); err != nil {
		t.Fatal(err)
	}
	f.mustRun("group", "servers", "g", "--add", "second")
	if u := f.user("second", "alice"); u == nil || u.Enabled {
		t.Fatalf("alice has access again: %+v", u)
	}
}

func TestUserAddIntoAGroup(t *testing.T) {
	f := newFleet(t)
	f.failRun([]string{"there is no group"}, "user", "add", "--username", "carol", "--group", "g")
	f.mustRun("group", "create", "g", "--servers", "second")
	f.mustRun("user", "add", "--username", "carol", "--group", "g")
	f.onServer("main", "carol", false)
	f.onServer("second", "carol", true)
	wantText(t, f.mustRun("group", "show", "g"), "people (1): carol")
	f.mustRun("user", "disable", "--username", "carol")
	if u := f.user("second", "carol"); u == nil || u.Enabled || f.user("main", "carol") != nil {
		t.Fatalf("a change reached the wrong servers: %+v", u)
	}
	f.mustRun("group", "create", "empty")
	f.failRun([]string{"no server in use"}, "user", "add", "--username", "dave", "--group", "empty")
	f.mustRun("user", "rm", "--username", "carol")
	f.onServer("second", "carol", false)
	wantText(t, f.mustRun("group", "show", "g"), "people (0)")
}

func TestHAPoolHasTheSamePeople(t *testing.T) {
	f := newFleet(t)
	st := f.open()
	ctx := context.Background()
	entry := addGlobalUsersTestServer(t, st, "entry")
	entry.Role, entry.Host, entry.Enabled = model.ServerRoleProxy, "192.0.2.9", true
	if err := st.UpdateServer(ctx, entry); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertProxyBackend(ctx, &model.ProxyBackend{ProxyServerID: entry.ID, BackendServerID: f.servers["second"], Enabled: true, Priority: 100}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"alice", "bob"} {
		u := *f.user("main", name)
		u.ID, u.ServerID = 0, entry.ID
		if err := st.AddUser(ctx, &u); err != nil {
			t.Fatal(err)
		}
	}
	_ = st.Close()
	f.servers["entry"] = entry.ID

	f.failRun([]string{"second is a backend of the HA entry entry"}, "group", "create", "g", "--servers", "second", "--users", "alice")
	out := f.mustRun("group", "create", "g", "--servers", "entry", "--users", "alice", "--dry-run")
	wantText(t, out, "lose access:\n  main: alice")
	if strings.Contains(out, "  second") || strings.Contains(out, "  entry") {
		t.Fatalf("the pool is not one server:\n%s", out)
	}
	f.mustRun("group", "create", "h", "--servers", "main", "--users", "bob", "--dry-run")
	f.mustRun("group", "create", "g", "--servers", "entry", "--users", "alice")
	wantText(t, f.mustRun("group", "list"), "entry, second (HA pool)")
	for server, want := range map[string]bool{"main": false, "second": true, "entry": true} {
		if got := f.user(server, "alice") != nil; got != want {
			t.Fatalf("alice on %s: %t", server, got)
		}
	}

	out = f.mustRun("server", "backend", "detach", "--proxy", "entry", "--backend", "second", "--dry-run")
	wantText(t, out, "lose access:\n  second: alice", "dry-run")
	if f.user("second", "alice") == nil {
		t.Fatal("a dry run took the access away")
	}
	// The link and the people are saved together, so a repeat after a failure does all of it.
	detach := []string{"server", "backend", "detach", "--proxy", "entry", "--backend", "second"}
	f.refuseSaves(true)
	f.failRun([]string{"no room"}, detach...)
	f.refuseSaves(false)
	f.mustRun(detach...)
	if f.user("second", "alice") != nil {
		t.Fatal("the detached backend keeps alice")
	}
	wantNames(t, "waiting on second", f.waiting("second"), "alice")
	f.deploy("second")
	f.onServer("second", "alice", false)

	attach := []string{"server", "backend", "attach", "--proxy", "entry", "--backend", "second"}
	f.refuseSaves(true)
	f.failRun([]string{"no room"}, attach...)
	f.refuseSaves(false)
	f.mustRun(attach...)
	if f.user("second", "alice") == nil {
		t.Fatal("the attached backend does not have alice")
	}
}

// refuseSaves makes the workspace refuse, or accept again, the list of what servers wait for.
func (f *fleet) refuseSaves(refuse bool) {
	f.t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(f.dir, "xraykeeper.db"))
	if err != nil {
		f.t.Fatal(err)
	}
	defer db.Close()
	statement := "DROP TRIGGER refuse"
	if refuse {
		statement = "CREATE TRIGGER refuse BEFORE INSERT ON pending_user_changes BEGIN SELECT RAISE(ABORT, 'no room'); END"
	}
	if _, err := db.Exec(statement); err != nil {
		f.t.Fatal(err)
	}
}

func TestServerRemovalKeepsPeopleOfAGroup(t *testing.T) {
	f := newFleet(t)
	f.mustRun("group", "create", "g", "--servers", "second", "--users", "alice")
	id := f.user("second", "alice").UUID
	out := f.mustRun("server", "remove", "second", "--confirm", "second")
	wantText(t, out, "have no server in use after this: alice")
	if strings.Contains(out, "will be deleted") {
		t.Fatalf("alice is kept, but the text says something else:\n%s", out)
	}
	f.deploy("main")
	if f.user("main", "alice") != nil {
		t.Fatal("alice got a server that her group does not have")
	}
	f.mustRun("group", "servers", "g", "--add", "main")
	if u := f.user("main", "alice"); u == nil || u.UUID != id {
		t.Fatalf("alice is lost: %+v", u)
	}
}

// The state of 2.3.0 gets its first group: nothing else in it changes.
func TestFirstGroupInAWorkspaceOf230(t *testing.T) {
	clearTelegramSetupEnv(t)
	dir := beforeGroupsWorkspace(t)
	f := &fleet{t: t, dir: dir}
	clearRenderEnv(t)
	outputs := func() (out map[string]any) {
		raw, err := json.Marshal(workspaceOutputs(t, dir))
		if err != nil {
			t.Fatal(err)
		}
		_ = json.Unmarshal(raw, &out)
		return out
	}
	before := outputs()
	f.mustRun("group", "create", "empty")
	after := outputs()
	// With groups this command also names who gets the server.
	const enable = "dry run: server enable old"
	wantText(t, fmt.Sprint(after[enable]), "get access:")
	delete(before, enable)
	delete(after, enable)
	if diff := jsonDiffPaths("", any(before), any(after)); len(diff) > 0 {
		t.Fatalf("an empty group changed %v", diff)
	}
	if _, number := tablesOf(t, dir); number != 4 {
		t.Fatalf("schema number %d", number)
	}
	wantText(t, f.mustRun("group", "servers", "empty", "--add", "edge"), "servers: back1 (HA pool), back2 (HA pool), edge")
	out := f.mustRun("group", "users", "empty", "--add", "alice", "--dry-run")
	wantText(t, out, "lose access:\n  main: alice\n  old (out of use): alice")
}

func TestGroupPlanForDeskAndItsResume(t *testing.T) {
	f := newFleet(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	d := &deskControl{dataDir: f.dir, template: f.app(nil), interactive: true}
	request := operations.Request{Action: "group.create", Arguments: []string{"g"}, Values: map[string]string{"servers": "main", "users": "alice"}}
	plan, err := d.Prepare(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Access == nil || len(plan.Access.Losses) != 1 || plan.Access.Losses[0].Server != "second" || plan.Access.Losses[0].People[0] != "alice" || len(plan.Access.Notes) != 1 || !plan.Destructive || !plan.Mutation {
		t.Fatalf("the plan does not say who loses what: %+v", plan)
	}
	if len(plan.Targets) != 2 || plan.Targets[0].Name != "second" || plan.Targets[1].ID != "workspace" {
		t.Fatalf("targets %+v", plan.Targets)
	}
	if tables, _ := tablesOf(t, f.dir); slices.Contains(tables, "access_groups") {
		t.Fatal("planning changed the workspace")
	}
	for request, code := range map[*operations.Request]string{
		{Action: "group.create", Arguments: []string{"g"}, Values: map[string]string{"users": "alice"}}:   "PERSON_WITHOUT_SERVER",
		{Action: "group.create", Arguments: []string{"g"}, Values: map[string]string{"users": "nobody"}}:  "USER_NOT_FOUND",
		{Action: "group.remove", Arguments: []string{"g"}}:                                                "GROUP_NOT_FOUND",
		{Action: "group.create", Arguments: []string{"g"}, Values: map[string]string{"servers": "third"}}: "",
	} {
		_, err := d.Prepare(ctx, *request)
		if err == nil || code != "" && errtext.Code(err) != code {
			t.Fatalf("%+v: got %v, want %s", request, err, code)
		}
	}

	plan.ID = "plan-1"
	if err := d.BeforeApply(ctx, plan); err != nil {
		t.Fatal(err)
	}
	if f.user("second", "alice") != nil {
		t.Fatal("the change is not saved before the first server")
	}
	// A new process continues the job.
	d = &deskControl{dataDir: f.dir, template: f.app(nil)}
	if err := d.CanResume(ctx, plan); err != nil {
		t.Fatal(err)
	}
	if err := d.BeforeApply(ctx, plan); err != nil {
		t.Fatal(err)
	}
	for _, target := range plan.Targets {
		if err := d.Backup(ctx, plan, target); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Apply(ctx, plan, target, true); err != nil {
			t.Fatalf("%s: %v", target.Name, err)
		}
	}
	f.onServer("second", "alice", false)

	// The same job must not undo what somebody changed later.
	f.mustRun("group", "users", "g", "--remove", "alice")
	d = &deskControl{dataDir: f.dir, template: f.app(nil)}
	if err := d.CanResume(ctx, plan); err != nil {
		t.Fatal(err)
	}
	if err := d.BeforeApply(ctx, plan); !errors.Is(err, operations.ErrStale) {
		t.Fatalf("an old job went on: %v", err)
	}
	f.onServer("second", "alice", true)

	reader := app.ReadService{DataDir: f.dir}
	f.mustRun("group", "users", "g", "--add", "alice,bob")
	groups, err := reader.Groups(ctx)
	if err != nil || len(groups.Items) != 1 || groups.Items[0].PeopleTotal != 2 || groups.Items[0].People != nil {
		t.Fatalf("groups for Desk: %+v, %v", groups, err)
	}
	people, err := reader.GroupPeople(ctx, "G", "", 1)
	if err != nil || len(people.Items) != 1 || people.NextCursor != "alice" {
		t.Fatalf("people for Desk: %+v, %v", people, err)
	}
	if people, err = reader.GroupPeople(ctx, "g", people.NextCursor, 1); err != nil || people.Items[0] != "bob" || people.NextCursor != "" {
		t.Fatalf("people for Desk: %+v, %v", people, err)
	}
	f.mustRun("group", "servers", "g", "--remove", "main", "--allow-no-server")
	users, err := reader.Users(ctx, "", 10)
	if err != nil || len(users.Items) != 2 || !users.Items[0].WithoutServer || users.Items[0].MissingNodes != 0 || users.Items[0].Groups[0] != "g" {
		t.Fatalf("users for Desk: %+v, %v", users, err)
	}
	created, err := reader.PlanUser(ctx, dto.UserPlanRequest{Action: "create", Username: "alice"})
	if err != nil || !slices.Contains(created.Issues, "USER_EXISTS") {
		t.Fatalf("plan for a person without a server: %+v, %v", created, err)
	}
}

func TestRestoreTakesPeopleOutsideTheGroupAway(t *testing.T) {
	f := newFleet(t)
	f.mustRun("group", "create", "g", "--servers", "main", "--users", "alice")
	// The backup of the server still has alice, in its configuration and its policies.
	old := newFleet(t)
	f.mu.Lock()
	f.live["second"], f.xray["second"] = old.live["second"], old.xray["second"]
	f.mu.Unlock()
	restored := f.app(f.open())
	defer restored.store.Close()
	restored.operationTarget = f.servers["second"]
	if text := restored.compareRestoredUsers(); !strings.Contains(text, "alice") || strings.Contains(text, "bob") {
		t.Fatalf("unexpected report %q", text)
	}
	f.onServer("second", "alice", false)
}

func TestSubscriptionLeavesOutLostServers(t *testing.T) {
	f := newFleet(t)
	entries := func() int {
		st := f.open()
		defer st.Close()
		a := f.app(st)
		ctx := context.Background()
		var nodes []subscriptionNode
		for name, id := range f.servers {
			srv, err := st.GetServerByID(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			// The server that alice lost still answers with her, as before it catches up.
			nodes = append(nodes, subscriptionNode{server: *srv, known: name == "main", users: map[string]bool{"alice\x00" + subscriptionIdentity(aliceUUID): true}})
		}
		last := []subscription.Entry{{Link: "vless://" + aliceUUID + "@old", NodeID: f.servers["second"]}}
		got, err := a.managedEntries(subscription.Bundle{Owner: "alice", ManagedKey: subscriptionIdentity(aliceUUID), Entries: last}, nodes, subscriptionLabels{})
		if err != nil {
			t.Fatal(err)
		}
		servers := map[int64]bool{}
		for _, entry := range got {
			servers[entry.NodeID] = true
		}
		return len(servers)
	}
	if entries() != 2 {
		t.Fatal("the fixture has no two servers in the subscription")
	}
	f.mode("second", "down")
	if _, err := f.run("group", "create", "g", "--servers", "main", "--users", "alice"); err == nil {
		t.Fatal("the server that is down is not reported")
	}
	if entries() != 1 {
		t.Fatal("the subscription still has the lost server")
	}
}

func TestAdoptedServerFollowsTheGroups(t *testing.T) {
	f := newAdoptFixture(t)
	f.install()
	f.mustAdopt("main", "in use")
	st := f.open(f.dir)
	if err := st.SaveUserChanges(t.Context(), local.UserChanges{SetGroups: true, Groups: []model.Group{{Name: "g", Servers: []int64{f.saved("main").ID}, People: []string{"active"}}}}); err != nil {
		t.Fatal(err)
	}
	st.Close()
	f.second("203.0.113.11", f.saved("main").EnabledProfiles)
	f.mustAdopt("second", "user active: has access here, but no group of this person has the server, and a deploy removes the access")
	if out, err := f.adopt("", "--accept", "second", "--yes"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	st = f.open(f.dir)
	defer st.Close()
	if _, err := st.GetUser(t.Context(), f.saved("second").ID, "active"); !isNotFoundErr(err) {
		t.Fatalf("the taken-over server keeps a person outside its groups: %v", err)
	}
	pending, err := st.ListPendingUserChanges(t.Context(), f.saved("second").ID)
	if err != nil || !slices.ContainsFunc(pending, func(p local.PendingUserChange) bool { return p.Username == "active" }) {
		t.Fatalf("the removal does not wait for the server: %+v, %v", pending, err)
	}
}

func TestACopyOfTheWorkspaceKeepsTheGroups(t *testing.T) {
	cheapCopies(t)
	f := newFleet(t)
	f.mustRun("group", "create", "g", "--servers", "main", "--users", "alice")
	f.mustRun("group", "create", "none")
	f.mustRun("user", "add", "--username", "carl", "--group", "none", "--allow-no-server")
	drive, password := t.TempDir(), passwordFile(t, copyPassword)
	f.mustRun("workspace", "export", drive, "--password-file", password)
	before := f.mustRun("group", "show", "g", "--json") + f.mustRun("group", "list", "--json")

	f.dir = filepath.Join(t.TempDir(), "workspace")
	f.mustRun("workspace", "import", copiesIn(t, drive)[0], "--password-file", password)
	if after := f.mustRun("group", "show", "g", "--json") + f.mustRun("group", "list", "--json"); after != before {
		t.Fatalf("the groups changed on the way:\n%s\n%s", before, after)
	}
	f.deploy("second")
	f.onServer("second", "alice", false)
	f.mustRun("group", "servers", "none", "--add", "second")
	f.onServer("second", "carl", true)
}
