package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"xraykeeper/internal/errtext"
	"xraykeeper/internal/model"
	"xraykeeper/internal/operations"
)

func TestPeopleList(t *testing.T) {
	for _, tc := range []struct {
		name, text string
		want       []string // username/expiry/notes
		fails      string
	}{
		{"names", "anna\n\n  boris \n", []string{"anna//", "boris//"}, ""},
		{"columns in any order", "\ufeffNotes,Username,expiry\n\"a, b\",anna,2030-01-02\n,boris,\n", []string{"anna/2030-01-02/a, b", "boris//"}, ""},
		{"semicolons", "username;expiry\r\nanna;2030-01-02\r\n", []string{"anna/2030-01-02/"}, ""},
		{"a short line", "username,expiry\nanna\n", []string{"anna//"}, ""},
		{"unknown column", "username,phone\nanna,1\n", nil, `column "phone"`},
		{"a column twice", "username,notes,notes\nanna,1,2\n", nil, `column "notes"`},
		{"values without columns", "anna,2030-01-02\n", nil, "line 1 has several values"},
		{"too many values", "username\nanna,x\n", nil, "line 2 has more values"},
		{"open quote", "username\n\"anna\n", nil, "line"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rows, err := parsePeople(tc.text)
			if tc.fails != "" {
				if err == nil || !strings.Contains(err.Error(), tc.fails) {
					t.Fatalf("got %v, want %q", err, tc.fails)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			// The operation keeps the list as text.
			again, err := parsePeople(encodePeople(rows))
			if err != nil {
				t.Fatal(err)
			}
			for _, list := range [][]personRow{rows, again} {
				var got []string
				for _, r := range list {
					got = append(got, r.name()+"/"+r.values["expiry"]+"/"+r.values["notes"])
				}
				if !slices.Equal(got, tc.want) {
					t.Fatalf("got %q, want %q", got, tc.want)
				}
			}
		})
	}
}

func (f *fleet) count(server, path string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, call := range f.calls {
		if call == server+" "+path {
			n++
		}
	}
	return n
}

func TestSeveralUsersAreOneChangeOfEachServer(t *testing.T) {
	f := newFleet(t)
	list := filepath.Join(t.TempDir(), "people.csv")
	if err := os.WriteFile(list, []byte("username,expiry,quota-bytes,notes\ncarl,2030-01-02,5000,\"desk 4, left\"\ndora,,,\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := f.mustRun("user", "add", "erik", "fred", "--file", list, "--expiry", "2031-03-04", "--dry-run")
	wantText(t, out, "get access:\n  main: erik, fred, carl, dora\n  second: erik, fred, carl, dora", "dry-run")
	if f.user("main", "carl") != nil || len(f.calls) != 0 {
		t.Fatal("a dry run changed something")
	}

	out = f.mustRun("user", "add", "erik", "fred", "--file", list, "--expiry", "2031-03-04")
	wantText(t, out, "4 users added")
	for _, server := range []string{"main", "second"} {
		for _, name := range []string{"carl", "dora", "erik", "fred"} {
			f.onServer(server, name, true)
		}
		if n := f.count(server, "/users/sync"); n != 1 {
			t.Fatalf("%s got the policies %d times", server, n)
		}
	}
	carl, dora := f.user("main", "carl"), f.user("second", "dora")
	if model.ExpiryDateString(carl.ExpiryDate) != "2030-01-02" || limitOf(*carl) != 5000 || carl.Notes != "desk 4, left" || model.ExpiryDateString(dora.ExpiryDate) != "2031-03-04" || limitOf(*dora) != 0 {
		t.Fatalf("the columns are lost: %+v %+v", carl, dora)
	}
	if other := f.user("second", "carl"); other.UUID != carl.UUID || carl.UUID == dora.UUID {
		t.Fatal("one person has one ID, on every server")
	}

	names := []string{"carl", "dora", "erik", "fred"}
	each := func(what string, ok func(server, name string) bool) {
		t.Helper()
		for _, server := range []string{"main", "second"} {
			for _, name := range names {
				if !ok(server, name) {
					t.Fatalf("%s: %s on %s: %+v", what, name, server, f.user(server, name))
				}
			}
		}
	}
	f.mustRun(append([]string{"user", "disable"}, names...)...)
	each("disable", func(server, name string) bool {
		return !f.user(server, name).Enabled && !slices.Contains(f.serves(server), name)
	})
	f.input = "carl\ndora\nerik\nfred\n"
	wantText(t, f.mustRun("user", "enable", "--file", "-"), "4 users enabled")
	each("enable", func(server, name string) bool { return slices.Contains(f.serves(server), name) })
	f.mustRun(append([]string{"user", "expiry-set", "--date", "2032-01-01"}, names...)...)
	each("extend", func(server, name string) bool { return f.status(server, name).ExpiryDate == "2032-01-01" })
	f.mustRun(append([]string{"user", "expiry-clear"}, names...)...)
	each("no end date", func(server, name string) bool { return f.status(server, name).ExpiryDate == "" })
	f.mustRun("user", "quota-set", "carl", "dora", "erik", "fred", "--monthly-gb", "2", "GB")
	each("limit", func(server, name string) bool {
		return f.status(server, name).Window30DQuotaByte == limitOf(*f.user(server, name)) && limitOf(*f.user(server, name)) >= 2_000_000_000
	})
	out = f.mustRun("user", "rm", "carl", "dora", "erik", "fred")
	wantText(t, out, "lose access:\n  main: carl, dora, erik, fred", "4 users removed")
	each("remove", func(server, name string) bool { f.onServer(server, name, false); return true })
	f.onServer("main", "alice", true)
	// Without groups the workspace stays open for earlier releases.
	if tables, number := tablesOf(t, f.dir); number > 3 || slices.Contains(tables, "access_groups") || slices.Contains(tables, "people_without_server") {
		t.Fatalf("schema %d with the tables %v", number, tables)
	}
}

func TestSeveralUsersOfAGroup(t *testing.T) {
	f := newFleet(t)
	f.mustRun("group", "create", "g", "--servers", "main")
	f.mustRun("group", "create", "h", "--servers", "second")
	f.input = "username,group\ncarl,\"g,h\"\ndora,\nerik,h\n"
	f.mustRun("user", "add", "--file", "-", "--group", "g")
	for name, servers := range map[string][2]bool{"carl": {true, true}, "dora": {true, false}, "erik": {false, true}} {
		f.onServer("main", name, servers[0])
		f.onServer("second", name, servers[1])
	}
	f.mustRun("user", "disable", "--group", "g")
	if f.user("main", "carl").Enabled || f.user("main", "dora").Enabled || !f.user("second", "erik").Enabled || !f.user("main", "alice").Enabled {
		t.Fatal("the group was not disabled, or somebody else was")
	}
	f.failRun([]string{"no group \"x\""}, "user", "disable", "--group", "x")
	f.mustRun("group", "create", "empty")
	f.failRun([]string{"would have no server", "fred, gina"}, "user", "add", "fred", "gina", "--group", "empty")
	f.mustRun("user", "rm", "--group", "g,h")
	for _, name := range []string{"carl", "dora", "erik"} {
		f.onServer("main", name, false)
		f.onServer("second", name, false)
	}
	if out := f.mustRun("group", "show", "g"); strings.Contains(out, "carl") {
		t.Fatalf("a removed user is still in the group:\n%s", out)
	}
}

func TestEveryProblemOfAListComesBeforeTheFirstChange(t *testing.T) {
	f := newFleet(t)
	f.input = "username,expiry,quota-bytes,uuid,email\n" +
		"alice,,,,\n" + // exists
		"ALICE,,,,\n" + // the same to Xray
		"carl,2030-13-01,,,\n" +
		"dora,,many,,\n" +
		"erik,,,no-id,\n" +
		"fred,,,,x@global\n" +
		"gina,,,,X@global\n" + // the same to Xray
		"fred,,,,\n" + // twice
		",2030-01-01,,,\n" +
		"hans,,,,\n"
	f.failRun([]string{"the list has 8 problems, and nothing was changed:\n  line 2: user alice already exists", "line 3: users alice and ALICE", `line 4: user carl: "2030-13-01" is not a date`, "line 5: user dora", "line 6: user erik", "line 8: users fred and gina", "line 9: user fred is in the list twice", "line 10: the username is missing"}, "user", "add", "--file", "-")
	f.failRun([]string{"nobody", "ghost"}, "user", "disable", "alice", "nobody", "ghost")
	f.failRun([]string{"--uuid is for one user"}, "user", "add", "carl", "dora", "--uuid", aliceUUID)
	f.failRun([]string{"--qr needs --links"}, "user", "add", "carl", "--qr")
	f.failRun([]string{"unexpected argument"}, "user", "enable", "carl", "--username", "dora")
	if f.user("main", "hans") != nil || !f.user("main", "alice").Enabled || len(f.calls) != 0 {
		t.Fatal("a refused list changed something")
	}
}

func TestSeveralUsersCatchUpOnAServerThatWasDown(t *testing.T) {
	f := newFleet(t)
	f.mustRun("user", "add", "carl", "dora")
	f.mode("second", "down")
	f.failRun([]string{"the change of 3 users is saved", "done: main", "still waits: second", "xraykeeper deploy second"}, "user", "rm", "alice", "carl", "dora")
	f.onServer("main", "carl", false)
	wantNames(t, "waiting", f.waiting("second"), "alice", "carl", "dora")
	f.mode("second", "")
	f.deploy("second")
	for _, name := range []string{"alice", "carl", "dora"} {
		f.onServer("second", name, false)
	}
	wantNames(t, "waiting", f.waiting("second"))
}

func TestSeveralUsersInDeskAndTheResume(t *testing.T) {
	f := newFleet(t)
	f.mustRun("group", "create", "g", "--servers", "main")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	d := &deskControl{dataDir: f.dir, template: f.app(nil), interactive: true}
	plan, err := d.Prepare(ctx, operations.Request{Action: "user.many.add", Values: map[string]string{"people": "username\ncarl\ndora\n", "group": "g"}})
	if err != nil {
		t.Fatal(err)
	}
	if plan.Access == nil || len(plan.Access.Gains) != 1 || plan.Access.Gains[0].Server != "main" || plan.Access.Gains[0].Total != 2 || plan.Destructive || len(plan.Targets) != 2 {
		t.Fatalf("the plan does not say who gets what: %+v", plan)
	}
	plan.ID = "plan-1"
	if err := d.BeforeApply(ctx, plan); err != nil {
		t.Fatal(err)
	}
	id := f.user("main", "carl").UUID
	// A new process continues the job with the same people.
	d = &deskControl{dataDir: f.dir, template: f.app(nil)}
	if err := errors.Join(d.CanResume(ctx, plan), d.BeforeApply(ctx, plan)); err != nil {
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
	f.onServer("main", "carl", true)
	if f.user("main", "carl").UUID != id || f.status("main", "carl").UUID != id {
		t.Fatal("the resumed job made another ID")
	}

	for _, tc := range []struct {
		action string
		values map[string]string
		code   string
	}{
		{"user.many.add", map[string]string{"people": "alice\nbob"}, "USER_ASSIGNMENT_CONFLICT"},
		{"user.many.add", map[string]string{"people": "username,expiry\nerik,soon"}, "PEOPLE_INVALID"},
		{"user.many.add", map[string]string{"people": ""}, "PEOPLE_INVALID"},
		{"user.many.disable", map[string]string{"group": "none"}, "GROUP_NOT_FOUND"},
		{"user.many.disable", map[string]string{"people": "nobody"}, "USER_ASSIGNMENT_CONFLICT"},
	} {
		if _, err := d.Prepare(ctx, operations.Request{Action: tc.action, Values: tc.values}); errtext.Code(err) != tc.code {
			t.Errorf("%s %v: got %v, want %s", tc.action, tc.values, err, tc.code)
		}
	}
	_, err = d.Prepare(ctx, operations.Request{Action: "user.many.add", Values: map[string]string{"people": "username,expiry\nerik,soon\nalice,\n"}})
	var listed interface{ Problems() []string }
	if !errors.As(err, &listed) || len(listed.Problems()) != 2 || !strings.HasPrefix(listed.Problems()[0], "line 2: user erik") {
		t.Fatalf("Desk does not get the problems of the list: %v", err)
	}
	// What only the terminal resolves is not for Desk.
	if _, err := d.Prepare(ctx, operations.Request{Action: "user.disable", Values: map[string]string{"group": "g"}}); !errors.Is(err, operations.ErrInvalid) {
		t.Fatalf("got %v", err)
	}
	removal, err := d.Prepare(ctx, operations.Request{Action: "user.many.rm", Values: map[string]string{"group": "g"}})
	if err != nil || !removal.Destructive || removal.Access.Losses[0].Total != 2 {
		t.Fatalf("removal: %+v, %v", removal, err)
	}
	// People who join the group later are not in the plan that somebody confirmed.
	if rows, err := parsePeople(removal.Request.Values["people"]); err != nil || len(rows) != 2 || removal.Request.Values["group"] != "" {
		t.Fatalf("the plan does not name its people: %v, %v", removal.Request.Values, err)
	}
}

func TestLinksOfSeveralUsersGoIntoAPrivateFolder(t *testing.T) {
	f := newFleet(t)
	dir := filepath.Join(t.TempDir(), "links")
	out := f.mustRun("user", "add", "carl", "dora", "Carl/2", "--links", dir, "--qr")
	wantText(t, out, "links of 3 users are in "+dir)
	if strings.Contains(out, "vless://") {
		t.Fatal("the links are on the screen too")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
			t.Errorf("%s has mode %v", entry.Name(), info.Mode())
		}
		names = append(names, entry.Name())
	}
	want := []string{"Carl_2-main.png", "Carl_2-second.png", "Carl_2.txt", "carl-main.png", "carl-second.png", "carl.txt", "dora-main.png", "dora-second.png", "dora.txt"}
	if !slices.Equal(names, want) {
		t.Fatalf("got %q", names)
	}
	if info, err := os.Stat(dir); err != nil || runtime.GOOS != "windows" && info.Mode().Perm() != 0o700 {
		t.Fatalf("folder %v, %v", info.Mode(), err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "carl.txt"))
	if err != nil || strings.Count(string(raw), "vless://") != 2 || !strings.Contains(string(raw), f.user("main", "carl").UUID) {
		t.Fatalf("links of carl: %d bytes, %v", len(raw), err)
	}

	taken := map[string]bool{}
	for name, file := range map[string]string{"../x y": "_._x_y", ".ssh": "_ssh", "Zoë": "Zo_"} {
		if got := uniqueFile(taken, fileName(name)); got != file {
			t.Errorf("%q goes to %q", name, got)
		}
	}
	if got := uniqueFile(taken, "zo_"); got != "zo_-2" {
		t.Errorf("two people share the file %q", got)
	}

	// Only the servers of the person, and nobody without access.
	f.mustRun("group", "create", "g", "--servers", "main", "--users", "alice,bob")
	f.mustRun("user", "disable", "bob")
	f.mustRun("user", "links", "--group", "g", "--out", dir)
	if raw, err = os.ReadFile(filepath.Join(dir, "alice.txt")); err != nil || strings.Count(string(raw), "vless://") != 1 {
		t.Fatalf("links of alice: %d, %v", strings.Count(string(raw), "vless://"), err)
	}
	if _, err := os.Stat(filepath.Join(dir, "bob.txt")); !os.IsNotExist(err) {
		t.Fatal("a disabled user has a file with links")
	}

	if runtime.GOOS != "windows" {
		open := t.TempDir()
		if err := os.Chmod(open, 0o755); err != nil {
			t.Fatal(err)
		}
		f.failRun([]string{"chmod 700"}, "user", "add", "erik", "--links", open)
		if f.user("main", "erik") != nil {
			t.Fatal("the folder was checked after the change")
		}
	}

	// One name with its own ID.
	const id = "33333333-3333-3333-3333-333333333333"
	f.mustRun("user", "add", "gina", "--uuid", id, "--links", dir)
	if raw, err = os.ReadFile(filepath.Join(dir, "gina.txt")); err != nil || !strings.Contains(string(raw), id) {
		t.Fatal("the ID of a single user is lost")
	}
}

func TestAMessageAboutManyUsersIsShort(t *testing.T) {
	var change userChange
	for _, name := range strings.Split("a b c d e f g h i j k l", " ") {
		change.people = append(change.people, onePerson(name)...)
	}
	if got := changedNames(change); got != "users=12 (a,b,c,d,e,f,g,h,i,j and 2 more)" {
		t.Fatal(got)
	}
	if got := changedNames(userChange{people: onePerson("alice")}); got != "username=alice" {
		t.Fatal(got)
	}
}
