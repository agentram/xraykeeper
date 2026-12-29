package cli

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"xraykeeper/internal/errtext"
	"xraykeeper/internal/operations"
	"xraykeeper/internal/operations/api"
)

// plan asks for the plan of an action as Desk does.
func (f *fleet) plan(action string, values map[string]string, args ...string) (operations.Plan, error) {
	f.t.Helper()
	st := f.open()
	defer st.Close()
	d := &deskControl{dataDir: f.dir, template: f.app(st), interactive: true}
	return d.Prepare(context.Background(), operations.Request{Action: action, Values: values, Arguments: args})
}

func (f *fleet) mustPlan(action string, values map[string]string, args ...string) operations.Plan {
	f.t.Helper()
	plan, err := f.plan(action, values, args...)
	if err != nil {
		f.t.Fatalf("%s: %v", action, errorDetail(err))
	}
	return plan
}

func problemsOf(err error) []string {
	var listed interface{ Problems() []string }
	if !errors.As(err, &listed) {
		return nil
	}
	return listed.Problems()
}

func noteOf(plan operations.Plan, code string) *operations.AccessNote {
	if plan.Access == nil {
		return nil
	}
	for i, note := range plan.Access.NoteDetails {
		if plan.Access.Notes[i] != note.Text {
			return nil // the two lists go together
		}
		if note.Code == code {
			return &note
		}
	}
	return nil
}

func TestPeopleWithoutAServerAreNamed(t *testing.T) {
	f := newFleet(t)
	f.mustRun("user", "add", "carl", "dora")
	f.mustRun("group", "create", "family", "--servers", "second", "--users", "carl,dora")
	for _, tt := range []struct {
		action string
		values map[string]string
		args   []string
	}{
		{"group.servers", map[string]string{"remove": "second"}, []string{"family"}},
		{"server.disable", nil, []string{"second"}},
	} {
		_, err := f.plan(tt.action, tt.values, tt.args...)
		if errtext.Code(err) != "PERSON_WITHOUT_SERVER" {
			t.Fatalf("%s: %v", tt.action, err)
		}
		wantNames(t, tt.action, problemsOf(err), "carl", "dora")
		values := map[string]string{"allow-no-server": "true"}
		for k, v := range tt.values {
			values[k] = v
		}
		if plan := f.mustPlan(tt.action, values, tt.args...); plan.Access == nil || plan.Access.WithoutServerTotal != 2 {
			t.Fatalf("%s: %+v", tt.action, plan.Access)
		}
	}
	// The refusal comes before the job, so there is no backup and nothing changes.
	f.failRun([]string{"carl, dora"}, "server", "disable", "second")
	if out := f.mustRun("server", "list"); strings.Contains(out, "disabled") {
		t.Fatalf("the server is out of use:\n%s", out)
	}
}

// These commands bring the list of people of a server up to date, so they say it before.
func TestEnableInitAndDeployNameWhoGetsTheServer(t *testing.T) {
	f := newFleet(t)
	if plan := f.mustPlan("deploy", nil, "second"); plan.Access != nil {
		t.Fatalf("without groups: %+v", plan.Access)
	}
	f.mustRun("server", "disable", "second")
	f.mustRun("user", "add", "carl", "dora")
	f.mustRun("group", "create", "family", "--servers", "main,second", "--users", "carl")
	f.mustRun("group", "create", "office", "--servers", "main", "--users", "alice,dora")
	st := f.open()
	third := addGlobalUsersTestServer(t, st, "third")
	third.Host, third.Enabled = "192.0.2.3", true
	if err := st.UpdateServer(t.Context(), third); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	for _, tt := range []struct{ action, server, gains string }{
		{"server.enable", "second", "carl"},
		{"server.init", "third", "bob"},
		{"deploy", "third", "bob"},
	} {
		plan := f.mustPlan(tt.action, nil, tt.server)
		if plan.Access == nil || len(plan.Access.Gains) != 1 || plan.Access.Gains[0].Server != tt.server || len(plan.Access.Losses) != 0 {
			t.Fatalf("%s: %+v", tt.action, plan.Access)
		}
		wantNames(t, tt.action, plan.Access.Gains[0].People, tt.gains)
	}
	wantText(t, f.mustRun("server", "enable", "second", "--dry-run"), "get access:\n  second: carl")
	wantText(t, f.mustRun("server", "enable", "second"), "get access:\n  second: carl")
}

func TestProblemsNameTheLineOfTheInput(t *testing.T) {
	f := newFleet(t)
	for name, tt := range map[string]struct {
		action, people string
		want           []string
	}{
		"no header":        {"user.many.disable", "alice\nnobody\n", []string{"line 2: user nobody does not exist"}},
		"empty lines":      {"user.many.disable", "alice\n\n\nnobody\n", []string{"line 4: user nobody does not exist"}},
		"header":           {"user.many.disable", "username\nalice\nnobody\n", []string{"line 3: user nobody does not exist"}},
		"new people":       {"user.many.add", "username,expiry\n\ncarl,2030-01-01\n\ndora,soon\n", []string{`line 5: user dora: "soon" is not a date like 2030-12-31`}},
		"own end dates":    {"user.many.expiry-set", "username,expiry\n\nalice,soon\n", []string{`line 3: user alice: "soon" is not a date like 2030-12-31`}},
		"the same in both": {"user.many.add", "\n\ncarl\ncarl\n", []string{"line 4: user carl is in the list twice"}},
	} {
		if _, err := f.plan(tt.action, map[string]string{"people": tt.people}); !slices.Equal(problemsOf(err), tt.want) {
			t.Errorf("%s: %q, want %q (%v)", name, problemsOf(err), tt.want, err)
		}
	}
	// The terminal reads a file the same way, and names on the command line have no line.
	f.input = "alice\n\nnobody\n"
	f.failRun([]string{"line 3: user nobody does not exist"}, "user", "disable", "--file", "-")
	if out, err := f.run("user", "disable", "alice", "nobody"); err == nil || strings.Contains(err.Error(), "line ") {
		t.Fatalf("%v\n%s", err, out)
	}
}

func TestPlanSaysWhoLosesAccessByDisabling(t *testing.T) {
	f := newFleet(t)
	f.mustRun("user", "add", "carl")
	plan := f.mustPlan("user.many.disable", map[string]string{"people": "alice\ncarl\n"})
	if len(plan.Access.Losses) != 2 || plan.Access.Losses[0].Total != 2 || plan.Destructive {
		t.Fatalf("%+v", plan.Access)
	}
	wantNames(t, "losses", plan.Access.Losses[0].People, "alice", "carl")
	count := noteOf(plan, api.NotePeopleCount)
	if count == nil || *count.Total != 2 || *count.Changed != 2 {
		t.Fatalf("%+v", plan.Access)
	}
	f.mustRun("user", "disable", "alice")
	plan = f.mustPlan("user.many.disable", map[string]string{"people": "alice\ncarl\n"})
	wantNames(t, "losses of the others", plan.Access.Losses[0].People, "carl")
	if count := noteOf(plan, api.NotePeopleCount); count == nil || *count.Total != 2 || *count.Changed != 1 {
		t.Fatalf("%+v", plan.Access)
	}
	plan = f.mustPlan("user.many.enable", map[string]string{"people": "alice\ncarl\n"})
	wantNames(t, "gains", plan.Access.Gains[0].People, "alice")
	if plan = f.mustPlan("user.many.rm", map[string]string{"people": "alice\ncarl\n"}); len(plan.Access.Losses) != 2 || !plan.Destructive {
		t.Fatalf("%+v", plan.Access)
	}
}

func TestPlanWarnsThatTheWorkspaceNeedsANewRelease(t *testing.T) {
	f := newFleet(t)
	f.deploy("main")
	f.deploy("second")
	for _, plan := range []operations.Plan{
		f.mustPlan("group.create", map[string]string{"servers": "main", "users": "alice"}, "family"),
		f.mustPlan("user.many.quota-period", map[string]string{"people": "alice", "day": "5"}),
	} {
		if note := noteOf(plan, api.NoteWorkspaceRelease); note == nil || note.Release != "2.4.0" {
			t.Fatalf("%s: %+v", plan.Action, plan.Access)
		}
	}
}

func TestPlanSaysThatANewEndDateEnables(t *testing.T) {
	f := newFleet(t)
	f.mustRun("user", "add", "carl")
	date := map[string]string{"username": "alice", "date": "2099-01-01"}
	if plan := f.mustPlan("user.expiry-set", date); noteOf(plan, api.NoteAccessTurnedOn) != nil {
		t.Fatalf("alice is enabled: %+v", plan.Access)
	}
	f.mustRun("user", "disable", "alice")
	for _, plan := range []operations.Plan{
		f.mustPlan("user.expiry-set", date),
		f.mustPlan("user.expiry-clear", map[string]string{"username": "alice"}),
		f.mustPlan("user.many.expiry-set", map[string]string{"people": "alice\ncarl", "date": "2099-01-01"}),
		f.mustPlan("user.many.expiry-clear", map[string]string{"people": "alice\ncarl"}),
	} {
		note := noteOf(plan, api.NoteAccessTurnedOn)
		if note == nil || note.PeopleTotal != 1 {
			t.Fatalf("%s: %+v", plan.Action, plan.Access)
		}
		wantNames(t, plan.Action, note.People, "alice")
	}
	if plan := f.mustPlan("user.many.expiry-set", map[string]string{"people": "alice", "date": "2020-01-01"}); noteOf(plan, api.NoteAccessTurnedOn) != nil {
		t.Fatal("a date in the past enables nobody")
	}
	const says = "turns the access on again: alice"
	wantText(t, f.mustRun("--dry-run", "user", "expiry-set", "alice", "--date", "2099-01-01"), says)
	f.mustRun("user", "expiry-set", "alice", "carl", "--date", "2099-01-01")
	f.mustRun("user", "disable", "alice")
	wantText(t, f.mustRun("--dry-run", "user", "extend", "alice", "carl", "--period", "1m"), says)
	wantText(t, f.mustRun("user", "expiry-set", "alice", "--date", "2099-01-01"), says)
	f.mustRun("user", "disable", "alice")
	wantText(t, f.mustRun("user", "extend", "alice", "carl", "--period", "1m"), says)
	if !f.user("main", "alice").Enabled {
		t.Fatal("a new end date enables, as before")
	}
}

func TestPlanNamesServersThatGetAChangeAgain(t *testing.T) {
	f := newFleet(t)
	f.mustRun("user", "add", "carl")
	people := map[string]string{"people": "alice\ncarl"}
	f.mode("second", "down")
	if _, err := f.run("user", "disable", "alice", "carl"); err == nil {
		t.Fatal("the second server is down")
	}
	f.mode("second", "")
	plan := f.mustPlan("user.many.disable", people)
	note := noteOf(plan, api.NoteServerWaits)
	if count := noteOf(plan, api.NotePeopleCount); note == nil || count == nil || *count.Changed != 0 {
		t.Fatalf("%+v", plan.Access)
	}
	wantNames(t, "again", note.Servers, "second")
	if note := noteOf(f.mustPlan("user.disable", map[string]string{"username": "alice"}), api.NoteServerWaits); note == nil || !slices.Equal(note.Servers, []string{"second"}) {
		t.Fatalf("one person: %+v", note)
	}
	wantText(t, f.mustRun("user", "disable", "alice", "carl"), "which get it now: second")
	wantNames(t, "waiting", f.waiting("second"))
	if noteOf(f.mustPlan("user.many.disable", people), api.NoteServerWaits) != nil {
		t.Fatal("no server waits now")
	}
}

func TestDescriptionsOfActionsForSeveralPeople(t *testing.T) {
	byID := map[string]operations.Action{}
	for _, action := range commandCatalog(NewRootCmd()) {
		byID[action.ID] = action
	}
	for id, action := range byID {
		name, many := strings.CutPrefix(id, "user.many.")
		if !many {
			continue
		}
		if !strings.Contains(action.Description, "several users") || action.Description == byID["user."+name].Description {
			t.Errorf("%s is described as %q", id, action.Description)
		}
	}
}

func TestNotesKeepWhoGetsAndLosesAServer(t *testing.T) {
	access := changePlan{gains: []serverPeople{{people: []string{"alice"}}}, losses: []serverPeople{{people: []string{"bob"}}}}.preview()
	got := withNotes(access, []operations.AccessNote{{Code: api.NoteLinksEnd, Text: "new links"}})
	if len(got.Gains) != 1 || len(got.Losses) != 1 || len(got.NoteDetails) != 1 || len(got.Notes) != 1 {
		t.Fatalf("%+v", got)
	}
	if withNotes(nil, nil) != nil {
		t.Fatal("a plan without anything to say has a preview")
	}
}
