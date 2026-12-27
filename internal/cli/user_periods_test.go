package cli

import (
	"slices"
	"strings"
	"testing"
	"time"

	"xraykeeper/internal/model"
	"xraykeeper/internal/subscription"
)

// deployedBy records the version that deployed a server last.
func (f *fleet) deployedBy(core string, servers ...string) {
	f.t.Helper()
	st := f.open()
	defer st.Close()
	for _, name := range servers {
		if err := st.AddDeployRevision(f.t.Context(), &model.DeployRevision{ServerID: f.servers[name], Revision: "r-" + core, Status: "ok", Description: "core=" + core + " commit=unknown"}); err != nil {
			f.t.Fatal(err)
		}
	}
}

func TestTrafficMonthOfAPerson(t *testing.T) {
	f := newFleet(t)
	f.deployedBy("2.4.0", "main", "second")
	f.mustRun("user", "quota-set", "alice", "--monthly-bytes", "4096")
	if _, number := tablesOf(t, f.dir); number > 3 {
		t.Fatalf("a limit alone gives the workspace schema %d", number)
	}
	out := f.mustRun("user", "quota-period", "alice", "--day", "15", "--dry-run")
	wantText(t, out, "opens only in XrayKeeper 2.4.0 or later", "dry-run")
	if u := f.user("main", "alice"); u.QuotaDay != 0 {
		t.Fatal("a dry run changed something")
	}
	out = f.mustRun("user", "quota-period", "alice", "--day", "15")
	wantText(t, out, "1 user has another traffic period")
	for _, server := range []string{"main", "second"} {
		u, live := f.user(server, "alice"), f.status(server, "alice")
		if u.QuotaDay != 15 || limitOf(*u) != 4096 || live.QuotaDay != 15 || live.Window30DQuotaByte != 4096 {
			t.Fatalf("%s: %+v, agent %+v", server, u, live)
		}
		if bob := f.status(server, "bob"); bob.QuotaDay != 0 {
			t.Fatalf("%s: bob got the day too", server)
		}
		if f.count(server, "/quota/sync") == 0 {
			t.Fatalf("%s did not get the limits", server)
		}
	}
	if _, number := tablesOf(t, f.dir); number != 4 {
		t.Fatalf("an older release would open the workspace: schema %d", number)
	}
	// A new limit keeps the day, and another change does not lose it.
	f.mustRun("user", "quota-set", "alice", "--monthly-bytes", "8192")
	f.mustRun("user", "disable", "alice")
	f.mustRun("user", "enable", "alice")
	if u, live := f.user("second", "alice"), f.status("second", "alice"); u.QuotaDay != 15 || live.QuotaDay != 15 || live.Window30DQuotaByte != 8192 {
		t.Fatalf("the day is lost: %+v, agent %+v", u, live)
	}
	f.mustRun("user", "quota-period", "alice", "bob", "--day", "rolling")
	if u, live := f.user("main", "alice"), f.status("main", "alice"); u.QuotaDay != 0 || live.QuotaDay != 0 || limitOf(*u) != 8192 {
		t.Fatalf("not rolling again: %+v, agent %+v", u, live)
	}
	for _, day := range []string{"0", "29", "31", "-1", "first", ""} {
		if out, err := f.run("user", "quota-period", "alice", "--day", day); err == nil || !strings.Contains(err.Error(), "day") {
			t.Fatalf("--day %q: %v\n%s", day, err, out)
		}
	}
}

func TestTrafficMonthNeedsANewAgent(t *testing.T) {
	f := newFleet(t)
	f.oldAgent = true
	f.deployedBy("2.4.0", "main")
	f.deployedBy("2.3.0", "second")
	f.failRun([]string{"second can count only the last 30 days", "xraykeeper deploy second"}, "user", "quota-period", "alice", "--day", "1")
	if f.user("main", "alice").QuotaDay != 0 {
		t.Fatal("a refused change is saved")
	}
	// A server that went back to an older version still takes other changes.
	st := f.open()
	u, err := st.GetUser(t.Context(), f.servers["second"], "alice")
	if err != nil {
		t.Fatal(err)
	}
	u.QuotaDay = 1
	if err := st.UpdateUser(t.Context(), u); err != nil {
		t.Fatal(err)
	}
	st.Close()
	f.deployedBy("2.3.0", "main")
	f.mustRun("user", "disable", "alice")
	f.mustRun("user", "enable", "alice")
	f.mustRun("user", "quota-period", "alice", "--day", "rolling")
}

// After a restore the version on the server is not known: it can count from the day, or not.
func TestTrafficMonthAfterARestore(t *testing.T) {
	for _, old := range []bool{false, true} {
		f := newFleet(t)
		f.deployedBy("2.4.0", "main", "second")
		f.mustRun("user", "quota-period", "alice", "--day", "15")
		f.oldAgent = old
		if old {
			f.deployedBy("2.3.0", "second")
			status := f.live["main"]["alice@global"]
			status.QuotaDay = 0
			f.live["main"]["alice@global"] = status
		}
		st := f.open()
		srv, err := st.GetServerByName(t.Context(), "main")
		if err != nil {
			t.Fatal(err)
		}
		a := f.app(st)
		if err := a.recordRestore(*srv); err != nil {
			t.Fatal(err)
		}
		if names, err := a.alignRestoredUsers(*srv); len(names) > 0 || err != nil {
			t.Fatalf("old agent %t: these count as changed: %v, %v", old, names, err)
		}
		st.Close()
		f.mustRun("user", "disable", "alice")
		f.mustRun("user", "enable", "alice")
	}
}

func TestExtendAccess(t *testing.T) {
	f := newFleet(t)
	now := time.Now().UTC()
	today := now.Format(time.DateOnly)
	midnight := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	f.mustRun("user", "expiry-set", "alice", "--date", "2099-01-31")
	f.mustRun("user", "expiry-set", "bob", "--date", "2020-05-05")
	f.onServer("main", "alice", true)
	if out := f.mustRun("user", "extend", "alice", "bob", "--period", "1m", "--dry-run"); !strings.Contains(out, "alice: 2099-01-31 -> 2099-02-28") {
		t.Fatalf("the preview has no new date:\n%s", out)
	}
	if model.ExpiryDateString(f.user("main", "alice").ExpiryDate) != "2099-01-31" {
		t.Fatal("a dry run changed something")
	}
	out := f.mustRun("user", "extend", "alice", "bob", "--period", "10d")
	wantText(t, out, "alice: 2099-01-31 -> 2099-02-10", "2 users have a new end date")
	// Ten days from now, today included.
	end := midnight.AddDate(0, 0, 10)
	want := model.ExpiryDateString(&end)
	for _, server := range []string{"main", "second"} {
		if a, b := f.status(server, "alice").ExpiryDate, f.status(server, "bob").ExpiryDate; a != "2099-02-10" || b != want || b <= today {
			t.Fatalf("%s: alice %s, bob %s (want %s)", server, a, b, want)
		}
		f.onServer(server, "bob", true)
	}
	f.mustRun("user", "expiry-clear", "bob")
	f.failRun([]string{"the list has 2 problems", "user bob has no end date", "user nobody does not exist"}, "user", "extend", "alice", "bob", "nobody", "--period", "1m")
	f.failRun([]string{`"1w" is not a period`}, "user", "extend", "alice", "--period", "1w")
	if got := model.ExpiryDateString(f.user("main", "alice").ExpiryDate); got != "2099-02-10" {
		t.Fatalf("a refused list changed the date to %s", got)
	}
}

// The new dates are in the operation, so a server that was down gets the same one and not a later one.
func TestExtendIsNotRepeatedForAServerThatWasDown(t *testing.T) {
	f := newFleet(t)
	f.mustRun("user", "expiry-set", "alice", "--date", "2099-01-31")
	f.mode("second", "down")
	f.failRun([]string{"done: main", "still waits: second"}, "user", "extend", "alice", "--period", "1m")
	f.mode("second", "")
	f.deploy("second")
	for _, server := range []string{"main", "second"} {
		if got := model.ExpiryDateString(f.user(server, "alice").ExpiryDate); got != "2099-02-28" {
			t.Fatalf("%s: %s", server, got)
		}
	}
}

func TestEndDatesFromAFile(t *testing.T) {
	f := newFleet(t)
	f.input = "username,expiry\nalice,2098-01-01\nbob,\n"
	f.mustRun("user", "expiry-set", "--file", "-", "--date", "2099-01-01")
	if a, b := f.status("second", "alice").ExpiryDate, f.status("second", "bob").ExpiryDate; a != "2098-01-01" || b != "2099-01-01" {
		t.Fatalf("alice %s, bob %s", a, b)
	}
	f.input = "username,expiry\nalice,2097-01-01\nbob,\n"
	f.failRun([]string{"--date is required"}, "user", "expiry-set", "--file", "-")
	f.input = "username,expiry\nalice,soon\n"
	f.failRun([]string{`"soon" is not a date`}, "user", "expiry-set", "--file", "-")
	f.failRun([]string{"date"}, "user", "expiry-set", "alice")
	if got := f.status("main", "alice").ExpiryDate; got != "2098-01-01" {
		t.Fatalf("a refused list changed the date to %s", got)
	}
}

func TestAccessThatRenewsItself(t *testing.T) {
	f := newFleet(t)
	f.deployedBy("2.3.0", "main", "second") // the servers need no update for it
	out := f.mustRun("user", "expiry-set", "alice", "--date", "2020-01-31", "--renew", "1m")
	wantText(t, out, "opens only in XrayKeeper 2.4.0 or later", "1 user has a new end date")
	now := time.Now().UTC()
	for _, server := range []string{"main", "second"} {
		u, live := f.user(server, "alice"), f.status(server, "alice")
		if u.Renewal != "1m from 2020-01-31" || !u.ExpiryDate.After(now) || u.ExpiryDate.Sub(now) > 32*24*time.Hour {
			t.Fatalf("%s: renews %q, ends %s", server, u.Renewal, u.ExpiryDate)
		}
		// The first end date is over, and nobody may cut the access off.
		if live.ExpiryDate != "" || !live.EffectiveEnabled {
			t.Fatalf("%s: the agent got %+v", server, live)
		}
		f.onServer(server, "alice", true)
	}
	f.failRun([]string{"renews itself every 1m"}, "user", "extend", "alice", "--period", "1m")
	f.mustRun("user", "disable", "alice")
	f.mustRun("user", "enable", "alice")
	if f.user("main", "alice").Renewal == "" {
		t.Fatal("another change turned the renewal off")
	}
	// A date without a renewal is an end again.
	f.mustRun("user", "expiry-set", "--username", "alice", "--date", "2020-02-02")
	if u := f.user("main", "alice"); u.Renewal != "" || model.ExpiryDateString(u.ExpiryDate) != "2020-02-02" {
		t.Fatalf("the renewal goes on: %+v", u)
	}
	if slices.Contains(f.serves("second"), "alice") || f.status("second", "alice").EffectiveEnabled {
		t.Fatal("alice still has access after the end")
	}
	f.mustRun("user", "expiry-set", "alice", "--date", "2099-02-02", "--renew", "1y")
	f.mustRun("user", "expiry-clear", "--username", "alice")
	if u := f.user("main", "alice"); u.Renewal != "" || u.ExpiryDate != nil {
		t.Fatalf("the renewal goes on: %+v", u)
	}
}

// A program that has the subscription must not hide the servers at the first end date, and the page
// tells from which day the traffic counts.
func TestSubscriptionOfAccessThatRenewsItself(t *testing.T) {
	f := newFleet(t)
	st := f.open()
	defer st.Close()
	app := f.app(st)
	srv, err := st.GetServerByID(t.Context(), f.servers["main"])
	if err != nil {
		t.Fatal(err)
	}
	u, err := st.GetUser(t.Context(), srv.ID, "alice")
	if err != nil {
		t.Fatal(err)
	}
	owner := subscription.Bundle{Owner: "alice", ManagedKey: subscriptionIdentity(u.UUID)}
	node := subscriptionNode{server: *srv, known: true, access: map[string]model.UserAccessStatus{
		owner.Owner + "\x00" + owner.ManagedKey: {QuotaPolicyKnown: true, QuotaEnabled: true, Window30DQuotaByte: 100, Window30DUsageByte: 5, QuotaDay: 3},
	}}
	for _, renewal := range []model.Renewal{"", "1m from 2099-01-31"} {
		end := time.Date(2099, 2, 1, 0, 0, 0, 0, time.UTC)
		u.ExpiryDate, u.Renewal = &end, renewal
		if err := st.UpdateUser(t.Context(), u); err != nil {
			t.Fatal(err)
		}
		status, err := app.managedStatus(owner, []subscriptionNode{node}, nil, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if (status.ExpiresAt == nil) != (renewal != "") || status.QuotaDay != 3 {
			t.Fatalf("renewal %q: %+v", renewal, status)
		}
	}
}

func TestAllowanceOfAServer(t *testing.T) {
	f := newFleet(t)
	for value, why := range map[string]string{"TRAFFIC_ALLOWANCE_GB=many": "whole number", "TRAFFIC_ALLOWANCE_GB=-5": "traffic allowance", "TRAFFIC_ALLOWANCE_DAY=31": "day"} {
		f.failRun([]string{why}, "server", "set-settings", "main", value)
	}
	f.mustRun("server", "set-settings", "main", "TRAFFIC_ALLOWANCE_GB=1000", "TRAFFIC_ALLOWANCE_DAY=5")
	doctorCheck := func() string {
		t.Helper()
		st := f.open()
		defer st.Close()
		srv, err := st.GetServerByID(t.Context(), f.servers["main"])
		if err != nil {
			t.Fatal(err)
		}
		check := f.app(st).checkAllowance(*srv, model.TrafficAllowance{GB: 1000, Day: 5})
		return string(check.Status) + " " + check.Message
	}
	wantText(t, doctorCheck(), "warn", "does not have the saved allowance yet")
	f.deploy("main")
	if got := f.allowance["main"]; got != (model.TrafficAllowance{GB: 1000, Day: 5}) || f.allowance["second"].GB != 0 {
		t.Fatalf("the agents got %+v", f.allowance)
	}
	f.used = 500_000_000_000
	wantText(t, doctorCheck(), "pass", "500.0 GB of 1000 GB")
	f.used = 912_000_000_000
	wantText(t, doctorCheck(), "warn", "912.0 GB of 1000 GB", "(91%)")
	wantText(t, f.mustRun("user", "list", "--server", "main"), "all users together: 912.0 GB of 1000 GB")
	if out := f.mustRun("user", "list", "--server", "second"); strings.Contains(out, "all users together") {
		t.Fatalf("a server without an allowance shows one:\n%s", out)
	}
	f.mustRun("server", "set-settings", "main", "TRAFFIC_ALLOWANCE_GB=")
	f.mustRun("user", "disable", "alice")
	if got := f.allowance["main"]; got.GB != 0 {
		t.Fatalf("the allowance is still %+v", got)
	}
}
