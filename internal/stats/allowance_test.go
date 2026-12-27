package stats

import (
	"errors"
	"strings"
	"testing"
	"time"

	"xraykeeper/internal/model"
)

func TestWarningNearTheAllowanceOfTheServer(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	store := monthStore(t, 0)
	var sent []string
	var seen *model.AllowanceStatus
	down := false
	w := &AllowanceWatcher{Store: store, OnStatus: func(s *model.AllowanceStatus) { seen = s }, OnNotify: func(event, message string) error {
		if down {
			return errors.New("the bot is starting")
		}
		sent = append(sent, event+" "+message)
		return nil
	}}
	at := time.Date(2030, 3, 6, 12, 0, 0, 0, time.UTC)
	step := func(what, email string, gb int64, now time.Time, want ...string) {
		t.Helper()
		if gb > 0 {
			if err := store.AddDelta(ctx, email, gb*400_000_000, gb*600_000_000, now); err != nil {
				t.Fatal(err)
			}
		}
		sent = nil
		if err := w.Check(ctx, now); err != nil {
			t.Fatal(err)
		}
		if len(sent) != len(want) {
			t.Fatalf("%s: sent %q, want %q", what, sent, want)
		}
		for i := range want {
			if !strings.Contains(sent[i], want[i]) {
				t.Fatalf("%s: sent %q, want %q", what, sent[i], want[i])
			}
		}
	}
	step("without an allowance", "month@global", 5000, at)
	if seen != nil {
		t.Fatalf("a status without an allowance: %+v", seen)
	}
	if err := store.SetAllowance(ctx, model.TrafficAllowance{GB: 1000, Day: 7}); err != nil {
		t.Fatal(err)
	}
	// The month starts on the 7th, so the traffic of the 6th belongs to the last one.
	at = at.AddDate(0, 0, 1)
	step("a new month", "month@global", 500, at)
	step("79 percent", "days@global", 290, at)
	step("somebody who is removed counts too", "gone@global", 10, at, "traffic_allowance the traffic of all users is near the monthly allowance of the server: 800.0 GB of 1000 GB since 2030-03-07 UTC (80%)")
	step("only once", "month@global", 100, at.AddDate(0, 0, 3))
	down = true
	step("the bot does not answer", "month@global", 100, at.AddDate(0, 0, 4))
	down = false
	step("it comes later", "", 0, at.AddDate(0, 0, 4), "is used up: 1000.0 GB of 1000 GB")
	step("only once", "", 0, at.AddDate(0, 0, 5))
	if seen == nil || seen.Percent() != 100 {
		t.Fatalf("status %+v", seen)
	}
	// The server was off on the 7th of April.
	step("the next month", "month@global", 1, time.Date(2030, 4, 9, 1, 0, 0, 0, time.UTC))
	step("near again", "month@global", 850, time.Date(2030, 4, 9, 2, 0, 0, 0, time.UTC), "since 2030-04-07 UTC (85%)")
	if err := store.SetAllowance(ctx, model.TrafficAllowance{}); err != nil {
		t.Fatal(err)
	}
	step("turned off", "month@global", 5000, time.Date(2030, 4, 9, 3, 0, 0, 0, time.UTC))
}
