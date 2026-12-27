package remote

import (
	"context"
	"os"
	"reflect"
	"strconv"
	"testing"
	"time"
)

// fillHourly gives each user a row for every hour before now, in the order in which an agent writes them.
func fillHourly(t *testing.T, s *Store, now time.Time, users, days int) {
	t.Helper()
	for _, table := range []struct {
		name, format string
		step, rows   int
	}{{"user_traffic_hourly", "%Y-%m-%dT%H:00:00Z", 3600, days * 24}, {"user_traffic_daily", "%Y-%m-%dT00:00:00Z", 86400, days}} {
		if _, err := s.db.Exec(`
			WITH RECURSIVE t(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM t WHERE i < ?1 - 1), u(n) AS (SELECT 0 UNION ALL SELECT n+1 FROM u WHERE n < ?2 - 1)
			INSERT INTO `+table.name+` SELECT 'user' || n || '@global', strftime('`+table.format+`', ?3 - (?1 - 1 - i) * ?4, 'unixepoch'), 10, 100 FROM t CROSS JOIN u ORDER BY i, n
		`, table.rows, users, now.Unix(), table.step); err != nil {
			t.Fatal(err)
		}
	}
}

func count(t *testing.T, s *Store, query string, args ...any) (n int) {
	t.Helper()
	if err := s.db.QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestCleanupHourlyTrafficKeepsWhatIsRead(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	now := time.Date(2026, 12, 26, 10, 30, 0, 0, time.UTC)
	users, days := 20, 40
	fillHourly(t, s, now, users, days)
	read := func() []any {
		t.Helper()
		var out []any
		for _, window := range []time.Duration{time.Hour, 6 * time.Hour, 24 * time.Hour} {
			traffic, err := s.UserTrafficBetween(ctx, "user7@global", now.Add(-window), now)
			if err != nil || traffic.DownlinkBytes == 0 {
				t.Fatalf("%v: %+v, %v", window, traffic, err)
			}
			out = append(out, traffic)
		}
		usage, err := s.ListUsageBetween(ctx, now.AddDate(0, 0, -30), now)
		if err != nil || len(usage) != users {
			t.Fatalf("usage of 30 days: %d users, %v", len(usage), err)
		}
		return append(out, usage)
	}
	before := read()

	// A budget that is already spent removes one batch.
	if done, err := s.CleanupHourlyTraffic(ctx, now, 0); err != nil || done {
		t.Fatalf("first batch: done %v, %v", done, err)
	}
	if got := count(t, s, `SELECT COUNT(*) FROM user_traffic_hourly`); got != users*days*24-hourlyCleanupBatch {
		t.Fatalf("%d rows after one batch", got)
	}
	if done, err := s.CleanupHourlyTraffic(ctx, now, time.Minute); err != nil || !done {
		t.Fatalf("cleanup: done %v, %v", done, err)
	}
	cutoff := now.Add(-HourlyTrafficRetention).Format(time.RFC3339)
	if old := count(t, s, `SELECT COUNT(*) FROM user_traffic_hourly WHERE window_start < ?`, cutoff); old != 0 {
		t.Errorf("%d old rows stay", old)
	}
	if kept := count(t, s, `SELECT COUNT(*) FROM user_traffic_hourly`); kept != users*7*24 {
		t.Errorf("%d rows are kept, want a week", kept)
	}
	if after := read(); !reflect.DeepEqual(before, after) {
		t.Errorf("the cleanup changed what is read:\n%v\n%v", before, after)
	}
}

// TestCleanupHourlyTrafficOnALargeDatabase measures how long others wait for the database. Set
// XRAYKEEPER_TEST_HOURLY_DAYS to the age of a server with 1000 people, such as 90.
func TestCleanupHourlyTrafficOnALargeDatabase(t *testing.T) {
	days, _ := strconv.Atoi(os.Getenv("XRAYKEEPER_TEST_HOURLY_DAYS"))
	if days == 0 {
		t.Skip("set XRAYKEEPER_TEST_HOURLY_DAYS to measure the cleanup of a large database")
	}
	ctx := context.Background()
	s, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	now := time.Now().UTC()
	fillHourly(t, s, now, 1000, days)
	t.Logf("%d hourly rows", count(t, s, `SELECT COUNT(*) FROM user_traffic_hourly`))

	stop, waited := make(chan struct{}), make(chan time.Duration)
	go func() {
		var longest time.Duration
		for {
			select {
			case <-stop:
				waited <- longest
				return
			default:
			}
			start := time.Now()
			if err := s.AddDelta(ctx, "user1@global", 1, 1, now); err != nil {
				t.Error(err)
			}
			longest = max(longest, time.Since(start))
			time.Sleep(5 * time.Millisecond)
		}
	}()
	runs, longest, begin := 0, time.Duration(0), time.Now()
	for done := false; !done && runs < 100; runs++ {
		start := time.Now()
		if done, err = s.CleanupHourlyTraffic(ctx, now, 200*time.Millisecond); err != nil {
			t.Fatal(err)
		}
		longest = max(longest, time.Since(start))
	}
	close(stop)
	t.Logf("%d runs in %v, the longest %v; a write waited at most %v", runs, time.Since(begin), longest, <-waited)
	start := time.Now()
	if _, err := s.CleanupHourlyTraffic(ctx, now, 0); err != nil {
		t.Fatal(err)
	}
	t.Logf("a run with nothing to remove takes %v", time.Since(start))
}
