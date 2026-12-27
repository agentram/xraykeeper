package stats

import (
	"context"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"xraykeeper/internal/model"
	"xraykeeper/internal/store/remote"
)

func monthStore(t *testing.T, limit int64) *remote.Store {
	t.Helper()
	store, err := remote.Open(t.Context(), filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	policies := []model.QuotaUserPolicy{
		{Email: "month@global", UUID: "u-1", InboundTag: "vless-reality", QuotaEnabled: true, MonthlyQuotaByte: &limit, QuotaDay: 10},
		{Email: "days@global", UUID: "u-2", InboundTag: "vless-reality", QuotaEnabled: true, MonthlyQuotaByte: &limit},
	}
	if err := store.ReplaceQuotaPolicies(t.Context(), policies); err != nil {
		t.Fatal(err)
	}
	return store
}

func usageOf(t *testing.T, store *remote.Store, now time.Time) map[string]int64 {
	t.Helper()
	status, err := store.QuotaStatus(t.Context(), now, DefaultQuotaWindow, DefaultWindow30DQuotaBytes, "")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]int64{}
	for _, u := range status.Users {
		if want := map[string]int{"month@global": 10}[u.Email]; u.QuotaDay != want {
			t.Fatalf("%s has day %d", u.Email, u.QuotaDay)
		}
		out[u.Email] = u.Window30DUsageByte
	}
	return out
}

// The server is off when the month changes. The first run after it must give the access back, and only to
// the person with a day of the month.
func TestTrafficMonthChangesWhileServerIsOff(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := monthStore(t, 100)
	before := time.Date(2030, 3, 9, 22, 0, 0, 0, time.UTC)
	for _, email := range []string{"month@global", "days@global"} {
		if err := store.AddDelta(ctx, email, 0, 150, before); err != nil {
			t.Fatal(err)
		}
	}
	rt := &fakeRuntimeManager{}
	if err := (&QuotaEnforcer{Store: store, Runtime: rt}).Enforce(ctx, before); err != nil {
		t.Fatal(err)
	}
	if slices.Sort(rt.removes); !slices.Equal(rt.removes, []string{"days@global", "month@global"}) {
		t.Fatalf("blocked %v", rt.removes)
	}

	after := time.Date(2030, 3, 12, 7, 0, 0, 0, time.UTC)
	rt = &fakeRuntimeManager{}
	if err := (&QuotaEnforcer{Store: store, Runtime: rt}).Enforce(ctx, after); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(rt.adds, []string{"month@global"}) {
		t.Fatalf("given back to %v", rt.adds)
	}
	if got := usageOf(t, store, after); got["month@global"] != 0 || got["days@global"] != 150 {
		t.Fatalf("usage %v", got)
	}
}

func TestTrafficOfFirstMinuteCountsInNewMonth(t *testing.T) {
	t.Parallel()
	store := monthStore(t, 100)
	midnight := time.Date(2030, 3, 10, 0, 0, 0, 0, time.UTC)
	if err := store.AddDelta(t.Context(), "month@global", 0, 40, midnight); err != nil {
		t.Fatal(err)
	}
	if got := usageOf(t, store, midnight); got["month@global"] != 40 {
		t.Fatalf("usage %v", got)
	}
}

// Xray went on while the agent was off for ten hours, two of them in the new month.
func TestTrafficOverMidnightIsSharedOut(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := monthStore(t, 1000)
	since := time.Date(2030, 3, 9, 16, 0, 0, 0, time.UTC)
	now := time.Date(2030, 3, 10, 2, 0, 0, 0, time.UTC)
	if err := store.AddDeltaAndAdvanceCounter(ctx, "month@global", 0, 101, since, now, "counter", 101); err != nil {
		t.Fatal(err)
	}
	if got := usageOf(t, store, now); got["month@global"] != 21 {
		t.Fatalf("the new month has %v, want 21", got)
	}
	all, err := store.ListUsageBetween(ctx, since.AddDate(0, 0, -1), now)
	if err != nil || all["month@global"] != 101 {
		t.Fatalf("traffic was lost or added: %v, %v", all, err)
	}
}

func TestCollectorSharesOutWhatItMissed(t *testing.T) {
	ctx := context.Background()
	store := monthStore(t, 1000)
	restore := replaceXrayStatsClient(func(context.Context, string) (xrayStatsClient, error) {
		return fakeXrayStatsClient{stats: map[string]int64{"user>>>month@global>>>traffic>>>uplink": 1_000_000}}, nil
	})
	defer restore()
	now := time.Now().UTC()
	if err := store.SetMeta(ctx, "last_collect_at", now.AddDate(0, 0, -4).Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	if err := (&Collector{Store: store, APIAddr: "fake"}).CollectOnce(ctx); err != nil {
		t.Fatal(err)
	}
	midnight := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	today, err := store.ListUsageBetween(ctx, midnight, now.AddDate(0, 0, 2))
	if err != nil {
		t.Fatal(err)
	}
	all, err := store.ListUsageBetween(ctx, now.AddDate(0, 0, -10), now.AddDate(0, 0, 2))
	if err != nil {
		t.Fatal(err)
	}
	if all["month@global"] != 1_000_000 || today["month@global"] > 260_000 {
		t.Fatalf("today has %d of %d bytes", today["month@global"], all["month@global"])
	}
}

// Traffic never goes to a day before its counter began or was read last.
func TestCollectorKnowsWhenACounterBegan(t *testing.T) {
	const counter = "user>>>month@global>>>traffic>>>uplink"
	now := time.Now().UTC()
	midnight := now.Truncate(24 * time.Hour)
	sinceNoon := now.Sub(midnight.Add(-12 * time.Hour))
	for name, tt := range map[string]struct {
		read    time.Time // when the counter was 5000
		uptime  time.Duration
		current int64
		from    time.Time // no traffic is older
		want    int64
	}{
		"Xray restarted at some time":        {read: now.AddDate(0, 0, -4), current: 1000, from: midnight, want: 1000},
		"Xray restarted yesterday":           {read: now.AddDate(0, 0, -4), uptime: sinceNoon, current: 1000, from: midnight.AddDate(0, 0, -1), want: 1000},
		"more traffic than before a restart": {read: now.AddDate(0, 0, -4), uptime: sinceNoon, current: 7000, from: midnight.AddDate(0, 0, -1), want: 2000},
		"the last collection failed halfway": {read: now, uptime: 9 * 24 * time.Hour, current: 7000, from: midnight, want: 2000},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			store := monthStore(t, 1_000_000)
			if err := store.AddDeltaAndAdvanceCounter(ctx, "month@global", 0, 0, time.Time{}, tt.read, counter, 5000); err != nil {
				t.Fatal(err)
			}
			if err := store.SetMeta(ctx, "last_collect_at", now.AddDate(0, 0, -4).Format(time.RFC3339)); err != nil {
				t.Fatal(err)
			}
			defer replaceXrayStatsClient(func(context.Context, string) (xrayStatsClient, error) {
				return fakeXrayStatsClient{stats: map[string]int64{counter: tt.current}, uptime: tt.uptime}, nil
			})()
			if err := (&Collector{Store: store, APIAddr: "fake"}).CollectOnce(ctx); err != nil {
				t.Fatal(err)
			}
			got, err := store.ListUsageBetween(ctx, tt.from, now.AddDate(0, 0, 2))
			if err != nil || got["month@global"] != tt.want {
				t.Fatalf("%v of %d bytes are on the right days: %v", got, tt.want, err)
			}
			if tt.uptime == sinceNoon {
				today, err := store.ListUsageBetween(ctx, midnight, now.AddDate(0, 0, 2))
				if err != nil || today["month@global"] == tt.want {
					t.Fatalf("all traffic is on the last day: %v", err)
				}
			}
		})
	}
}
