package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"xraykeeper/internal/diagnostics"
	"xraykeeper/internal/model"
	"xraykeeper/internal/store/remote"
)

func TestUserStatusCountsNetworks(t *testing.T) {
	ctx := context.Background()
	store, err := remote.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	now := time.Now().UTC()
	if err := store.ReplaceUserPolicies(ctx, []model.UserPolicy{{Username: "alice", Email: "alice@global", UUID: "a", Enabled: true}, {Username: "bob", Email: "bob@global", UUID: "b", Enabled: true}}); err != nil {
		t.Fatal(err)
	}
	var events []model.ConnectionEvent
	event := func(at time.Time, network int) {
		events = append(events, model.ConnectionEvent{Timestamp: at, Email: "alice@global", Result: "accepted", SourceNetwork: fmt.Sprintf("198.51.%d.0/24", network)})
	}
	event(now, 1)
	event(now.Add(-2*time.Hour), 1)
	event(now.Add(-2*time.Hour), 2)
	event(now.Add(-30*time.Hour), 3)
	for _, days := range []int{0, 0, 3, 9} {
		events = append(events, model.ConnectionEvent{Timestamp: now.AddDate(0, 0, -days), Email: "bob@global", Result: "accepted", Blocked: true, Torrent: true})
	}
	if err := store.RecordConnectionEvents(ctx, events, 100, 0, now); err != nil {
		t.Fatal(err)
	}
	for mode, want := range map[string]map[string]int{diagnostics.DiagnosticsModeBasic: {"alice": 2, "bob": 0}, diagnostics.DiagnosticsModeOff: {}} {
		mux := http.NewServeMux()
		registerHTTPRoutes(ctx, mux, routeDeps{store: store, logger: slog.New(slog.NewTextHandler(io.Discard, nil)), metrics: newAgentMetrics(prometheus.NewRegistry()), refreshOnce: func(context.Context) {}, connectionDiagnostics: mode})
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/users/status", nil))
		var status model.UserStatusResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &status); err != nil || len(status.Users) != 2 {
			t.Fatalf("%v: %s", err, rec.Body)
		}
		for _, u := range status.Users {
			count, known := want[u.Username]
			if known != (u.SourceNetworks != nil) || known && *u.SourceNetworks != count {
				t.Errorf("%s with %s: %v", u.Username, mode, u.SourceNetworks)
			}
			if want := map[bool]int64{true: 3}[known && u.Username == "bob"]; u.TorrentsBlocked != want {
				t.Errorf("%s with %s: %d torrents, want %d", u.Username, mode, u.TorrentsBlocked, want)
			}
		}
	}
}
