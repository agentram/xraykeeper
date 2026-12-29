package monitor

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"xraykeeper/internal/model"
	"xraykeeper/internal/xraycfg"
)

var start = time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)

// server is a server whose facts a test changes between the rounds.
type server struct {
	t      *testing.T
	engine Engine
	now    time.Time
	in     Inputs
}

func newServer(t *testing.T, set map[string]string) *server {
	t.Helper()
	limits, err := NewLimits(set)
	if err != nil {
		t.Fatal(err)
	}
	facts := &Facts{Installed: true, DockerWorks: true, Agent: &Agent{Answers: true, XrayAnswers: true}, Target: "example.com:443",
		Containers:  []Container{{Service: "xray"}, {Service: "xraykeeper-agent"}},
		Connections: &Connections{Count: 10, Limit: 100}, Traffic: &Traffic{AllowanceBytes: 100, UsedBytes: 1}}
	return &server{t: t, engine: Engine{Limits: limits}, now: start, in: Inputs{Facts: facts,
		Host: Host{AvailableMB: 500, Disks: []Disk{{Path: "/", FreeSpace: 50, FreeInodes: 90}}}}}
}

// rounds makes n rounds, a minute apart, and returns what happened as "<minute> <kind> <check> <level>".
func (s *server) rounds(n int) []string {
	var seen []string
	for range n {
		s.now = s.now.Add(Every)
		s.in.Now, s.in.Facts.At = s.now, s.now
		s.in.Target = &Try{At: s.now, Good: s.in.Target == nil || s.in.Target.Good}
		if s.in.Names != nil {
			s.in.Names.At = s.now
		}
		for _, event := range s.engine.Round(s.now, Evaluate(s.in, s.engine.Limits, s.engine.Open())) {
			seen = append(seen, strings.Join([]string{s.now.Sub(start).String(), string(event.Kind), event.Problem.ID, event.Problem.Level.String()}, " "))
		}
	}
	return seen
}

func (s *server) want(n int, want ...string) {
	s.t.Helper()
	if got := s.rounds(n); !slices.Equal(got, want) {
		s.t.Fatalf("after %s: got %q, want %q", s.now.Sub(start), got, want)
	}
}

func TestProblemStartsAfterItsTimeAndEndsAfterTwoGoodRounds(t *testing.T) {
	s := newServer(t, nil)
	s.want(5)
	s.in.Facts.Agent.XrayAnswers = false
	s.want(3) // a deploy recreates the containers in less
	s.in.Facts.Agent.XrayAnswers = true
	s.want(1)
	s.in.Facts.Agent.XrayAnswers = false
	s.want(4, "13m0s started xray critical")
	if p := s.engine.State.Problems[0]; !p.Started.Equal(start.Add(10*time.Minute)) || p.ForServer("main") != "xraykeeper server logs main --service xray" {
		t.Fatalf("problem %+v", p)
	}
	s.in.Facts.Agent.XrayAnswers = true
	s.want(1)
	s.in.Facts.Agent.XrayAnswers = false
	s.want(1) // one good round is not the end
	s.in.Facts.Agent.XrayAnswers = true
	s.want(2, "17m0s ended xray critical")
}

// The ticker of the service and the timer drift by milliseconds.
func TestRoundsThatComeALittleEarly(t *testing.T) {
	s := newServer(t, nil)
	s.in.Facts.Agent.XrayAnswers = false
	s.want(1)
	s.now = s.now.Add(-time.Millisecond)
	s.want(3, "3m59.999s started xray critical")
}

func TestSameFactsCountOnce(t *testing.T) {
	s := newServer(t, nil)
	s.in.Facts.Agent.XrayAnswers = false
	s.want(4, "4m0s started xray critical")
	s.in.Facts.Agent.XrayAnswers = true
	s.want(1)
	s.in.Now = s.now.Add(Every)
	if events := s.engine.Round(s.in.Now, Evaluate(s.in, s.engine.Limits, s.engine.Open())); len(events) > 0 {
		t.Fatalf("the same good facts ended a problem: %+v", events)
	}
}

func TestOneCauseGivesOneProblem(t *testing.T) {
	tests := map[string]struct {
		break_ func(*Inputs)
		want   string
	}{
		"xray container": {func(in *Inputs) {
			in.Facts.Containers[0].Problem = "is not running (exited)"
			in.Facts.Agent.XrayAnswers = false
			in.Target = &Try{}
		}, "4m0s started container:xray critical"},
		"agent hangs": {func(in *Inputs) {
			in.Facts.Agent, in.Facts.Traffic = &Agent{}, nil
			in.Target = &Try{}
		}, "4m0s started agent critical"},
		"agent container": {func(in *Inputs) {
			in.Facts.Containers[1].Problem = "keeps restarting"
			in.Facts.Agent = &Agent{}
		}, "4m0s started container:xraykeeper-agent critical"},
		"docker": {func(in *Inputs) {
			in.Facts.DockerWorks, in.Facts.Containers, in.Facts.Agent = false, nil, &Agent{}
		}, "4m0s started docker critical"},
		"every container": {func(in *Inputs) {
			in.Facts.Containers[0].Problem, in.Facts.Containers[1].Problem = "is missing", "is missing"
			in.Facts.Agent = &Agent{}
		}, "4m0s started container critical"},
		"old facts": {func(in *Inputs) {
			in.FactsAge = 5 * time.Minute
			in.Facts.Agent, in.Facts.DockerWorks = &Agent{}, false
		}, "1m0s started facts warning"},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			s := newServer(t, nil)
			test.break_(&s.in)
			s.want(20, test.want)
		})
	}
}

func TestLevels(t *testing.T) {
	s := newServer(t, map[string]string{"connections": "50"})
	s.in.Host.Disks = append(s.in.Host.Disks, Disk{Path: "/var/lib", FreeSpace: 14, FreeInodes: -1})
	s.in.Facts.Connections.Count = 60
	s.want(16, "6m0s started connections warning", "16m0s started disk warning")
	if text := s.engine.State.Problems[1].Text; text != "disk almost full, 14% free on /var/lib" {
		t.Fatal(text)
	}
	s.in.Host.Disks[1].FreeSpace = 0
	s.want(6, "22m0s worse disk critical")
	s.in.Host.Disks[1].FreeSpace = 10
	s.want(3) // better, but not over
	if p := s.engine.State.Problems[1]; p.Level != Warning || p.Text != "disk almost full, 10% free on /var/lib" {
		t.Fatalf("problem %+v", p)
	}
	s.in.Host.Disks[1].FreeSpace = 30
	s.want(2, "27m0s ended disk warning")
}

func TestTargetCertificateAndClock(t *testing.T) {
	s := newServer(t, nil)
	offline := false
	s.in.Target, s.in.Online = &Try{}, &offline
	s.want(15) // without a way out nobody knows
	s.in.Online = nil
	s.want(11, "26m0s started target warning")
	s.in.Target = nil
	s.want(2, "28m0s ended target warning")

	// A lifetime of 8 days warns 2 days before the end.
	s.in.Facts.Certificate = &Certificate{NotBefore: s.now.Add(-5 * 24 * time.Hour), NotAfter: s.now.Add(3 * 24 * time.Hour)}
	s.want(35)
	s.in.Facts.Certificate.NotAfter = s.now.Add(time.Hour)
	s.want(31, "1h34m0s started certificate warning")
	s.in.Facts.Certificate = nil // not used any more
	s.want(2, "1h36m0s ended certificate warning")

	off := -6 * time.Minute
	s.in.ClockOff = &off
	s.want(16, "1h52m0s started clock warning")
}

func TestRemovedServerIsSaidOnce(t *testing.T) {
	s := newServer(t, nil)
	s.in.Host.AvailableMB = 1
	s.want(3, "3m0s started memory critical")
	*s.in.Facts = Facts{}
	s.want(40, "14m0s started removed warning")
	if got := s.engine.Open(); !slices.Equal(got, []string{"removed"}) {
		t.Fatal(got)
	}
}

func TestLimits(t *testing.T) {
	for _, limit := range AllLimits {
		if limit.Default != "" {
			if err := CheckLimit(limit.Name, limit.Default); err != nil {
				t.Error(err)
			}
		}
	}
	for name, value := range map[string]string{"disk": "0", "memory": "x", "xray-for": "5", "answer": "20s", "nothing": "1", "disk-critical": "20"} {
		if _, err := NewLimits(map[string]string{name: value}); err == nil {
			t.Errorf("%s=%s was accepted", name, value)
		}
	}
	// Every time that a check asks for must exist, or the problem would count at once.
	limits, _ := NewLimits(nil)
	for _, id := range []string{"xray", "agent", "docker", "container", "container:xray", "memory", "disk", "inodes", "connections", "certificate", "target", "backends", "clock", "removed", "cpu", "names", "updates", "haproxy", "web", "delivery"} {
		if limits.lasts(id, Critical) == 0 {
			t.Errorf("%s has no time", id)
		}
	}
}

func TestStateSurvivesAFullDisk(t *testing.T) {
	dir := t.TempDir()
	disk, memory := filepath.Join(dir, "disk.json"), filepath.Join(dir, "memory.json")
	old := State{Saved: start, Problems: []Problem{{ID: "disk", Level: Critical}}}
	if err := old.Save(disk, memory); err != nil {
		t.Fatal(err)
	}
	newer := State{Saved: start.Add(time.Minute), Problems: []Problem{{ID: "memory", Level: Warning}}}
	if err := newer.Save(filepath.Join(dir, "no room", "disk.json"), memory); err == nil {
		t.Fatal("no error for the copy without room")
	}
	if got, _ := LoadState(memory, disk); len(got.Problems) != 1 || got.Problems[0].ID != "memory" || got.Problems[0].Level != Warning {
		t.Fatalf("state %+v", got)
	}
	if err := os.WriteFile(memory, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, _ := LoadState(memory, disk); len(got.Problems) != 1 || got.Problems[0].ID != "disk" {
		t.Fatalf("state after a damaged copy %+v", got)
	}
}

func TestWatcherReadsTheSystem(t *testing.T) {
	proc, run := t.TempDir(), t.TempDir()
	write := func(path, text string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(proc, "meminfo"), "MemTotal: 1000000 kB\nMemAvailable:   51200 kB\n")
	write(filepath.Join(proc, "vmstat"), "oom_kill 3\n")
	limits, _ := NewLimits(map[string]string{"memory-for": "0s"})
	now, tries := start, 0
	w := Watcher{Engine: Engine{Limits: limits}, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Proc: proc, FactsPath: filepath.Join(run, "facts.json"),
		StatePath: []string{filepath.Join(run, "state.json")}, Disks: []string{run}, Now: func() time.Time { return now },
		Dial:   func(context.Context, string) error { tries++; return errors.New("no answer") },
		Lookup: func(context.Context, string) error { return nil }}
	round := func() (seen []string) {
		now = now.Add(Every)
		for _, event := range w.Round(context.Background()) {
			seen = append(seen, string(event.Kind)+" "+event.Problem.ID)
		}
		return seen
	}
	if got := round(); !slices.Equal(got, []string{"started memory"}) {
		t.Fatal(got)
	}
	write(filepath.Join(proc, "vmstat"), "oom_kill 4\n")
	if got := round(); !slices.Equal(got, []string{"started killed"}) {
		t.Fatal(got)
	}
	// Without facts for five minutes the service says so; with new ones it asks the target now and then.
	round()
	round()
	round()
	if got := round(); !slices.Equal(got, []string{"started facts"}) {
		t.Fatal(got)
	}
	for range 6 {
		if err := WriteFacts(w.FactsPath, Facts{At: now.Add(Every), Installed: true, Target: "example.com:443"}); err != nil {
			t.Fatal(err)
		}
		round()
	}
	if tries != 2 || slices.Contains(w.Engine.Open(), "facts") {
		t.Fatalf("%d tries, open %v", tries, w.Engine.Open())
	}
	if saved, err := LoadState(w.StatePath...); err != nil || !saved.Saved.Equal(now) || len(saved.Problems) == 0 {
		t.Fatalf("state %+v, %v", saved, err)
	}
}

// A service that starts again while the timer is broken must not say that all is well.
func TestRestartKeepsTheProblemOfOldFacts(t *testing.T) {
	run := t.TempDir()
	limits, _ := NewLimits(nil)
	now := start
	w := Watcher{Engine: Engine{Limits: limits, State: State{Problems: []Problem{{ID: "facts", Level: Warning, Started: start.Add(-time.Hour)}}}}, Logger: slog.New(slog.DiscardHandler),
		FactsPath: filepath.Join(run, "facts.json"), StatePath: []string{filepath.Join(run, "state.json")}, Proc: run, Disks: []string{run}, Now: func() time.Time { return now }}
	if err := WriteFacts(w.FactsPath, Facts{At: start.Add(-time.Hour), Installed: true}); err != nil {
		t.Fatal(err)
	}
	for range 4 {
		now = now.Add(Every)
		w.Round(context.Background())
	}
	if !slices.Contains(w.Engine.Open(), "facts") {
		t.Fatal("the problem ended although the timer still writes nothing")
	}
}

func TestBackendsEndWithoutHAProxy(t *testing.T) {
	s := newServer(t, nil)
	s.in.Facts.Containers = append(s.in.Facts.Containers, Container{Service: "haproxy"})
	s.in.Facts.Backends = &Backends{All: 2}
	s.want(3, "3m0s started backends critical")
	s.in.Facts.Backends = nil // the agent did not say
	s.want(3)
	s.in.Facts.Backends = &Backends{All: 2, Usable: 1}
	s.want(2) // better, but not over
	if p := s.engine.State.Problems[0]; p.Level != Warning || p.Text != "only 1 of the 2 servers behind this entry work" {
		t.Fatalf("problem %+v", p)
	}
	s.in.Facts.Containers, s.in.Facts.Backends = s.in.Facts.Containers[:2], nil
	s.want(2, "10m0s ended backends warning")
}

func TestCollect(t *testing.T) {
	dir, proc := t.TempDir(), t.TempDir()
	const token = "secret-token"
	agent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/health":
			_, _ = io.WriteString(w, `{"ok":true,"xray_api_reachable":true}`)
		case "/metrics":
			_, _ = io.WriteString(w, "xraykeeper_agent_user_quota_percent{email=\"anna@example.com\"} 5\nxraykeeper_agent_traffic_allowance_bytes 1e+12\nxraykeeper_agent_traffic_allowance_used_bytes 5e+11\n"+
				"xraykeeper_agent_runtime_operations_total{operation=\"add\",result=\"error\"} 2\nxraykeeper_agent_runtime_operations_total{operation=\"add\",result=\"success\"} 9\n"+
				"xraykeeper_agent_quota_blocked_users 3\nxraykeeper_agent_users_expiring_2d 1\nxraykeeper_agent_quota_users_over_80 4\nxraykeeper_agent_users_active 2\nxraykeeper_agent_torrents_blocked_7d 12\nxraykeeper_agent_torrent_users_7d 1\n"+
				"xraykeeper_agent_user_effective_enabled{email=\"anna@example.com\",expiry_date=\"none\"} 1\nxraykeeper_agent_user_effective_enabled{email=\"boris@example.com\",expiry_date=\"none\"} 0\n"+
				"xraykeeper_agent_user_effective_enabled{email=\"clara@example.com\",expiry_date=\"none\"} 1\nxraykeeper_agent_user_effective_enabled{email=\"dora@example.com\",expiry_date=\"none\"} 1\n"+
				"xraykeeper_agent_user_quota_blocked{email=\"boris@example.com\"} 1\nxraykeeper_agent_user_quota_blocked{email=\"clara@example.com\"} 1\n"+
				"xraykeeper_agent_user_quota_percent{email=\"boris@example.com\"} 120\nxraykeeper_agent_user_quota_percent{email=\"clara@example.com\"} 101\nxraykeeper_agent_user_quota_percent{email=\"dora@example.com\"} 80\n"+
				"xraykeeper_agent_user_total_traffic_bytes{direction=\"uplink\",email=\"anna@example.com\"} 1\nxraykeeper_agent_user_total_traffic_bytes{direction=\"downlink\",email=\"anna@example.com\"} 2\nxraykeeper_agent_user_total_traffic_bytes{direction=\"total\",email=\"anna@example.com\"} 3\n")
		case "/ha/status":
			if r.Header.Get("Authorization") != "Bearer "+token {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = io.WriteString(w, `{"supported":true,"backends":[{"available":true},{"available":false},{}]}`)
		}
	}))
	defer agent.Close()
	_, port, _ := net.SplitHostPort(agent.Listener.Addr().String())
	// A short path: a Unix socket has at most 104 characters on macOS.
	short, err := os.MkdirTemp("/tmp", "xk")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(short)
	socket := filepath.Join(short, "d")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	inspect := func(status string, restarts int, started time.Time) map[string]any {
		return map[string]any{"RestartCount": restarts, "State": map[string]any{"Status": status, "StartedAt": started}}
	}
	agentRuns := "running"
	docker := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		entry := func(id string) map[string]any {
			return map[string]any{"Id": id, "Labels": map[string]string{"com.docker.compose.service": id}}
		}
		answers := map[string]any{
			"/containers/json":                  []any{entry("xray"), entry("haproxy"), entry("grafana"), entry("xraykeeper-agent")},
			"/containers/xray/json":             inspect("running", 4, start.Add(-10*time.Second)),
			"/containers/haproxy/json":          inspect("running", 4, start.Add(-time.Hour)),
			"/containers/grafana/json":          inspect("exited", 0, start),
			"/containers/xraykeeper-agent/json": inspect(agentRuns, 0, start.Add(-time.Hour)),
			"/containers/forbidden/json":        nil,
		}
		_ = json.NewEncoder(w).Encode(answers[r.URL.Path])
	}), ReadHeaderTimeout: time.Second}
	go func() { _ = docker.Serve(listener) }()
	defer docker.Close()
	for name, text := range map[string]string{
		filepath.Join(dir, ".env"):                                  "XRAYKEEPER_AGENT_HOST_PORT=" + port + "\nXRAYKEEPER_AGENT_TOKEN=" + token + "\n",
		filepath.Join(dir, "docker-compose.yml"):                    "services:\n  xray:\n    image: x\n    ports:\n  # note\n  haproxy:\n    image: x\n  xraykeeper-agent:\n    image: x\n  xraykeeper-web:\n    image: x\nvolumes:\n  data:\n",
		filepath.Join(dir, "xray/config.json"):                      `{"inbounds":[{"tag":"api"},{"streamSettings":{"realitySettings":{"target":"example.com:443","privateKey":"key"}}}]}`,
		filepath.Join(proc, "sys/net/netfilter/nf_conntrack_count"): "7\n",
		filepath.Join(proc, "sys/net/netfilter/nf_conntrack_max"):   "100\n",
	} {
		if err := errors.Join(os.MkdirAll(filepath.Dir(name), 0o700), os.WriteFile(name, []byte(text), 0o600)); err != nil {
			t.Fatal(err)
		}
	}
	collector := Collector{Dir: dir, DockerSocket: socket, Proc: proc, Answer: time.Second, Now: func() time.Time { return start }}
	unit := "LoadState=loaded\nActiveState=active\n"
	collector.Systemctl = func(context.Context, ...string) (string, error) { return unit, nil }
	raw, err := json.Marshal(collector.Collect(context.Background(), Facts{}))
	if err != nil {
		t.Fatal(err)
	}
	want := `{"at":"2027-01-10T12:00:00Z","installed":true,"docker_works":true,` +
		`"containers":[{"service":"haproxy","started":"2027-01-10T11:00:00Z"},{"service":"xray","problem":"keeps restarting","started":"2027-01-10T11:59:50Z"},{"service":"xraykeeper-agent","started":"2027-01-10T11:00:00Z"},{"service":"xraykeeper-web","problem":"is missing"}],` +
		`"agent":{"answers":true,"xray_answers":true,"change_errors":2},"traffic":{"allowance_bytes":1000000000000,"used_bytes":500000000000},` +
		`"backends":{"usable":1,"all":3},"connections":{"count":7,"limit":100},"people":{"blocked":3,"ending":1},"numbers":{"all":4,"access":2,"active":2,"blocked":1,"near":1,"ending":1,"torrents":12,"torrent_people":1,"up":1,"down":2},"target":"example.com:443",` +
		`"answers":{"docker":true,"haproxy":true,"xray":true,"xraykeeper-agent":true}}`
	if string(raw) != want {
		t.Fatalf("facts\n%s\nwant\n%s", raw, want)
	}
	// A question to the socket would start a Docker that somebody stopped.
	unit = "LoadState=loaded\nActiveState=inactive\n"
	if facts := collector.Collect(context.Background(), Facts{}); facts.DockerWorks || facts.Containers != nil {
		t.Fatalf("a stopped Docker was asked: %+v", facts)
	}
	unit = "LoadState=not-found\nActiveState=inactive\n" // it has another name here
	// While the agent is stopped, another program could listen on its port and must not get the token.
	agentRuns = "exited"
	if facts := collector.Collect(context.Background(), Facts{}); facts.Agent == nil || facts.Agent.Answers || facts.Traffic != nil || facts.Backends != nil {
		t.Fatalf("a program on the port of a stopped agent was asked: %+v", facts)
	}
	collector.Dir = filepath.Join(dir, "gone")
	if facts := collector.Collect(context.Background(), Facts{}); facts.Installed || facts.Agent != nil {
		t.Fatalf("facts without XrayKeeper: %+v", facts)
	}
}

// The own site next to REALITY stands in front of the target, which is what has to be tried.
func TestTargetBehindTheOwnSite(t *testing.T) {
	spec := xraycfg.Spec{Domain: "vpn.example.test", RealityPrivateKey: "priv", RealityPublicKey: "pub", ShortIDs: []string{"abcd"}, RealityServerName: "www.example.net",
		EnabledProfiles: []string{model.TransportProfileRealityTCPVision}, OwnSite: true}
	for target, want := range map[string]string{"www.example.net:443": "www.example.net:443", "[2001:db8::1]:8443": "[2001:db8::1]:8443", "8443": "", "127.0.0.1:8443": ""} {
		spec.RealityTarget = target
		config, err := xraycfg.RenderServerJSON(spec)
		if err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		if err := errors.Join(os.Mkdir(filepath.Join(dir, "xray"), 0o700), os.WriteFile(filepath.Join(dir, "xray/config.json"), config, 0o600)); err != nil {
			t.Fatal(err)
		}
		if got := (Collector{Dir: dir}).target(); got != want {
			t.Errorf("%s: %q, want %q", target, got, want)
		}
	}
}
