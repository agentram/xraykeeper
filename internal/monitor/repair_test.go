package monitor

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestHangsCountRoundsOfTheSameContainer(t *testing.T) {
	facts := Facts{At: start, DockerWorks: true, Answers: map[string]bool{serviceXray: false, serviceAgent: true},
		Containers: []Container{{Service: serviceXray, started: start.Add(-time.Hour)}, {Service: serviceAgent}}}
	round := func(after time.Duration) int {
		previous := facts
		facts.At = facts.At.Add(after)
		facts.Hangs = hangs(previous, facts)
		if len(facts.Hangs) == 0 {
			return 0
		}
		return facts.Hangs[0].Rounds
	}
	for want := 1; want <= 4; want++ {
		if got := round(Every); got != want {
			t.Fatalf("round %d counts %d", want, got)
		}
	}
	since := facts.Hangs[0].Since
	facts.Containers[0].started = facts.At.Add(30 * time.Second)
	if got := round(Every); got != 1 || !facts.Hangs[0].Since.After(since) {
		t.Fatalf("a container that started again counts %d", got)
	}
	round(Every)
	if got := round(time.Hour); got != 1 { // the timer stood still, or the clock jumped
		t.Fatalf("after a pause %d", got)
	}
	delete(facts.Answers, serviceXray) // not known
	if got := round(Every); got != 0 {
		t.Fatalf("not known counts %d", got)
	}
	facts.Answers[serviceXray] = false
	facts.Containers[0].Problem = "is not running (exited)" // stopped by a person
	if got := round(Every); got != 0 {
		t.Fatalf("a stopped container hangs %d", got)
	}
	facts.Answers, facts.Containers = map[string]bool{serviceDocker: false}, nil
	if round(Every); len(facts.Hangs) != 1 || facts.Hangs[0].Service != serviceDocker {
		t.Fatalf("Docker: %+v", facts.Hangs)
	}
}

func TestRequestKeepsTheLimits(t *testing.T) {
	dir := t.TempDir()
	repairs, wanted := filepath.Join(dir, "repairs.json"), filepath.Join(dir, "repair.json")
	facts := Facts{At: start, Hangs: []Hang{{Service: serviceXray, Rounds: hangRounds}, {Service: serviceAgent, Rounds: hangRounds - 1}}}
	asks := func(done ...Repair) bool {
		t.Helper()
		_ = os.Remove(wanted)
		if err := errors.Join(writeJSON(repairs, done, 0o600), RequestRepairs(facts, []string{repairs}, wanted)); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(wanted)
		if err == nil && string(raw) != `{"at":"2027-01-10T12:00:00Z","services":["xray"]}` {
			t.Fatalf("%s", raw)
		}
		return err == nil
	}
	at := func(ago time.Duration, result string) Repair {
		return Repair{At: start.Add(-ago), Service: serviceXray, Result: result}
	}
	for name, test := range map[string]struct {
		done []Repair
		want bool
	}{
		"first":             {nil, true},
		"9 minutes ago":     {[]Repair{at(9*time.Minute, Repaired)}, false},
		"two before":        {[]Repair{at(5*time.Hour, Repaired), at(10*time.Minute, RepairFailed)}, true},
		"three before":      {[]Repair{at(5*time.Hour, Repaired), at(2*time.Hour, Repaired), at(time.Hour, RepairFailed)}, false},
		"one is older":      {[]Repair{at(6*time.Hour, Repaired), at(2*time.Hour, Repaired), at(time.Hour, Repaired)}, true},
		"another service":   {[]Repair{{At: start, Service: serviceAgent, Result: Repaired}}, true},
		"the clock went on": {[]Repair{at(-time.Hour, Repaired)}, false},
	} {
		if got := asks(test.done...); got != test.want {
			t.Errorf("%s: %v", name, got)
		}
	}
	if err := os.WriteFile(repairs, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RequestRepairs(facts, []string{repairs}, wanted); err == nil {
		t.Fatal("damaged limits count as none")
	}
}

func TestLogsOfRepairsKeepTheOnesOfDeploys(t *testing.T) {
	r, _ := newRepairer(t)
	deploy := filepath.Join(r.LogsDir, "20270101T000000Z")
	for _, dir := range []string{deploy, filepath.Join(r.LogsDir, "20270102T000000Z-repair"), filepath.Join(r.LogsDir, "20270103T000000Z-repair"), filepath.Join(r.LogsDir, "20270104T000000Z-repair")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	r.ask(t, serviceXray)
	left, err := filepath.Glob(filepath.Join(r.LogsDir, "*"))
	if err != nil || len(left) != 4 || left[0] != deploy || !strings.HasSuffix(left[3], "20270110T120000Z-repair") {
		t.Fatalf("%q, %v", left, err)
	}
}

// fakeDocker has the containers of the test and remembers the restarts.
type fakeDocker struct {
	containers map[string]map[string]any // by name
	restarts   []string
	fail       bool // a restart stops the container and does not start it
	dead       bool // a start does not work either
}

func (f *fakeDocker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	name, action, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/containers/"), "/")
	switch {
	case name == "json":
		var list []any
		for _, one := range f.containers {
			if one != nil {
				list = append(list, map[string]any{"Id": one["Id"], "Labels": one["Config"].(map[string]any)["Labels"]})
			}
		}
		_ = json.NewEncoder(w).Encode(list)
	case action == "json" && strings.HasPrefix(name, "id-"):
		for _, one := range f.containers {
			if one != nil && one["Id"] == name {
				_ = json.NewEncoder(w).Encode(one)
			}
		}
	case action == "restart" && r.Method == http.MethodPost:
		f.restarts = append(f.restarts, name)
		if f.fail {
			for _, one := range f.containers {
				if one != nil && one["Id"] == name {
					one["State"].(map[string]any)["Status"] = "exited"
				}
			}
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case action == "start" && r.Method == http.MethodPost && !f.dead:
		for _, one := range f.containers {
			if one != nil && one["Id"] == name {
				one["State"] = map[string]any{"Status": "running", "StartedAt": start}
			}
		}
		w.WriteHeader(http.StatusNoContent)
	case action == "logs":
		for i, line := range []string{"first line\n", "second line\n"} {
			_, _ = w.Write(append(binary.BigEndian.AppendUint32([]byte{byte(i + 1), 0, 0, 0}, uint32(len(line))), line...))
		}
	case action == "json" && f.containers[name] != nil:
		_ = json.NewEncoder(w).Encode(f.containers[name])
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func composeContainer(service, project, status string, started time.Time) map[string]any {
	return map[string]any{"Id": "id-" + service, "State": map[string]any{"Status": status, "StartedAt": started},
		"Config": map[string]any{"Labels": map[string]string{"com.docker.compose.project": project, "com.docker.compose.service": service}}}
}

func newRepairer(t *testing.T) (Repairer, *fakeDocker) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "xk") // a Unix socket has at most 104 characters on macOS
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	listener, err := net.Listen("unix", filepath.Join(dir, "d"))
	if err != nil {
		t.Fatal(err)
	}
	old := start.Add(-time.Hour)
	docker := &fakeDocker{containers: map[string]map[string]any{
		"xraykeeper-xray":     composeContainer(serviceXray, "xraykeeper", "running", old),
		"xraykeeper-agent":    composeContainer(serviceAgent, "xraykeeper", "exited", old),
		"xraykeeper-haproxy":  composeContainer(serviceHAProxy, "other", "running", old),
		"xraykeeper-web":      composeContainer(serviceWeb, "xraykeeper", "running", old),
		"xraykeeper-delivery": composeContainer(serviceDelivery, "xraykeeper", "running", old),
	}}
	server := &http.Server{Handler: docker, ReadHeaderTimeout: time.Second}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })
	return Repairer{DockerSocket: filepath.Join(dir, "d"), RequestPath: filepath.Join(dir, "repair.json"), RepairsPath: filepath.Join(dir, "repairs.json"), KeptPath: filepath.Join(dir, "kept.json"),
		LockPath: filepath.Join(dir, "lock"), LogsDir: filepath.Join(dir, "logs"), DockerDisk: dir, Now: func() time.Time { return start }, Logger: slog.New(slog.DiscardHandler)}, docker
}

func (r Repairer) ask(t *testing.T, services ...string) []Repair {
	t.Helper()
	if err := writeJSON(r.RequestPath, request{At: start, Services: services}, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := r.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(r.RequestPath); !os.IsNotExist(err) {
		t.Fatalf("the request is still there: %v", err)
	}
	repairs, err := ReadRepairs(r.RepairsPath)
	if err != nil {
		t.Fatal(err)
	}
	return repairs
}

func TestRepairRestartsOnlyOurContainersThatRun(t *testing.T) {
	r, docker := newRepairer(t)
	docker.containers["grafana"] = composeContainer("grafana", "xraykeeper", "running", start.Add(-time.Hour))
	got := r.ask(t, serviceXray, serviceXray, serviceAgent, serviceHAProxy, "grafana", "../xraykeeper-xray", serviceWeb)
	// The delivery lives in the network of the web page. The agent was stopped, HAProxy is of another project.
	if want := []string{"id-xray", "id-xraykeeper-web", "id-xraykeeper-delivery"}; !slices.Equal(docker.restarts, want) {
		t.Fatalf("restarts %q", docker.restarts)
	}
	if len(got) != 2 || got[0] != (Repair{At: start, Service: serviceXray, Result: Repaired, LogSaved: true}) || got[1].Service != serviceWeb {
		t.Fatalf("%+v", got)
	}
	log := filepath.Join(r.LogsDir, "20270110T120000Z-repair", "xray.log")
	if raw, err := os.ReadFile(log); err != nil || string(raw) != "first line\nsecond line\n" {
		t.Fatalf("%q, %v", raw, err)
	}
	if info, err := os.Stat(log); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("%v, %v", info, err)
	}
	// The limits hold for a request that gets around the timer too.
	if r.ask(t, serviceXray); len(docker.restarts) != 3 {
		t.Fatalf("restarts %q", docker.restarts)
	}
	// A restart of the server empties the memory, and the limits stay.
	if err := os.Remove(r.RepairsPath); err != nil {
		t.Fatal(err)
	}
	if r.ask(t, serviceXray); len(docker.restarts) != 3 {
		t.Fatalf("restarts %q", docker.restarts)
	}
	// A full disk does not stop a repair.
	r.KeptPath = filepath.Join(t.TempDir(), "missing", "kept.json")
	r.Now = func() time.Time { return start.Add(time.Minute) }
	docker.containers["xraykeeper-agent"] = composeContainer(serviceAgent, "xraykeeper", "running", start.Add(-time.Hour))
	if r.ask(t, serviceAgent); len(docker.restarts) != 4 {
		t.Fatalf("restarts %q", docker.restarts)
	}
}

func TestRepairStandsBack(t *testing.T) {
	r, docker := newRepairer(t)
	release, err := lockFile(r.LockPath) // a deploy
	if err != nil {
		t.Fatal(err)
	}
	if got := r.ask(t, serviceXray); len(got) != 0 || len(docker.restarts) != 0 {
		t.Fatalf("%+v %q", got, docker.restarts)
	}
	release()
	docker.containers["xraykeeper-xray"] = composeContainer(serviceXray, "xraykeeper", "running", start.Add(-time.Minute))
	if got := r.ask(t, serviceXray); len(got) != 0 || len(docker.restarts) != 0 {
		t.Fatalf("a container that just started: %+v %q", got, docker.restarts)
	}
	docker.containers["xraykeeper-xray"] = composeContainer(serviceXray, "xraykeeper", "running", start.Add(-time.Hour))
	if err := writeJSON(r.RequestPath, request{At: start.Add(-3 * time.Minute), Services: []string{serviceXray}}, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := r.Run(t.Context()); err == nil || len(docker.restarts) != 0 {
		t.Fatalf("an old request: %v %q", err, docker.restarts)
	}
	// A restart that fails counts.
	docker.fail, docker.dead = true, true
	if got := r.ask(t, serviceXray); len(got) != 1 || got[0].Result != RepairFailed {
		t.Fatalf("%+v", got)
	}
}

func TestDockerIsStartedOnlyWhenItFailedByItself(t *testing.T) {
	for name, test := range map[string]struct {
		unit  string
		want  Repair
		calls int
	}{
		"failed":             {"ActiveState=failed\nResult=start-limit-hit\nUnitFileState=enabled\n", Repair{Result: Repaired}, 3},
		"stopped":            {"ActiveState=inactive\nResult=success\nUnitFileState=enabled\n", Repair{Result: LeftAlone, Reason: ReasonStopped}, 1},
		"stopped too slowly": {"ActiveState=failed\nResult=timeout\nUnitFileState=enabled\n", Repair{Result: LeftAlone, Reason: ReasonStopped}, 1},
		"turned off":         {"ActiveState=failed\nResult=exit-code\nUnitFileState=disabled\n", Repair{Result: LeftAlone, Reason: ReasonStopped}, 1},
		"hangs":              {"ActiveState=active\nResult=success\nUnitFileState=enabled\n", Repair{Result: LeftAlone, Reason: ReasonRuns}, 1},
		"starts":             {"ActiveState=activating\nResult=success\nUnitFileState=enabled\n", Repair{}, 1},
	} {
		t.Run(name, func(t *testing.T) {
			r, _ := newRepairer(t)
			var calls []string
			r.Systemctl = func(_ context.Context, args ...string) (string, error) {
				calls = append(calls, strings.Join(args, " "))
				return test.unit, nil
			}
			got := r.ask(t, serviceDocker)
			if test.want.Result == "" {
				if len(got) != 0 {
					t.Fatalf("%+v", got)
				}
			} else if test.want.At, test.want.Service = start, serviceDocker; len(got) != 1 || got[0] != test.want {
				t.Fatalf("%+v", got)
			}
			if len(calls) != test.calls || test.calls == 3 && calls[2] != "start docker.service" {
				t.Fatalf("%q", calls)
			}
		})
	}
}

func TestRepairsBecomeEventsOnce(t *testing.T) {
	var engine Engine
	texts := func(repairs ...Repair) (out []string) {
		for _, event := range engine.Repairs(start, repairs) {
			out = append(out, event.Problem.Text)
		}
		return out
	}
	first := Repair{At: start, Service: serviceXray, Result: Repaired, LogSaved: true}
	if got := texts(first); !slices.Equal(got, []string{"Xray did not answer, so the server restarted it and kept the last lines of its log"}) {
		t.Fatalf("%q", got)
	}
	if got := texts(first); len(got) != 0 {
		t.Fatalf("said again: %q", got)
	}
	second, third := first, first
	second.At, third.At = start.Add(time.Hour), start.Add(2*time.Hour)
	texts(first, second)
	if got := texts(first, second, third); len(got) != 1 || !strings.HasSuffix(got[0], "That was 3 times in 6 h, so it waits now before it tries again") {
		t.Fatalf("%q", got)
	}
	running := Repair{At: start.Add(-time.Minute), Service: serviceHAProxy, Result: Repairing}
	if got := texts(running); len(got) != 0 {
		t.Fatalf("a restart that goes on is a failure: %q", got)
	}
	running.At = start.Add(-repairAtMost)
	if got := texts(running); len(got) != 1 || !strings.Contains(got[0], "the restart failed") {
		t.Fatalf("a restart without an end: %q", got)
	}
	left := Repair{At: start, Service: serviceDocker, Result: LeftAlone, Reason: ReasonStopped}
	texts(left)
	left.At = start.Add(repairGap)
	if got := texts(left); len(got) != 0 {
		t.Fatalf("left alone again: %q", got)
	}
	left.At, left.Reason = start.Add(2*repairGap), ReasonNoRoom
	if got := texts(left); len(got) != 1 {
		t.Fatalf("a new reason: %q", got)
	}
}

func TestLastBytesStartsWithALine(t *testing.T) {
	line := strings.Repeat("x", 99) + "\n"
	got, err := lastBytes(strings.NewReader("cut off\n"+strings.Repeat(line, savedLogBytes/100+50)), false)
	if err != nil || len(got) > savedLogBytes || len(got) < savedLogBytes-100 || !strings.HasPrefix(string(got), line) {
		t.Fatalf("%d bytes, %v", len(got), err)
	}
}

// What a visitor sees decides whether Xray hangs: any reaction means that it lives.
func TestReactionOfAPort(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	certificate := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	collector := Collector{Answer: 300 * time.Millisecond}
	for name, test := range map[string]struct {
		serve func(net.Conn)
		want  bool
	}{
		"answers": {func(c net.Conn) {
			_ = tls.Server(c, &tls.Config{Certificates: []tls.Certificate{certificate}}).Handshake()
		}, true}, // #nosec G402 -- a test.
		"hangs up": {func(c net.Conn) { _ = c.Close() }, true},
		"silent":   {func(net.Conn) {}, false},
	} {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				defer conn.Close()
				test.serve(conn)
			}
		}()
		_, port, _ := net.SplitHostPort(listener.Addr().String())
		if got := collector.reacts(t.Context(), port); got != test.want {
			t.Errorf("%s: %v", name, got)
		}
		_ = listener.Close()
		if name == "silent" && collector.reacts(t.Context(), port) {
			t.Error("a closed port reacts")
		}
	}
}

func TestPortOfXray(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "xray"), 0o700); err != nil {
		t.Fatal(err)
	}
	const api = `{"listen":"192.0.2.2","port":10085},{"listen":"127.0.0.1","port":8445},{"listen":"@xhttp"}`
	for inbounds, want := range map[string]string{
		api + `,{"listen":"0.0.0.0","port":8443,"streamSettings":{"network":"xhttp"}},{"listen":"0.0.0.0","port":443}`: "443",
		api + `,{"listen":"0.0.0.0","port":443,"streamSettings":{"network":"hysteria"}},{"port":8080}`:                 "8080",
		api: "",
	} {
		if err := os.WriteFile(filepath.Join(dir, "xray/config.json"), fmt.Appendf(nil, `{"inbounds":[%s]}`, inbounds), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := (Collector{Dir: dir}).port(); got != want {
			t.Errorf("%s: %q", inbounds, got)
		}
	}
}
