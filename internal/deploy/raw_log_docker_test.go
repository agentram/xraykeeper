package deploy

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"xraykeeper/internal/defaults"
	"xraykeeper/internal/model"
	"xraykeeper/internal/xraycfg"
)

// rawLogStack is Xray and the agent of a rendered bundle, with the agent of this source tree.
type rawLogStack struct {
	t       *testing.T
	ctx     context.Context
	project string
	dir     string
}

func (s *rawLogStack) try(args ...string) (string, error) {
	out, err := exec.CommandContext(s.ctx, "docker", args...).CombinedOutput()
	return string(out), err
}

func (s *rawLogStack) docker(args ...string) string {
	s.t.Helper()
	out, err := s.try(args...)
	if err != nil {
		s.t.Fatalf("docker %s: %v: %s", strings.Join(args, " "), err, out)
	}
	return out
}

func (s *rawLogStack) compose(args ...string) string {
	s.t.Helper()
	return s.docker(append([]string{"compose", "-p", s.project, "--env-file", s.dir + "/.env", "-f", s.dir + "/docker-compose.yml"}, args...)...)
}

func (s *rawLogStack) inAgent(script string) string {
	s.t.Helper()
	return s.docker("exec", s.project+"-xraykeeper-agent", "sh", "-c", script)
}

// visit asks Xray for a page the number of times, as the user alice.
func (s *rawLogStack) visit(times int) {
	s.t.Helper()
	out := s.docker("run", "--rm", "--network", s.project+"_xraykeeper-net", defaults.DefaultAgentImage, "sh", "-c",
		fmt.Sprintf("for i in $(seq 20); do nc -z xray 1080 && break; sleep 0.5; done; for i in $(seq %d); do http_proxy=http://alice:pass@xray:1080 wget -T 5 -q -O- http://visited.example.test/ 2>&1; done; true", times))
	if n := strings.Count(out, "403"); n != times {
		s.t.Fatalf("%d of %d requests went through Xray: %s", n, times, out)
	}
}

func (s *rawLogStack) counted() int {
	s.t.Helper()
	var got model.UserDiagnosticsResponse
	out := s.inAgent("wget -T 5 -q -O- --header \"Authorization: Bearer $XRAYKEEPER_AGENT_TOKEN\" 'http://127.0.0.1:9090/diagnostics/user?email=alice'")
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		s.t.Fatalf("%v: %s", err, out)
	}
	return int(got.Connections.AcceptedCount)
}

// settled waits until the agent counted the visits and nothing of them is left in the raw log.
func (s *rawLogStack) settled(want int) {
	s.t.Helper()
	deadline := time.Now().Add(50 * time.Second)
	for {
		left := strings.TrimSpace(s.inAgent("grep -c visited /var/log/xraykeeper/xray-access.log || true"))
		got := s.counted()
		if got == want && left == "0" {
			return
		}
		if got > want || time.Now().After(deadline) {
			s.t.Fatalf("%d visits are counted, want %d; the raw log still has %s", got, want, left)
		}
		time.Sleep(time.Second)
	}
}

func newRawLogStack(ctx context.Context, t *testing.T, agent, mode string) *rawLogStack {
	t.Helper()
	bundle, err := RenderBundle(Input{
		Server:                model.Server{ID: 1, Name: "main", Host: "192.0.2.10", Domain: "vpn.example.net", RealityPrivateKey: "private", RealityPublicKey: "public", RealityServerName: "www.example.com", RealityTarget: "www.example.com:443", RealityShortIDs: "abcd1234"},
		AgentBinaryPath:       agent,
		SecurityProfile:       xraycfg.SecurityProfileOff,
		ConnectionDiagnostics: mode,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { CleanupBundle(bundle) })
	s := &rawLogStack{t: t, ctx: ctx, project: fmt.Sprintf("xk-raw-log-%d", time.Now().UnixNano()), dir: bundle.Dir}

	// Everything of the bundle stays except the names, the public ports and the way in: a plain HTTP proxy
	// needs no client.
	var config map[string]json.RawMessage
	if err := json.Unmarshal(bundle.ConfigRaw, &config); err != nil {
		t.Fatal(err)
	}
	raw := fmt.Sprintf(`{"log": %s,
"inbounds": [{"tag": "vless-reality", "listen": "0.0.0.0", "port": 1080, "protocol": "http", "settings": {"accounts": [{"user": "alice", "pass": "pass"}]}}],
"outbounds": [{"tag": "direct", "protocol": "blackhole", "settings": {"response": {"type": "http"}}}]}`, config["log"])
	if err := os.WriteFile(filepath.Join(s.dir, "xray", "config.json"), []byte(raw), 0o644); err != nil { // #nosec G306 -- the container reads it
		t.Fatal(err)
	}
	path := filepath.Join(s.dir, "docker-compose.yml")
	text, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	compose := regexp.MustCompile(`(?m)^    ports:\n(      .*\n)+`).ReplaceAllString(string(text), "")
	compose = strings.ReplaceAll(compose, "container_name: ", "container_name: "+s.project+"-")
	if err := os.WriteFile(path, []byte(compose), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		s.ctx = cleanup
		if out, err := s.try("compose", "-p", s.project, "--env-file", s.dir+"/.env", "-f", path, "down", "-v", "-t", "2"); err != nil {
			t.Errorf("remove the stack: %v: %s", err, out)
		}
	})
	s.compose("up", "-d", "xray", "xraykeeper-agent")
	for range 30 {
		if _, err := s.try("exec", s.project+"-xraykeeper-agent", "wget", "-q", "-O-", "http://127.0.0.1:9090/health"); err == nil {
			return s
		}
		time.Sleep(time.Second)
	}
	t.Fatalf("the agent does not start: %s", s.compose("logs"))
	return nil
}

func TestRawConnectionLogWithRealXray(t *testing.T) {
	if os.Getenv("XRAYKEEPER_TEST_DOCKER") != "1" {
		t.Skip("set XRAYKEEPER_TEST_DOCKER=1 to run the Docker regression")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	agent := filepath.Join(t.TempDir(), "xraykeeper-agent")
	build := exec.CommandContext(ctx, "go", "build", "-o", agent, "xraykeeper/cmd/xraykeeper-agent")
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+runtime.GOARCH)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build the agent: %v: %s", err, out)
	}

	t.Run("basic", func(t *testing.T) {
		s := newRawLogStack(ctx, t, agent, "basic")
		s.visit(3)
		s.settled(3)

		// Xray stops after the agent counted a part, and the agent stops before it counted the rest.
		s.visit(2)
		s.compose("restart", "-t", "5", "xray")
		s.visit(2)
		s.compose("restart", "-t", "5", "xraykeeper-agent")
		s.visit(2)
		s.settled(9)

		// Nobody reads: the file stops at the size of its volume, and Xray goes on.
		s.compose("stop", "-t", "5", "xraykeeper-agent")
		volume := s.project + "_xraykeeper-logs:/logs"
		size := s.docker("run", "--rm", "-v", volume, defaults.DefaultAgentImage, "sh", "-c", "dd if=/dev/zero of=/logs/fill bs=1M count=100 2>/dev/null; df -m /logs | awk 'NR==2 {print $1, $2, $4}'")
		// Docker may warn about the processor of the image first.
		if !strings.HasSuffix(strings.TrimSpace(size), "tmpfs 16 0") {
			t.Fatalf("the volume of the raw log is %q", size)
		}
		s.visit(20)
		s.docker("run", "--rm", "-v", volume, defaults.DefaultAgentImage, "rm", "/logs/fill")
		s.visit(1)
		s.compose("start", "xraykeeper-agent")
		s.visit(1)
		deadline := time.Now().Add(50 * time.Second)
		for s.counted() < 11 && time.Now().Before(deadline) {
			time.Sleep(time.Second)
		}
		if got := s.counted(); got < 11 {
			t.Fatalf("%d visits are counted after the volume was full", got)
		}
		if out := s.compose("logs"); strings.Contains(out, "visited") {
			t.Fatalf("the log of a container has the addresses: %s", out)
		}
	})
	t.Run("off", func(t *testing.T) {
		s := newRawLogStack(ctx, t, agent, "off")
		s.visit(3)
		if files := s.inAgent("ls -A /var/log/xraykeeper"); files != "" {
			t.Errorf("there is a raw log: %s", files)
		}
		if out := s.compose("logs"); strings.Contains(out, "visited") {
			t.Errorf("the log of a container has the addresses: %s", out)
		}
	})
}
