package deploy

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

var serviceNetworks = regexp.MustCompile(`(?m)^    networks:\n(?:      .*\n)+`)

// After a restart of the server Docker starts the containers in any order and does not try again when an
// address is taken. So Xray must get its address also when every other container was there first.
func TestXrayKeepsItsAddressWithDocker(t *testing.T) {
	if os.Getenv("XRAYKEEPER_TEST_DOCKER") != "1" {
		t.Skip("set XRAYKEEPER_TEST_DOCKER=1 to run the Docker regression")
	}
	for _, name := range []string{"docker-compose.yml.tmpl", "docker-compose.proxy.yml.tmpl"} {
		t.Run(name, func(t *testing.T) {
			raw, err := AssetFS.ReadFile("templates/" + name)
			if err != nil {
				t.Fatal(err)
			}
			_, networks, found := strings.Cut(string(raw), "\nnetworks:\n")
			if !found {
				t.Fatal("no networks")
			}
			// Another range than the one of a real server, which can run on this computer.
			ours := strings.NewReplacer("192.0.2.", "198.51.100.")
			compose := "name: xk-addresses\nservices:\n"
			all := services(string(raw))
			for _, service := range []string{"xray", "agent"} {
				block := serviceNetworks.FindString(all[service])
				if block == "" {
					block = serviceNetworks.FindString(all["xraykeeper-"+service])
				}
				if block == "" {
					t.Fatalf("no networks of %s", service)
				}
				compose += "  " + service + ":\n    image: alpine:3.22\n    command: [\"sleep\", \"300\"]\n    stop_grace_period: 0s\n" + ours.Replace(block)
			}
			compose += "  other:\n    image: alpine:3.22\n    command: [\"sleep\", \"300\"]\n    stop_grace_period: 0s\n    networks: [xraykeeper-api]\n"
			file := filepath.Join(t.TempDir(), "docker-compose.yml")
			if err := os.WriteFile(file, []byte(compose+"networks:\n"+ours.Replace(networks)), 0o600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			run := func(args ...string) string {
				out, err := exec.CommandContext(ctx, "docker", append([]string{"compose", "-f", file}, args...)...).CombinedOutput() // #nosec G204 -- fixed test arguments
				if err != nil {
					t.Fatalf("docker compose %v: %v: %s", args, err, out)
				}
				return string(out)
			}
			t.Cleanup(func() {
				_ = exec.Command("docker", "compose", "-f", file, "down", "-v").Run() // #nosec G204 -- the project of this test
			})
			run("create")
			for _, service := range []string{"other", "agent", "xray"} {
				run("start", service)
			}
			if out := run("exec", "-T", "xray", "ip", "-4", "addr"); !strings.Contains(out, "198.51.100.2/29") {
				t.Fatalf("Xray has another address: %s", out)
			}
		})
	}
}
