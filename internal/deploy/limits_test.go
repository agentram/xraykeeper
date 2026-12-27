package deploy

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"xraykeeper/internal/model"
	"xraykeeper/internal/xraycfg"
)

var composeService = regexp.MustCompile(`(?m)^  ([a-z-]+):\n    image:`)

// services returns the text of each service of a compose file.
func services(compose string) map[string]string {
	compose, _, _ = strings.Cut(compose, "\nnetworks:\n")
	compose, _, _ = strings.Cut(compose, "\nvolumes:\n")
	out := map[string]string{}
	found := composeService.FindAllStringSubmatchIndex(compose, -1)
	for i, at := range found {
		end := len(compose)
		if i+1 < len(found) {
			end = found[i+1][0]
		}
		out[compose[at[2]:at[3]]] = compose[at[0]:end]
	}
	return out
}

func TestEveryContainerHasLimits(t *testing.T) {
	program := filepath.Join(t.TempDir(), "program")
	if err := os.WriteFile(program, []byte("program"), 0o600); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, role := range []string{model.ServerRoleVPN, model.ServerRoleProxy} {
		bundle, err := RenderBundle(Input{
			Server: model.Server{ID: 1, Name: "main", Role: role, Host: "192.0.2.10", Domain: "vpn.example.test", XrayVersion: "26.12.22",
				RealityPrivateKey: "key", RealityPublicKey: "key", RealityShortIDs: "abcd", RealityServerName: "www.example.com", RealityTarget: "www.example.com:443",
				EnabledProfiles: model.TransportProfileTLSSelfSNIWeb, PrimaryProfile: model.TransportProfileTLSSelfSNIWeb},
			ProxyRelay: &xraycfg.ProxyRelay{Closed: true}, ProxyGeoSitePath: program, ProxyGeoIPPath: program,
			CertificateRenewal: true, SubscriptionDelivery: role == model.ServerRoleVPN,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer CleanupBundle(bundle)
		for _, file := range []string{"docker-compose.yml", "docker-compose.monitoring.yml"} {
			raw, err := os.ReadFile(filepath.Join(bundle.Dir, file))
			if err != nil {
				t.Fatal(err)
			}
			for name, text := range services(string(raw)) {
				seen[name] = true
				for _, want := range []string{"    read_only: true\n", "    cap_drop:\n      - ALL\n", "    security_opt:\n      - no-new-privileges:true\n", "    pids_limit: "} {
					if strings.Count(text, want) != 1 {
						t.Errorf("%s, %s: %q is there %d times, want once", role, name, want, strings.Count(text, want))
					}
				}
				// Xray needs memory for each connection: a limit would disconnect everybody.
				if limited := strings.Contains(text, "    mem_limit: "); limited != (name != "xray") {
					t.Errorf("%s, %s: memory limit %v", role, name, limited)
				}
				// When the server runs out of memory, the VPN must be the last to stop.
				vpn := name == "xray" || name == "haproxy" || name == "xraykeeper-web"
				if first := strings.Contains(text, "    oom_score_adj: "); first == vpn {
					t.Errorf("%s, %s: stops before the VPN: %v", role, name, first)
				}
				// The raw connection log belongs to the user of Xray, and the agent erases it.
				if name == "xraykeeper-agent" && !strings.Contains(text, "    cap_add:\n      - DAC_OVERRIDE\n") {
					t.Errorf("%s: the agent cannot change the files of others", role)
				}
				if name == "prometheus" && (!strings.Contains(text, "--query.max-samples=5000000\n") || !strings.Contains(text, "--query.max-concurrency=4\n")) {
					t.Errorf("%s: a large query can take more memory than Prometheus has", role)
				}
				if strings.Contains(text, "oom_score_adj: -") || strings.Contains(text, "privileged:") {
					t.Errorf("%s, %s asks for more than a container has by default", role, name)
				}
			}
		}
	}
	for _, name := range []string{"xray", "xraykeeper-agent", "haproxy", "xraykeeper-web", "xraykeeper-delivery", CertificateContainer,
		"prometheus", "alertmanager", "xraykeeper-telegram-bot", "grafana", "node-exporter", "cadvisor"} {
		if !seen[name] {
			t.Errorf("%s was not checked, only %v", name, seen)
		}
	}
}
