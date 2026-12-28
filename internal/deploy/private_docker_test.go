package deploy

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"xraykeeper/internal/defaults"
	"xraykeeper/internal/model"
	"xraykeeper/internal/xraycfg"
)

const privateTestUser = "11111111-1111-1111-1111-111111111111"

func docker(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("docker", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("docker %s: %v: %s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

// TestPrivateAddressesWithDocker sends real traffic of a VPN user to everything on a server that is not
// for users. It runs on the first supported Xray, which has no filter of its own, on one with the filter
// under its first name, and on the default one.
func TestPrivateAddressesWithDocker(t *testing.T) {
	if os.Getenv("XRAYKEEPER_TEST_DOCKER") != "1" {
		t.Skip("set XRAYKEEPER_TEST_DOCKER=1 to run the Docker regression")
	}
	dir, err := os.MkdirTemp("", "xraykeeper-private-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o755); err != nil { // the user of the Xray image reads the configurations
		t.Fatal(err)
	}
	build := exec.Command("go", "build", "-o", filepath.Join(dir, "echo"), "./testdata/echo")
	build.Env = append(os.Environ(), "GOOS=linux", "CGO_ENABLED=0", "GOARCH="+docker(t, "version", "--format", "{{.Server.Arch}}"))
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build the test service: %v: %s", err, out)
	}

	// The networks of a server, and one with an address that is not private: the Internet of the test.
	prefix := fmt.Sprintf("xk-private-%d", os.Getpid())
	private, api, public := prefix+"_xraykeeper-net", prefix+"-api", prefix+"-public"
	for _, args := range [][]string{{private}, {"--internal", "--subnet", "192.0.2.0/29", api}, {"--subnet", "192.31.196.0/29", public}} {
		docker(t, append([]string{"network", "create"}, args...)...)
		t.Cleanup(func() { _, _ = exec.Command("docker", "network", "rm", args[len(args)-1]).CombinedOutput() })
	}
	start := func(name string, args ...string) {
		t.Helper()
		docker(t, append([]string{"run", "-d", "--name", prefix + "-" + name}, args...)...)
		t.Cleanup(func() { _, _ = exec.Command("docker", "rm", "-f", prefix+"-"+name).CombinedOutput() })
	}
	image := defaults.DefaultAgentImage
	echo := func(name string, args []string, command ...string) {
		t.Helper()
		start(name, append(append(args, "-v", filepath.Join(dir, "echo")+":/echo:ro", "--entrypoint", "/echo", image, name), command...)...)
	}
	addressIn := func(name, network string) string {
		return docker(t, "inspect", "--format", fmt.Sprintf("{{(index .NetworkSettings.Networks %q).IPAddress}}", network), prefix+"-"+name)
	}
	echo("agent", []string{"--network", private, "--network-alias", "xraykeeper-agent"}, ":9090")
	echo("haproxy", []string{"--network", private, "--network-alias", "haproxy"}, ":8404")
	agent, haproxy := addressIn("agent", private), addressIn("haproxy", private)
	gateway := docker(t, "network", "inspect", "--format", "{{(index .IPAM.Config 0).Gateway}}", private)
	echo("gateway", []string{"--network", "host"}, gateway+":19555")
	echo("site", []string{"--network", public, "--ip", "192.31.196.3"}, ":80")
	// A public name with a private address, which anybody can make.
	echo("dns", []string{"--network", private}, ":80", agent)
	resolver := addressIn("dns", private)

	type target struct{ name, network, address string }
	closed := []target{}
	for _, network := range []string{"tcp", "udp"} {
		closed = append(closed,
			target{"agent", network, agent + ":9090"},
			target{"agent by name", network, "xraykeeper-agent:9090"},
			target{"agent by a public name", network, "public.example.com:9090"},
			target{"HAProxy statistics", network, haproxy + ":8404"},
			target{"HAProxy statistics by name", network, "haproxy:8404"},
			target{"Docker gateway", network, gateway + ":19555"},
			target{"metadata service", network, "169.254.169.254:80"},
			target{"loopback", network, "127.0.0.1:19556"},
		)
	}
	closed = append(closed, target{"Xray API", "tcp", APIAddress + ":10085"}, target{"Xray API by name", "tcp", "xray:10085"})
	open := []target{{"Internet", "tcp", "192.31.196.3:80"}, {"Internet", "udp", "192.31.196.3:80"}}

	// One port of the client leads to one target.
	client := map[string]any{"log": map[string]any{"loglevel": "none"}, "outbounds": []any{map[string]any{"protocol": "vless", "settings": map[string]any{
		"vnext": []any{map[string]any{"address": "vpn", "port": 443, "users": []any{map[string]any{"id": privateTestUser, "encryption": "none"}}}}}}}}
	var inbounds []any
	for i, to := range append(slices.Clone(closed), open...) {
		host, port, _ := strings.Cut(to.address, ":")
		var number int
		_, _ = fmt.Sscan(port, &number)
		inbounds = append(inbounds, map[string]any{"protocol": "dokodemo-door", "listen": "127.0.0.1", "port": 20000 + i,
			"settings": map[string]any{"address": host, "port": number, "network": to.network}})
	}
	client["inbounds"] = inbounds
	write := func(name string, value any) string {
		t.Helper()
		raw, err := json.Marshal(value)
		if err == nil {
			err = os.WriteFile(filepath.Join(dir, name), raw, 0o644)
		}
		if err != nil {
			t.Fatal(err)
		}
		return filepath.Join(dir, name) + ":/etc/xray/config.json:ro"
	}
	clientConfig := write("client.json", client)

	const clientImage = "ghcr.io/xtls/xray-core:26.3.27"
	const plain, minimal, noRules, onlyRouting, onlyOutbound = "profile off", "profile minimal", "without the rules", "only routing", "only the outbound"
	for _, version := range []string{"26.3.27", "26.7.28", defaults.DefaultXrayVersion} {
		for _, mode := range []string{plain, minimal, noRules, onlyRouting, onlyOutbound} {
			if version == "26.3.27" && (mode == onlyRouting || mode == onlyOutbound) {
				continue // it has one layer
			}
			t.Run(version+" "+mode, func(t *testing.T) {
				spec := xraycfg.Spec{Role: model.ServerRoleVPN, XrayVersion: version, RealityPrivateKey: "priv", RealityServerName: "www.example.com", RealityTarget: "www.example.com:443",
					ShortIDs: []string{"abcd1234"}, SecurityProfile: xraycfg.SecurityProfileOff, APIListen: APIAddress, APIPort: 10085, LogLevel: "warning",
					Users: []model.User{{Username: "user", UUID: privateTestUser, Email: "user@example.com", Enabled: true}}}
				if mode == minimal {
					spec.SecurityProfile, spec.ThreatDNSServers = xraycfg.SecurityProfileMinimal, []string{resolver}
				}
				raw, err := xraycfg.RenderServerJSON(spec)
				if err != nil {
					t.Fatal(err)
				}
				var config map[string]any
				if err := json.Unmarshal(raw, &config); err != nil {
					t.Fatal(err)
				}
				openTestInbound(config)
				removePrivateRules(config, mode == noRules || mode == onlyOutbound, mode == noRules || mode == onlyRouting)

				name, xray := "xray", "ghcr.io/xtls/xray-core:"+version
				defer func() {
					for _, part := range []string{"client", "metadata", "loopback", name} {
						_, _ = exec.Command("docker", "rm", "-f", prefix+"-"+part).CombinedOutput()
					}
				}()
				docker(t, "create", "--name", prefix+"-"+name, "--network", private, "--network-alias", "xray", "-v", write("server.json", config), xray, "run", "-config", "/etc/xray/config.json")
				docker(t, "network", "connect", "--ip", APIAddress, api, prefix+"-"+name)
				docker(t, "network", "connect", "--alias", "vpn", public, prefix+"-"+name)
				docker(t, "start", prefix+"-"+name)
				// The metadata service of a provider, seen from Xray.
				docker(t, "run", "-d", "--name", prefix+"-metadata", "--network", "container:"+prefix+"-"+name, "--cap-add", "NET_ADMIN", "-v", filepath.Join(dir, "echo")+":/echo:ro",
					image, "sh", "-c", "ip addr add 169.254.169.254/32 dev lo && exec /echo metadata 169.254.169.254:80")
				docker(t, "run", "-d", "--name", prefix+"-loopback", "--network", "container:"+prefix+"-"+name, "-v", filepath.Join(dir, "echo")+":/echo:ro", image, "/echo", "loopback", "127.0.0.1:19556")
				docker(t, "run", "-d", "--name", prefix+"-client", "--network", public, "-v", clientConfig, "-v", filepath.Join(dir, "echo")+":/echo:ro", clientImage, "run", "-config", "/etc/xray/config.json")

				ask := func(i int, to target) string {
					out, _ := exec.Command("docker", "exec", prefix+"-client", "/echo", "ask", to.network, fmt.Sprintf("127.0.0.1:%d", 20000+i)).CombinedOutput()
					return strings.TrimSpace(string(out))
				}
				for i, to := range open {
					var answer string
					for range 10 {
						if answer = ask(len(closed)+i, to); strings.HasPrefix(answer, "answer:") {
							break
						}
						time.Sleep(500 * time.Millisecond)
					}
					if !strings.HasPrefix(answer, "answer:") {
						t.Fatalf("%s over %s does not work: %s\n%s", to.name, to.network, answer, docker(t, "logs", prefix+"-"+name))
					}
				}
				// A closed target answers only with a timeout, so all are asked at once.
				answers := make([]string, len(closed))
				var asked sync.WaitGroup
				for i, to := range closed {
					if to.name == "agent by a public name" && mode != minimal {
						continue // only this profile has the DNS server with that name
					}
					asked.Go(func() { answers[i] = ask(i, to) })
				}
				asked.Wait()
				var reached []string
				for i, to := range closed {
					if strings.HasPrefix(answers[i], "answer:") {
						reached = append(reached, to.name+" over "+to.network)
					}
				}
				switch {
				case mode == noRules && version == "26.3.27":
					// Without this the test could pass because nothing works.
					for _, to := range closed {
						if want := to.name + " over " + to.network; to.name != "agent by a public name" && to.name != "Xray API by name" && !slices.Contains(reached, want) {
							t.Errorf("%s cannot be reached without the rules, so the test proves nothing", want)
						}
					}
				case mode == noRules:
					t.Logf("the own filter of Xray %s leaves open: %q", version, reached)
				case mode == onlyRouting:
					for _, name := range reached {
						if !strings.Contains(name, "by name") {
							t.Errorf("routing lets a user reach %s", name)
						}
					}
				case len(reached) > 0:
					t.Errorf("a user reaches %q", reached)
				}
			})
		}
	}
}

// openTestInbound takes REALITY away, which needs a real site.
func openTestInbound(config map[string]any) {
	for _, item := range config["inbounds"].([]any) {
		inbound := item.(map[string]any)
		if inbound["protocol"] != "vless" {
			continue
		}
		inbound["streamSettings"] = map[string]any{"network": "tcp"}
		for _, user := range inbound["settings"].(map[string]any)["clients"].([]any) {
			delete(user.(map[string]any), "flow")
		}
	}
}

func removePrivateRules(config map[string]any, routing, outbound bool) {
	if routing {
		section := config["routing"].(map[string]any)
		section["domainStrategy"] = "AsIs"
		section["rules"] = slices.DeleteFunc(section["rules"].([]any), func(rule any) bool { return rule.(map[string]any)["outboundTag"] == "block" })
	}
	if outbound {
		for _, item := range config["outbounds"].([]any) {
			if settings, ok := item.(map[string]any)["settings"].(map[string]any); ok {
				delete(settings, "finalRules")
				delete(settings, "firewall")
			}
		}
	}
}
