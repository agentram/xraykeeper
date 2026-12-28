package cli

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"xraykeeper/internal/defaults"
	"xraykeeper/internal/deploy"
	"xraykeeper/internal/model"
)

// Delivery behind REALITY: links that people have already work before, with and without delivery, in all
// clients and without the web service. A visitor sees the own site for the own domain only; for every
// other name, and without one, the server shows what it shows without delivery.
func TestOwnSiteBehindReality(t *testing.T) {
	if os.Getenv("XRAYKEEPER_TEST_CLIENT_COMPAT") != "1" {
		t.Skip("set XRAYKEEPER_TEST_CLIENT_COMPAT=1 to test client cores with Docker")
	}
	const domain, targetName = "vpn.example.test", "target.example.net"
	images := map[string]string{"sing-box": "ghcr.io/sagernet/sing-box:v1.14.11", "mihomo": "metacubex/mihomo:v1.19.35"}
	// The newest and the oldest Xray that a server can have.
	for _, version := range []string{defaults.DefaultXrayVersion, "26.3.27"} {
		t.Run(version, func(t *testing.T) {
			images["xray"] = defaults.DefaultXrayImage(version)
			network := fmt.Sprintf("xk-own-site-%d", time.Now().UnixNano())
			mustCompatibilityDocker(t, "network", "create", network)
			t.Cleanup(func() { _, _ = compatibilityDocker("network", "rm", network) })

			target := ownSiteCertificate(t, targetName)
			writeCompatibilityFile(t, filepath.Join(target, "nginx.conf"), []byte(`server {
  listen 443 ssl default_server;
  http2 on;
  ssl_protocols TLSv1.2 TLSv1.3;
  ssl_certificate /fixture/fullchain.pem;
  ssl_certificate_key /fixture/privkey.pem;
  location / { return 200 "the target\n"; }
}`))
			fixture := network + "-target"
			startCompatibilityContainer(t, fixture, network, []string{"--network-alias", targetName, "--user", "0:0", "-v", target + ":/fixture:ro",
				"-v", filepath.Join(target, "nginx.conf") + ":/etc/nginx/conf.d/default.conf:ro", defaults.DefaultWebImage})
			fixtureIP := strings.TrimSpace(mustCompatibilityDocker(t, "inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", fixture))

			key, err := ecdh.X25519().GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			srv := model.Server{Name: "main", Role: model.ServerRoleVPN, Host: "192.0.2.10", Domain: domain, XrayVersion: version,
				RealityPrivateKey: base64.RawURLEncoding.EncodeToString(key.Bytes()), RealityPublicKey: base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()),
				RealityShortIDs: "aabb", RealityServerName: targetName, RealityTarget: targetName + ":443", PrimaryProfile: model.TransportProfileRealityTCPVision,
				EnabledProfiles: model.TransportProfileRealityTCPVision + "," + model.TransportProfileXHTTPReality}
			user := model.User{Username: "alice", UUID: "11111111-1111-1111-1111-111111111111", Email: "alice@example.net", Enabled: true}
			dir := ownSiteCertificate(t, domain)
			configPath, webPath := filepath.Join(dir, "config.json"), filepath.Join(dir, "nginx.conf")
			render := func(delivery bool) {
				t.Helper()
				bundle, err := deploy.RenderBundle(deploy.Input{Server: srv, Users: []model.User{user},
					ConnectionDiagnostics: "off", SubscriptionDelivery: delivery, DeliveryOrigin: "https://" + domain})
				if err != nil {
					t.Fatal(err)
				}
				defer deploy.CleanupBundle(bundle)
				var config map[string]any
				if err := json.Unmarshal(bundle.ConfigRaw, &config); err != nil {
					t.Fatal(err)
				}
				// VPN users do not reach private addresses, and only the page that the clients open is on one.
				page := []string{fixtureIP + "/32"}
				routing := config["routing"].(map[string]any)
				routing["rules"] = append([]any{map[string]any{"ip": page, "outboundTag": "direct"}}, routing["rules"].([]any)...)
				for _, item := range config["outbounds"].([]any) {
					if outbound := item.(map[string]any); outbound["tag"] == "direct" {
						settings := outbound["settings"].(map[string]any)
						for _, name := range []string{"firewall", "finalRules"} { // see internal/xraycfg
							if closed, ok := settings[name].([]any); ok {
								settings[name] = append([]any{map[string]any{"action": "allow", "ip": page}}, closed...)
							}
						}
					}
				}
				apiInbound(config)["listen"] = "127.0.0.1"
				raw, err := json.Marshal(config)
				if err != nil {
					t.Fatal(err)
				}
				writeCompatibilityFile(t, configPath, raw)
				if delivery {
					web, err := os.ReadFile(filepath.Join(bundle.Dir, "web", "nginx.conf"))
					if err != nil {
						t.Fatal(err)
					}
					writeCompatibilityFile(t, webPath, web)
				}
			}
			render(false)
			server := network + "-server"
			startCompatibilityContainer(t, server, network, []string{"--network-alias", domain, "--user", "0:0", "-p", "127.0.0.1::443", "-v", configPath + ":/etc/xray/config.json:ro",
				"-v", dir + ":/etc/xray/certs:ro", images["xray"], "run", "-config", "/etc/xray/config.json"})

			links := map[string]string{}
			for _, profile := range srv.NormalizedEnabledProfiles() {
				if links[profile], err = buildUserProfileLink(srv, user, profile, userLinkOptions{fingerprint: "firefox"}); err != nil {
					t.Fatal(err)
				}
			}
			clients := map[string]string{}
			for _, c := range [][2]string{{"xray", model.TransportProfileRealityTCPVision}, {"sing-box", model.TransportProfileRealityTCPVision},
				{"mihomo", model.TransportProfileRealityTCPVision}, {"xray", model.TransportProfileXHTTPReality}, {"mihomo", model.TransportProfileXHTTPReality}} {
				core, format := c[0], ""
				var config []byte
				var command []string
				if core != "sing-box" {
					format = "-profile"
					config, command = compatibilityProfile(t, core, links[c[1]])
				} else {
					config, command = compatibilityClientConfig(t, core, links[c[1]])
				}
				file := filepath.Join(t.TempDir(), "client.json")
				writeCompatibilityFile(t, file, config)
				name := fmt.Sprintf("%s-%s-%s", network, core, c[1])
				startCompatibilityContainer(t, name, network, append([]string{"--user", "0:0", "-p", "127.0.0.1::1080", "-v", file + ":/config.json:ro", images[core]}, command...))
				clients[core+format+" "+c[1]] = strings.TrimSpace(mustCompatibilityDocker(t, "port", name, "1080"))
			}
			open := func(proxy string) error {
				transport := &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "socks5", Host: proxy}), TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} // #nosec G402 -- a page of this test
				defer transport.CloseIdleConnections()
				response, err := (&http.Client{Transport: transport, Timeout: 5 * time.Second}).Get("https://" + fixtureIP + "/")
				if err != nil {
					return err
				}
				defer response.Body.Close()
				if body, err := io.ReadAll(response.Body); err != nil || string(body) != "the target\n" {
					return fmt.Errorf("%q: %w", body, err)
				}
				return nil
			}
			checkClients := func(state string) {
				t.Helper()
				for name, proxy := range clients {
					var err error
					for range 5 {
						if err = open(proxy); err == nil {
							break
						}
						time.Sleep(time.Second)
					}
					for range 5 {
						if err == nil {
							err = open(proxy)
						}
					}
					if err != nil {
						logs, _ := compatibilityDocker("logs", "--tail", "20", server)
						t.Errorf("%s: %s: %v\n%s", state, name, err, logs)
					}
				}
			}
			// see returns what a visitor gets who asks for a name: the certificate, the protocol and the page.
			see := func(name string, version uint16) string {
				t.Helper()
				address := strings.TrimSpace(mustCompatibilityDocker(t, "port", server, "443"))
				config := &tls.Config{ServerName: name, InsecureSkipVerify: true, MinVersion: tls.VersionTLS12, MaxVersion: version, NextProtos: []string{"http/1.1"}} // #nosec G402 -- the certificate is compared
				conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", address, config)
				if err != nil {
					return err.Error()
				}
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				fmt.Fprint(conn, "GET / HTTP/1.1\r\nHost: "+domain+"\r\nConnection: close\r\n\r\n")
				page, _ := io.ReadAll(conn)
				_, body, _ := bytes.Cut(page, []byte("\r\n\r\n"))
				state := conn.ConnectionState()
				return fmt.Sprintf("%s %x %s %s", state.PeerCertificates[0].DNSNames, state.Version, state.NegotiatedProtocol, body)
			}
			visitors := func() (seen []string) {
				t.Helper()
				for _, name := range []string{targetName, "", "other.example.org", "www." + domain} {
					for _, version := range []uint16{tls.VersionTLS13, tls.VersionTLS12} {
						answer := see(name, version)
						if !strings.Contains(answer, "the target") {
							t.Errorf("a visitor who asks for %q sees %s", name, answer)
						}
						seen = append(seen, answer)
					}
				}
				return seen
			}

			checkClients("without delivery")
			before := visitors()

			render(true)
			site := t.TempDir()
			if err := os.WriteFile(filepath.Join(site, "index.html"), []byte("the own site\n"), 0o644); err != nil { // #nosec G306 -- nginx reads it
				t.Fatal(err)
			}
			if err := os.Chmod(site, 0o755); err != nil { // #nosec G302 -- nginx reads it
				t.Fatal(err)
			}
			web := network + "-web"
			startCompatibilityContainer(t, web, network, []string{"--network-alias", "xraykeeper-web", "-v", webPath + ":/etc/nginx/conf.d/default.conf:ro",
				"-v", site + ":/usr/share/nginx/html:ro", defaults.DefaultWebImage})
			mustCompatibilityDocker(t, "restart", server)
			checkClients("with delivery")
			if got := visitors(); strings.Join(got, "\n") != strings.Join(before, "\n") {
				t.Errorf("other names show\n%s\nbefore:\n%s", strings.Join(got, "\n"), strings.Join(before, "\n"))
			}
			for _, name := range []string{domain, strings.ToUpper(domain)} {
				if got := see(name, tls.VersionTLS13); !strings.Contains(got, "["+domain+"]") || !strings.Contains(got, "the own site") {
					t.Errorf("the domain %s shows %s", name, got)
				}
			}

			mustCompatibilityDocker(t, "stop", "-t", "1", web)
			checkClients("with the web service stopped")
			if got := visitors(); strings.Join(got, "\n") != strings.Join(before, "\n") {
				t.Errorf("with the web service stopped other names show\n%s", strings.Join(got, "\n"))
			}
			mustCompatibilityDocker(t, "restart", server)
			checkClients("after a restart without the web service")

			render(false)
			mustCompatibilityDocker(t, "restart", server)
			checkClients("after delivery was turned off")
			if got := visitors(); strings.Join(got, "\n") != strings.Join(before, "\n") {
				t.Errorf("after delivery was turned off other names show\n%s", strings.Join(got, "\n"))
			}
		})
	}
}

func ownSiteCertificate(t *testing.T, name string) string {
	t.Helper()
	dir, err := writeValidationCertificate(name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}
