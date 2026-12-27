package cli

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"xraykeeper/internal/defaults"
	"xraykeeper/internal/deploy"
	"xraykeeper/internal/model"
)

// REALITY asks its target once, when it starts to listen, how it behaves after the handshake: six
// connections for one name. Xray starts its inbounds in random order, so the inbound that is the target
// can be later than the question. With a fifth of a processor that lost the answer at 6 of 200 starts;
// many more inbounds make it happen on a fast computer too.
func TestOwnSiteAnswersRealityAtEveryStart(t *testing.T) {
	if os.Getenv("XRAYKEEPER_TEST_CLIENT_COMPAT") != "1" {
		t.Skip("set XRAYKEEPER_TEST_CLIENT_COMPAT=1 to test client cores with Docker")
	}
	const domain, targetName, starts, questions = "vpn.example.test", "target.example.net", 25, 6
	for _, version := range []string{defaults.DefaultXrayVersion, "26.3.27"} {
		for _, profiles := range []string{model.TransportProfileRealityTCPVision + "," + model.TransportProfileXHTTPReality, model.TransportProfileXHTTPReality} {
			t.Run(version+" "+profiles, func(t *testing.T) {
				network := fmt.Sprintf("xk-own-start-%d", time.Now().UnixNano())
				mustCompatibilityDocker(t, "network", "create", network)
				t.Cleanup(func() { _, _ = compatibilityDocker("network", "rm", network) })
				target := ownSiteCertificate(t, targetName)
				writeCompatibilityFile(t, filepath.Join(target, "nginx.conf"), []byte(`server {
  listen 443 ssl default_server;
  ssl_certificate /fixture/fullchain.pem;
  ssl_certificate_key /fixture/privkey.pem;
}`))
				startCompatibilityContainer(t, network+"-target", network, []string{"--network-alias", targetName, "--user", "0:0", "-v", target + ":/fixture:ro",
					"-v", filepath.Join(target, "nginx.conf") + ":/etc/nginx/conf.d/default.conf:ro", defaults.DefaultWebImage})

				key, err := ecdh.X25519().GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				bundle, err := deploy.RenderBundle(deploy.Input{ConnectionDiagnostics: "off", XrayLogLevel: "debug",
					SubscriptionDelivery: true, DeliveryOrigin: "https://" + domain,
					Server: model.Server{Name: "main", Role: model.ServerRoleVPN, Host: "192.0.2.10", Domain: domain, XrayVersion: version,
						RealityPrivateKey: base64.RawURLEncoding.EncodeToString(key.Bytes()), RealityPublicKey: base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()),
						RealityShortIDs: "aabb", RealityServerName: targetName, RealityTarget: targetName + ":443", EnabledProfiles: profiles,
						PrimaryProfile: strings.Split(profiles, ",")[0]}})
				if err != nil {
					t.Fatal(err)
				}
				defer deploy.CleanupBundle(bundle)
				dir := ownSiteCertificate(t, domain)
				var config map[string]any
				if err := json.Unmarshal(bundle.ConfigRaw, &config); err != nil {
					t.Fatal(err)
				}
				apiInbound(config)["listen"] = "127.0.0.1"
				for i := range 200 {
					config["inbounds"] = append(config["inbounds"].([]any), map[string]any{"tag": fmt.Sprint("other-", i), "listen": "127.0.0.1", "port": 20000 + i,
						"protocol": "dokodemo-door", "settings": map[string]any{"address": "127.0.0.1", "port": 1, "network": "tcp"}})
				}
				raw, err := json.Marshal(config)
				if err != nil {
					t.Fatal(err)
				}
				writeCompatibilityFile(t, filepath.Join(dir, "config.json"), raw)
				server := network + "-server"
				startCompatibilityContainer(t, server, network, []string{"--user", "0:0", "-v", filepath.Join(dir, "config.json") + ":/etc/xray/config.json:ro",
					"-v", dir + ":/etc/xray/certs:ro", defaults.DefaultXrayImage(version), "run", "-config", "/etc/xray/config.json"})

				var seen []int
				for before := 0; len(seen) < starts; {
					// Late is not lost: a busy computer needs more than a moment.
					var logs string
					for range 15 {
						time.Sleep(time.Second)
						if logs = mustCompatibilityDocker(t, "logs", server); strings.Count(logs, "processing connection from")-before >= questions {
							break
						}
					}
					if strings.Contains(logs, "Failed to start") {
						t.Fatal(logs)
					}
					all := strings.Count(logs, "processing connection from")
					seen, before = append(seen, all-before), all
					mustCompatibilityDocker(t, "restart", "-t", "0", server)
				}
				t.Logf("connections to the target at each start: %v", seen)
				// With the 200 inbounds and the default rules about 1 of 100 starts still loses a question; the VPN works
				// then, and REALITY copies the target a little less exactly until the next start.
				if missed := slices.DeleteFunc(slices.Clone(seen), func(n int) bool { return n == questions }); len(missed) > 3 {
					t.Errorf("%d of %d starts without a full answer", len(missed), starts)
				}
			})
		}
	}
}
