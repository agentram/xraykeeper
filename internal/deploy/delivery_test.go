package deploy

import (
	"archive/tar"
	"compress/gzip"
	"io"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"xraykeeper/internal/model"
)

func renderDeliveryBundle(t *testing.T, profiles string, delivery bool) (compose, nginx string, dir string) {
	t.Helper()
	bundle, err := RenderBundle(Input{
		Server: model.Server{
			Name: "vpn-a", XrayVersion: "26.3.27", Domain: "vpn-a.example.net",
			PrimaryProfile: strings.Split(profiles, ",")[0], EnabledProfiles: profiles,
			RealityPrivateKey: "priv", RealityPublicKey: "pub", RealityShortIDs: "abcd",
			RealityServerName: "www.example.net", RealityTarget: "www.example.net:443",
		},
		Users:                []model.User{{Username: "alice", Email: "alice@global", UUID: "11111111-1111-1111-1111-111111111111", Enabled: true}},
		SubscriptionDelivery: delivery, DeliveryOrigin: "https://VPN-a.example.net",
	})
	if err != nil {
		t.Fatalf("render bundle: %v", err)
	}
	t.Cleanup(func() { CleanupBundle(bundle) })
	raw, err := os.ReadFile(filepath.Join(bundle.Dir, "docker-compose.yml"))
	if err != nil {
		t.Fatal(err)
	}
	web, _ := os.ReadFile(filepath.Join(bundle.Dir, "web", "nginx.conf"))
	return string(raw), string(web), bundle.Dir
}

func TestRenderBundleSubscriptionDelivery(t *testing.T) {
	compose, nginx, dir := renderDeliveryBundle(t, model.TransportProfileTLSSelfSNIWeb, true)
	for _, want := range []string{
		"xraykeeper-delivery:",
		`"delivery", "--listen", "127.0.0.1:8088"`,
		`network_mode: "service:xraykeeper-web"`,
		"./delivery/bundles:/srv/delivery/bundles:ro",
		"./delivery/invites:/srv/delivery/invites\n",
	} {
		if !strings.Contains(compose, want) {
			t.Fatalf("compose misses %q:\n%s", want, compose)
		}
	}
	if !strings.Contains(nginx, "    try_files $uri $uri/ @delivery;\n") || strings.Contains(nginx, "/index.html") {
		t.Fatalf("an unknown page is not answered by the delivery service:\n%s", nginx)
	}
	for _, name := range []string{"/sub/", "/activate", "/device/", "/health"} {
		if strings.Contains(nginx, name) {
			t.Fatalf("%s is treated apart from an unknown page:\n%s", name, nginx)
		}
	}
	if !strings.Contains(compose, "    environment:\n      XRAYKEEPER_DELIVERY_PUBLIC_URL: \"https://vpn-a.example.net\"\n    read_only: true\n") {
		t.Fatalf("the subscription page does not learn its public address:\n%s", compose)
	}
	for _, sub := range []string{"bundles", "invites"} {
		info, err := os.Stat(filepath.Join(dir, "delivery", sub))
		if err != nil || info.Mode().Perm() != 0o700 {
			t.Fatalf("delivery/%s: %v %v", sub, info, err)
		}
	}
}

func TestRenderBundleDeliveryOrigin(t *testing.T) {
	if text := string(injectSubscriptionDelivery([]byte("  # XRAYKEEPER_CAMOUFLAGE_WEB_SERVICE\n"), "")); strings.Contains(text, "PUBLIC_URL") || strings.Contains(text, "DELIVERY_ENVIRONMENT") {
		t.Fatalf("an unknown address is rendered:\n%s", text)
	}
	_, err := RenderBundle(Input{Server: model.Server{Name: "vpn-a", XrayVersion: "26.3.27", Domain: "vpn-a.example.net",
		PrimaryProfile: model.TransportProfileTLSSelfSNIWeb, EnabledProfiles: model.TransportProfileTLSSelfSNIWeb},
		SubscriptionDelivery: true, DeliveryOrigin: "https://a.example\"\n      X: ${Y}"})
	if err == nil || !strings.Contains(err.Error(), "public address") {
		t.Fatalf("a wrong address is rendered: %v", err)
	}
}

func TestRenderBundleWithoutSubscriptionDelivery(t *testing.T) {
	compose, nginx, dir := renderDeliveryBundle(t, model.TransportProfileTLSSelfSNIWeb, false)
	if strings.Contains(compose, "xraykeeper-delivery") || strings.Contains(nginx, "delivery") {
		t.Fatal("delivery rendered without being enabled")
	}
	if _, err := os.Stat(filepath.Join(dir, "delivery")); !os.IsNotExist(err) {
		t.Fatal("delivery directories rendered without delivery")
	}
}

// REALITY needs its target for every connection of a user, so the VPN must not wait for the web service.
func TestRenderBundleDeliveryBehindReality(t *testing.T) {
	const reality = model.TransportProfileRealityTCPVision
	compose, nginx, dir := renderDeliveryBundle(t, reality, true)
	for _, want := range []string{"xraykeeper-web:", "xraykeeper-delivery:", ":/etc/xray/certs:ro"} {
		if !strings.Contains(compose, want) {
			t.Errorf("compose misses %q:\n%s", want, compose)
		}
	}
	if strings.Count(compose, "      - xraykeeper-web\n") != 1 /* delivery itself */ || !strings.Contains(nginx, "@delivery") {
		t.Errorf("compose:\n%s\nnginx:\n%s", compose, nginx)
	}
	config, err := os.ReadFile(filepath.Join(dir, "xray", "config.json"))
	if err != nil || !strings.Contains(string(config), `"own-site"`) {
		t.Errorf("no own site in Xray: %v", err)
	}
	compose, nginx, dir = renderDeliveryBundle(t, reality, false)
	config, err = os.ReadFile(filepath.Join(dir, "xray", "config.json"))
	if err != nil || nginx != "" || strings.Contains(compose, "xraykeeper-web:") || strings.Contains(compose, "/etc/xray/certs") || strings.Contains(string(config), "own-site") {
		t.Errorf("parts of the own site without delivery: %v\n%s", err, compose)
	}
}

// Without REALITY or TLS on 443 there is nothing to serve delivery from. Dropping it from the
// bundle would leave pushes and subscription URLs pointing at a server that no longer answers.
func TestRenderBundleRefusesDeliveryWithoutAProfileFor443(t *testing.T) {
	for _, tc := range []struct {
		name string
		srv  model.Server
	}{
		{"plain XHTTP only", model.Server{
			Name: "vpn-a", XrayVersion: "26.3.27", Domain: "vpn-a.example.net",
			PrimaryProfile: model.TransportProfilePlainXHTTP, EnabledProfiles: model.TransportProfilePlainXHTTP,
		}},
		{"HA proxy", model.Server{Name: "edge", Role: model.ServerRoleProxy, Domain: "edge.example.net"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bundle, err := RenderBundle(Input{Server: tc.srv, SubscriptionDelivery: true})
			if err == nil {
				CleanupBundle(bundle)
				t.Fatal("delivery was dropped from the bundle without an error")
			}
			if !strings.Contains(err.Error(), "subscription delivery on "+tc.srv.Name) {
				t.Fatalf("error does not name the delivery problem: %v", err)
			}
		})
	}
}

func TestArchiveHasServerPathsAndModes(t *testing.T) {
	dir := t.TempDir()
	want := map[string]int64{"agent": 0o755, "agent/xraykeeper-agent": 0o755, "xray": 0o755, "xray/config.json": 0o600, "docker-compose.yml": 0o644}
	for name := range want {
		if path := filepath.Join(dir, filepath.FromSlash(name)); filepath.Ext(name) != "" || strings.Contains(name, "/") {
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
			// Windows reports 0666 for every file, a strict umask leaves 0600.
			if err := os.WriteFile(path, []byte("x"), 0o666); err != nil {
				t.Fatal(err)
			}
		}
	}
	archive := filepath.Join(t.TempDir(), "bundle.tgz")
	if err := createTarGz(archive, dir); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(archive)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	packed, err := gzip.NewReader(file)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int64{}
	for reader := tar.NewReader(packed); ; {
		header, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		got[strings.TrimSuffix(header.Name, "/")] = header.Mode & 0o777
	}
	if !maps.Equal(got, want) {
		t.Errorf("archive %v, want %v", got, want)
	}
}
