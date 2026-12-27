//go:build !windows

package deploy

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"xraykeeper/internal/model"
	"xraykeeper/internal/xraycfg"
)

// The services of the server run as other users, so a strict umask on the computer of the operator must
// not reach their files, and a loose one must not open a secret.
func TestUmaskDoesNotChangeTheModesOfABundle(t *testing.T) {
	closed := map[string]os.FileMode{
		".env": 0o600, "xray/config.json": 0o600, "web/nginx.conf": 0o600, "monitoring/telegram-bot/link-config.json": 0o600,
		"monitoring/secrets/telegram_bot_token": 0o600, "monitoring/secrets/telegram_admin_token": 0o600,
		"delivery": 0o700, "delivery/bundles": 0o700, "delivery/invites": 0o700,
	}
	for _, role := range []string{model.ServerRoleVPN, model.ServerRoleProxy} {
		var first map[string]os.FileMode
		for _, umask := range []int{0o077, 0o022, 0} {
			modes := sentModes(t, role, umask)
			if len(modes) < 30 {
				t.Fatalf("%s: only %d entries", role, len(modes))
			}
			for name, mode := range modes {
				want, secret := closed[name]
				if name == "web/nginx.conf" && role == model.ServerRoleProxy {
					want, secret = 0, false
				}
				switch {
				case secret && mode != want:
					t.Errorf("%s with umask %03o: %s has %o, want %o", role, umask, name, mode, want)
				case !secret && mode != 0o644 && mode != 0o755:
					t.Errorf("%s with umask %03o: other users cannot read %s (%o)", role, umask, name, mode)
				}
			}
			if first == nil {
				first = modes
			} else if !maps.Equal(first, modes) {
				t.Errorf("%s: umask %03o changes the modes: %v, before %v", role, umask, modes, first)
			}
		}
	}
}

func sentModes(t *testing.T, role string, umask int) map[string]os.FileMode {
	t.Helper()
	defer syscall.Umask(syscall.Umask(umask))
	program := filepath.Join(t.TempDir(), "program")
	if err := os.WriteFile(program, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	profiles, delivery := "vless-reality-tcp-vision", false
	if role == model.ServerRoleVPN {
		profiles, delivery = "tls,xhttp-tls", true
	}
	bundle, err := RenderBundle(Input{
		Server: model.Server{ID: 1, Name: "main", Role: role, Host: "192.0.2.10", Domain: "vpn.example.test", XrayVersion: "26.12.22",
			RealityPrivateKey: "key", RealityPublicKey: "key", RealityShortIDs: "abcd", RealityServerName: "www.example.com", RealityTarget: "www.example.com:443",
			EnabledProfiles: profiles, PrimaryProfile: model.NormalizeTransportProfile(strings.Split(profiles, ",")[0])},
		ProxyRelay:           &xraycfg.ProxyRelay{Closed: true},
		SubscriptionDelivery: delivery, AgentBinaryPath: program, TelegramBotBinaryPath: program,
		ProxyGeoSitePath: program, ProxyGeoIPPath: program, TelegramClientsPDFSource: program, TelegramClientsRUPDFSource: program,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer CleanupBundle(bundle)
	archive := filepath.Join(t.TempDir(), "bundle.tgz")
	if err := createTarGz(archive, bundle.Dir); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(filepath.Join(bundle.Dir, "xray", "config.json")); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("umask %03o: the configuration on this computer: %v, %v", umask, info.Mode().Perm(), err)
	}
	file, err := os.Open(archive)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	unpacked, err := gzip.NewReader(file)
	if err != nil {
		t.Fatal(err)
	}
	modes := map[string]os.FileMode{}
	for reader := tar.NewReader(unpacked); ; {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			return modes
		}
		if err != nil {
			t.Fatal(err)
		}
		modes[strings.TrimSuffix(header.Name, "/")] = header.FileInfo().Mode().Perm()
	}
}

// The archive holds the keys of the server and of the users, and everybody can list the temporary folder.
func TestBundleArchiveIsClosedForOthers(t *testing.T) {
	old := syscall.Umask(0)
	defer syscall.Umask(old)
	archive, err := bundleArchive(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(archive)
	if info, err := os.Stat(archive); err != nil || info.Mode().Perm() != 0o600 || info.Size() == 0 {
		t.Fatalf("%v %v", info, err)
	}
}
