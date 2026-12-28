package cli

import (
	"archive/tar"
	"compress/gzip"
	"encoding/base64"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The way of an operator with one server: turn delivery on, deploy, later turn it off and deploy again.
// The links never change, and at the end the server has the files from before.
func TestDeliveryNextToRealityFromTheCommandToTheServer(t *testing.T) {
	f := newUpdateFixture(t).installed()
	srv := f.server(t, f.main.ID)
	srv.Domain = "vpn.example.test"
	if err := f.app.store.UpdateServer(f.app.ctx, &srv); err != nil {
		t.Fatal(err)
	}
	upload := filepath.Join(t.TempDir(), "bundle.tgz")
	rest, _, _ := strings.Cut(os.Getenv("PATH"), string(os.PathListSeparator))
	dir := t.TempDir()
	script := "#!/bin/sh\ncase \"$*\" in *'tar --no-same-owner'*) cat > '" + upload + "';; esac\nexec '" + filepath.Join(rest, "ssh") + "' \"$@\"\n"
	if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte(script), 0o755); err != nil { // #nosec G306 -- a program of this test
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	chain := base64.StdEncoding.EncodeToString(testChain(srv.Domain, -24*time.Hour, 89*24*time.Hour))
	next := f.exec
	f.exec = func(host, cmd string) (string, bool) {
		switch {
		case strings.Contains(cmd, "CERT_END"):
			return "CERT_CHAIN=" + chain + "\nCERT_SERVED=" + chain + "\nCERT_END=1\n", true
		case strings.Contains(cmd, "DELIVERY_HEALTH"):
			return "DELIVERY_HEALTH=ok\nDELIVERY_SUB_CODE=404\n", true
		}
		return next(host, cmd)
	}

	run := func(args ...string) string {
		t.Helper()
		out, err := f.run(t, args...)
		if err != nil {
			t.Fatalf("%s: %v\n%s", args, err, out)
		}
		return out
	}
	deployed := func() map[string]string {
		t.Helper()
		_ = os.Remove(upload)
		run("deploy", "main")
		file, err := os.Open(upload)
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()
		unzipped, err := gzip.NewReader(file)
		if err != nil {
			t.Fatal(err)
		}
		files := map[string]string{}
		for archive := tar.NewReader(unzipped); ; {
			header, err := archive.Next()
			if err == io.EOF {
				return files
			}
			if err != nil {
				t.Fatal(err)
			}
			raw, err := io.ReadAll(archive)
			if err != nil {
				t.Fatal(err)
			}
			files[filepath.Clean(header.Name)] = string(raw)
		}
	}
	link := func() string { return run("user", "link", "--server", "main", "--username", "alice") }

	before, present := deployed(), link()
	said := run("server", "delivery", "main", "--enable")
	for _, want := range []string{"https://vpn.example.test", "all links stay as they are", "server certificate main", "deploy main"} {
		if !strings.Contains(said, want) {
			t.Errorf("the command does not say %q:\n%s", want, said)
		}
	}
	with := deployed()
	if !strings.Contains(with["docker-compose.yml"], "xraykeeper-delivery:") || !strings.Contains(with["xray/config.json"], `"full:vpn.example.test"`) {
		t.Errorf("no delivery on the server:\n%s\n%s", with["docker-compose.yml"], with["xray/config.json"])
	}
	if now := link(); now != present {
		t.Errorf("the link changed:\n%s\nbefore:\n%s", now, present)
	}
	run("server", "delivery", "main", "--disable")
	after := deployed()
	for _, name := range []string{"xray/config.json", "docker-compose.yml"} {
		if before[name] == "" || after[name] != before[name] {
			t.Errorf("%s after delivery:\n%s\nbefore:\n%s", name, after[name], before[name])
		}
	}
	if now := link(); now != present {
		t.Errorf("the link changed without delivery:\n%s", now)
	}
}
