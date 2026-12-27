package deploy

import (
	"archive/tar"
	"compress/gzip"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"xraykeeper/internal/monitor"
)

func TestPackMonitor(t *testing.T) {
	program := filepath.Join(t.TempDir(), "program")
	if err := os.WriteFile(program, []byte("program"), 0o755); err != nil {
		t.Fatal(err)
	}
	pack := func(config monitor.Config) MonitorPackage {
		t.Helper()
		pkg, err := PackMonitor(program, config)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pkg.Remove)
		return pkg
	}
	if _, err := PackMonitor(program, monitor.Config{Set: map[string]string{"from-a-newer-version": "1"}}); err == nil {
		t.Fatal("a limit that the program does not know was packed")
	}
	first, same := pack(monitor.Config{Label: "main"}), pack(monitor.Config{Label: "main"})
	other := pack(monitor.Config{Label: "main", Set: map[string]string{"disk": "20"}})
	if first.Mark != same.Mark || first.Mark == other.Mark {
		t.Fatalf("marks %s %s %s", first.Mark, same.Mark, other.Mark)
	}
	if info, err := os.Stat(first.Archive); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("archive %v, %v", info, err)
	}
	file, err := os.Open(other.Archive)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	gz, err := gzip.NewReader(file)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	for r := tar.NewReader(gz); ; {
		header, err := r.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(r)
		files[filepath.Base(header.Name)] = string(raw)
	}
	// Everything that the installation script takes out of the archive.
	for _, name := range []string{"xraykeeper-monitor", "config.json", "installed", factsService, factsTimer, monitorService} {
		if files[name] == "" {
			t.Errorf("%s is missing", name)
		}
	}
	if files["config.json"] != `{"label":"main","set":{"disk":"20"}}` || files["installed"] != other.Mark+"\n" {
		t.Fatalf("%q %q", files["config.json"], files["installed"])
	}
}

// The service has no rights, and the timer reads only this computer.
func TestMonitorUnitsStayClosed(t *testing.T) {
	for unit, lines := range map[string][]string{
		monitorService: {"User=xraykeeper-monitor", "CapabilityBoundingSet=\n", "NoNewPrivileges=yes", "ProtectSystem=strict", "-/opt/xraykeeper ", "-/run/docker.sock", "SocketBindDeny=1-65535"},
		factsService:   {"IPAddressDeny=any", "IPAddressAllow=localhost", "ProtectSystem=strict", "TimeoutStartSec=30"},
	} {
		for _, line := range lines {
			if !strings.Contains(monitorUnits[unit], line) {
				t.Errorf("%s has no %q", unit, line)
			}
		}
	}
}

func TestParseMonitorLook(t *testing.T) {
	look, err := ParseMonitorLook("SYSTEMD=1\nSERVICE=active\nTIMER=active\nDEPLOYED=1\nINSTALLED=abc\nOLD=xraykeeper-grafana \nNOW=1800000000\nSTATE=" +
		base64.StdEncoding.EncodeToString([]byte(`{"problems":[{"id":"disk","level":"critical","text":"a=b"}]}`)) + "\nEND=1\n")
	if err != nil || !look.Systemd || !look.Deployed || !look.Runs || look.Mark != "abc" || len(look.OldStack) != 1 || look.State == nil || look.State.Problems[0].Text != "a=b" || look.State.Problems[0].Level != monitor.Critical {
		t.Fatalf("%+v, %v", look, err)
	}
	if look, err = ParseMonitorLook("NOW=1800000000\nINSTALLED=\nOLD=\nSTATE=root:x:0:0\nEND=1\n"); err != nil || look.State != nil || look.Installed() {
		t.Fatalf("%+v, %v", look, err)
	}
	if _, err := ParseMonitorLook("NOW=1800000000\n"); err == nil {
		t.Fatal("an answer that was cut off counts")
	}
}
