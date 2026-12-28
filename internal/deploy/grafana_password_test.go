package deploy

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestNewGrafanaPassword(t *testing.T) {
	random := regexp.MustCompile(`^[0-9a-f]{32}$`)
	for name, one := range map[string]struct {
		env, volumes string
		changes      bool
		want         string
	}{
		"new monitoring":             {"A=1\nGRAFANA_ADMIN_PASSWORD=change-me-now\nB=2\n", "xraykeeper_other", true, ""},
		"no line":                    {"A=1\nB=2\n", "", true, ""},
		"Grafana ran before":         {"A=1\nGRAFANA_ADMIN_PASSWORD=change-me-now\nB=2\n", "x\n" + grafanaVolume, false, ""},
		"set before the first start": {"A=1\nGRAFANA_ADMIN_PASSWORD=synthetic\nB=2\n", "", false, "synthetic"},
		"another volume with a tail": {"A=1\nGRAFANA_ADMIN_PASSWORD=change-me-now\nB=2\n", grafanaVolume + "-old", true, ""},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			write := func(file, text string, mode os.FileMode) {
				if err := os.WriteFile(filepath.Join(dir, file), []byte(text), mode); err != nil {
					t.Fatal(err)
				}
			}
			write("sudo", "#!/bin/sh\nexec \"$@\"\n", 0o755)
			write("docker", "#!/bin/sh\nprintf '%s\\n' '"+one.volumes+"'\n", 0o755)
			write(".env", one.env, 0o600)
			run := func() string {
				cmd := exec.Command("sh", "-c", strings.NewReplacer(RemoteDir, dir).Replace(NewGrafanaPasswordCommand()))
				cmd.Env = append(os.Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"))
				out, err := cmd.Output()
				if err != nil {
					t.Fatalf("%v: %s", err, out)
				}
				password, err := ParseNewGrafanaPassword(string(out))
				if err != nil {
					t.Fatal(err)
				}
				return password
			}
			password := run()
			raw, err := os.ReadFile(filepath.Join(dir, ".env"))
			if err != nil {
				t.Fatal(err)
			}
			if !one.changes {
				if password != one.want || string(raw) != one.env {
					t.Fatalf("password %q, file:\n%s", password, raw)
				}
				return
			}
			if !random.MatchString(password) || string(raw) != "A=1\nB=2\nGRAFANA_ADMIN_PASSWORD="+password+"\n" {
				t.Fatalf("password %q, file:\n%s", password, raw)
			}
			if again := run(); again != password {
				t.Errorf("a second run gave another password")
			}
			if info, err := os.Stat(filepath.Join(dir, ".env")); err != nil || info.Mode().Perm() != 0o600 {
				t.Errorf("%v %v", info.Mode(), err)
			}
		})
	}
	if _, err := ParseNewGrafanaPassword(grafanaPasswordEnv + "half"); err == nil {
		t.Error("an answer without its end is accepted")
	}
}
