package deploy

import (
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"xraykeeper/internal/monitor"
)

func TestParseOldMonitoring(t *testing.T) {
	id := func(letter string) string { return "sha256:" + strings.Repeat(letter, 64) }
	answer := `OTHER /xraykeeper-xray 1234 exited 2026-10-01T08:00:00Z
CONTAINER xraykeeper-grafana
CONTAINER xraykeeper-cadvisor
MEMORY xraykeeper-grafana 1.5GiB / 2GiB
MEMORY xraykeeper-cadvisor 512KiB / 512MiB
IMAGE ` + id("a") + ` 800 goes grafana/grafana:1@` + id("f") + `
IMAGE ` + id("a") + ` 800 found mirror.example.test/grafana:1
IMAGE ` + id("b") + ` 70 goes cadvisor:1
IMAGE $(reboot) 70 goes cadvisor:1
VOLUME xraykeeper_xraykeeper-grafana-data 2026-10-01T10:00:00+02:00 12
VOLUME xraykeeper_xraykeeper-prometheus-data 2026-10-01T08:00:00Z
TOKEN
`
	if _, err := ParseOldMonitoring(answer); err == nil {
		t.Fatal("an answer without its end")
	}
	old, err := ParseOldMonitoring(answer + "END\n")
	if err != nil || len(old.Containers) != 2 || old.Memory != 3<<29+512<<10 || !old.Token || old.Others["xraykeeper-xray"] != (OtherContainer{ID: "1234", Status: "exited", Started: "2026-10-01T08:00:00Z"}) {
		t.Fatalf("%+v, %v", old, err)
	}
	if going := old.Going(); len(old.Images) != 2 || len(going) != 1 || going[0].Name != "cadvisor:1" {
		t.Fatalf("%+v", old.Images)
	}
	if len(old.History) != 2 || old.History[0].MB != 12 || !old.History[0].Created.Equal(time.Date(2026, 10, 1, 8, 0, 0, 0, time.UTC)) {
		t.Fatalf("%+v", old.History)
	}
}

// falseDocker answers from a list of containers: name, project and whether it runs a single command. It knows two
// images, and a file "down" makes it fail.
const falseDocker = `#!/bin/sh
[ ! -e "$HOST/down" ] || exit 1
case "$*" in
"ps -aq") echo 1 ;;
"ps -a"*)
  while read -r name project single; do
    case "$*" in *project=xraykeeper*) [ "$project" = xraykeeper ] || continue ;; esac
    case "$*" in *oneoff=False*) [ "$single" = no ] || continue ;; esac
    echo "$name"
  done <"$HOST/containers" ;;
"inspect -f OTHER "*) shift 3; for name; do echo "OTHER /$name id running 2026-12-01T00:00:00Z a b"; done ;;
"inspect -f {{range .Mounts}}"*) echo ` + conntrackDir + ` ;;
"inspect -f {{.Image}} {{.Config.Image}} "*) echo "$ID reg.test/old:1" ;;
"image inspect -f {{.Id}} -- reg.test/grafana:1@sha256:1") echo "$OTHER" ;;
"image inspect -f {{.Id}}"*) echo "$*" >>"$HOST/unknown"; exit 1 ;;
"image inspect -f {{.Size}}"*) echo "5 1" ;;
"stop "* | "rm "*) echo "$*" >>"$HOST/done" ;;
*) exit 1 ;;
esac
`

// onFalseHost runs a command with the false Docker and the folders of a server in dir.
func onFalseHost(t *testing.T, dir, command string) (string, error) {
	t.Helper()
	bin := t.TempDir()
	for name, text := range map[string]string{"docker": falseDocker, "sudo": "#!/bin/sh\n[ \"$1\" != -n ] || shift\nexec \"$@\"\n", "timeout": "#!/bin/sh\nshift\nexec \"$@\"\n"} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(text), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command("sh", "-c", strings.NewReplacer("/opt/", dir+"/", monitor.ConfigDir, dir+"/small").Replace(command))
	cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "HOST="+dir, "ID=sha256:"+strings.Repeat("a", 64), "OTHER=sha256:"+strings.Repeat("b", 64))
	out, err := cmd.Output()
	return string(out), err
}

func writeHost(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, text := range files {
		name = filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestOldMonitoringCommandsTouchOnlyTheirOwn(t *testing.T) {
	dir := t.TempDir()
	writeHost(t, dir, map[string]string{
		"containers": "xraykeeper-grafana xraykeeper no\nxraykeeper-alertmanager xraykeeper no\nxraykeeper-cadvisor theirs no\nxraykeeper-xray xraykeeper no\nxraykeeper-xray-run-1 xraykeeper yes\ntheirs - no\n",
		// The record can have the name of an image without its digest.
		strings.TrimPrefix(imageRecord, "/opt/"):           "found reg.test/grafana:1\n",
		"xraykeeper/.env":                                  "GRAFANA_IMAGE=\"reg.test/grafana:1@sha256:1\"\r\nPROMETHEUS_IMAGE=$(touch " + dir + "/ran) *\nCADVISOR_IMAGE=-h\n",
		"xraykeeper/monitoring/secrets/telegram_bot_token": "12:secret\n",
		"xraykeeper/docker-compose.yml":                    "",
	})
	out, err := onFalseHost(t, dir, OldMonitoringCommand())
	if err != nil {
		t.Fatalf("%s, %v", out, err)
	}
	old, err := ParseOldMonitoring(out)
	if err != nil || !slices.Equal(old.Containers, []string{"xraykeeper-grafana", "xraykeeper-alertmanager"}) || old.TokenHash != TokenHash("12:secret") || strings.Contains(out, "secret") {
		t.Fatalf("%s, %+v, %v", out, old, err)
	}
	if want := (map[string]OtherContainer{"xraykeeper-xray": {ID: "id", Status: "running", Started: "2026-12-01T00:00:00Z", Networks: "a b"}}); !maps.Equal(old.Others, want) {
		t.Fatalf("%+v", old.Others)
	}
	if len(old.Images) != 2 || old.Images[1].Name != "reg.test/grafana:1" || old.Images[1].State != ImageFound {
		t.Fatalf("%+v", old.Images)
	}
	unknown, _ := os.ReadFile(filepath.Join(dir, "unknown"))
	if _, err := os.Stat(filepath.Join(dir, "ran")); err == nil || !strings.Contains(string(unknown), "-- $(touch "+dir+"/ran) *\n") || !strings.Contains(string(unknown), "-- -h\n") {
		t.Fatalf("%q, %v", unknown, err)
	}

	// Alertmanager was not in the plan, cadvisor belongs to somebody else, and Prometheus is gone.
	if out, err := onFalseHost(t, dir, RemoveOldMonitoringCommand([]string{"xraykeeper-grafana", "xraykeeper-cadvisor", "xraykeeper-prometheus", "xraykeeper-xray"}, true)); err != nil {
		t.Fatalf("%s, %v", out, err)
	}
	if done, _ := os.ReadFile(filepath.Join(dir, "done")); string(done) != "stop xraykeeper-grafana\nrm -v xraykeeper-grafana\n" {
		t.Fatalf("%q", done)
	}

	// A deploy starts the old monitoring only without the small one beside it.
	files := func() string {
		t.Helper()
		writeHost(t, dir, map[string]string{"xraykeeper/docker-compose.monitoring.yml": ""})
		out, err := onFalseHost(t, dir, "cd /opt/xraykeeper; "+monitoringFilesScript+`; echo "$monitor_on:$monitor_files"`)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(strings.Fields(out), " ")
	}
	if got := files(); got != "1:-f docker-compose.monitoring.yml --profile monitoring" {
		t.Fatal(got)
	}
	writeHost(t, dir, map[string]string{"small/installed": "mark"})
	if got := files(); got != ":-f docker-compose.monitoring.yml" {
		t.Fatal(got)
	}

	look := func() MonitorLook {
		t.Helper()
		out, err := onFalseHost(t, dir, LookAtMonitorCommand())
		if err != nil {
			t.Fatal(err)
		}
		look, err := ParseMonitorLook(out)
		if err != nil {
			t.Fatal(err)
		}
		return look
	}
	if l := look(); l.NoDocker || !slices.Equal(l.OldStack, []string{"xraykeeper-grafana", "xraykeeper-alertmanager"}) {
		t.Fatalf("%+v", l)
	}
	writeHost(t, dir, map[string]string{"down": ""})
	if l := look(); !l.NoDocker {
		t.Fatalf("%+v", l)
	}
	if out, err := onFalseHost(t, dir, OldMonitoringCommand()); err == nil {
		t.Fatalf("no containers, although Docker does not answer: %s", out)
	}
	if err := os.Remove(filepath.Join(dir, "xraykeeper/docker-compose.yml")); err != nil {
		t.Fatal(err)
	}
	if l := look(); l.NoDocker {
		t.Fatalf("a server without files for Docker: %+v", l)
	}
}
