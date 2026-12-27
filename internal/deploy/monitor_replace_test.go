package deploy

import (
	"strings"
	"testing"
	"time"
)

func TestParseOldMonitoring(t *testing.T) {
	id := func(letter string) string { return "sha256:" + strings.Repeat(letter, 64) }
	answer := `OTHER xraykeeper-xray 1234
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
	if err != nil || len(old.Containers) != 2 || old.Memory != 3<<29+512<<10 || !old.Token || old.Others["xraykeeper-xray"] != "1234" {
		t.Fatalf("%+v, %v", old, err)
	}
	if going := old.Going(); len(old.Images) != 2 || len(going) != 1 || going[0].Name != "cadvisor:1" {
		t.Fatalf("%+v", old.Images)
	}
	if len(old.History) != 2 || old.History[0].MB != 12 || !old.History[0].Created.Equal(time.Date(2026, 10, 1, 8, 0, 0, 0, time.UTC)) {
		t.Fatalf("%+v", old.History)
	}
}
