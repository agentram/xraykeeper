package cli

import (
	"strings"
	"testing"

	"xraykeeper/internal/deploy"
)

func TestNewMonitoringHasItsOwnGrafanaPassword(t *testing.T) {
	clearSettingVariables(t)
	f := newUpdateFixture(t).installed()
	asked, answer := 0, "GRAFANA_ADMIN_PASSWORD=synthetic1\nGRAFANA_PASSWORD_END\n"
	f.exec = func(_, cmd string) (string, bool) {
		if cmd != deploy.NewGrafanaPasswordCommand() {
			return "", false
		}
		asked++
		return answer, true
	}
	for range 2 {
		out, err := f.run(t, "server", "monitor", "up", "main")
		if err != nil || strings.Contains(out, "synthetic1") {
			t.Fatalf("%v\n%s", err, out)
		}
	}
	input, err := f.app.buildDeployInput(f.server(t, f.main.ID), nil, "", "")
	if err != nil || input.GrafanaAdminPassword != "synthetic1" || asked != 1 {
		t.Fatalf("the next deploy writes %q, asked %d times: %v", input.GrafanaAdminPassword, asked, err)
	}
	if saved, _, err := f.app.store.DeploySettings(f.app.ctx, f.main.ID); err != nil || len(saved.Pending) != 0 {
		t.Errorf("the password waits for a deploy: %v, %v", saved.Pending, err)
	}

	// A Grafana that ran before keeps the password that it has.
	answer = "GRAFANA_PASSWORD_END\n"
	if out, err := f.run(t, "server", "monitor", "up", f.first.Name); err != nil || strings.Contains(out, "its own password") {
		t.Fatalf("%v\n%s", err, out)
	}
	if input, err = f.app.buildDeployInput(f.server(t, f.first.ID), nil, "", ""); err != nil || input.GrafanaAdminPassword != deploy.DefaultGrafanaPassword {
		t.Errorf("the password of a present Grafana changes: %v", err)
	}

	// An answer that broke off starts nothing.
	answer = "GRAFANA_ADMIN_PASSWORD=synth"
	if out, err := f.run(t, "server", "monitor", "up", f.second.Name); err == nil || strings.Contains(out, "monitoring stack started") {
		t.Errorf("%v\n%s", err, out)
	}
}
