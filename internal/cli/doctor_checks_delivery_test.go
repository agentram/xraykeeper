package cli

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"xraykeeper/internal/doctor"
	"xraykeeper/internal/model"
	"xraykeeper/internal/ssh"
)

// fakeDeliveryCurl answers the probe like the web origin would in the given mode, and fakeDeliverySudo
// like the delivery service that the web container reaches.
const (
	fakeDeliveryCurl = `#!/bin/sh
case "$FAKE_DELIVERY" in
healthy) printf 404 ;;
stale) printf 502 ;;
unrouted) printf 200 ;;
down) echo 'curl: (7) Failed to connect' >&2; printf 000; exit 7 ;;
esac
`
	fakeDeliverySudo = `#!/bin/sh
case "$FAKE_DELIVERY:$*" in
healthy:*"exec xraykeeper-web"*127.0.0.1:8088/health*|unrouted:*"exec xraykeeper-web"*|down:*"exec xraykeeper-web"*) echo ok ;;
*) echo 'connection refused' >&2; exit 1 ;;
esac
`
)

// deliveryProbeShell runs delivery probe commands in a local shell with a fake curl, so the
// test covers the shell parsing of the real command. Other doctor commands get healthy answers.
func deliveryProbeShell(t *testing.T, mode string, probes *int) func(ssh.Config, time.Duration, string) (ssh.Result, error) {
	t.Helper()
	bin := t.TempDir()
	for name, script := range map[string]string{"curl": fakeDeliveryCurl, "sudo": fakeDeliverySudo} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return func(cfg ssh.Config, timeout time.Duration, cmd string) (ssh.Result, error) {
		if !strings.Contains(cmd, "DELIVERY_HEALTH=") {
			return successfulDoctorExecHook(cfg, timeout, cmd)
		}
		*probes++
		run := exec.Command("sh", "-c", cmd)
		run.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "FAKE_DELIVERY="+mode)
		out, err := run.Output()
		if err != nil {
			t.Fatalf("probe command failed: %v\n%s", err, cmd)
		}
		return ssh.Result{Stdout: string(out)}, nil
	}
}

func newDoctorDeliveryApp(t *testing.T, enabled bool) *App {
	t.Helper()
	app := newTestAppWithServer(t, false)
	app.remoteHTTPHook = func(model.Server, string, string, any) ([]byte, error) {
		return []byte(`{"ok":true,"service":"xraykeeper-agent","xray_api":"127.0.0.1:10085","xray_api_reachable":true}`), nil
	}
	srv, err := app.store.GetServerByName(app.ctx, "main")
	if err != nil {
		t.Fatal(err)
	}
	srv.EnabledProfiles = model.TransportProfileRealityTCPVision + "," + model.TransportProfileTLSSelfSNIWeb
	if err := app.store.UpdateServer(app.ctx, srv); err != nil {
		t.Fatal(err)
	}
	if err := app.store.SetSubscriptionDelivery(app.ctx, srv.ID, enabled); err != nil {
		t.Fatal(err)
	}
	return app
}

func findDoctorCheck(report doctor.Report, name string) (doctor.Check, bool) {
	for _, check := range report.Checks {
		if check.Name == name {
			return check, true
		}
	}
	return doctor.Check{}, false
}

func TestDoctorDeliveryEnabledHealthy(t *testing.T) {
	app := newDoctorDeliveryApp(t, true)
	probes := 0
	app.remoteExecHook = deliveryProbeShell(t, "healthy", &probes)

	report, err := app.runDoctor("main", doctorOptions{tail: 5})
	if err != nil {
		t.Fatal(err)
	}
	check, ok := findDoctorCheck(report, deliveryCheckName)
	if !ok || check.Status != doctor.StatusPass || probes != 1 {
		t.Fatalf("delivery check = %+v (found %v, probes %d), want one passing probe", check, ok, probes)
	}
	if got := strings.Join(check.Details, ","); got != "healthy=true,unknown_subscription=404" {
		t.Fatalf("details = %q", got)
	}
	if report.OverallStatus != doctor.StatusPass {
		t.Fatalf("overall = %s, want pass: %+v", report.OverallStatus, report.Checks)
	}
}

func TestDoctorDeliveryEnabledBroken(t *testing.T) {
	for _, tc := range []struct {
		mode    string
		message string
	}{
		{"stale", "the delivery service does not"},
		{"unrouted", "are not served by it"},
		{"down", "does not answer over HTTPS"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			app := newDoctorDeliveryApp(t, true)
			probes := 0
			app.remoteExecHook = deliveryProbeShell(t, tc.mode, &probes)

			report, err := app.runDoctor("main", doctorOptions{tail: 5})
			if err != nil {
				t.Fatal(err)
			}
			check, ok := findDoctorCheck(report, deliveryCheckName)
			if !ok || check.Status != doctor.StatusFail || !strings.Contains(check.Message, tc.message) {
				t.Fatalf("delivery check = %+v (found %v), want FAIL with %q", check, ok, tc.message)
			}
			if !strings.Contains(check.Hint, "xraykeeper deploy main") {
				t.Fatalf("hint = %q, want a redeploy hint", check.Hint)
			}
			if report.OverallStatus != doctor.StatusFail {
				t.Fatalf("overall = %s, want fail", report.OverallStatus)
			}
		})
	}
}

func TestDoctorDeliveryDisabledSkipsProbe(t *testing.T) {
	app := newDoctorDeliveryApp(t, false)
	probes := 0
	app.remoteExecHook = deliveryProbeShell(t, "down", &probes)

	report, err := app.runDoctor("main", doctorOptions{tail: 5})
	if err != nil {
		t.Fatal(err)
	}
	if check, ok := findDoctorCheck(report, deliveryCheckName); ok || probes != 0 {
		t.Fatalf("delivery check = %+v, probes = %d; want no check and no probe", check, probes)
	}
	if report.OverallStatus != doctor.StatusPass {
		t.Fatalf("overall = %s, want pass: %+v", report.OverallStatus, report.Checks)
	}
}

func TestDoctorDeliveryThatCannotBeChecked(t *testing.T) {
	app := newDoctorDeliveryApp(t, true)
	srv, err := app.store.GetServerByName(app.ctx, "main")
	if err != nil {
		t.Fatal(err)
	}
	app.remoteExecHook = func(ssh.Config, time.Duration, string) (ssh.Result, error) {
		return ssh.Result{}, errors.New("ssh timeout")
	}
	if check := app.checkSubscriptionDelivery(&ssh.Runner{DryRun: true}, sshFromServer(*srv), *srv); check.Status != doctor.StatusWarn {
		t.Fatalf("check = %+v, want WARN when the probe cannot run", check)
	}

	srv.Domain = "192.0.2.10"
	if check := app.checkSubscriptionDelivery(&ssh.Runner{DryRun: true}, sshFromServer(*srv), *srv); check.Status != doctor.StatusFail || !strings.Contains(check.Hint, "--disable") {
		t.Fatalf("check = %+v, want FAIL for a server that cannot host delivery", check)
	}
}

func TestDoctorDeliverySkippedWhenSSHFails(t *testing.T) {
	app := newDoctorDeliveryApp(t, true)
	app.remoteExecHook = func(ssh.Config, time.Duration, string) (ssh.Result, error) {
		return ssh.Result{}, errors.New("ssh denied")
	}
	report, err := app.runDoctor("main", doctorOptions{tail: 5})
	if err != nil {
		t.Fatal(err)
	}
	if check, ok := findDoctorCheck(report, deliveryCheckName); !ok || check.Status != doctor.StatusSkip {
		t.Fatalf("delivery check = %+v (found %v), want SKIP", check, ok)
	}
}

func TestBuildDeliveryProbeCommandQuotesDomain(t *testing.T) {
	cmd := buildDeliveryProbeCommand("vpn.example.com")
	for _, want := range []string{
		"--resolve 'vpn.example.com:443:127.0.0.1'",
		"http://127.0.0.1:8088/health",
		"'https://vpn.example.com" + deliveryProbePath + "'",
	} {
		if !strings.Contains(cmd, want) {
			t.Fatalf("probe command missing %q: %s", want, cmd)
		}
	}
}

// The web server answers on the public port of the self-SNI profile.
func TestDoctorNeedsTheWebServerOfTheProfile(t *testing.T) {
	app := newDoctorDeliveryApp(t, false)
	app.remoteExecHook = func(cfg ssh.Config, timeout time.Duration, cmd string) (ssh.Result, error) {
		res, err := successfulDoctorExecHook(cfg, timeout, cmd)
		res.Stdout = strings.Replace(res.Stdout, `{"Service":"xraykeeper-web","State":"running"`, `{"Service":"xraykeeper-web","State":"exited"`, 1)
		return res, err
	}
	report, err := app.runDoctor("main", doctorOptions{tail: 5})
	if err != nil {
		t.Fatal(err)
	}
	if check, ok := findDoctorCheck(report, "Compose stack state"); !ok || check.Status != doctor.StatusFail {
		t.Fatalf("check = %+v", check)
	}
}
