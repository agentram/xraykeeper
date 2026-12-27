package cli

import (
	"strings"
	"testing"
	"time"

	"xraykeeper/internal/doctor"
	"xraykeeper/internal/model"
	"xraykeeper/internal/ssh"
)

const (
	vpnContainers = "NOW=1800000100\nCONTAINER=xray running 0 2027-01-15T08:00:00.1Z\nCONTAINER=xraykeeper-agent running 0 2027-01-15T08:00:00.1Z\n"
	// 1800000100 is 2027-01-15 08:01:40.
	goodMonitoring = "CONTAINER=prometheus running 0 2027-01-15T08:01:30Z\nCONTAINER=alertmanager running 3 2027-01-15T07:00:00Z\nCONTAINER=grafana running 0 2027-01-15T08:01:30Z\nCONTAINER=node-exporter running 0 2027-01-15T08:01:30Z\nCONTAINER=cadvisor running 0 2027-01-15T08:01:30Z\n"
)

func TestDoctorNamesTheContainersThatAreDown(t *testing.T) {
	stopped := strings.NewReplacer("running", "exited").Replace(goodMonitoring)
	for _, tc := range []struct {
		name, output string
		status       doctor.Status // empty: no check
		check, text  string
	}{
		{"no monitoring", vpnContainers + "END=1", "", "", ""},
		{"monitoring works", vpnContainers + goodMonitoring + "END=1", doctor.StatusPass, monitoringCheckName, "all of them run"},
		{"stopped on purpose", vpnContainers + stopped + "END=1", "", "", ""},
		{"one restarts", vpnContainers + strings.Replace(goodMonitoring, "prometheus running", "prometheus restarting", 1) + "END=1", doctor.StatusWarn, monitoringCheckName, "prometheus keeps restarting; the VPN works"},
		// Docker shows a container between two crashes as running.
		{"one crashed a moment ago", vpnContainers + strings.Replace(goodMonitoring, "prometheus running 0", "prometheus running 4", 1) + "END=1", doctor.StatusWarn, monitoringCheckName, "prometheus keeps restarting"},
		{"one is down, one is gone", vpnContainers + strings.Replace(strings.Replace(goodMonitoring, "grafana running", "grafana exited", 1), "CONTAINER=cadvisor", "X=", 1) + "END=1", doctor.StatusWarn, monitoringCheckName, "grafana is not running (exited), cadvisor is missing"},
		{"the bot restarts", vpnContainers + goodMonitoring + "CONTAINER=xraykeeper-telegram-bot restarting 9 2027-01-15T08:01:30Z\nEND=1", doctor.StatusWarn, monitoringCheckName, "xraykeeper-telegram-bot keeps restarting"},
		{"the renewal is down", vpnContainers + "CONTAINER=xraykeeper-certificate exited 0 2027-01-15T07:00:00Z\nEND=1", doctor.StatusWarn, otherCheckName, "xraykeeper-certificate is not running (exited)"},
		// Another check fails for these.
		{"the VPN is down", strings.Replace(vpnContainers, "xray running", "xray exited", 1) + "END=1", "", "", ""},
		{"no answer", vpnContainers + goodMonitoring, doctor.StatusSkip, monitoringCheckName, "not known"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			app := &App{remoteExecHook: func(ssh.Config, time.Duration, string) (ssh.Result, error) {
				return ssh.Result{Stdout: tc.output}, nil
			}}
			checks := app.checkContainers(nil, ssh.Config{}, model.Server{Name: "main"})
			if tc.status == "" {
				if len(checks) != 0 {
					t.Fatalf("got %+v", checks)
				}
				return
			}
			if len(checks) != 1 || checks[0].Status != tc.status || checks[0].Name != tc.check || !strings.Contains(checks[0].Message, tc.text) || len(checks[0].Failing) != 0 {
				t.Fatalf("got %+v", checks)
			}
		})
	}
}

// Monitoring that does not start is named, and the server keeps its new version.
func TestDeployAndUpdateWatchTheMonitoring(t *testing.T) {
	broken := strings.Replace(goodMonitoring, "prometheus running", "prometheus restarting", 1)
	for _, args := range [][]string{{"deploy", "main"}, {"update", "apply", "main"}} {
		for output, want := range map[string]string{broken: "the monitoring does not stay up: prometheus keeps restarting", goodMonitoring: "", "": ""} {
			f := newUpdateFixture(t).installed()
			next := f.exec
			f.exec = func(host, cmd string) (string, bool) {
				if strings.Contains(cmd, "CONTAINER=") {
					return vpnContainers + output + "END=1\n", true
				}
				return next(host, cmd)
			}
			var waited time.Duration
			f.app.sleepHook = func(d time.Duration) { waited = max(waited, d) }
			out, err := f.run(t, args...)
			if err != nil || f.commands(t, f.main, "sudo tar -xzf") != 0 {
				t.Fatalf("%v: %v\n%s", args, err, out)
			}
			if (want != "") != strings.Contains(out, "does not stay up") || !strings.Contains(out, want) || strings.Contains(out, "stays up") != (output != "") {
				t.Errorf("%v:\n%s", args, out)
			}
			if (waited >= monitoringSettle) != (output != "") {
				t.Errorf("%v waited %s", args, waited)
			}
		}
	}
}
