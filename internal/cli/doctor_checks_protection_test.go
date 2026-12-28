package cli

import (
	"errors"
	"strings"
	"testing"
	"time"

	"xraykeeper/internal/doctor"
	"xraykeeper/internal/model"
	"xraykeeper/internal/ssh"
)

// A server without protection works: doctor warns with a next step, and neither its exit status nor
// the check of an update turns into a failure.
func TestDoctorOnlyWarnsAboutMissingProtection(t *testing.T) {
	app := newTestAppWithServer(t, false)
	app.remoteHTTPHook = func(model.Server, string, string, any) ([]byte, error) {
		return []byte(`{"ok":true,"service":"xraykeeper-agent","xray_api":"127.0.0.1:10085","xray_api_reachable":true,"last_collect_at":"2099-01-02T03:04:05Z","last_reset_at":"2099-01-01T00:00:00Z"}`), nil
	}
	answer, failure := "", error(nil)
	app.remoteExecHook = func(cfg ssh.Config, timeout time.Duration, cmd string) (ssh.Result, error) {
		if strings.Contains(cmd, "sshd -T") {
			return ssh.Result{Stdout: answer}, failure
		}
		return successfulDoctorExecHook(cfg, timeout, cmd)
	}
	protection := func() map[string]doctor.Check {
		t.Helper()
		if err := app.doctorCmd().RunE(app.doctorCmd(), []string{"main"}); err != nil {
			t.Fatalf("doctor fails: %v", err)
		}
		if problems, err := app.doctorProblems("main"); err != nil || len(problems) > 0 {
			t.Fatalf("an update stops: %v %v", problems, err)
		}
		report, err := app.runDoctor("main", doctorOptions{})
		if err != nil {
			t.Fatal(err)
		}
		checks := map[string]doctor.Check{}
		for _, check := range report.Checks {
			checks[check.Name] = check
		}
		return checks
	}
	names := []string{"SSH logins", "Firewall", "Security updates", "Swap", "Tracked connections", "System settings"}

	answer = "ROOT=1\nSYSTEMD=1\nKERNEL_PANIC=0\nSYSCTL_READ=1\nWRITABLE=panic\nSSHD_READ=1\nSSHD=listenaddress 0.0.0.0:22\nSSHD=passwordauthentication yes\nUFW=0\nIPTABLES_READ=1\nIPTABLES=-P INPUT ACCEPT\nAPT=1\nMemTotal=980000\nSwapTotal=0\nCONNTRACK_count=60000\nCONNTRACK_max=65536\nEND=1\n"
	checks := protection()
	for _, name := range names {
		if check := checks[name]; check.Status != doctor.StatusWarn || check.Hint == "" {
			t.Errorf("%s: %+v", name, check)
		}
	}
	for _, test := range []struct {
		answer  string
		failure error
	}{{"", nil}, {answer[:40], nil}, {"", errors.New("the connection was lost")}} {
		answer, failure = test.answer, test.failure
		checks := protection()
		for _, name := range names {
			if check := checks[name]; check.Status != doctor.StatusSkip || !strings.Contains(check.Message, "not known") {
				t.Errorf("%q, %v: %s: %+v", test.answer, test.failure, name, check)
			}
		}
	}
}
