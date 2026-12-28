//go:build unix

package cli

import (
	"os"
	"os/signal"
	"strings"
	"syscall"
	"testing"
	"time"

	"xraykeeper/internal/ssh"
)

// Ctrl-C and a closed terminal end the replacement, and the way back still runs.
func TestAnInterruptedReplacementTakesTheNewMonitoringBack(t *testing.T) {
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGHUP} {
		if signal.Ignored(sig) {
			t.Skipf("%v is ignored in this process", sig)
		}
		f, _, servers := oldMonitoringFixture(t, onMain, onFirst)
		exec := f.app.remoteExecHook
		f.app.remoteExecHook = func(cfg ssh.Config, long time.Duration, cmd string) (ssh.Result, error) {
			if strings.Contains(cmd, "xraykeeper-monitor test") {
				if err := syscall.Kill(os.Getpid(), sig); err != nil {
					t.Error(err)
				}
				time.Sleep(200 * time.Millisecond) // the signal reaches the command
				return ssh.Result{}, os.ErrDeadlineExceeded
			}
			return exec(cfg, long, cmd)
		}
		_, err := f.run(t, "monitor", "on", "main", f.first.Name, "--replace", "--no-remote")
		if err == nil || !strings.Contains(err.Error(), "the old one goes on") {
			t.Fatalf("%v", err)
		}
		servers[0].untouched(t)
		servers[1].untouched(t)
		if f.commands(t, f.main, "userdel") != 1 || f.commands(t, f.first, monitorInstallCommand) != 0 {
			t.Fatal("the new monitoring stays, or the next server was begun")
		}
		if shared, _ := bots(t, f, f.main.ID); shared != nil {
			t.Fatalf("%+v", shared)
		}
	}
}
