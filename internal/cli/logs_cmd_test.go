package cli

import (
	"errors"
	"strings"
	"testing"
	"time"

	"xraykeeper/internal/ssh"
)

func TestLogsOfAllServersInOneList(t *testing.T) {
	f := newUpdateFixture(t)
	asked := map[string]string{}
	down := ""
	f.app.remoteExecHook = func(cfg ssh.Config, _ time.Duration, cmd string) (ssh.Result, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		asked[cfg.Host] = cmd
		if cfg.Host == down {
			return ssh.Result{}, errors.New("ssh: connection refused")
		}
		if cfg.Host != f.main.Host {
			return ssh.Result{Stdout: "xray 2026-12-27T10:00:01.500000000Z 2026/12/27 10:00:01 [Error] from 2001:db8::7 to 198.51.100.4\n"}, nil
		}
		return ssh.Result{Stdout: "xray 2026-12-27T10:00:02.000000000Z [Info] email: alice@example.test\n" +
			"xray 2026-12-27T10:00:02.000000000Z [Info] email: alice@example.test\n" + // saved and still there
			"cut line of a saved file\n" +
			"xraykeeper-agent 2026-12-27T10:00:01.000000000Z time=x level=ERROR msg=\"\x1b[31mno\x1b[0m\a disk\"\n"}, nil
	}

	out, err := f.run(t, "logs", "main", f.entry.Name)
	entry := f.entry.Name + " xray 2026-12-27T10:00:01.500Z 2026/12/27 10:00:01 [Error] from [address] to [address]\n"
	agent := "main xraykeeper-agent 2026-12-27T10:00:01.000Z time=x level=ERROR msg=\"no disk\"\n"
	if want := agent + entry + "main xray 2026-12-27T10:00:02.000Z [Info] email: [identity]\n"; err != nil || out != want {
		t.Errorf("%v\n%s\nwant:\n%s", err, out, want)
	}
	if len(asked) != 2 {
		t.Errorf("asked %d servers, want 2", len(asked))
	}
	if out, err := f.run(t, "logs", "main", f.entry.Name, "--errors"); err != nil || out != agent+entry {
		t.Errorf("only errors: %v\n%s", err, out)
	}
	if out, err := f.run(t, "logs", "main", "--show-private"); err != nil || !strings.Contains(out, "alice@example.test") {
		t.Errorf("with the names: %v\n%s", err, out)
	}

	// One server does not answer: the others are shown, and the command says which one is missing.
	down = f.entry.Host
	out, err = f.run(t, "logs")
	if err == nil || !strings.Contains(err.Error(), f.entry.Name+": ") || !strings.Contains(out, agent) {
		t.Errorf("a server that is down: %v\n%s", err, out)
	}
	if len(asked) < 3 {
		t.Errorf("without names %d servers were asked", len(asked))
	}

	for _, args := range [][]string{{"--service", "ssh"}, {"--service", " "}, {"--since", "yesterday"}, {"--since", "-1h"}, {"--tail", "0"}} {
		if _, err := f.run(t, append([]string{"logs", "main"}, args...)...); err == nil {
			t.Errorf("%q works", args)
		}
	}
	for _, service := range []string{"xraykeeper-web", "xraykeeper-delivery"} {
		if _, err := f.run(t, "logs", "main", "--service", service); err != nil || !strings.Contains(asked[f.main.Host], service) {
			t.Errorf("%s: %v", service, err)
		}
	}
}

func TestParseSince(t *testing.T) {
	for value, want := range map[string]time.Duration{"30m": 30 * time.Minute, "3d": 72 * time.Hour, " 2h ": 2 * time.Hour} {
		if ago, at, err := parseSince(value); err != nil || ago != want || !at.IsZero() {
			t.Errorf("%q: %s, %s, %v", value, ago, at, err)
		}
	}
	for value, want := range map[string]string{"2026-12-27": "2026-12-27T00:00:00Z", "2026-12-27 18:00": "2026-12-27T18:00:00Z", "2026-12-27T18:00:05+02:00": "2026-12-27T16:00:05Z"} {
		if ago, at, err := parseSince(value); err != nil || ago != 0 || at.UTC().Format(time.RFC3339) != want {
			t.Errorf("%q: %s, %s, %v", value, ago, at, err)
		}
	}
}
