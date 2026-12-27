package deploy

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// The scripts for the logs leave nothing running on a server: neither when Docker hangs, nor when the
// reader of `logs --follow` goes away and the containers are quiet. Debian has the tools of a server.
func TestLogScriptsLeaveNothingRunning(t *testing.T) {
	if os.Getenv("XRAYKEEPER_TEST_DOCKER") != "1" {
		t.Skip("set XRAYKEEPER_TEST_DOCKER=1 to run the Docker regression")
	}
	out, err := exec.Command("docker", "run", "-d", "--rm", "--init", "--network=none", "debian:12-slim", "sleep", "600").Output()
	if err != nil {
		t.Fatal(err)
	}
	id := strings.TrimSpace(string(out))
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", "-v", id).Run() }) // #nosec G204 -- the container started above
	run := func(command string) string {
		t.Helper()
		out, err := exec.Command("docker", "exec", id, "sh", "-c", command).CombinedOutput() // #nosec G204 -- scripts of this program in a disposable container
		if err != nil {
			t.Fatalf("%v: %s\n%s", err, out, command)
		}
		return strings.TrimSpace(string(out))
	}
	run(`cat > /usr/local/bin/docker <<'END'
#!/bin/sh
case "$1" in
  ps) echo one two;;
  inspect) for id; do :; done; echo "service-$id";;
  logs) echo "2026-01-02T03:04:05.000000006Z hello"; exec sleep 1234;;
esac
END
printf '#!/bin/sh\nexec "$@"\n' > /usr/local/bin/sudo
chmod 755 /usr/local/bin/*`)
	const running = `cat /proc/[0-9]*/cmdline 2>/dev/null | tr '\0' ' ' | grep -o 'sleep 123[4]' | wc -l`

	start := time.Now()
	if said := run(SaveLogsScript()); said != LogsNotSaved {
		t.Errorf("Docker hangs, and the script says %q", said)
	}
	if took := time.Since(start); took > 20*time.Second {
		t.Errorf("the script took %s", took)
	}
	if left := run(running); left != "0" {
		t.Errorf("%s of its programs still run", left)
	}

	follow := ReadLogsScript(LogQuery{Follow: true, Tail: 10})
	run(fmt.Sprintf("(setsid %s | head -n 1) >/tmp/first 2>/dev/null &\nsleep 2", follow))
	if first := run("cat /tmp/first"); !strings.HasPrefix(first, "service-") || !strings.HasSuffix(first, "Z hello") {
		t.Errorf("following: %q", first)
	}
	if now := run(running); now != "2" {
		t.Fatalf("%s containers are followed, want 2", now)
	}
	if left := run("for i in $(seq 40); do [ \"$(" + running + ")\" != 0 ] || break; sleep 1; done; " + running); left != "0" {
		t.Errorf("%s of its programs still run after the reader went away", left)
	}
}
