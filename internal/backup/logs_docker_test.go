package backup

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"xraykeeper/internal/deploy"
)

// A return to a backup deletes the containers, and the log that shows what went wrong with them.
func TestLogsStayAfterTheReturnToABackup(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	const image = "alpine:3.22"
	server := startServerInDocker(ctx, t, image)
	service := func(name, says string) string {
		return fmt.Sprintf("  %s:\n    image: %s\n    init: true\n    command: [sh, -c, 'echo %s; echo broken >&2; sleep 3600']\n", name, image, says)
	}
	server.must(ctx, fmt.Sprintf(`set -e
mkdir -p %[1]s %[2]s /etc/tmpfiles.d; cd %[1]s; touch .env
cat > docker-compose.yml <<'END'
services:
%[3]sEND
docker compose up -d 2>&1`, deploy.RemoteDir, deploy.RemoteBackupDir, service("xray", "first")+service("xraykeeper-agent", "agent")))
	archive := deploy.RemoteBackupDir + "/server-1-20260102T100000.tgz"
	server.must(ctx, buildRemoteBackupScript(archive))
	restore := func() (notes string, took time.Duration) {
		t.Helper()
		start := time.Now()
		out := server.must(ctx, buildRemoteRestoreScript(archive, ""))
		return strings.Join(restoreNotes(out, "main"), "\n"), time.Since(start)
	}
	read := func(query deploy.LogQuery) string {
		t.Helper()
		query.Tail = 100
		return server.must(ctx, deploy.ReadLogsScript(query))
	}

	time.Sleep(time.Second)
	notes, normal := restore()
	if notes != "" {
		t.Fatalf("notes: %s", notes)
	}
	time.Sleep(time.Second)
	if now := read(deploy.LogQuery{}); strings.Count(now+"\n", " first\n") != 1 || strings.Count(now, "xraykeeper-agent 2") != 2 {
		t.Errorf("the present lines:\n%s", now)
	}
	if all := read(deploy.LogQuery{Ago: time.Hour}); strings.Count(all+"\n", " first\n") != 2 || strings.Count(all+"\n", " broken\n") != 4 {
		t.Errorf("the lines of the last hour:\n%s", all)
	}
	if one := read(deploy.LogQuery{Ago: time.Hour, Services: []string{"xray"}}); strings.Contains(one, "agent") || strings.Count(one, "xray 2") != 4 {
		t.Errorf("the lines of one service:\n%s", one)
	}
	if none := read(deploy.LogQuery{Since: time.Now().Add(time.Hour)}); none != "" {
		t.Errorf("lines from the future:\n%s", none)
	}
	saved := server.must(ctx, "cd "+deploy.RemoteLogsDir+"; stat -c '%a %u' . *; ls | wc -l; cat /etc/tmpfiles.d/xraykeeper-logs.conf")
	if saved != "700 0\n700 0\n1\nd "+deploy.RemoteLogsDir+" 0700 root root 7d" {
		t.Errorf("the folder of the logs:\n%s", saved)
	}

	// Ten times at most, and nothing older than 7 days.
	server.must(ctx, "cd "+deploy.RemoteLogsDir+"; mkdir 20250101T000000Z; touch -d '2025-01-01 00:00:00' 20250101T000000Z; for i in $(seq 10 30); do mkdir 202601${i}T000000Z; done")
	restore()
	if left := server.must(ctx, "ls "+deploy.RemoteLogsDir+" | wc -l; ls "+deploy.RemoteLogsDir+" | head -n 1"); !strings.HasPrefix(left, "10\n") || strings.Contains(left, "20250101") {
		t.Errorf("folders left: %s", left)
	}

	// A return must not wait for a Docker that hangs, or need room on a full disk.
	for name, broken := range map[string]string{
		"docker hangs": `[ "$1" != logs ] || exec sleep 600; exec /usr/local/bin/docker "$@"`,
		"no room":      `exit 1`,
	} {
		program := map[string]string{"docker hangs": "docker", "no room": "df"}[name]
		server.must(ctx, fmt.Sprintf("printf '#!/bin/sh\\n%%s\\n' '%s' > /usr/local/sbin/%s; chmod 755 /usr/local/sbin/%[2]s", broken, program))
		notes, took := restore()
		t.Logf("%s: the return took %s, normally %s", name, took.Round(time.Second), normal.Round(time.Second))
		if !strings.Contains(notes, "not saved") || took > normal+20*time.Second {
			t.Errorf("%s: %s after %s, normally %s", name, notes, took, normal)
		}
		server.must(ctx, "rm /usr/local/sbin/"+program)
		if running := server.must(ctx, "docker ps -q | wc -l"); running != "2" {
			t.Errorf("%s: %s containers after the return", name, running)
		}
	}
}
