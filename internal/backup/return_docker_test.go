package backup

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"xraykeeper/internal/defaults"
	"xraykeeper/internal/deploy"
	"xraykeeper/internal/ssh"
)

// serverInDocker is a server with a Docker of its own.
type serverInDocker struct {
	t  *testing.T
	id string
}

func (s serverInDocker) Exec(ctx context.Context, _ ssh.Config, command string) (ssh.Result, error) {
	out, err := exec.CommandContext(ctx, "docker", "exec", "-e", "USER=root", s.id, "sh", "-c", command).CombinedOutput() // #nosec G204 -- scripts of this program in a disposable container
	if err != nil {
		err = fmt.Errorf("%w: %s", err, out)
	}
	return ssh.Result{Stdout: string(out)}, err
}

func (s serverInDocker) ExecFile(context.Context, ssh.Config, string, string) (ssh.Result, error) {
	return ssh.Result{}, fmt.Errorf("no files in this test")
}

func (s serverInDocker) must(ctx context.Context, command string) string {
	s.t.Helper()
	res, err := s.Exec(ctx, ssh.Config{}, command)
	if err != nil {
		s.t.Fatalf("%v\n%s", err, command)
	}
	return strings.TrimSpace(res.Stdout)
}

func startServerInDocker(ctx context.Context, t *testing.T, images ...string) serverInDocker {
	t.Helper()
	if os.Getenv("XRAYKEEPER_TEST_DOCKER") != "1" {
		t.Skip("set XRAYKEEPER_TEST_DOCKER=1 to run the Docker regression")
	}
	out, err := exec.CommandContext(ctx, "docker", "run", "-d", "--rm", "--privileged", "--network=none",
		"--tmpfs", "/var/lib/docker:size=900m", "-e", "DOCKER_TLS_CERTDIR=", "docker:29-dind").CombinedOutput()
	if err != nil {
		t.Fatalf("start Docker in Docker: %v: %s", err, out)
	}
	lines := strings.Fields(string(out))
	s := serverInDocker{t: t, id: lines[len(lines)-1]}
	t.Cleanup(func() {
		_ = exec.Command("docker", "rm", "-f", "-v", s.id).Run() // #nosec G204 -- the container started above
	})
	s.must(ctx, `printf '#!/bin/sh\nif [ "$1" = -n ]; then shift; fi\nexec "$@"\n' > /usr/local/bin/sudo; chmod 755 /usr/local/bin/sudo
for i in $(seq 60); do docker info >/dev/null 2>&1 && exit 0; sleep 1; done; exit 1`)
	load := exec.CommandContext(ctx, "sh", "-c", `docker save "$@" | docker exec -i "$0" docker load`, s.id) // #nosec G204 -- fixed script
	load.Args = append(load.Args, images...)
	if out, err := load.CombinedOutput(); err != nil {
		t.Fatalf("copy the images: %v: %s", err, out)
	}
	return s
}

// An operation of 2.4.0 fails on a server of 2.3.0 and returns to the backup. The Xray of 2.3.0 writes to a
// folder on the disk, which must be there after the return and after a restart of the server.
func TestReturnToTheStackOf23StartsXray(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	// A copied image has its tag only, not the digest of the registry.
	xray, _, _ := strings.Cut(defaults.DefaultXrayImage(""), "@")
	agent, _, _ := strings.Cut(defaults.DefaultAgentImage, "@")
	server := startServerInDocker(ctx, t, xray, agent)
	compose, err := os.ReadFile("../deploy/testdata/docker-compose-2.3.0.yml")
	if err != nil {
		t.Fatal(err)
	}
	server.must(ctx, fmt.Sprintf(`set -e
mkdir -p %[1]s/xray %[1]s/agent %[2]s; cd %[1]s
install -d -m 0770 -o 65532 -g 65532 logs
printf 'XRAY_IMAGE=%[3]s\nXRAYKEEPER_AGENT_IMAGE=%[4]s\n' > .env
printf '#!/bin/sh\nexec sleep 3600\n' > agent/xraykeeper-agent; chmod 755 agent/xraykeeper-agent
printf '{"log":{"access":"/var/log/xraykeeper/xray-access.log","loglevel":"warning"},"outbounds":[{"protocol":"freedom"}]}' > xray/config.json
cat > docker-compose.yml <<'END'
%[5]s
END
docker compose --env-file .env up -d 2>&1
echo visited > logs/old.log`, deploy.RemoteDir, deploy.RemoteBackupDir, xray, agent, compose))

	works := func(when string) {
		t.Helper()
		time.Sleep(3 * time.Second)
		state := server.must(ctx, `docker inspect xraykeeper-xray --format '{{.State.Status}} {{.RestartCount}}'; stat -c '%u:%g %a' `+deploy.RemoteDir+`/logs; ls `+deploy.RemoteDir+`/logs`)
		if state != "running 0\n65532:65532 770\nxray-access.log" {
			t.Fatalf("%s: %s\n%s", when, state, server.must(ctx, "docker logs --tail 5 xraykeeper-xray 2>&1"))
		}
	}
	archive := deploy.RemoteBackupDir + "/server-1-20260102T100000.tgz"
	server.must(ctx, buildRemoteBackupScript(archive))
	server.must(ctx, buildRemoteRestoreScript(archive, ""))
	works("after the restore")
	if err := deploy.UpRemote(ctx, server, ssh.Config{}); err != nil {
		t.Fatal(err)
	}
	works("after the return")
	server.must(ctx, "docker restart -t 1 xraykeeper-xray")
	works("after a restart")

	// The images of an old backup can be gone, and here nobody can download them.
	const running = "docker inspect xraykeeper-xray --format '{{.Id}} {{.State.StartedAt}} {{.State.Status}}'"
	old := deploy.RemoteBackupDir + "/server-1-20260101T100000.tgz"
	server.must(ctx, fmt.Sprintf("cd %s; cp -p .env /tmp/env; sed -i 's|^XRAY_IMAGE=.*|XRAY_IMAGE=registry.example.test/xray-core:1|' .env", deploy.RemoteDir))
	server.must(ctx, buildRemoteBackupScript(old))
	server.must(ctx, "cp -p /tmp/env "+deploy.RemoteDir+"/.env")
	before := server.must(ctx, running)
	for _, copied := range []string{"", deploy.RemoteBackupDir + "/server-1-20260103T100000.tgz"} {
		if _, err := server.Exec(ctx, ssh.Config{}, buildRemoteRestoreScript(old, copied)); err == nil || !strings.Contains(err.Error(), "so nothing was changed") {
			t.Fatalf("a restore without its images: %v", err)
		}
	}
	if after := server.must(ctx, running); after != before {
		t.Fatalf("the VPN was stopped: %s, before %s", after, before)
	}
	if left := server.must(ctx, "cmp /tmp/env "+deploy.RemoteDir+"/.env; ls /tmp | grep '^tmp' || true"); left != "" {
		t.Fatalf("the refused restore left %s", left)
	}

	// A deploy copies the live files first, and here it stops after that. Whoever puts the copy back by hand
	// needs the folder, but the log in it is gone.
	if err := deploy.DeployRemote(ctx, server, ssh.Config{}); err == nil {
		t.Fatal("a deploy without a bundle works")
	}
	copied := server.must(ctx, "cd "+deploy.RemoteBackupDir+"/xraykeeper-*/logs; stat -c '%u:%g %a' .; ls -A")
	if copied != "65532:65532 770" {
		t.Fatalf("the folder in the copy: %s", copied)
	}
}
