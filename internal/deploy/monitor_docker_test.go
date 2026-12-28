package deploy

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"xraykeeper/internal/model"
	"xraykeeper/internal/monitor"
	"xraykeeper/internal/ssh"
)

// systemdServer is a container that starts like a server: systemd with its own Docker, which stays off.
type systemdServer struct {
	t    *testing.T
	name string
}

func newSystemdServer(t *testing.T, image string) *systemdServer {
	t.Helper()
	if os.Getenv("XRAYKEEPER_TEST_DOCKER") != "1" {
		t.Skip("set XRAYKEEPER_TEST_DOCKER=1 to run the Docker regression")
	}
	tag := "xraykeeper-test-systemd-" + strings.NewReplacer(":", "-", ".", "-").Replace(image)
	// The processor of this computer: under emulation systemd has no filter for system calls.
	platform := "linux/" + runtime.GOARCH
	build := exec.CommandContext(t.Context(), "docker", "build", "-q", "--platform", platform, "-t", tag, "-")
	// Without the mask, systemd of the container removes the emulation of other processors from the host.
	build.Stdin = strings.NewReader("FROM " + image + `
RUN apt-get update && apt-get install -y --no-install-recommends systemd systemd-sysv dbus systemd-resolved ca-certificates openssl iproute2 iptables procps sudo curl python3 docker.io \
 && systemctl mask systemd-binfmt.service proc-sys-fs-binfmt_misc.automount proc-sys-fs-binfmt_misc.mount getty.target console-getty.service \
 && systemctl disable docker.service docker.socket containerd.service
STOPSIGNAL SIGRTMIN+3
CMD ["/bin/sh", "-c", "mount -o remount,rw /sys/fs/cgroup && exec /sbin/init"]
`)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v: %s", err, out)
	}
	s := &systemdServer{t: t, name: fmt.Sprintf("xk-monitor-%d-%d", os.Getpid(), time.Now().UnixNano())}
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", "-v", s.name).Run() })
	// The rights that systemd and a Docker inside need, and not all of them.
	args := []string{"run", "-d", "--platform", platform, "--name", s.name, "--cap-add", "SYS_ADMIN", "--cap-add", "NET_ADMIN",
		"--security-opt", "seccomp=unconfined", "--security-opt", "apparmor=unconfined", "--security-opt", "systempaths=unconfined", "--cgroupns=private", "--memory=1g", "--tmpfs", "/run", "--tmpfs", "/tmp",
		"--sysctl", "net.ipv6.conf.all.disable_ipv6=0", "-v", "/var/lib/docker", "-v", "/var/lib/containerd", tag}
	if out, err := exec.CommandContext(t.Context(), "docker", args...).CombinedOutput(); err != nil {
		t.Fatalf("run: %v: %s", err, out)
	}
	s.wait("systemd", 60*time.Second, "systemctl is-system-running | grep -Eq 'running|degraded'")
	return s
}

func (s *systemdServer) try(stdin []byte, script string) (string, error) {
	cmd := exec.CommandContext(s.t.Context(), "docker", "exec", "-i", s.name, "sh", "-c", script)
	cmd.Stdin = bytes.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		err = fmt.Errorf("%w: %s", err, out)
	}
	return string(out), err
}

func (s *systemdServer) sh(script string) string {
	s.t.Helper()
	out, err := s.try(nil, script)
	if err != nil {
		s.t.Fatalf("%s: %v", script, err)
	}
	return out
}

func (s *systemdServer) wait(what string, long time.Duration, script string) {
	s.t.Helper()
	var err error
	for deadline := time.Now().Add(long); time.Now().Before(deadline); time.Sleep(time.Second) {
		if _, err = s.try(nil, script); err == nil {
			return
		}
	}
	s.t.Fatalf("%s: %v\n%s", what, err, s.sh("journalctl -n 40 --no-pager -o cat"))
}

func (s *systemdServer) Exec(_ context.Context, _ ssh.Config, script string) (ssh.Result, error) {
	out, err := s.try(nil, script)
	return ssh.Result{Stdout: out}, err
}

func (s *systemdServer) ExecFile(_ context.Context, _ ssh.Config, local, script string) (ssh.Result, error) {
	raw, err := os.ReadFile(local)
	if err != nil {
		return ssh.Result{}, err
	}
	out, err := s.try(raw, ssh.UploadVar+"=$(mktemp); export "+ssh.UploadVar+"; cat > \"$"+ssh.UploadVar+"\"; "+script)
	return ssh.Result{Stdout: out}, err
}

func (s *systemdServer) look() MonitorLook {
	s.t.Helper()
	look, err := ParseMonitorLook(s.sh(LookAtMonitorCommand()))
	if err != nil {
		s.t.Fatal(err)
	}
	return look
}

// monitorPackage builds the monitor of this source tree for the server.
func (s *systemdServer) monitorPackage(config monitor.Config) MonitorPackage {
	s.t.Helper()
	return s.monitorPackageWith(config, "")
}

// monitorTestKeys are a private and a public key of REALITY for this run.
var monitorTestKeys = sync.OnceValue(func() [2]string {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	return [2]string{base64.RawURLEncoding.EncodeToString(key.Bytes()), base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())}
})

func (s *systemdServer) monitorPackageWith(config monitor.Config, token string) MonitorPackage {
	s.t.Helper()
	program := filepath.Join(s.t.TempDir(), "xraykeeper-monitor")
	build := exec.CommandContext(s.t.Context(), "go", "build", "-o", program, "xraykeeper/cmd/xraykeeper-monitor")
	build.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+runtime.GOARCH, "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		s.t.Fatalf("build: %v: %s", err, out)
	}
	pkg, err := PackMonitor(program, config, token, model.Server{Name: "main", Host: "192.0.2.10", RealityPublicKey: monitorTestKeys()[1], RealityShortIDs: "01", RealityServerName: "example.com", RealityPrivateKey: "never"})
	if err != nil {
		s.t.Fatal(err)
	}
	s.t.Cleanup(pkg.Remove)
	return pkg
}

func eachSystemd(t *testing.T, test func(*testing.T, *systemdServer)) {
	for _, image := range []string{"debian:12", "ubuntu:24.04"} {
		t.Run(image, func(t *testing.T) { test(t, newSystemdServer(t, image)) })
	}
}

func TestMonitorOnServersWithSystemd(t *testing.T) {
	eachSystemd(t, func(t *testing.T, s *systemdServer) {
		// Two sites that only the resolver of the system knows, one for each family.
		s.sh(`mkdir -p /opt/xraykeeper/xray && cd /root &&
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=test -days 2 -keyout key.pem -out cert.pem 2>/dev/null
printf '127.0.0.1 four.example.test\n::1 six.example.test\n' >> /etc/hosts
sed -i 's/^hosts:.*/hosts: dns/' /etc/nsswitch.conf
systemctl restart systemd-resolved
echo nameserver 127.0.0.53 > /etc/resolv.conf
cat > tls.py <<'END'
import socket, ssl, sys
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain("/root/cert.pem", "/root/key.pem")
context.sni_callback = lambda sock, name, ctx: print(name, flush=True)
family, address = (socket.AF_INET6, "::1") if sys.argv[1] == "6" else (socket.AF_INET, "127.0.0.1")
server = socket.create_server((address, 8443), family=family)
while True:
    connection, _ = server.accept()
    try:
        context.wrap_socket(connection, server_side=True).close()
    except OSError:
        pass
END
systemd-run --quiet --unit four sh -c 'python3 /root/tls.py 4 > /root/four'
systemd-run --quiet --unit six sh -c 'python3 /root/tls.py 6 > /root/six'`)
		target := func(name string) {
			s.sh(`echo '{"inbounds":[{"streamSettings":{"realitySettings":{"target":"` + name + `.example.test:8443"}}}]}' > /opt/xraykeeper/xray/config.json`)
		}
		pkg := s.monitorPackage(monitor.Config{Label: "main"})
		install := func() {
			t.Helper()
			if _, err := InstallMonitor(t.Context(), s, ssh.Config{}, pkg); err != nil {
				t.Fatal(err)
			}
			if look := s.look(); !look.Runs || look.Mark != pkg.Mark || look.State == nil || look.Now.Sub(look.State.Saved) > time.Minute {
				t.Fatalf("%+v", look)
			}
		}
		if look := s.look(); look.Installed() || !look.Systemd || !look.Deployed {
			t.Fatalf("%+v", look)
		}
		for _, name := range []string{"four", "six"} {
			// The second time renews. The service asks for the target in its first round.
			target(name)
			install()
			s.wait("the service reaches "+name, 15*time.Second, "grep -q "+name+".example.test /root/"+name)
		}
		// With the unit of the service another program cannot play the agent for the timer.
		s.sh(`sed -e 's|^ExecStart=.*|ExecStart=/usr/bin/python3 /srv/port.py|' -e 's|^Restart=.*|Restart=no|' -e '/Directory/d' -e 's/^MemoryDeny.*//' ` + unitDir + `/` + monitorService + ` > ` + unitDir + `/port.service
echo 'import socket; print("start", flush=True); socket.create_server(("127.0.0.1", 19000)); print("bound")' > /srv/port.py
systemctl daemon-reload; systemctl start port; sleep 3`)
		if out := s.sh("journalctl -u port --no-pager -o cat; rm " + unitDir + "/port.service; systemctl daemon-reload"); !strings.Contains(out, "start") || strings.Contains(out, "bound") {
			t.Fatalf("a port of its own: %s", out)
		}
		// The bot: Telegram is closed here, and the service, status and the test message have to say so.
		s.sh("ip route add blackhole " + monitor.TelegramSpareIP + "; echo 127.0.0.1 " + monitor.TelegramHost + " >> /etc/hosts; systemctl restart systemd-resolved")
		with := s.monitorPackageWith(monitor.Config{Label: "main", ChatID: "42"}, "12345678:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
		if _, err := InstallMonitor(t.Context(), s, ssh.Config{}, with); err != nil {
			t.Fatal(err)
		}
		if out := s.sh("stat -c '%a %U %G' " + monitor.TokenFile); out != "640 root "+monitorUser+"\n" {
			t.Fatalf("token: %s", out)
		}
		if out := s.sh(TestMonitorCommand); strings.TrimSpace(out) != `{"sent":false,"reason":"unreachable"}` {
			t.Fatalf("test: %s", out)
		}
		s.sh(MuteMonitorCommand(2 * time.Hour))
		s.sh("systemctl restart " + monitorService + "; sleep 3")
		if m := s.look().State.Messages; m == nil || m.MutedUntil.Sub(s.look().Now) < 119*time.Minute {
			t.Fatalf("%+v", m)
		}
		s.sh(MuteMonitorCommand(0) + "; test ! -e " + monitor.MuteFile)
		if strings.Contains(s.sh("journalctl --no-pager; ps axww"), "AAAAAAAA") {
			t.Fatal("the token is in a log")
		}
		install() // without the bot again
		s.sh("test ! -e " + monitor.TokenFile)
		// A removal that stopped after the user was gone.
		s.sh("systemctl stop " + factsTimer + " " + monitorService + "; userdel " + monitorUser + "; rm -rf " + monitorDir)
		install()
		for range 2 {
			if _, err := RemoveMonitor(t.Context(), s, ssh.Config{}); err != nil {
				t.Fatal(err)
			}
			if look := s.look(); look.Installed() {
				t.Fatalf("%+v", look)
			}
		}
		if left := s.sh("find / -xdev -name '*xraykeeper-monitor*' 2>/dev/null; getent passwd " + monitorUser + " || true; getent group " + monitorUser + " || true"); left != "" {
			t.Fatalf("left: %s", left)
		}
		install()
	})
}

// startStack runs two containers that look like Xray and the agent, both from nginx with one process, so
// that a signal can freeze them.
func (s *systemdServer) startStack() {
	s.t.Helper()
	s.sh("systemctl enable --quiet docker.socket docker.service && systemctl start docker.service")
	const image = "xraykeeper-test-nginx"
	load := exec.CommandContext(s.t.Context(), "sh", "-c", "echo FROM nginx:1.30.9-alpine | docker build -q --platform linux/"+runtime.GOARCH+" -t "+image+" - && docker save "+image+" | docker exec -i "+s.name+" docker load -q")
	if out, err := load.CombinedOutput(); err != nil {
		s.t.Fatalf("load: %v: %s", err, out)
	}
	s.sh(`mkdir -p /opt/xraykeeper/xray /srv/agent && cd /opt/xraykeeper
echo XRAYKEEPER_AGENT_TOKEN=token > .env
printf 'services:\n  xray:\n    image: x\n  xraykeeper-agent:\n    image: x\n' > docker-compose.yml
echo '{"inbounds":[{"listen":"0.0.0.0","port":443}]}' > xray/config.json
echo '{"ok":true,"xray_api_reachable":true}' > /srv/agent/health
echo 'xraykeeper_agent_quota_blocked_users 0' > /srv/agent/metrics
run() { name=$1; service=$2; shift 2; docker run -d --name $name --restart unless-stopped --label com.docker.compose.project=xraykeeper --label com.docker.compose.service=$service --label com.docker.compose.oneoff=False "$@" ` + image + ` nginx -g 'daemon off; master_process off;'; }
run xraykeeper-xray xray -p 443:80
run xraykeeper-agent xraykeeper-agent -p 127.0.0.1:19000:80 -v /srv/agent:/usr/share/nginx/html:ro`)
}

func (s *systemdServer) started(container string) string {
	s.t.Helper()
	return strings.TrimSpace(s.sh("docker inspect -f '{{.State.Status}} {{.State.StartedAt}}' " + container))
}

// rounds lets the timer unit work without waiting for the minute.
func (s *systemdServer) rounds(n int) {
	s.t.Helper()
	for range n {
		s.sh("systemctl reset-failed " + factsService + " 2>/dev/null; systemctl start " + factsService) // systemd allows five starts in ten seconds
	}
}

func (s *systemdServer) repairs() []monitor.Repair {
	s.t.Helper()
	var repairs []monitor.Repair
	if err := json.Unmarshal([]byte(s.sh("cat "+monitor.RepairsFile+" 2>/dev/null || echo []")), &repairs); err != nil {
		s.t.Fatal(err)
	}
	return repairs
}

func TestServerRepairsItself(t *testing.T) {
	eachSystemd(t, func(t *testing.T, s *systemdServer) {
		s.startStack()
		if _, err := InstallMonitor(t.Context(), s, ssh.Config{}, s.monitorPackage(monitor.Config{Label: "main"})); err != nil {
			t.Fatal(err)
		}
		if look := s.look(); !look.Repairs {
			t.Fatalf("%+v", look)
		}
		const idle = "test ! -e " + monitor.RequestFile + " && test \"$(systemctl show -p ActiveState --value " + repairService + ")\" = inactive" // is-active says no while it works
		time.Sleep(3*time.Minute + 5*time.Second)                                                                                                  // a container that just started is left alone

		xray, agent := s.started("xraykeeper-xray"), s.started("xraykeeper-agent")
		s.sh("docker kill -s STOP xraykeeper-agent")
		s.rounds(3)
		if got := s.repairs(); len(got) != 0 {
			t.Fatalf("too early: %+v", got)
		}
		s.rounds(1)
		s.wait("the agent answers again", time.Minute, "curl -fsS -m 2 http://127.0.0.1:19000/health && "+idle)
		if got := s.repairs(); len(got) != 1 || got[0].Service != "xraykeeper-agent" || got[0].Result != monitor.Repaired || !got[0].LogSaved || s.started("xraykeeper-agent") == agent {
			t.Fatalf("%+v", got)
		}
		if out := s.sh("stat -c '%a %U' " + monitor.LogsDir + " " + monitor.LogsDir + "/*/xraykeeper-agent.log"); out != "700 root\n600 root\n" {
			t.Fatalf("log: %s", out)
		}
		if s.started("xraykeeper-xray") != xray {
			t.Fatal("Xray was restarted too")
		}

		// The API is silent, but the port reacts: people are connected, so nothing is restarted.
		s.sh("echo '{\"ok\":true,\"xray_api_reachable\":false}' > /srv/agent/health")
		s.rounds(5)
		s.sh("docker kill -s STOP xraykeeper-xray")
		// A command that changes the server holds the lock.
		s.sh("systemd-run --quiet --unit deploy flock " + ssh.LockFile + " sleep 1000; sleep 1")
		s.rounds(5)
		s.wait("the repair gives up", 20*time.Second, idle)
		if got := s.repairs(); len(got) != 1 || s.started("xraykeeper-xray") != xray {
			t.Fatalf("a repair during a deploy: %+v", got)
		}
		s.sh("systemctl stop deploy")
		s.rounds(1)
		s.wait("Xray was restarted", time.Minute, "test \"$(docker inspect -f '{{.State.Status}} {{.State.StartedAt}}' xraykeeper-xray)\" != '"+xray+"' && "+idle)
		if got := s.repairs(); len(got) != 2 || got[1].Service != "xray" || got[1].Result != monitor.Repaired {
			t.Fatalf("%+v", got)
		}
		t.Log(s.sh("systemctl show -p MemoryPeak,CPUUsageNSec " + repairService + "; systemctl show -p MemoryCurrent " + monitorService + "; systemctl show -p MemoryPeak " + factsService))

		// The service without rights sees what was done.
		s.sh("systemctl restart " + monitorService)
		s.wait("the repairs are in the state", 20*time.Second, "grep -q '\"service\":\"xray\"' "+monitor.StateCopy)

		// Stopped by a person.
		s.sh("rm " + monitor.RepairsFile + " " + monitor.RepairsKept + "; docker stop -t 1 xraykeeper-xray")
		s.rounds(5)
		if got := s.started("xraykeeper-xray"); !strings.HasPrefix(got, "exited") || len(s.repairs()) != 0 {
			t.Fatalf("a stopped container: %s, %+v", got, s.repairs())
		}

		// Docker that ended by its own fault, and Docker that a person stopped.
		s.sh(`mkdir -p /etc/systemd/system/docker.service.d && printf '[Service]\nRestart=no\n' > /etc/systemd/system/docker.service.d/test.conf && systemctl daemon-reload
systemctl kill -s KILL docker.service; sleep 1; systemctl is-failed docker.service`)
		s.sh("systemd-run --quiet --unit apt python3 -c 'import fcntl, time; f = open(\"/var/lib/dpkg/lock-frontend\", \"w\"); fcntl.lockf(f, fcntl.LOCK_EX); time.sleep(1000)'; sleep 1")
		s.rounds(4)
		s.wait("the repair waits for the packages", 20*time.Second, idle)
		s.sh("systemctl is-failed docker.service && systemctl stop apt")
		s.rounds(1)
		s.wait("Docker runs again", time.Minute, "docker version >/dev/null && "+idle)
		if got := s.repairs(); len(got) != 1 || got[0].Service != "docker" || got[0].Result != monitor.Repaired {
			t.Fatalf("%+v", got)
		}
		s.sh("rm " + monitor.RepairsFile + " " + monitor.RepairsKept + "; systemctl stop docker.service; systemctl is-active docker.socket")
		s.rounds(4)
		s.wait("the repair is over", 20*time.Second, idle+" && test -e "+monitor.RepairsFile)
		if got := s.repairs(); len(got) != 1 || got[0].Reason != monitor.ReasonStopped {
			t.Fatalf("%+v", got)
		}
		s.sh("! systemctl is-active --quiet docker.service")

		if _, err := InstallMonitor(t.Context(), s, ssh.Config{}, s.monitorPackage(monitor.Config{Label: "main", NoRepair: true})); err != nil {
			t.Fatal(err)
		}
		if look := s.look(); look.Repairs || !look.Runs {
			t.Fatalf("%+v", look)
		}
		s.sh("test ! -e " + unitDir + "/" + repairPath + " && test ! -e " + unitDir + "/" + repairService)
	})
}
