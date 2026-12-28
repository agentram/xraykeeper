package deploy

import (
	"bytes"
	"maps"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"xraykeeper/internal/monitor"
	"xraykeeper/internal/ssh"
)

const testRegistry = "registry:2.8.3"

// startOldMonitoring starts containers that look like Xray, the agent and a program of somebody else. The images of
// the old monitoring are small stand-ins in a registry of the server, so they can be downloaded again.
func (s *systemdServer) startOldMonitoring() {
	s.t.Helper()
	platform := "linux/" + runtime.GOARCH
	s.sh("systemctl enable --quiet docker.socket docker.service && systemctl start docker.service && mkdir -p /usr/local/lib/docker/cli-plugins /srv/base")
	for _, load := range []string{
		"docker run --rm --platform " + platform + " --entrypoint cat docker:29-dind /usr/local/libexec/docker/cli-plugins/docker-compose | docker exec -i " + s.name + " sh -c 'cat > /usr/local/lib/docker/cli-plugins/docker-compose; chmod 0755 /usr/local/lib/docker/cli-plugins/docker-compose'",
		"{ docker image inspect --platform " + platform + " " + testRegistry + " >/dev/null 2>&1 || docker pull -q --platform " + platform + " " + testRegistry + "; } && docker save " + testRegistry + " | docker exec -i " + s.name + " docker load -q",
		"docker run --rm --platform " + platform + " alpine:3.22 tar -c bin lib usr/lib etc | docker exec -i " + s.name + " tar -x -C /srv/base",
	} {
		if out, err := exec.CommandContext(s.t.Context(), "sh", "-c", load).CombinedOutput(); err != nil {
			s.t.Fatalf("%s: %v: %s", load, err, out)
		}
	}
	compose, err := os.ReadFile("../../docker-compose.monitoring.yml")
	if err != nil {
		s.t.Fatal(err)
	}
	// The container of the test does not have this right, so it cannot give it away.
	compose = bytes.Replace(compose, []byte("      - SYSLOG\n"), nil, 1)
	s.sh(`set -e; mount --make-rshared /; mkdir -p ` + RemoteDir + `/monitoring/secrets ` + RemoteBackupDir + `; cd ` + RemoteDir + `
docker run -d --name registry --restart always -p 127.0.0.1:5000:5000 ` + testRegistry + ` >/dev/null
for i in $(seq 30); do curl -fsS http://127.0.0.1:5000/v2/ >/dev/null 2>&1 && break; sleep 1; done
for name in prometheus alertmanager grafana node-exporter cadvisor base; do
  echo $name > /srv/base/name; volume=''; if [ $name = alertmanager ]; then volume='--change "VOLUME /silences"'; fi
  tar -C /srv/base -c . | eval docker import --change "'ENTRYPOINT [\"/bin/sh\", \"-c\", \"trap exit TERM; sleep 3600 & wait\"]'" $volume - 127.0.0.1:5000/$name:1 >/dev/null
  docker push -q 127.0.0.1:5000/$name:1 >/dev/null
  docker image rm 127.0.0.1:5000/$name:1 >/dev/null
  docker pull -q 127.0.0.1:5000/$name:1 >/dev/null
  key=$(echo $name | tr 'a-z-' 'A-Z_'); if [ $name = base ]; then key=XRAYKEEPER_TELEGRAM_BOT; fi
  echo "${key}_IMAGE=$(docker image inspect -f '{{index .RepoDigests 0}}' 127.0.0.1:5000/$name:1 | sed 's/@/:1@/')" >> .env
done
printf 'XRAYKEEPER_TELEGRAM_NOTIFY_CHAT_IDS=42\nXRAYKEEPER_TELEGRAM_OWNER_USER_ID=42\nXRAYKEEPER_TELEGRAM_CLIENTS_PDF_PATH=x\nXRAYKEEPER_TELEGRAM_CLIENTS_RU_PDF_PATH=x\n' >> .env
echo token > monitoring/secrets/telegram_bot_token
cat > docker-compose.yml <<'END'
services:
  xray: {image: "${XRAYKEEPER_TELEGRAM_BOT_IMAGE}", container_name: xraykeeper-xray, networks: [xraykeeper-net]}
  xraykeeper-agent: {image: "${XRAYKEEPER_TELEGRAM_BOT_IMAGE}", container_name: xraykeeper-agent, networks: [xraykeeper-net]}
networks:
  xraykeeper-net: {driver: bridge}
END
docker compose --env-file .env -f docker-compose.yml up -d
docker run -d --name theirs 127.0.0.1:5000/node-exporter:1 >/dev/null`)
	if out, err := s.try(compose, "cat > "+RemoteDir+"/docker-compose.monitoring.yml"); err != nil {
		s.t.Fatalf("%v: %s", err, out)
	}
}

func (s *systemdServer) lookOld() OldMonitoring {
	s.t.Helper()
	old, err := ParseOldMonitoring(s.sh(OldMonitoringCommand()))
	if err != nil {
		s.t.Fatal(err)
	}
	return old
}

func TestTheOldMonitoringGoesAndComesBack(t *testing.T) {
	eachSystemd(t, func(t *testing.T, s *systemdServer) {
		s.startOldMonitoring()
		pkg := s.monitorPackage(monitor.Config{Label: "main"})
		const timer = "test -e " + conntrackTimer
		// Version 2.4.0 has the same compose file and the same command without the writer of the connection numbers.
		up240 := strings.NewReplacer(installConntrackWriter()+"; ", "", refuseBesideMonitor, "").Replace(buildMonitoringUpCommand())
		if up240 == buildMonitoringUpCommand() || strings.Contains(up240, "conntrack") || strings.Contains(up240, "small monitoring") {
			t.Fatal(up240)
		}
		s.sh(up240)
		s.sh("docker exec xraykeeper-prometheus sh -c 'echo history > /prometheus/mark'; docker exec xraykeeper-alertmanager sh -c '[ -d /silences ]'")
		volumes := s.sh("docker volume ls -q")

		for round, history := range []bool{false, true} {
			before := s.lookOld()
			states := map[string]string{}
			for _, image := range before.Images {
				states[strings.TrimPrefix(image.Name, "127.0.0.1:5000/")] = image.State
			}
			if want := map[string]string{"prometheus:1": ImageGoes, "alertmanager:1": ImageGoes, "grafana:1": ImageGoes, "cadvisor:1": ImageGoes, "node-exporter:1": ImageUsed, "base:1": ImageUsed}; !maps.Equal(states, want) {
				t.Fatalf("%v", states)
			}
			if len(before.Containers) != 6 || before.Memory <= 0 || len(before.History) != 2 || time.Since(before.History[0].Created) > time.Hour || before.History[0].Created.IsZero() || !before.Token || len(before.Others) != 2 {
				t.Fatalf("%+v", before)
			}
			if look := s.look(); len(look.OldStack) != 6 {
				t.Fatalf("%+v", look)
			}
			xray := s.started("xraykeeper-xray")
			if _, err := InstallMonitor(t.Context(), s, ssh.Config{}, pkg); err != nil {
				t.Fatal(err)
			}
			if round == 1 {
				// A node-exporter of the host reads the same file, so its writer stays.
				s.sh("systemd-run --quiet --unit exporter python3 -c 'import time; time.sleep(1000)' --collector.textfile.directory=" + conntrackDir + "; sleep 1; " + timer)
			}
			for range 2 { // a second run changes nothing
				s.sh(RemoveOldMonitoringCommand(before.Containers, history))
			}
			if round == 1 {
				s.sh(timer + "; systemctl stop exporter; " + RemoveOldMonitoringCommand(before.Containers, history))
			}
			s.sh("! " + timer + " && ! systemctl is-active --quiet xraykeeper-conntrack-metrics.timer")
			after := s.lookOld()
			if len(after.Containers) != 0 || !maps.Equal(before.Others, after.Others) || s.started("xraykeeper-xray") != xray || len(after.Going()) != 4 {
				t.Fatalf("%+v", after)
			}
			// An image with a name of somebody else stays, although no container uses it.
			s.sh("docker tag " + after.Going()[0].ID + " theirs/image:1")
			gone := RemovedOldImages(after.Going(), s.sh(RemoveOldImagesCommand(after.Going())))
			if len(gone) != 3 || slices.Contains(gone, after.Going()[0]) {
				t.Fatalf("%+v", gone)
			}
			s.sh("docker image rm theirs/image:1 >/dev/null")
			if gone := RemovedOldImages(after.Going(), s.sh(RemoveOldImagesCommand(after.Going()))); len(gone) != 1 {
				t.Fatalf("%+v", gone)
			}
			s.sh("docker image inspect 127.0.0.1:5000/node-exporter:1 127.0.0.1:5000/base:1 >/dev/null")
			if now := s.sh("docker volume ls -q"); !history && now != volumes {
				t.Fatalf("volumes %q, before %q", now, volumes)
			}

			// A deploy does not start it again, and the new monitoring goes on.
			s.sh(buildDeployUpCommand())
			s.sh("! (" + buildMonitoringUpCommand() + ")")
			if look := s.look(); len(look.OldStack) != 0 || !look.Runs {
				t.Fatalf("%+v", look)
			}
			if history {
				continue
			}
			// The way back: the images are downloaded again and the history is there.
			if _, err := RemoveMonitor(t.Context(), s, ssh.Config{}); err != nil {
				t.Fatal(err)
			}
			s.sh(up240)
			if out := s.sh("docker exec xraykeeper-prometheus cat /prometheus/mark"); out != "history\n" {
				t.Fatal(out)
			}
			s.sh(buildMonitoringUpCommand() + "; " + timer)
			volumes = s.sh("docker volume ls -q")
		}

		// A removal that stopped halfway, beside the new monitoring: a deploy neither starts nor removes the rest.
		s.sh(up240)
		s.sh("docker rm -f xraykeeper-grafana xraykeeper-cadvisor >/dev/null")
		const rest = "docker ps -a --no-trunc --format '{{.Names}} {{.ID}}' | grep -E '" + monitorServices + "' | sort"
		left := s.sh(rest)
		s.sh(buildDeployUpCommand())
		if now := s.sh(rest); now != left || len(strings.Fields(now)) != 8 {
			t.Fatalf("%q, before %q", now, left)
		}
		s.sh("! " + timer)

		// What the replacement compares: a restart changes the time only, and a lost network is seen.
		was := s.lookOld().Others["xraykeeper-xray"]
		s.sh("docker compose -p xraykeeper --env-file " + RemoteDir + "/.env -f " + RemoteDir + "/docker-compose.yml run -d --name single xray >/dev/null; docker restart -t 1 xraykeeper-xray >/dev/null")
		old := s.lookOld()
		now := old.Others["xraykeeper-xray"]
		if len(old.Others) != 2 || was.Status != "running" || was.Networks != "xraykeeper_xraykeeper-net" || now.Started == was.Started {
			t.Fatalf("%+v, before %+v", old.Others, was)
		}
		if now.Started = was.Started; now != was {
			t.Fatalf("%+v, before %+v", now, was)
		}
		s.sh("docker rm -f single >/dev/null; docker network disconnect xraykeeper_xraykeeper-net xraykeeper-xray")
		if now := s.lookOld().Others["xraykeeper-xray"]; now.Networks != "" {
			t.Fatalf("%+v", now)
		}
		s.sh(RemoveOldMonitoringCommand(old.Containers, false))
		for range 2 {
			s.sh(RemoveOldHistoryCommand())
		}
		if old := s.lookOld(); len(old.History) != 0 {
			t.Fatalf("%+v", old)
		}
		version := s.sh("docker version -f '{{.Server.Version}}'; docker volume ls")
		s.sh("systemctl stop docker.socket docker.service")
		if look := s.look(); !look.NoDocker || !look.Installed() {
			t.Fatalf("%+v", look)
		}
		t.Log(version)
	})
}
