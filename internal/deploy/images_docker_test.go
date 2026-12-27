package deploy

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"
)

// dockerHost is a Docker of its own, so the test cannot touch an image of the computer it runs on.
type dockerHost struct {
	t   *testing.T
	ctx context.Context
	id  string
	off string // the image of a service that is off
}

func (h *dockerHost) run(script string) (string, error) {
	out, err := exec.CommandContext(h.ctx, "docker", "exec", h.id, "sh", "-c", script).CombinedOutput() // #nosec G204 -- fixed test scripts
	return strings.TrimSpace(string(out)), err
}

func (h *dockerHost) must(script string) string {
	h.t.Helper()
	out, err := h.run(script)
	if err != nil {
		h.t.Fatalf("%v: %s\n%s", err, out, script)
	}
	return out
}

// images lists the images without the registry name: "xray/alpine:3".
func (h *dockerHost) images() []string {
	h.t.Helper()
	var names []string
	for _, name := range strings.Fields(h.must("docker image ls --format '{{.Repository}}:{{.Tag}}'")) {
		if short, ok := strings.CutPrefix(name, "registry.example.test/"); ok {
			names = append(names, short)
		}
	}
	slices.Sort(names)
	return names
}

func (h *dockerHost) expect(when string, want ...string) {
	h.t.Helper()
	slices.Sort(want)
	if got := h.images(); !slices.Equal(got, want) {
		h.t.Fatalf("%s: images %v, want %v", when, got, want)
	}
}

// stage writes a bundle with these versions. The size table knows "alpine", so little space is needed.
func (h *dockerHost) stage(xray, web string) {
	h.t.Helper()
	h.must(fmt.Sprintf(`rm -rf %[1]s && mkdir -p %[1]s && cd %[1]s
printf 'XRAY_IMAGE=registry.example.test/%%s\nXRAYKEEPER_WEB_IMAGE=registry.example.test/%%s\nGRAFANA_IMAGE=registry.example.test/%[4]s\n' %[2]s %[3]s > .env
cat > docker-compose.yml <<'END'
name: xraykeeper
services:
  xray: {image: "${XRAY_IMAGE}", command: ["sleep", "3600"], stop_grace_period: 0s}
  web: {image: "${XRAYKEEPER_WEB_IMAGE}", command: ["sleep", "3600"], stop_grace_period: 0s}
END`, RemoteStageDir, xray, web, h.off))
}

func (h *dockerHost) pull() (string, error) {
	return h.run(buildDeployPullCommand(RemoteStageDir))
}

// apply makes the staged bundle live, after a snapshot and a backup of the live one.
func (h *dockerHost) apply(second int) {
	h.t.Helper()
	h.must(fmt.Sprintf(`set -e
cp -a %[2]s %[1]s/xraykeeper-20260102T1000%02[4]d
rm -rf /tmp/pack; mkdir -p /tmp/pack; cp -a %[2]s /tmp/pack/stack
tar -C /tmp/pack -czf %[1]s/server-1-20260102T1000%02[4]d.tgz .
cp %[3]s/.env %[3]s/docker-compose.yml %[2]s/
cd %[2]s; docker compose up -d 2>&1`, RemoteBackupDir, RemoteDir, RemoteStageDir, second))
}

func (h *dockerHost) update(second int, xray, web string) []OldImage {
	h.t.Helper()
	h.stage(xray, web)
	if out, err := h.pull(); err != nil {
		h.t.Fatalf("pull: %v: %s", err, out)
	}
	h.apply(second)
	return ParseOldImages(h.must(OldImagesCommand(true)))
}

func TestOldImagesGoAfterUpdates(t *testing.T) {
	if os.Getenv("XRAYKEEPER_TEST_DOCKER") != "1" {
		t.Skip("set XRAYKEEPER_TEST_DOCKER=1 to run the Docker regression")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", "run", "-d", "--rm", "--privileged", "--network=none",
		"--tmpfs", "/var/lib/docker:size=500m", "-e", "DOCKER_TLS_CERTDIR=", "docker:29-dind").CombinedOutput()
	if err != nil {
		t.Fatalf("start Docker in Docker: %v: %s", err, out)
	}
	lines := strings.Fields(string(out))
	h := &dockerHost{t: t, ctx: ctx, id: lines[len(lines)-1]}
	t.Cleanup(func() {
		_ = exec.Command("docker", "rm", "-f", "-v", h.id).Run() // #nosec G204 -- the container started above
	})
	h.must("for i in $(seq 60); do docker info >/dev/null 2>&1 && exit 0; sleep 1; done; docker info")

	// A registry without a network: `docker pull` loads the image from a file and is noted.
	h.must(`set -e; mkdir -p /registry /root/base/bin ` + RemoteBackupDir + `
cp /bin/busybox /root/base/bin/; for tool in sh sleep; do ln -s busybox /root/base/bin/$tool; done
mkdir /root/base/lib; cp /lib/ld-musl-* /root/base/lib/
for image in xray/alpine:1 xray/alpine:2 xray/alpine:3 xray/alpine:4 xray/alpine:5 xray/alpine:6 web/alpine:1 web/alpine:2 other/alpine:1 other/alpine:2; do
  echo "$image" > /root/base/version
  tar -C /root/base -c . | docker import - registry.example.test/$image >/dev/null
  docker save -o "/registry/$(echo $image | tr '/:' '__')" registry.example.test/$image
  docker image rm registry.example.test/$image >/dev/null
done
printf '#!/bin/sh\n[ "$1" != -n ] || shift\nexec "$@"\n' > /usr/local/sbin/sudo
real=$(command -v docker)
cat > /usr/local/sbin/docker <<END
#!/bin/sh
if [ "\$1" = pull ]; then
  for image; do :; done
  echo "\$image" >> /pulls
  exec $real load -q -i "/registry/\$(echo \${image#registry.example.test/} | tr '/:' '__')"
fi
exec $real "\$@"
END
chmod 0755 /usr/local/sbin/sudo /usr/local/sbin/docker`)
	h.expect("before the first deploy")

	// Another program has two images: one has the name of a service of ours that is off, and a later version
	// of ours needs the other one too.
	h.must("docker pull registry.example.test/other/alpine:1; docker pull registry.example.test/other/alpine:2")
	h.off = "other/alpine:1"
	h.update(1, "xray/alpine:1", "web/alpine:1")
	h.expect("after the first deploy", "xray/alpine:1", "web/alpine:1", "other/alpine:1", "other/alpine:2")

	h.off = "grafana/alpine:2"

	// Three updates in a row. Only the images of the running version and of the one before it stay.
	h.update(2, "xray/alpine:2", "web/alpine:1")
	h.expect("first update", "xray/alpine:1", "xray/alpine:2", "web/alpine:1", "other/alpine:1", "other/alpine:2")
	old := h.update(3, "xray/alpine:3", "other/alpine:2")
	h.expect("second update", "xray/alpine:2", "xray/alpine:3", "web/alpine:1", "other/alpine:1", "other/alpine:2")
	if len(old) != 1 || old[0].Name != "registry.example.test/xray/alpine:1" || old[0].Bytes <= 0 {
		t.Fatalf("the second update named %+v", old)
	}
	h.update(4, "xray/alpine:4", "web/alpine:2")
	h.expect("third update", "xray/alpine:3", "xray/alpine:4", "web/alpine:2", "other/alpine:1", "other/alpine:2")

	// The way back downloads nothing.
	h.must("rm /pulls")
	newest := h.must("ls " + RemoteBackupDir + "/*.tgz | tail -1")
	h.stage("xray/alpine:9", "web/alpine:9")
	h.must("rm -rf /tmp/back && mkdir /tmp/back && tar -C /tmp/back -xzf " + newest + " && cp /tmp/back/stack/.env " + RemoteStageDir + "/.env")
	if out, err := h.pull(); err != nil {
		t.Fatalf("return: %v: %s", err, out)
	}
	h.apply(5)
	h.must(OldImagesCommand(true))
	if pulls, err := h.run("cat /pulls"); err == nil {
		t.Fatalf("the return to the version before downloaded %s", pulls)
	}
	h.expect("after the return", "xray/alpine:3", "xray/alpine:4", "web/alpine:2", "other/alpine:1", "other/alpine:2")

	// The image of a deploy that failed goes with the next update, one that a container of another
	// program uses stays, and so does its volume.
	h.stage("xray/alpine:5", "web/alpine:2")
	if out, err := h.pull(); err != nil {
		t.Fatalf("pull: %v: %s", err, out)
	}
	h.must("docker create --name theirs -v theirs:/data registry.example.test/xray/alpine:4 sleep 1")
	if listed := ParseOldImages(h.must(OldImagesCommand(false))); len(listed) != 1 {
		t.Fatalf("listed %+v, want the image of the failed deploy", listed)
	}
	h.update(6, "xray/alpine:6", "web/alpine:2")
	h.expect("after a failed deploy", "xray/alpine:3", "xray/alpine:4", "xray/alpine:6", "web/alpine:2", "other/alpine:1", "other/alpine:2")
	h.must("docker inspect theirs && docker volume inspect theirs")

	// Since 2.4.0 a name has a digest too. The image of a service that is off stays under both names, and
	// it does not count as one of another program.
	h.must("docker pull registry.example.test/web/alpine:1")
	h.off = "web/alpine:1"
	h.update(7, "xray/alpine:6", "web/alpine:2")
	digest := h.must("docker image inspect -f '{{index .RepoDigests 0}}' registry.example.test/web/alpine:1")
	h.off = "web/alpine:1@" + digest[strings.Index(digest, "@")+1:]
	h.must("docker image inspect registry.example.test/" + h.off)
	h.update(8, "xray/alpine:6", "web/alpine:2")
	h.update(9, "xray/alpine:5", "web/alpine:2")
	h.expect("with a digest", "xray/alpine:4", "xray/alpine:5", "xray/alpine:6", "web/alpine:1", "web/alpine:2", "other/alpine:1", "other/alpine:2")
	if noted, err := h.run("grep 'found .*web/alpine' " + imageRecord); err == nil {
		t.Fatalf("our own image counts as one of another program: %s", noted)
	}

	// A full disk stops the deploy before the download.
	h.must("rm /pulls; fallocate -l $(($(df -Pm /var/lib/docker | awk 'NR==2 {print $4}') - 150))m /var/lib/docker/full")
	h.stage("xray/alpine:3", "web/alpine:2")
	out2, err := h.pull()
	if err == nil || !strings.Contains(out2, "not enough disk space: the new images need about 215 MB, and /var/lib/docker has 1") {
		t.Fatalf("a full disk: %v: %s", err, out2)
	}
	if pulls, err := h.run("cat /pulls"); err == nil {
		t.Fatalf("a full disk did not stop the download of %s", pulls)
	}
}
