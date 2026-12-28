package deploy

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The small monitoring takes the place of the one with Prometheus and Grafana in steps, and each step looks at
// the server again. So the same command goes on after a step that failed.

const (
	// oldHistory are the volumes with the history of Prometheus and the settings of Grafana.
	oldHistory = "xraykeeper_xraykeeper-prometheus-data xraykeeper_xraykeeper-grafana-data"
	// oldImageSettings are the names of the images of the old monitoring in .env, as a pattern.
	oldImageSettings = "PROMETHEUS|ALERTMANAGER|GRAFANA|NODE_EXPORTER|CADVISOR|XRAYKEEPER_TELEGRAM_BOT"
)

// MonitorMark is on a server with the small monitoring.
const MonitorMark = monitorMark

// OldMonitoringTimeout is for each of the commands here. It is a guess: Docker gives a container 10 seconds to stop,
// and an image of 800 MB is gone within seconds on a disk that is not busy.
const OldMonitoringTimeout = 2 * time.Minute

const oldMonitoringScript = `set -eu
old='` + monitorServices + `'
all=$(docker ps -a --format '{{.Names}}')
ours=$(docker ps -a ` + ownContainers + ` --format '{{.Names}}')
present=$(printf '%s\n' "$ours" | grep -Ex "$old" || true)
others=$(printf '%s\n' "$all" | grep -vxF -e "$present" || true)
vpn=$(docker ps -a ` + ownContainers + ` --filter label=com.docker.compose.oneoff=False --format '{{.Names}}')
vpn=$(printf '%s\n' "$vpn" | grep -Evx "$old" || true)
if [ -n "$vpn" ]; then
  docker inspect -f 'OTHER {{.Name}} {{.Id}} {{.State.Status}} {{.State.StartedAt}}{{range $name, $network := .NetworkSettings.Networks}} {{$name}}{{end}}' $vpn
fi
used=
if [ -n "$others" ]; then used=$(docker inspect -f '{{.Image}}' $others 2>/dev/null || true); fi
if [ -n "$present" ]; then
  printf 'CONTAINER %s\n' $present
  timeout 20 docker stats --no-stream --format 'MEMORY {{.Name}} {{.MemUsage}}' $present 2>/dev/null || true
fi
{
  for name in $present; do docker inspect -f '{{.Image}} {{.Config.Image}}' "$name"; done
  sed -nE 's/^(` + oldImageSettings + `)_IMAGE=//p' ` + RemoteDir + `/.env 2>/dev/null | tr -d "\r\"'" | while read -r image; do
    if id=$(docker image inspect -f '{{.Id}}' -- "$image" 2>/dev/null); then printf '%s %s\n' "$id" "$image"; fi
  done
} | sort -u | while read -r id image; do
  about=$(docker image inspect -f '{{.Size}} {{len .RepoDigests}}' "$id" 2>/dev/null) || continue
  state=goes
  # An image without a digest was built or copied here, so nobody can download it again.
  if [ "${about#* }" = 0 ]; then state=local; fi
  if grep -qxF -e "found $image" -e "found ${image%%@*}" ` + imageRecord + ` 2>/dev/null; then state=found; fi
  if printf '%s\n' "$used" | grep -qxF -e "$id"; then state=used; fi
  echo "IMAGE $id ${about% *} $state $image"
done
for name in ` + oldHistory + `; do
  docker volume inspect -f '{{.CreatedAt}} {{.Mountpoint}}' "$name" 2>/dev/null | while read -r created place; do
    echo "VOLUME $name $created $(du -sm "$place" 2>/dev/null | cut -f 1)"
  done
done
if [ -s ` + RemoteDir + `/monitoring/secrets/telegram_bot_token ]; then
  echo "TOKEN $(tr -d '[:space:]' <` + RemoteDir + `/monitoring/secrets/telegram_bot_token | sha256sum | cut -d ' ' -f 1)"
fi
echo END`

// OldMonitoringCommand prints what a server has of the old monitoring; see ParseOldMonitoring. It changes nothing.
func OldMonitoringCommand() string {
	return "sudo -n sh -c " + shellQuote(oldMonitoringScript)
}

// What happens to an image of the old monitoring.
const (
	ImageGoes  = "goes"
	ImageUsed  = "used"  // another container uses it
	ImageFound = "found" // it was on the server before XrayKeeper
	ImageLocal = "local" // it cannot be downloaded again
)

// OldMonitoring is what a server has of the monitoring with Prometheus and Grafana.
type OldMonitoring struct {
	Containers []string
	// Memory is what Docker reports for these containers, in bytes.
	Memory int64
	Images []OldMonitoringImage
	// History are the volumes. They are there without the containers too.
	History []OldHistory
	// Token says that the server has the token of the old Telegram bot, and TokenHash is its TokenHash.
	Token     bool
	TokenHash string
	// Others are the other containers of XrayKeeper, without the ones that run a single command.
	Others map[string]OtherContainer
}

// OtherContainer is what the replacement must not change, as Docker prints it.
type OtherContainer struct{ ID, Status, Started, Networks string }

// TokenHash is the SHA-256 of a token, to compare it with the one of a server that does not show it.
func TokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// OldMonitoringImage is an image of the old monitoring. State is one of the Image constants.
type OldMonitoringImage struct {
	ID, Name, State string
	Bytes           int64
}

// OldHistory is a volume of the old monitoring.
type OldHistory struct {
	Name    string
	Created time.Time
	MB      int64
}

// Going returns the images that nobody else needs.
func (o OldMonitoring) Going() []OldMonitoringImage {
	return slices.DeleteFunc(slices.Clone(o.Images), func(i OldMonitoringImage) bool { return i.State != ImageGoes })
}

var imageID = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// ParseOldMonitoring reads the answer of OldMonitoringCommand.
func ParseOldMonitoring(output string) (OldMonitoring, error) {
	old, complete := OldMonitoring{Others: map[string]OtherContainer{}}, false
	for line := range strings.Lines(output) {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		switch kind, rest := fields[0], fields[1:]; {
		case kind == "CONTAINER" && len(rest) == 1:
			old.Containers = append(old.Containers, rest[0])
		case kind == "MEMORY" && len(rest) >= 2:
			old.Memory += dockerBytes(rest[1])
		case kind == "OTHER" && len(rest) >= 4:
			old.Others[strings.TrimPrefix(rest[0], "/")] = OtherContainer{ID: rest[1], Status: rest[2], Started: rest[3], Networks: strings.Join(rest[4:], " ")}
		case kind == "IMAGE" && len(rest) == 4 && imageID.MatchString(rest[0]):
			size, _ := strconv.ParseInt(rest[1], 10, 64)
			image := OldMonitoringImage{ID: rest[0], Bytes: size, State: rest[2], Name: shortImage(rest[3])}
			// One image can have two names; it stays when one of them says so.
			i := slices.IndexFunc(old.Images, func(known OldMonitoringImage) bool { return known.ID == image.ID })
			switch {
			case i < 0:
				old.Images = append(old.Images, image)
			case old.Images[i].State == ImageGoes:
				old.Images[i] = image
			}
		case kind == "VOLUME" && len(rest) >= 2:
			volume := OldHistory{Name: rest[0]}
			volume.Created, _ = time.Parse(time.RFC3339, rest[1])
			if len(rest) == 3 {
				volume.MB, _ = strconv.ParseInt(rest[2], 10, 64)
			}
			old.History = append(old.History, volume)
		case kind == "TOKEN":
			old.Token, old.TokenHash = true, strings.Join(rest, "")
		case kind == "END":
			complete = true
		}
	}
	if !complete {
		return OldMonitoring{}, errors.New("the server did not say what it has of the old monitoring")
	}
	return old, nil
}

// shortImage leaves out the digest.
func shortImage(name string) string {
	name, _, _ = strings.Cut(name, "@")
	return name
}

// dockerBytes reads a size as `docker stats` prints it, for example 82.3MiB.
func dockerBytes(text string) int64 {
	for _, unit := range []struct {
		name string
		size float64
	}{{"GiB", 1 << 30}, {"MiB", 1 << 20}, {"KiB", 1 << 10}, {"B", 1}} {
		if number, found := strings.CutSuffix(text, unit.name); found {
			value, _ := strconv.ParseFloat(number, 64)
			return int64(value * unit.size)
		}
	}
	return 0
}

// removeOldMonitoringScript runs as root; $1 is -v when the history goes too: Alertmanager keeps its silences in a
// volume without a name, which nobody finds without the container. The other arguments are the containers. The writer
// of the connection numbers stays when another node-exporter reads its file, in a container or on the host.
var removeOldMonitoringScript = `set -eu
volumes=$1; shift
ours=$(docker ps -a ` + ownContainers + ` --format '{{.Names}}')
ours=$(printf '%s\n' "$ours" | grep -Ex '` + monitorServices + `' || true)
present=
for name; do if printf '%s\n' "$ours" | grep -qxF -e "$name"; then present="$present $name"; fi; done
if [ -n "$present" ]; then
  docker stop $present >/dev/null
  docker rm $volumes $present >/dev/null
fi
folder=` + conntrackDir + `
ids=$(docker ps -aq)
if [ -n "$ids" ] && docker inspect -f '{{range .Mounts}}{{println .Source}}{{end}}' $ids 2>/dev/null | grep -qxF "$folder"; then exit 0; fi
if cat /proc/[0-9]*/cmdline 2>/dev/null | tr '\0' '\n' | grep -Eqx -e "(--?collector[.]textfile[.]directory=)?(/[^ ]*)?$folder/?"; then exit 0; fi
` + removeConntrackWriter()

// RemoveOldMonitoringCommand stops and removes the named containers of the old monitoring. It can run again.
func RemoveOldMonitoringCommand(names []string, history bool) string {
	volumes := "''"
	if history {
		volumes = "-v"
	}
	command := "sudo -n sh -c " + shellQuote(removeOldMonitoringScript) + " sh " + volumes
	for _, name := range names {
		command += " " + shellQuote(name)
	}
	return command
}

// RemoveOldImagesCommand removes images by their IDs and prints "GONE <id>" for each one. Docker refuses it for an
// image that a container uses or that has a name of somebody else, because nothing is forced.
func RemoveOldImagesCommand(images []OldMonitoringImage) string {
	ids := make([]string, 0, len(images))
	for _, image := range images {
		ids = append(ids, shellQuote(image.ID))
	}
	return "sudo -n sh -c " + shellQuote(`docker version >/dev/null || exit 1
for id; do if docker image rm "$id" >/dev/null 2>&1; then echo "GONE $id"; fi; done`) + " sh " + strings.Join(ids, " ")
}

// RemovedOldImages returns the images that RemoveOldImagesCommand removed.
func RemovedOldImages(images []OldMonitoringImage, output string) []OldMonitoringImage {
	gone := strings.Fields(output)
	return slices.DeleteFunc(slices.Clone(images), func(i OldMonitoringImage) bool { return !slices.Contains(gone, i.ID) })
}

// RemoveOldHistoryCommand deletes the history for good. Docker refuses it while a container uses it.
func RemoveOldHistoryCommand() string {
	return "sudo -n sh -c " + shellQuote(`set -eu
volumes=$(docker volume ls -q)
for name in `+oldHistory+`; do
  if printf '%s\n' "$volumes" | grep -qxF "$name"; then docker volume rm "$name" >/dev/null; fi
done`)
}
