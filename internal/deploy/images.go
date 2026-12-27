package deploy

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Every update brings new images. The ones of the running version and of the version before it stay,
// so the way back needs no download. The older ones go.
//
// Which images are ours is read from the .env files of the server: of the live stack, of the snapshots
// that a deploy makes and of the backups. imageRecord adds what no file tells: "pulled" images of a
// deploy that failed, and "found" images that were on the server before XrayKeeper asked for them.
const imageRecord = RemoteBackupDir + "/images"

// imageNames prints the images that an .env file on the standard input names.
const imageNames = `names() { sed -n 's/^[A-Z_]*_IMAGE=//p' | sort -u; }
`

// oldImagesScript runs as root and prints "OLD <bytes> <image>" for each image that is not needed any
// more. With $1 = remove it removes them; Docker refuses that for an image that a container uses.
const oldImagesScript = imageNames + `
dir=` + RemoteDir + `
backups=` + RemoteBackupDir + `
record=` + imageRecord + `
[ -s "$dir/.env" ] || exit 0
live=$(names < "$dir/.env")
[ -n "$live" ] || exit 0
before=
known=$(sed -n 's/^pulled //p' "$record" 2>/dev/null || true)
for entry in $(ls "$backups" 2>/dev/null | sed -nE 's/.*([0-9]{8}T[0-9]{6}).*/\1 &/p' | sort -r | cut -d' ' -f2-); do
  case "$entry" in
    *.tgz) images=$(tar -xzOf "$backups/$entry" ./stack/.env 2>/dev/null | names) ;;
    *.sha256) continue ;;
    *) images=$(cat "$backups/$entry/.env" 2>/dev/null | names) ;;
  esac
  [ -n "$images" ] || continue
  known="$known
$images"
  if [ -z "$before" ] && [ "$images" != "$live" ]; then before=$images; fi
done
used=$(docker ps -aq --no-trunc | xargs -r docker inspect -f '{{.Image}}')
# The same image can have two names: a tag, and since 2.4.0 a tag with a digest.
used="$used
$(printf '%s\n' "$live" "$before" | xargs -r -n 1 docker image inspect -f '{{.Id}}' 2>/dev/null || true)"
printf '%s\n' "$known" | sort -u | while read -r image; do
  [ -n "$image" ] || continue
  if printf '%s\n' "$live" "$before" | grep -qxF -e "$image"; then continue; fi
  if grep -qxF -e "found $image" "$record" 2>/dev/null; then continue; fi
  # An image without a digest was built here, so nobody can download it again.
  about=$(docker image inspect -f '{{.Id}} {{.Size}} {{len .RepoDigests}}' "$image" 2>/dev/null) || continue
  set -- "${1:-}" $about
  [ "$4" -gt 0 ] || continue
  if printf '%s\n' "$used" | grep -qxF -e "$2"; then continue; fi
  if [ "$1" = remove ]; then docker image rm "$image" >/dev/null 2>&1 || continue; fi
  echo "OLD $3 $image"
done
`

// OldImagesCommand lists the images of earlier versions that are not needed any more, and removes them
// if asked. A removal needs the lock of the server: a deploy that runs has images that no file names yet.
func OldImagesCommand(remove bool) string {
	action := "list"
	if remove {
		action = "remove"
	}
	return "sudo -n sh -c " + shellQuote(oldImagesScript) + " sh " + action
}

// OldImage is an image of an earlier version on a server.
type OldImage struct {
	Name  string
	Bytes int64
}

// ParseOldImages reads the lines of OldImagesCommand and leaves out all others.
func ParseOldImages(out string) []OldImage {
	var images []OldImage
	for line := range strings.Lines(out) {
		fields := strings.Fields(line)
		if len(fields) != 3 || fields[0] != "OLD" {
			continue
		}
		size, err := strconv.ParseInt(fields[1], 10, 64)
		if err == nil {
			images = append(images, OldImage{Name: fields[2], Bytes: size})
		}
	}
	return images
}

// imageMB is the unpacked size of an image by the last part of its name. Docker tells it only after the
// download.
var imageMB = map[string]int{
	"alpine": 10, "xray-core": 215, "nginx": 70, "haproxy": 40, "prometheus": 270, "alertmanager": 85,
	"grafana": 800, "node-exporter": 30, "cadvisor": 65,
}

const (
	otherImageMB = 300
	// spareMB stays free for the logs and the next backup.
	spareMB = 200
)

func imageSizes() string {
	var out strings.Builder
	names := make([]string, 0, len(imageMB))
	for name := range imageMB {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		fmt.Fprintf(&out, "%s) size=%d ;; ", name, imageMB[name])
	}
	return out.String() + fmt.Sprintf("*) size=%d ;;", otherImageMB)
}

// buildDeployPullCommand renders the script that downloads the images a staged bundle needs and
// the host does not have yet. Everything keeps running meanwhile, so the restart is short, and a full
// disk or a registry problem stops the deploy before anything changes.
func buildDeployPullCommand(dir string) string {
	return fmt.Sprintf(`set -e; cd %[1]s; %[2]s
ours=$(sudo sh -c 'cat %[3]s/.env %[4]s/xraykeeper-*/.env %[5]s 2>/dev/null | sed -nE "s/^([A-Z_]*_IMAGE=|pulled |found )//p"' || true)
# The .env file also names images of services that are off.
for image in $(sed -n 's/^[A-Z_]*_IMAGE=//p' .env | sort -u); do
  if printf '%%s\n' "$ours" | grep -qxF -e "$image" -e "${image%%%%@*}"; then continue; fi
  if sudo docker image inspect "$image" >/dev/null 2>&1; then echo "found $image" | sudo tee -a %[5]s >/dev/null; fi
done
`, dir, monitoringFilesScript, RemoteDir, RemoteBackupDir, imageRecord) + pullMissingImages
}

// PullForRestore renders the script that downloads the images of an unpacked backup that the host does not
// have any more. dir is a shell word, and a folder next to it holds the files for Docker. The monitoring is not needed for the VPN, so it does not count here.
func PullForRestore(dir string) string {
	return `sudo sh -c ` + shellQuote(`set -e
work=$(mktemp -d "$1.images.XXXXXX")
cp "$1/.env" "$1/docker-compose.yml" "$work/"; cd "$work"; monitor_files=''
`+pullMissingImages) + ` sh ` + dir
}

// pullMissingImages downloads what the bundle in the current directory needs, with $monitor_files.
var pullMissingImages = fmt.Sprintf(`images=$(eval sudo docker compose --env-file .env -f docker-compose.yml $monitor_files config --images | sort -u)
missing=''; need=0
for image in $images; do
  if sudo docker image inspect "$image" >/dev/null 2>&1; then continue; fi
  name=${image%%%%@*}; name=${name##*/}; name=${name%%%%:*}
  case "$name" in %[1]s esac
  missing="$missing $image"; need=$((need + size))
done
if [ -z "$missing" ]; then exit 0; fi
# A download needs room for the packed and the unpacked image at once.
need=$((need * 3 / 2 + %[2]d))
for place in "$(sudo docker info -f '{{.DockerRootDir}}')" /var/lib/containerd; do
  free=$(sudo df -Pm "$place" 2>/dev/null | awk 'NR==2 {print $4}')
  if [ -n "$free" ] && [ "$free" -lt "$need" ]; then
    echo "not enough disk space: the new images need about $need MB, and $place has $free MB free" >&2
    exit 1
  fi
done
for image in $missing; do sudo docker pull -q "$image"; echo "pulled $image" | sudo tee -a %[3]s >/dev/null; done`, imageSizes(), spareMB, imageRecord)
