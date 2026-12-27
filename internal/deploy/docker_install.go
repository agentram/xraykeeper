package deploy

// installDockerScript installs Docker from its signed package source when the server has none, adds
// the compose plugin when only that is missing, and lets Docker start with the server. A Docker or a
// package source that is there already stays as it is. The key and the source have the paths of
// Docker's own instructions, so that a second source for the same packages cannot appear.
const installDockerScript = `set -e
apt_get() { sudo env DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 "$@"; }
has_docker_source() {
  for file in /etc/apt/sources.list /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources; do
    if grep -Eqs '^[^#]*download\.docker\.com' "$file"; then return 0; fi
  done
  # A mirror has another address.
  apt-cache policy docker-ce 2>/dev/null | grep -Eq '^ *Candidate: [0-9]'
}
no_docker_packages() {
  echo "Docker has no packages for $system. $1 Install Docker Engine with its compose plugin yourself, or use Debian 12 or newer or Ubuntu 22.04 or newer." >&2
  exit 1
}
if ! command -v docker >/dev/null 2>&1; then
  distro=$(. /etc/os-release; echo "${ID-}")
  codename=$(. /etc/os-release; echo "${VERSION_CODENAME-}")
  system=$(. /etc/os-release; echo "${PRETTY_NAME:-this system}")
  if ! has_docker_source; then
    case "$distro" in debian|ubuntu) ;; *) no_docker_packages "Nothing was changed." ;; esac
    if [ -z "$codename" ]; then no_docker_packages "Nothing was changed."; fi
    changed="Nothing was changed."
    if ! command -v curl >/dev/null 2>&1 || [ ! -s /etc/ssl/certs/ca-certificates.crt ]; then
      apt_get update
      apt_get install -y ca-certificates curl
      changed="Only curl was installed."
    fi
    url="https://download.docker.com/linux/$distro"
    case "$(curl -s -o /dev/null --max-time 30 -w '%{http_code}' "$url/dists/$codename/Release")" in
      403|404) no_docker_packages "$changed" ;;
    esac
    key=$(mktemp)
    curl -fsSL --max-time 60 --retry 3 "$url/gpg" -o "$key"
    grep -q 'BEGIN PGP PUBLIC KEY BLOCK' "$key"
    sudo install -d -m 0755 /etc/apt/keyrings
    sudo install -m 0644 "$key" /etc/apt/keyrings/docker.asc
    list=/etc/apt/sources.list.d/docker.list
    if [ -e "$list" ]; then list=/etc/apt/sources.list.d/xraykeeper-docker.list; fi
    echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] $url $codename stable" >"$key"
    sudo install -m 0644 "$key" "$list"
    rm -f "$key"
  fi
  apt_get update
  apt_get install -y docker-ce docker-ce-cli containerd.io docker-compose-plugin
fi
if ! sudo docker compose version >/dev/null 2>&1; then
  apt_get update
  apt_get install -y docker-compose-plugin
fi
if [ -d /run/systemd/system ] && systemctl cat docker.service >/dev/null 2>&1; then
  sudo systemctl enable --now docker
fi
`
