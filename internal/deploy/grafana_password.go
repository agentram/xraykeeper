package deploy

import (
	"errors"
	"strings"
)

// DefaultGrafanaPassword is the one of servers whose monitoring started before 2.7.0.
const DefaultGrafanaPassword = "change-me-now"

const (
	grafanaVolume      = "xraykeeper_xraykeeper-grafana-data"
	grafanaPasswordEnv = "GRAFANA_ADMIN_PASSWORD="
	grafanaPasswordEnd = "GRAFANA_PASSWORD_END"
)

// NewGrafanaPasswordCommand gives a Grafana that never ran a password of its own in .env and prints it. Grafana
// takes the password only at its first start, so with its volume there nothing changes and nothing is printed.
// The 16 random bytes never appear in the arguments of a program.
func NewGrafanaPasswordCommand() string {
	return "set -eu; " + refuseBesideMonitor + "cd " + RemoteDir + `
volumes=$(sudo docker volume ls -q)
if ! printf '%s\n' "$volumes" | grep -qxF ` + grafanaVolume + `; then
  env=$(sudo cat .env)
  password=$(printf '%s\n' "$env" | sed -n 's/^` + grafanaPasswordEnv + `//p' | tail -n 1)
  if [ -z "$password" ] || [ "$password" = ` + DefaultGrafanaPassword + ` ]; then
    password=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
    [ ${#password} -eq 32 ]
    file=$(mktemp)
    trap 'rm -f "$file"' EXIT
    { printf '%s\n' "$env" | grep -v '^` + grafanaPasswordEnv + `' || true; printf '` + grafanaPasswordEnv + `%s\n' "$password"; } > "$file"
    sudo install -m 600 -o "$(id -u)" -g "$(id -g)" "$file" .env
  fi
  printf '` + grafanaPasswordEnv + `%s\n' "$password"
fi
echo ` + grafanaPasswordEnd
}

// ParseNewGrafanaPassword returns the password that the command printed, or nothing when Grafana keeps its own.
func ParseNewGrafanaPassword(raw string) (string, error) {
	answer, _, ok := strings.Cut(raw, grafanaPasswordEnd)
	if !ok {
		return "", errors.New("the answer of the server is not complete")
	}
	_, password, _ := strings.Cut(answer, grafanaPasswordEnv)
	password = strings.TrimSpace(password)
	return password, CheckEnvValue(strings.TrimSuffix(grafanaPasswordEnv, "="), password)
}
