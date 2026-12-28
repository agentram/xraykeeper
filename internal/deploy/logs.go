package deploy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"strings"
	"time"

	"xraykeeper/internal/ssh"
)

// Docker deletes the log of a container together with the container, and a deploy and a restore replace all
// of them. The last lines from before are kept beside the runtime directory, which a restore replaces too.
const (
	// RemoteLogsDir holds a folder for each time, with a file for each service.
	RemoteLogsDir      = "/var/lib/xraykeeper-logs"
	remoteLogsTmpfiles = "/etc/tmpfiles.d/xraykeeper-logs.conf"
	// LogsNotSaved is what the script prints instead of failing.
	LogsNotSaved = "LOGS_NOT_SAVED"

	// The limits below are guesses, to be compared with real servers at the release of 2.6.0. Together they
	// keep the folder near 100 MB: nine services, twelve with Prometheus, ten times.
	savedLogLines = 2000
	savedLogBytes = 1 << 20
	savedLogTimes = 10 // a repair keeps its own three, see internal/monitor
	savedLogDays  = 7
	// savedLogFreeKB is the free space below which nothing is saved: a full disk can be the reason of a return.
	savedLogFreeKB = 100 << 10
	// The script gets savedLogSeconds and is killed 2 seconds later, so it delays nothing by 20 seconds.
	savedLogSeconds = 15
)

// savedLogsRule lets the server itself delete them after savedLogDays.
const savedLogsRule = "d " + RemoteLogsDir + " 0700 root root 7d"

// serviceLoop runs body for each container of this server, with $id and $service.
const serviceLoop = `ids=$(docker ps -aq --filter label=com.docker.compose.project=xraykeeper --filter label=com.docker.compose.oneoff=False)
for id in $ids; do
  service=$(docker inspect --format "{{index .Config.Labels \"com.docker.compose.service\"}}" "$id" 2>/dev/null) || continue
  case "$service" in ""|*[!a-z0-9-]*) continue;; esac
`

// SaveLogsScript keeps the last lines of all containers before they are replaced. It never fails, asks only
// this server and ends in time, so it can stand in front of every deploy and every return.
func SaveLogsScript() string {
	script := fmt.Sprintf(`set -eu
umask 077
%[1]s  known=1
done
[ -n "${known:-}" ] || exit 0
[ "$(df -Pk /var/lib | awk "NR==2 {print \$4}")" -ge %[2]d ]
install -d -m 0700 %[3]s
if [ -d /etc/tmpfiles.d ]; then echo "%[4]s" > %[5]s; fi
find %[3]s -mindepth 1 -maxdepth 1 -type d -mtime +%[6]d -exec rm -rf {} +
ls -1r %[3]s | grep -v -e -repair | tail -n +%[7]d | while read -r old; do rm -rf "%[3]s/$old"; done
now=%[3]s/$(date -u +%%Y%%m%%dT%%H%%M%%SZ)
mkdir "$now"
%[1]s  docker logs --timestamps --tail %[8]d "$id" 2>&1 | tail -c %[9]d > "$now/$service.log"
done`, serviceLoop, savedLogFreeKB, RemoteLogsDir, savedLogsRule, remoteLogsTmpfiles, savedLogDays-1, savedLogTimes, savedLogLines, savedLogBytes)
	return fmt.Sprintf("sudo timeout -k 2 %d sh -c %s >/dev/null 2>&1 || echo %s\n", savedLogSeconds, shellQuote(script), LogsNotSaved)
}

// saveLogs is only a help for a later search, so a deploy goes on without it.
func saveLogs(ctx context.Context, runner Runner, cfg ssh.Config) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	res, err := runner.Exec(ctx, cfg, SaveLogsScript())
	if err == nil && strings.HasPrefix(res.Stdout, LogsNotSaved) {
		err = errors.New("no room, or Docker does not answer")
	}
	if err != nil {
		slog.Warn("the log lines from before the deploy were not saved", "host", cfg.Host, "error", err)
	}
}

func removeSavedLogs() string {
	return "sudo rm -rf " + RemoteLogsDir + " " + remoteLogsTmpfiles
}

// LogQuery says which lines ReadLogsScript prints.
type LogQuery struct {
	Services []string      // empty: all; names of services only
	Tail     int           // lines of each service
	Ago      time.Duration // lines of this last time, by the clock of the server; 0: no limit
	Since    time.Time     // or lines since this moment
	Follow   bool
}

func (q LogQuery) limited() bool { return q.Ago > 0 || !q.Since.IsZero() }

// ReadLogsScript prints "<service> <time> <text>" lines, one service after another; with Follow as they come.
// With a time limit it reads the lines from before earlier deploys too.
func ReadLogsScript(q LogQuery) string {
	var script strings.Builder
	script.WriteString("set -eu\nexport LC_ALL=C\nsince=0\n")
	if q.Ago > 0 {
		fmt.Fprintf(&script, "since=$(( $(date +%%s) - %d ))\n", int64(math.Ceil(q.Ago.Seconds())))
	} else if !q.Since.IsZero() {
		fmt.Fprintf(&script, "since=%d\n", q.Since.Unix())
	}
	wanted := ""
	if len(q.Services) > 0 {
		wanted = `  case "$service" in ` + strings.Join(q.Services, "|") + ") ;; *) continue;; esac\n"
	}
	if q.limited() {
		// Reading must not make a file younger, or it would stay longer than it should.
		fmt.Fprintf(&script, `from=$(date -u -d "@$since" +%%Y-%%m-%%dT%%H:%%M:%%S)
for file in $(find %s -mindepth 2 -maxdepth 2 -type f -name "*.log" -mtime -%d 2>/dev/null); do
  service=$(basename "$file" .log)
%s  { dd if="$file" iflag=noatime status=none 2>/dev/null || cat "$file"; } | awk -v from="$from" "\$1 >= from" | tail -n %d | sed "s/^/$service /"
done
`, RemoteLogsDir, savedLogDays, wanted, q.Tail)
	}
	script.WriteString("jobs=\n" + serviceLoop + wanted)
	args := fmt.Sprintf("--timestamps --tail %d", q.Tail)
	if q.limited() {
		args += ` --since "$since"`
	}
	if !q.Follow {
		fmt.Fprintf(&script, "  docker logs %s \"$id\" 2>&1 | sed \"s/^/$service /\"\ndone\n", args)
		return "sudo sh -c " + shellQuote(script.String())
	}
	// Docker writes only when a line comes, so a quiet container would not notice that nobody listens any
	// more. An empty line every 30 seconds does, and then ends all of them. The 30 seconds are a guess.
	fmt.Fprintf(&script, `  docker logs --follow %s "$id" 2>&1 | sed -u "s/^/$service /" &
  jobs="$jobs $!"
done
[ -n "$jobs" ] || exit 0
( trap "" PIPE; while sleep 30 >/dev/null && echo; do :; done 2>/dev/null; kill 0 ) &
alive=$!
wait $jobs || :
kill $alive
`, args)
	return "sudo sh -c " + shellQuote(script.String())
}
