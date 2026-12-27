package monitor

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// repairable are the only containers that a repair touches, by their services.
var repairable = map[string]string{
	serviceXray:     "xraykeeper-xray",
	serviceAgent:    "xraykeeper-agent",
	serviceHAProxy:  "xraykeeper-haproxy",
	serviceWeb:      "xraykeeper-web",
	serviceDelivery: "xraykeeper-delivery",
}

// The limits of the repair. The first two are a decision of the design; the others are guesses.
const (
	RepairsAtMost  = 3
	repairsWithin  = 6 * time.Hour
	repairGap      = 10 * time.Minute
	repairsKept    = 24 * time.Hour
	requestAge     = 2 * time.Minute
	repairAtMost   = 4 * time.Minute // a minute more than its unit has, see internal/deploy
	savedLogLines  = 2000
	savedLogBytes  = 1 << 20
	savedLogTimes  = 3         // apart from the ones of deploys, whose containers are gone; see internal/deploy
	roomNeeded     = 100 << 20 // free bytes for a log, and for a start of Docker
	stopSeconds    = 10        // as in `docker restart`
	restartTimeout = 60 * time.Second
	logTimeout     = 15 * time.Second
)

// repairLogs ends the name of a folder with logs that a repair saved.
const repairLogs = "-repair"

// Results and reasons of a repair.
const (
	Repaired     = "repaired"
	RepairFailed = "failed"
	// Repairing is written before the restart, so that it counts also when the server crashes in it.
	Repairing = "running"
	LeftAlone = "left"

	ReasonStopped = "stopped" // a person stopped it or turned it off
	ReasonNoRoom  = "disk"
	ReasonRuns    = "runs" // Docker runs but does not answer
)

// Repair is one thing that root did, or did not do, about a service that hangs.
type Repair struct {
	At      time.Time `json:"at"`
	Service string    `json:"service"`
	Result  string    `json:"result"`
	Reason  string    `json:"reason,omitempty"`
	// LogSaved says that the last lines of the log are kept.
	LogSaved bool `json:"log_saved,omitempty"`
}

// Text says what happened. times is how many repairs of the service the limit counts, this one too.
func (r Repair) Text(times int) string {
	name := map[string]string{serviceDocker: "Docker", serviceXray: "Xray", serviceHAProxy: "HAProxy", serviceWeb: "the web page", serviceDelivery: "the delivery of subscriptions"}[r.Service]
	if name == "" {
		name = r.Service
	}
	text := name + " did not answer, so the server restarted it"
	switch {
	case r.Result == LeftAlone && r.Reason == ReasonStopped:
		return name + " was stopped or turned off by hand, so the server does not start it"
	case r.Result == LeftAlone && r.Reason == ReasonNoRoom:
		return name + " is not started again, because the disk is full"
	case r.Result == LeftAlone:
		return name + " runs but does not answer; the server does not restart it, because that can end all connections"
	case r.Result == RepairFailed || r.Result == Repairing:
		text = name + " did not answer, and the restart failed"
	case r.LogSaved:
		text += " and kept the last lines of its log"
	}
	if times >= RepairsAtMost {
		text += fmt.Sprintf(". That was %d times in %s, so it waits now before it tries again", times, short(repairsWithin))
	}
	return text
}

func (r Repair) next() string {
	if r.Service == serviceDocker {
		return doctorCommand
	}
	return "xraykeeper logs <server> --service " + r.Service + " --since 1h"
}

// request is what the timer asks for. Its names are checked again.
type request struct {
	At       time.Time `json:"at"`
	Services []string  `json:"services"`
}

// RequestRepairs asks for a repair of what has been silent for long enough, within the limits.
func RequestRepairs(facts Facts, repairsPaths []string, requestPath string) error {
	repairs, err := ReadRepairs(repairsPaths...)
	if err != nil {
		return err // without the limits nothing is repaired
	}
	wanted := request{At: facts.At}
	for _, hang := range facts.Hangs {
		if hang.Rounds >= hangRounds && repairAllowed(repairs, hang.Service, facts.At) {
			wanted.Services = append(wanted.Services, hang.Service)
		}
	}
	if len(wanted.Services) == 0 {
		return nil
	}
	return writeJSON(requestPath, wanted, 0o600)
}

// ReadRepairs reads what root did, from the first file that is there. No file means nothing yet.
func ReadRepairs(paths ...string) ([]Repair, error) {
	for _, path := range paths {
		var repairs []Repair
		if err := readJSON(path, &repairs); !errors.Is(err, os.ErrNotExist) {
			return repairs, err
		}
	}
	return nil, nil
}

// repairAllowed keeps the limits. What has a time in the future, after a jump of the clock, counts too.
func repairAllowed(repairs []Repair, service string, now time.Time) bool {
	return RepairsLately(repairs, service, now) < RepairsAtMost &&
		!slices.ContainsFunc(repairs, func(r Repair) bool { return r.Service == service && now.Sub(r.At) < repairGap })
}

// RepairsLately counts the repairs of a service that the limit counts.
func RepairsLately(repairs []Repair, service string, now time.Time) int {
	n := 0
	for _, r := range repairs {
		if r.Service == service && r.Result != LeftAlone && now.Sub(r.At) < repairsWithin {
			n++
		}
	}
	return n
}

// Repairer restarts what hangs. It runs as root and takes nothing from the service without rights.
type Repairer struct {
	DockerSocket string
	RequestPath  string
	RepairsPath  string
	KeptPath     string // the copy that outlives a restart of the server
	LockPath     string
	LogsDir      string
	DockerDisk   string   // a folder on the disk of Docker
	PackageLocks []string // of dpkg
	Systemctl    func(ctx context.Context, args ...string) (string, error)
	Now          func() time.Time
	Logger       *slog.Logger
}

// Run does what the request asks for, once.
func (r Repairer) Run(ctx context.Context) error {
	var wanted request
	err := readJSON(r.RequestPath, &wanted)
	// First, so that nothing is done twice when this program is stopped in the middle.
	if removed := os.Remove(r.RequestPath); removed != nil {
		return removed
	}
	if err != nil {
		return err
	}
	if age := r.Now().Sub(wanted.At); age < -requestAge || age > requestAge {
		return errors.New("the request is too old")
	}
	release, err := lockFile(r.LockPath)
	if err != nil {
		r.Logger.Info("nothing is repaired: another command changes this server", "error", err)
		return nil
	}
	defer release()
	repairs, err := ReadRepairs(r.RepairsPath, r.KeptPath)
	if err != nil {
		return err
	}
	repairs = slices.DeleteFunc(repairs, func(one Repair) bool { return r.Now().Sub(one.At) > repairsKept })
	var failed error
	for i, service := range wanted.Services {
		if slices.Contains(wanted.Services[:i], service) || !repairAllowed(repairs, service, r.Now()) {
			continue
		}
		act := func() Repair { return r.restart(ctx, service) }
		if service == serviceDocker {
			act = func() Repair { return r.startDocker(ctx) }
		} else if repairable[service] == "" {
			continue
		}
		// It counts before it happens, so a crash cannot get around the limits.
		before := repairs
		repairs = append(slices.Clone(before), Repair{At: r.Now().UTC(), Service: service, Result: Repairing})
		if err := r.write(repairs); err != nil {
			return errors.Join(failed, err)
		}
		done := act()
		repairs = before
		if done.Result != "" {
			done.At, done.Service = r.Now().UTC(), service
			// Being left alone is said again every ten minutes; one line of it is enough.
			repairs = slices.DeleteFunc(slices.Clone(before), func(one Repair) bool {
				return done.Result == LeftAlone && one.Result == LeftAlone && one.Service == service
			})
			repairs = append(repairs, done)
			r.Logger.Info("repair", "service", service, "result", done.Result, "reason", done.Reason, "log_saved", done.LogSaved)
		}
		failed = errors.Join(failed, r.write(repairs))
	}
	return failed
}

func (r Repairer) write(repairs []Repair) error {
	if err := writeJSON(r.KeptPath, repairs, 0o640); err != nil {
		r.Logger.Warn("the limits of the repairs do not outlive a restart of the server", "error", err) // a full disk
	}
	return writeJSON(r.RepairsPath, repairs, 0o640)
}

func (r Repairer) docker() *http.Client {
	return &http.Client{Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", r.DockerSocket)
	}}}
}

type containerDetails struct {
	ID    string `json:"Id"`
	State struct {
		Status    string
		StartedAt time.Time
	}
	Config struct {
		Labels map[string]string
		Tty    bool
	}
}

// Why find returns no container to restart.
var (
	errNotOurs = errors.New("the container is not one of XrayKeeper")
	errStopped = errors.New("the container is stopped") // by a person: Docker starts one again that ended by itself
	errNotUp   = errors.New("the container does not stay up")
)

// find returns the container of a service when it is ours and runs.
func (r Repairer) find(ctx context.Context, client *http.Client, service string) (containerDetails, error) {
	ctx, cancel := context.WithTimeout(ctx, logTimeout)
	defer cancel()
	var details containerDetails
	if err := getJSON(ctx, client, "http://docker/containers/"+repairable[service]+"/json", "", &details); err != nil {
		return details, err
	}
	if details.Config.Labels["com.docker.compose.project"] != "xraykeeper" || details.Config.Labels["com.docker.compose.service"] != service {
		return details, errNotOurs
	}
	switch details.State.Status {
	case "running":
		return details, nil
	case "exited", "paused":
		return details, errStopped
	}
	return details, fmt.Errorf("%w: %s", errNotUp, details.State.Status)
}

// restart restarts the container of a service. No result means that there is nothing to repair any more.
func (r Repairer) restart(ctx context.Context, service string) Repair {
	client := r.docker()
	details, err := r.find(ctx, client, service)
	if err != nil {
		r.Logger.Info("nothing is repaired", "service", service, "error", err)
		return Repair{}
	}
	if r.Now().Sub(details.State.StartedAt) < (hangRounds-1)*Every {
		r.Logger.Info("nothing is repaired: the container started a moment ago", "service", service)
		return Repair{}
	}
	return r.restartNow(ctx, client, service, details)
}

// restartNow saves the last lines of the log and restarts the container.
func (r Repairer) restartNow(ctx context.Context, client *http.Client, service string, details containerDetails) Repair {
	done := Repair{Result: Repaired}
	if err := r.saveLog(ctx, client, service, details); err != nil {
		r.Logger.Warn("the log was not saved", "service", service, "error", err)
	} else {
		done.LogSaved = true
	}
	if err := r.restartContainer(ctx, client, details); err != nil {
		r.Logger.Error("restart", "service", service, "error", err)
		done.Result = RepairFailed
		return done
	}
	if service == serviceWeb {
		// The delivery lives in the network of the web service, and that one is new now.
		if delivery, err := r.find(ctx, client, serviceDelivery); err == nil {
			if err := r.restartContainer(ctx, client, delivery); err != nil {
				r.Logger.Error("restart", "service", serviceDelivery, "error", err)
			}
		}
	}
	return done
}

// restartContainer restarts a container. A restart that stops it and cannot start it, or takes too long, would
// leave it as if a person had stopped it, so it is started once more then.
func (r Repairer) restartContainer(ctx context.Context, client *http.Client, details containerDetails) error {
	err := r.post(ctx, client, details.ID, fmt.Sprintf("restart?t=%d", stopSeconds))
	if err == nil {
		return nil
	}
	r.Logger.Warn("the restart did not work, so the container is started", "error", err)
	if second := r.post(ctx, client, details.ID, "start"); second != nil {
		return errors.Join(err, second)
	}
	asking, cancel := context.WithTimeout(ctx, logTimeout)
	defer cancel()
	var now containerDetails
	if second := getJSON(asking, client, "http://docker/containers/"+url.PathEscape(details.ID)+"/json", "", &now); second != nil {
		return errors.Join(err, second)
	}
	if now.State.Status != "running" || !now.State.StartedAt.After(details.State.StartedAt) {
		return err // it runs as before, or not at all
	}
	return nil
}

func (r Repairer) post(ctx context.Context, client *http.Client, id, action string) error {
	ctx, cancel := context.WithTimeout(ctx, restartTimeout)
	defer cancel()
	address := "http://docker/containers/" + url.PathEscape(id) + "/" + action
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, address, nil)
	if err != nil {
		return err
	}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	// 304: it runs already.
	if response.StatusCode != http.StatusNoContent && response.StatusCode != http.StatusNotModified {
		return statusError(response.StatusCode)
	}
	return nil
}

// saveLog keeps the last lines in the folder that `xraykeeper logs --since` reads.
func (r Repairer) saveLog(ctx context.Context, client *http.Client, service string, details containerDetails) error {
	if free, err := freeBytes(filepath.Dir(r.LogsDir)); err != nil || free < roomNeeded {
		return errors.Join(err, errors.New("no room"))
	}
	ctx, cancel := context.WithTimeout(ctx, logTimeout)
	defer cancel()
	response, err := get(ctx, client, fmt.Sprintf("http://docker/containers/%s/logs?stdout=1&stderr=1&timestamps=1&tail=%d", url.PathEscape(details.ID), savedLogLines), "")
	if err != nil {
		return err
	}
	defer response.Body.Close()
	var text []byte
	if text, err = lastBytes(response.Body, !details.Config.Tty); err != nil {
		return err
	}
	if err := os.MkdirAll(r.LogsDir, 0o700); err != nil {
		return err
	}
	if old, err := filepath.Glob(filepath.Join(r.LogsDir, "*"+repairLogs)); err == nil {
		for i := 0; i <= len(old)-savedLogTimes; i++ { // sorted by name, which is the time
			_ = os.RemoveAll(old[i])
		}
	}
	dir := filepath.Join(r.LogsDir, r.Now().UTC().Format("20060102T150405Z")+repairLogs)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, service+".log"), text, 0o600)
}

// lastBytes reads a log of Docker and keeps its end, from the start of a line. Without a terminal, Docker
// puts eight bytes before each piece: the stream, and the length in the last four.
func lastBytes(from io.Reader, framed bool) ([]byte, error) {
	var text bytes.Buffer
	cut := func() {
		if over := text.Len() - savedLogBytes; over > 0 {
			text.Next(over)
			_, _ = text.ReadBytes('\n')
		}
	}
	for {
		size := int64(savedLogBytes)
		if framed {
			var head [8]byte
			if _, err := io.ReadFull(from, head[:]); errors.Is(err, io.EOF) {
				return text.Bytes(), nil
			} else if err != nil {
				return nil, err
			}
			size = int64(head[4])<<24 | int64(head[5])<<16 | int64(head[6])<<8 | int64(head[7])
		}
		n, err := io.CopyN(&text, from, size)
		cut()
		if errors.Is(err, io.EOF) && (!framed || n == size) {
			return text.Bytes(), nil
		}
		if err != nil {
			return nil, err
		}
	}
}

// startDocker starts Docker when it ended by its own fault. What a person stopped or turned off stays so.
func (r Repairer) startDocker(ctx context.Context) Repair {
	ctx, cancel := context.WithTimeout(ctx, restartTimeout)
	defer cancel()
	out, err := r.Systemctl(ctx, "show", "docker.service", "--property=ActiveState,Result,UnitFileState")
	if err != nil {
		r.Logger.Error("look at Docker", "error", err)
		return Repair{}
	}
	unit := map[string]string{}
	for line := range strings.Lines(out) {
		name, value, _ := strings.Cut(strings.TrimSpace(line), "=")
		unit[name] = value
	}
	switch {
	case unit["ActiveState"] == "active":
		return Repair{Result: LeftAlone, Reason: ReasonRuns}
	case unit["ActiveState"] == "inactive", unit["ActiveState"] == "failed" && (unit["UnitFileState"] != "enabled" || unit["Result"] == "timeout"):
		// Only a stop has a time limit: the unit of Docker has none for its start.
		return Repair{Result: LeftAlone, Reason: ReasonStopped}
	case unit["ActiveState"] != "failed":
		return Repair{} // it starts or stops right now
	}
	for _, path := range r.PackageLocks {
		if held, err := lockHeld(path); held || err != nil {
			r.Logger.Info("Docker is not started: packages are being installed", "error", err)
			return Repair{}
		}
	}
	if free, err := freeBytes(r.DockerDisk); err != nil || free < roomNeeded {
		return Repair{Result: LeftAlone, Reason: ReasonNoRoom}
	}
	// Without the reset, systemd refuses a unit that failed too often.
	_, err = r.Systemctl(ctx, "reset-failed", "docker.service", "docker.socket")
	if err == nil {
		_, err = r.Systemctl(ctx, "start", "docker.service")
	}
	if err != nil {
		r.Logger.Error("start Docker", "error", err)
		return Repair{Result: RepairFailed}
	}
	return Repair{Result: Repaired}
}
