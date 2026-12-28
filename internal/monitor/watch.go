package monitor

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// targetAnswer is how long the REALITY target has for its TLS answer. It is a guess: a slow site needs two.
const targetAnswer = 10 * time.Second

// Watcher is the service. It needs no rights: it reads the facts of the timer and public numbers of the
// system.
type Watcher struct {
	Engine    Engine
	Logger    *slog.Logger
	FactsPath string
	StatePath []string // the last one is on the disk, the one before it in memory
	Proc      string
	Disks     []string
	Now       func() time.Time // with the monotonic clock, so a corrected clock starts no problem
	Dial      func(ctx context.Context, target string) error
	// Lookup finds the address of a name.
	Lookup       func(ctx context.Context, host string) error
	RepairsPaths []string
	Root         string // the file system of the server; "/" but in tests
	Sender       Sender
	Phone        *Phone // nil without a bot

	started   bool
	facts     *Facts
	factsSeen time.Time // when the newest facts came, by the clock of this process
	target    *Try
	names     *Try
	cpu       cpuTimes
	errors    []counted
	unsaved   string
}

// Run makes a round every minute until the context ends, and looks after the buttons in between.
func (w *Watcher) Run(ctx context.Context) {
	ticker := time.NewTicker(Every)
	defer ticker.Stop()
	if w.Phone != nil {
		w.Phone.Facts = func() *Facts { return w.facts }
	}
	w.Round(ctx)
	for {
		var phone <-chan time.Time
		if w.Phone != nil {
			phone = time.After(w.Phone.pause(&w.Engine.State, w.Now()))
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			w.Round(ctx)
		case <-phone:
			w.Phone.step(ctx, &w.Engine.State, &w.Sender, w.save)
		}
	}
}

// Round looks at everything once, saves the state and sends the messages.
func (w *Watcher) Round(ctx context.Context) []Event {
	now := w.Now()
	state := &w.Engine.State
	if !w.started {
		w.started = true
		w.Sender.away(state, now, w.booted())
		if state.Messages != nil {
			state.Messages.NextTry, state.Messages.Wait = time.Time{}, 0 // perhaps with another token
		}
	}
	w.readFacts(now)
	inputs := Inputs{Now: now, Facts: w.facts, FactsAge: now.Sub(w.factsSeen), Host: w.host(now)}
	inputs.Target, inputs.Names = w.tryTarget(ctx, now)
	inputs.Online, inputs.ClockOff = w.Sender.outside(now)
	events := w.Engine.Round(now, Evaluate(inputs, w.Engine.Limits, w.Engine.Open()))
	if repairs, err := ReadRepairs(w.RepairsPaths...); err == nil {
		events = append(events, w.Engine.Repairs(now, repairs)...)
	}
	if w.facts != nil {
		state.People = w.facts.People
	}
	for _, event := range events {
		w.Logger.Info("problem "+string(event.Kind), "check", event.Problem.ID, "level", event.Problem.Level.String(), "text", event.Problem.Text, "since", event.Problem.Started.Format(time.RFC3339))
	}
	w.Sender.collect(state, events, now)
	state.Saved = now.UTC()
	w.save() // before the network, which can take a while
	alive := w.facts != nil && inputs.FactsAge < w.Engine.Limits.Time("facts") && w.facts.DockerWorks && w.facts.Agent != nil && w.facts.Agent.XrayAnswers
	w.Sender.beat(ctx, state, now, alive)
	w.Sender.send(ctx, state, now)
	w.save()
	return events
}

// kept says where the state was written.
type kept int

const (
	keptNowhere  kept = iota
	keptInMemory      // it is gone after a restart of the server
	keptOnDisk
)

func (w *Watcher) save() kept {
	text, written := "", keptNowhere
	for i, path := range w.StatePath {
		if err := w.Engine.State.Save(path); err != nil {
			text += err.Error() + "; "
		} else {
			written = keptInMemory
			if i == len(w.StatePath)-1 {
				written = keptOnDisk
			}
		}
	}
	if (text == "") != (w.unsaved == "") { // once, not every minute
		w.Logger.Warn("state on the disk", "works", text == "", "error", text)
	}
	w.unsaved = text
	return written
}

// booted is when the system started.
func (w *Watcher) booted() time.Time {
	seconds, _ := w.procNumber("stat", "btime")
	return time.Unix(int64(seconds), 0) // #nosec G115 -- a time of the kernel.
}

func (w *Watcher) readFacts(now time.Time) {
	if w.factsSeen.IsZero() {
		w.factsSeen = now
	}
	var facts Facts
	if err := readJSON(w.FactsPath, &facts); err != nil {
		return // the age says it
	}
	if w.facts == nil {
		// Facts from before the start of this service can be old already.
		if age := now.Sub(facts.At); age >= w.Engine.Limits.Time("facts") {
			w.factsSeen = now.Add(-age)
			return
		}
	}
	if w.facts == nil || !facts.At.Equal(w.facts.At) {
		w.facts, w.factsSeen = &facts, now
	}
}

// tryTarget asks for the address of the REALITY target and opens a TLS connection to it now and then.
func (w *Watcher) tryTarget(ctx context.Context, now time.Time) (target, names *Try) {
	if w.facts == nil || w.facts.Target == "" {
		w.target, w.names = nil, nil
		return nil, nil
	}
	// Half a round of tolerance: rounds are not exactly a minute apart.
	if w.target != nil && now.Sub(w.target.At) < w.Engine.Limits.Time("target-every")-Every/2 {
		return w.target, w.names
	}
	w.names = nil
	if host, _, err := net.SplitHostPort(w.facts.Target); err == nil && net.ParseIP(host) == nil {
		w.names = &Try{At: now, Good: w.Lookup(ctx, host) == nil}
	}
	w.target = &Try{At: now, Good: (w.names == nil || w.names.Good) && w.Dial(ctx, w.facts.Target) == nil}
	return w.target, w.names
}

// LookupName asks the resolver of the system. That a name does not exist is an answer too.
func LookupName(ctx context.Context, host string) error {
	ctx, cancel := context.WithTimeout(ctx, targetAnswer)
	defer cancel()
	_, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	var answer *net.DNSError
	if errors.As(err, &answer) && answer.IsNotFound {
		return nil
	}
	return err
}

// DialTarget asks for a TLS answer. Whose certificate it is does not matter here: `server reality check`
// looks at that.
func DialTarget(ctx context.Context, target string) error {
	ctx, cancel := context.WithTimeout(ctx, targetAnswer)
	defer cancel()
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		return err
	}
	dialer := tls.Dialer{Config: &tls.Config{ServerName: host, InsecureSkipVerify: true}} // #nosec G402 -- nothing is sent or read; only an answer counts.
	conn, err := dialer.DialContext(ctx, "tcp", target)
	if err != nil {
		return err
	}
	return conn.Close()
}

func (w *Watcher) host(now time.Time) Host {
	host := Host{AvailableMB: -1}
	if kb, found := w.procNumber("meminfo", "MemAvailable:"); found {
		host.AvailableMB = float64(kb) / 1024
	}
	state := &w.Engine.State
	if kills, found := w.procNumber("vmstat", "oom_kill"); found {
		// A counter that is lower than the saved one started again with the server.
		if state.Kills != nil && kills != *state.Kills && kills > 0 {
			state.KilledAt = now.UTC()
		}
		state.Kills = &kills
	}
	host.Killed = !state.KilledAt.IsZero() && now.Sub(state.KilledAt) < w.Engine.Limits.Time("killed")
	for _, path := range w.Disks {
		if disk, err := readDisk(path); err == nil {
			host.Disks = append(host.Disks, disk)
		}
	}
	if cpu, known := readCPU(w.Proc); known {
		host.CPU, w.cpu = cpu.since(w.cpu), cpu
	}
	state.RestartDue = restartDue(w.Root, state.RestartDue, now)
	if !state.RestartDue.IsZero() {
		host.RestartDue = now.Sub(state.RestartDue)
	}
	host.UpdatesAge = updatesAge(w.Root, now)
	if w.facts != nil && w.facts.Agent != nil && w.facts.Agent.ChangeErrors != nil {
		w.errors, host.ChangeErrors = grown(w.errors, now, *w.facts.Agent.ChangeErrors)
	}
	return host
}

func (w *Watcher) procNumber(file, name string) (uint64, bool) {
	f, err := os.Open(filepath.Join(w.Proc, file)) // #nosec G304 -- fixed names in /proc.
	if err != nil {
		return 0, false
	}
	defer f.Close()
	for scanner := bufio.NewScanner(f); scanner.Scan(); {
		fields := strings.Fields(scanner.Text())
		if len(fields) > 1 && fields[0] == name {
			n, err := strconv.ParseUint(fields[1], 10, 64)
			return n, err == nil
		}
	}
	return 0, false
}
