package monitor

import (
	"bufio"
	"context"
	"crypto/tls"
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
	StatePath []string
	Proc      string
	Disks     []string
	Now       func() time.Time // with the monotonic clock, so a corrected clock starts no problem
	Dial      func(ctx context.Context, target string) error

	facts     *Facts
	factsSeen time.Time // when the newest facts came, by the clock of this process
	target    *Try
	unsaved   string
}

// Run makes a round every minute until the context ends.
func (w *Watcher) Run(ctx context.Context) {
	ticker := time.NewTicker(Every)
	defer ticker.Stop()
	for {
		w.Round(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// Round looks at everything once and saves the state. The messages for people start from its events.
func (w *Watcher) Round(ctx context.Context) []Event {
	now := w.Now()
	w.readFacts(now)
	inputs := Inputs{Now: now, Facts: w.facts, FactsAge: now.Sub(w.factsSeen), Host: w.host(now), Target: w.tryTarget(ctx, now)}
	events := w.Engine.Round(now, Evaluate(inputs, w.Engine.Limits, w.Engine.Open()))
	for _, event := range events {
		w.Logger.Info("problem "+string(event.Kind), "check", event.Problem.ID, "level", event.Problem.Level.String(), "text", event.Problem.Text, "since", event.Problem.Started.Format(time.RFC3339))
	}
	w.Engine.State.Saved = now.UTC()
	text := ""
	if err := w.Engine.State.Save(w.StatePath...); err != nil {
		text = err.Error()
	}
	if (text == "") != (w.unsaved == "") { // once, not every minute
		w.Logger.Warn("state on the disk", "works", text == "", "error", text)
	}
	w.unsaved = text
	return events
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

// tryTarget opens a TLS connection to the REALITY target now and then.
func (w *Watcher) tryTarget(ctx context.Context, now time.Time) *Try {
	if w.facts == nil || w.facts.Target == "" {
		w.target = nil
		return nil
	}
	// Half a round of tolerance: rounds are not exactly a minute apart.
	if w.target == nil || now.Sub(w.target.At) >= w.Engine.Limits.Time("target-every")-Every/2 {
		w.target = &Try{At: now, Good: w.Dial(ctx, w.facts.Target) == nil}
	}
	return w.target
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
