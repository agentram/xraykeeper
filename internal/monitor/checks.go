package monitor

import (
	"crypto/x509"
	"fmt"
	"slices"
	"strings"
	"time"

	"xraykeeper/internal/certificate"
)

// Level says how bad a problem is.
type Level int

const (
	Good Level = iota
	Warning
	Critical
)

func (l Level) String() string { return [...]string{"good", "warning", "critical"}[l] }

// MarshalText and UnmarshalText keep the level as a word in the state.
func (l Level) MarshalText() ([]byte, error) { return []byte(l.String()), nil }

func (l *Level) UnmarshalText(text []byte) error {
	*l = Warning
	if string(text) == Critical.String() {
		*l = Critical
	}
	return nil
}

// Result is one check in one round.
type Result struct {
	ID    string
	Known bool // a check that is not known neither starts nor ends a problem
	Level Level
	// At is when it was observed. The same observation counts once.
	At   time.Time
	Text string
	// Next is the command that helps, with <server> for the name of the server.
	Next string
}

// Host is what the service reads itself. A negative number is not known.
type Host struct {
	AvailableMB float64
	// Killed says that the system stopped a program for lack of memory a short time ago.
	Killed bool
	Disks  []Disk
}

// Disk is one file system. The shares are percent of what a normal user can use, as in df.
type Disk struct {
	Path       string
	FreeSpace  float64
	FreeInodes float64
}

// Try is the last look at something outside of the server.
type Try struct {
	At   time.Time
	Good bool
}

// Inputs are everything that a round knows.
type Inputs struct {
	Now   time.Time
	Facts *Facts // nil before the first ones
	// FactsAge is how long nothing new came from the timer.
	FactsAge time.Duration
	Host     Host
	Target   *Try
	// Online says whether another address outside answers; nil when nothing tells. Without a way out a
	// silent target says nothing about the target.
	Online *bool
	// ClockOff is how far the clock is off; nil when nothing tells.
	ClockOff *time.Duration
}

const containerPrefix = "container:"

const doctorCommand = "xraykeeper doctor <server>"

// Evaluate judges one round. open are the IDs of the open problems. One cause gives one problem: what
// follows from another problem is not known.
func Evaluate(in Inputs, limits Limits, open []string) []Result {
	var results []Result
	add := func(id string, at time.Time, known bool, level Level, next, format string, args ...any) {
		results = append(results, Result{ID: id, Known: known, Level: level, At: at, Text: fmt.Sprintf(format, args...), Next: next})
	}
	when := func(bad bool, level Level) Level {
		if bad {
			return level
		}
		return Good
	}
	// share judges a number with a warning and a critical limit.
	share := func(name string, bad func(limit float64) bool) Level {
		switch {
		case bad(limits.number(name + "-critical")):
			return Critical
		case bad(limits.number(name)):
			return Warning
		}
		return Good
	}

	old := in.FactsAge >= limits.Time("facts")
	add("facts", in.Now, true, when(old, Warning), "xraykeeper monitor on <server>", "the monitoring sees only a part: its timer has written nothing for %s", short(in.FactsAge))

	facts, fresh := Facts{At: in.Now}, in.Facts != nil && !old
	if fresh {
		facts = *in.Facts
	}
	add("removed", facts.At, fresh, when(!facts.Installed, Warning), "xraykeeper monitor off <server>", "XrayKeeper is not on this server any more, so there is nothing to watch")
	here := fresh && facts.Installed

	host := in.Host
	add("memory", in.Now, host.AvailableMB >= 0, when(host.AvailableMB < limits.number("memory"), Critical), doctorCommand, "memory almost full, %.0f MB available", host.AvailableMB)
	add("killed", in.Now, true, when(host.Killed, Critical), doctorCommand, "the system stopped a program because the memory was full")
	disk := func(id, what string, free func(Disk) float64) {
		worst := -1.0
		path := ""
		for _, d := range host.Disks {
			if f := free(d); f >= 0 && (worst < 0 || f < worst) {
				worst, path = f, d.Path
			}
		}
		add(id, in.Now, worst >= 0, share(id, func(limit float64) bool { return worst < limit }), "xraykeeper server free-space <server>", "%s, %.0f%% free on %s", what, worst, path)
	}
	disk("disk", "disk almost full", func(d Disk) float64 { return d.FreeSpace })
	disk("inodes", "the disk has almost no place for more files", func(d Disk) float64 { return d.FreeInodes })

	if table := facts.Connections; table != nil && table.Limit > 0 {
		used := 100 * float64(table.Count) / float64(table.Limit)
		add("connections", facts.At, fresh, share("connections", func(limit float64) bool { return used >= limit }), doctorCommand, "the table of connections is %.0f%% full", used)
	} else {
		add("connections", in.Now, false, Good, "", "")
	}

	// From the cause to what follows from it: Docker, containers, the agent, Xray, the rest.
	docker := here && facts.DockerWorks
	add("docker", facts.At, here, when(!facts.DockerWorks, Critical), doctorCommand, "Docker does not answer")
	broken := map[string]bool{}
	for _, c := range facts.Containers {
		broken[c.Service] = c.Problem != ""
	}
	all := len(broken) > 1
	for _, bad := range broken {
		all = all && bad
	}
	add("container", facts.At, docker, when(all, Critical), doctorCommand, "no container of XrayKeeper runs")
	for _, c := range facts.Containers {
		add(containerPrefix+c.Service, facts.At, docker && !all, when(c.Problem != "", Critical), "xraykeeper server logs <server> --service "+c.Service, "%s %s", c.Service, c.Problem)
	}
	for _, id := range open {
		if service, found := strings.CutPrefix(id, containerPrefix); found && !slices.ContainsFunc(facts.Containers, func(c Container) bool { return c.Service == service }) {
			// The server does not need this service any more.
			add(id, facts.At, docker, Good, "", "")
		}
	}

	agent := facts.Agent
	if agent == nil {
		agent = &Agent{}
	}
	add("agent", facts.At, docker && !broken["xraykeeper-agent"], when(!agent.Answers, Critical), "xraykeeper server logs <server> --service xraykeeper-agent", "xraykeeper-agent does not answer")
	add("xray", facts.At, docker && agent.Answers && !broken["xray"], when(!agent.XrayAnswers, Critical), "xraykeeper server logs <server> --service xray", "Xray does not answer")

	if traffic := facts.Traffic; traffic != nil {
		used := 0.0
		if traffic.AllowanceBytes > 0 {
			used = 100 * traffic.UsedBytes / traffic.AllowanceBytes
		}
		add("traffic", facts.At, docker && agent.Answers, share("traffic", func(limit float64) bool { return used >= limit }), "xraykeeper user top --server <server>", "%.0f%% of the monthly traffic of the server is used", used)
	} else {
		add("traffic", facts.At, false, Good, "", "")
	}
	if backends := facts.Backends; backends != nil {
		add("backends", facts.At, docker && agent.Answers && !broken["haproxy"] && !broken["xray"], when(backends.Usable == 0, Critical), doctorCommand, "none of the %d servers behind this entry works", backends.All)
	} else {
		// Without HAProxy the server is no entry any more, so nothing can be wrong behind it.
		_, entry := broken["haproxy"]
		add("backends", facts.At, docker && !entry, Good, "", "")
	}

	if c := facts.Certificate; c != nil {
		warn := certificate.WarnAt(&x509.Certificate{NotBefore: c.NotBefore, NotAfter: c.NotAfter})
		if days := limits.number("certificate"); days > 0 {
			warn = c.NotAfter.Add(-time.Duration(days) * 24 * time.Hour)
		}
		level, text := when(!in.Now.Before(warn), Warning), "the certificate ends on "
		if !in.Now.Before(c.NotAfter) {
			level, text = Critical, "the certificate ended on "
		}
		add("certificate", facts.At, here, level, doctorCommand, "%s", text+c.NotAfter.Format("2006-01-02 15:04 UTC"))
	} else {
		// A server that does not use a certificate any more has no problem with it.
		add("certificate", facts.At, here, Good, "", "")
	}

	works := docker && agent.Answers && agent.XrayAnswers && !broken["xray"]
	switch {
	case here && facts.Target == "":
		add("target", facts.At, true, Good, "", "")
	case in.Target == nil:
		add("target", in.Now, false, Good, "", "")
	default:
		text := "the site %s that REALITY shows to strangers does not answer"
		if in.Online == nil {
			text += ", or the server has no way out to the internet"
		}
		add("target", in.Target.At, works && (in.Target.Good || in.Online == nil || *in.Online), when(!in.Target.Good, Warning), "xraykeeper server reality check <server>", text, facts.Target)
	}
	if off := in.ClockOff; off != nil {
		add("clock", in.Now, true, when(off.Abs() > limits.Time("clock"), Warning), doctorCommand, "the clock of the server is off by %s", short(off.Abs()))
	} else {
		add("clock", in.Now, false, Good, "", "")
	}
	return results
}

// short writes a time for a person: 14 min, 3 h 5 min.
func short(d time.Duration) string {
	minutes := int(d.Round(time.Minute) / time.Minute)
	switch {
	case minutes < 60:
		return fmt.Sprintf("%d min", minutes)
	case minutes%60 == 0:
		return fmt.Sprintf("%d h", minutes/60)
	}
	return fmt.Sprintf("%d h %d min", minutes/60, minutes%60)
}
