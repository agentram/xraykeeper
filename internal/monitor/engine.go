package monitor

import (
	"errors"
	"slices"
	"strings"
	"time"
)

// goodRounds is how many good observations in a row end a problem, as in the checks of Desk.
const goodRounds = 2

// Problem is something that is wrong now.
type Problem struct {
	ID    string `json:"id"`
	Level Level  `json:"level"`
	Text  string `json:"text"`
	Next  string `json:"next,omitempty"`
	// Started is when it was seen first, not when it had lasted long enough.
	Started time.Time `json:"started"`
	// Hidden says that another problem or missing facts hide whether it is still there.
	Hidden bool `json:"hidden,omitempty"`
	// Told is when people last got a message about it, and ToldLevel how bad it was then.
	Told      time.Time `json:"told,omitzero"`
	ToldLevel Level     `json:"told_level,omitempty"`
}

// State is what the service remembers, and what `monitor status` and `doctor` read.
type State struct {
	Version string `json:"version"`
	// Saved is the last sign of life of the service.
	Saved    time.Time `json:"saved"`
	Problems []Problem `json:"problems"`
	// Kills is the counter of the kernel at the last round, and KilledAt when it grew.
	Kills    *uint64   `json:"kills,omitempty"`
	KilledAt time.Time `json:"killed_at,omitzero"`
	// RestartDue is since when the system has waited for a restart. Its file gets newer with every update.
	RestartDue time.Time `json:"restart_due,omitzero"`
	// People are the numbers of the last facts.
	People *People `json:"people,omitempty"`
	// Repairs are what root did in the last day.
	Repairs []Repair `json:"repairs,omitempty"`
	// Outbox are messages that wait, and Messages is how they get out; nil without a bot.
	Outbox     []Note    `json:"outbox,omitempty"`
	Messages   *Delivery `json:"messages,omitempty"`
	PeopleTold time.Time `json:"people_told,omitzero"`
	// Signs are the signs of life; nil without an address for them.
	Signs *Signs `json:"signs,omitempty"`
	// Phone is about the buttons in the chat; nil without them.
	Phone *PhoneState `json:"phone,omitempty"`
}

// LoadState returns the newer one of the two copies. A copy that is missing or damaged does not count: at
// worst the service finds the problems again.
func LoadState(paths ...string) (State, error) {
	var newest State
	var failed error
	for _, path := range paths {
		var state State
		if err := readJSON(path, &state); err != nil {
			failed = errors.Join(failed, err)
		} else if newest.Saved.IsZero() || state.Saved.After(newest.Saved) {
			newest = state
		}
	}
	return newest, failed
}

// Save writes the state to every path, also when one of them has no room.
func (s State) Save(paths ...string) error {
	var failed error
	for _, path := range paths {
		failed = errors.Join(failed, writeJSON(path, s, 0o600))
	}
	return failed
}

// EventKind says what happened to a problem.
type EventKind string

const (
	Started EventKind = "started"
	Worse   EventKind = "worse"
	Ended   EventKind = "ended"
	// RepairDone is something that root did about a problem; see Event.Repair.
	RepairDone EventKind = "repair"
)

// Event is a change that a person wants to know about.
type Event struct {
	Kind    EventKind
	Problem Problem
	At      time.Time
	Repair  *Repair
}

// track is what the engine knows about one check between the rounds.
type track struct {
	last  time.Time               // the last observation
	first time.Time               // the first bad observation
	since [Critical + 1]time.Time // since when the check is at least this bad, by the clock of this process
	good  int
}

// Engine turns the results of the rounds into problems with a start and an end.
type Engine struct {
	State  State
	Limits Limits
	tracks map[string]*track
}

// Open returns the IDs of the open problems.
func (e *Engine) Open() []string {
	ids := make([]string, len(e.State.Problems))
	for i, p := range e.State.Problems {
		ids[i] = p.ID
	}
	return ids
}

// Round takes the results of one round and returns what changed.
func (e *Engine) Round(now time.Time, results []Result) []Event {
	if e.tracks == nil {
		e.tracks = map[string]*track{}
	}
	var events []Event
	for _, r := range results {
		if event := e.judge(now, r); event != nil {
			events = append(events, *event)
		}
	}
	if slices.Contains(e.Open(), "removed") {
		// Nothing is left to watch, so the other problems are over without a word.
		e.State.Problems = slices.DeleteFunc(e.State.Problems, func(p Problem) bool { return p.ID != "removed" })
		events = slices.DeleteFunc(events, func(event Event) bool { return event.Problem.ID != "removed" })
	}
	return events
}

func (e *Engine) judge(now time.Time, r Result) *Event {
	t := e.tracks[r.ID]
	if t == nil {
		t = &track{}
		e.tracks[r.ID] = t
	}
	at := slices.IndexFunc(e.State.Problems, func(p Problem) bool { return p.ID == r.ID })
	if !r.Known {
		*t = track{last: t.last}
		if at >= 0 {
			e.State.Problems[at].Hidden = true
		}
		return nil
	}
	if r.At.Equal(t.last) {
		return nil
	}
	t.last = r.At
	if r.Level > Good && t.since[Warning].IsZero() {
		t.first = r.At
	}
	reached := Good
	for level := Warning; level <= Critical; level++ {
		if r.Level < level {
			t.since[level] = time.Time{}
			continue
		}
		if t.since[level].IsZero() {
			t.since[level] = now
		}
		// Rounds are never exactly a minute apart, so half of one is the tolerance.
		if now.Sub(t.since[level]) >= e.Limits.lasts(r.ID, level)-Every/2 {
			reached = level
		}
	}
	if at < 0 {
		if reached == Good {
			return nil
		}
		problem := Problem{ID: r.ID, Level: reached, Text: r.Text, Next: r.Next, Started: t.first.UTC()}
		e.State.Problems = append(e.State.Problems, problem)
		t.good = 0
		return &Event{Kind: Started, Problem: problem, At: now}
	}
	p := &e.State.Problems[at]
	p.Hidden = false
	if r.Level > Good {
		p.Text, p.Next = r.Text, r.Next
	}
	if reached > p.Level {
		p.Level, t.good = reached, 0
		return &Event{Kind: Worse, Problem: *p, At: now}
	}
	if r.Level >= p.Level {
		t.good = 0
		return nil
	}
	if t.good++; t.good < goodRounds {
		return nil
	}
	t.good = 0
	if r.Level > Good {
		p.Level = r.Level // better, but not over
		return nil
	}
	ended := *p
	e.State.Problems = slices.Delete(e.State.Problems, at, at+1)
	return &Event{Kind: Ended, Problem: ended, At: now}
}

// Repairs takes what root wrote and returns what is new in it.
func (e *Engine) Repairs(now time.Time, repairs []Repair) []Event {
	var events []Event
	// Its end comes in a moment. One that has no end after the time of its unit did not work.
	repairs = slices.DeleteFunc(slices.Clone(repairs), func(r Repair) bool { return r.Result == Repairing && now.Sub(r.At) < repairAtMost })
	for _, repair := range repairs {
		known := slices.ContainsFunc(e.State.Repairs, func(r Repair) bool {
			// Being left alone is written again and again; its reason is the news.
			return r.Service == repair.Service && r.Result == repair.Result &&
				(r.At.Equal(repair.At) || r.Result == LeftAlone && r.Reason == repair.Reason)
		})
		if !known {
			events = append(events, Event{Kind: RepairDone, At: now, Repair: &repair, Problem: Problem{ID: repair.Service, Level: Critical, Started: repair.At,
				Text: repair.Text(RepairsLately(repairs, repair.Service, repair.At)), Next: repair.next()}})
		}
	}
	e.State.Repairs = repairs
	return events
}

// ForServer returns the command that helps, for the name of a server.
func (p Problem) ForServer(name string) string { return strings.ReplaceAll(p.Next, "<server>", name) }
