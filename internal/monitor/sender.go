package monitor

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	// The times without a source are guesses: the first wait after a failed message, the longest one, how many
	// messages wait at most, and the time between two signs of life.
	firstWait      = time.Minute
	longestWait    = 15 * time.Minute
	outboxAtMost   = 100
	heartbeatEvery = 5 * time.Minute
	remindEvery    = 24 * time.Hour
	// awayFrom is after how long without a round the server says that it was away.
	awayFrom = 5 * time.Minute
	// MuteAtMost keeps a server from being silent for ever.
	MuteAtMost = 7 * 24 * time.Hour

	messagesPerRound = 3
	// messageAtMost is below the 4,096 characters that Telegram allows.
	messageAtMost = 3500
)

// Why messages do not get out.
const (
	SendNoWay      = "unreachable"
	SendBadToken   = "token"
	SendBadChat    = "chat"
	SendMovedChat  = "moved"
	SendTooMany    = "too_many"
	SendOtherError = "refused"
)

// Note is a message that waits, without the name of the server.
type Note struct {
	Text   string `json:"text"`
	Silent bool   `json:"silent,omitempty"`
}

// Delivery is how the messages of a server get out.
type Delivery struct {
	LastSent     time.Time `json:"last_sent,omitzero"`
	FailingSince time.Time `json:"failing_since,omitzero"`
	// Reason is one of the Send constants.
	Reason     string        `json:"reason,omitempty"`
	NextTry    time.Time     `json:"next_try,omitzero"`
	Wait       time.Duration `json:"wait,omitempty"`
	MutedUntil time.Time     `json:"muted_until,omitzero"`
}

// Signs are the signs of life for an address outside.
type Signs struct {
	Last         time.Time `json:"last,omitzero"`
	FailingSince time.Time `json:"failing_since,omitzero"`
}

// Sender tells people about the problems in the state. Without a bot and an address it does nothing.
type Sender struct {
	Telegram  *Telegram
	ChatID    string
	Label     string
	Heartbeat string
	HTTP      *http.Client
	MutePath  string

	seen     time.Time // the last answer from outside
	clockOff time.Duration
	asked    time.Time // the last try to reach Telegram without a message
}

// collect turns what happened in a round into messages. Open problems need none: Problem.Told says what people know.
func (s *Sender) collect(state *State, events []Event, now time.Time) {
	if s.Telegram == nil {
		state.Messages, state.Outbox = nil, nil
		return
	}
	if state.Messages == nil {
		state.Messages = &Delivery{}
	}
	until := mutedUntil(s.MutePath, now)
	muted := !until.IsZero()
	state.Messages.MutedUntil = until
	for _, event := range events {
		p := event.Problem
		switch {
		case event.Kind == Ended && !p.Told.IsZero():
			s.add(state, Note{Text: fmt.Sprintf("over after %s: %s", short(now.Sub(p.Started)), p.Text)})
		case muted: // what began and ended in the meantime is not worth a message
		case event.Kind == Ended:
			s.add(state, Note{Text: fmt.Sprintf("%s. It lasted from %s to %s and is over", p.Text, clock(p.Started), clock(now))})
		case event.Kind == RepairDone:
			s.add(state, Note{Text: s.withNext(p.Text, p)})
		}
	}
	if text := state.People.String(); text != "" && !muted && due(state.PeopleTold, now) {
		state.PeopleTold = now.UTC()
		s.add(state, Note{Text: s.withNext(text, Problem{Next: "xraykeeper user list --server <server>"}), Silent: true})
	}
}

// due reports whether something that people heard at a time can be said again. A time in the future comes from a
// clock that was wrong, and would keep the server silent until then.
func due(told, now time.Time) bool {
	return now.Sub(told) >= remindEvery || told.After(now.Add(Every))
}

func (s *Sender) add(state *State, note Note) {
	state.Outbox = append(state.Outbox, note)
	if over := len(state.Outbox) - outboxAtMost; over > 0 {
		state.Outbox = slices.Delete(state.Outbox, 0, over)
	}
}

// away says after a start how long nobody watched. booted is when the system started.
func (s *Sender) away(state *State, now, booted time.Time) {
	gap := now.Sub(state.Saved)
	if s.Telegram == nil || state.Saved.IsZero() || gap < awayFrom || !mutedUntil(s.MutePath, now).IsZero() {
		return
	}
	text := "the monitoring did not run for %s, until %s; the server itself was on"
	if booted.After(state.Saved) {
		text = "the server was away for %s, until %s"
	}
	s.add(state, Note{Text: fmt.Sprintf(text, short(gap), clock(now))})
}

func clock(t time.Time) string { return t.UTC().Format("2006-01-02 15:04 UTC") }

func (s *Sender) withNext(text string, p Problem) string {
	if p.Next == "" {
		return text
	}
	name := s.Label
	if strings.Contains(name, " ") { // "server 3" stands for a name that is an address
		name = "<server>"
	}
	return text + ". Next: " + p.ForServer(name)
}

// message puts everything that waits into one text. told notes in the state that it was sent.
func (s *Sender) message(state *State, now time.Time) (text string, silent bool, told func()) {
	silent = true
	add := func(line string) bool {
		line = s.Label + ": " + line
		if text != "" && len(text)+len(line) > messageAtMost {
			return false
		}
		if text != "" {
			text += "\n\n"
		}
		text += strings.ToValidUTF8(line[:min(len(line), messageAtMost)], "")
		return true
	}
	remind := slices.ContainsFunc(state.Problems, func(p Problem) bool {
		return !p.Told.IsZero() && !p.Hidden && due(p.Told, now)
	})
	var ids []string
	for _, p := range state.Problems {
		line := p.Text
		switch {
		case p.Told.IsZero():
		case p.Level > p.ToldLevel:
			line = "worse now: " + line
		case remind && !p.Hidden:
			line = "still open since " + clock(p.Started) + ": " + line
		default:
			continue
		}
		if !add(s.withNext(line, p)) {
			break
		}
		ids, silent = append(ids, p.ID), false
	}
	notes := 0
	for _, note := range state.Outbox {
		if !add(note.Text) {
			break
		}
		notes++
		silent = silent && note.Silent
	}
	return text, silent, func() {
		for i := range state.Problems {
			if p := &state.Problems[i]; slices.Contains(ids, p.ID) {
				p.Told, p.ToldLevel = now.UTC(), max(p.Level, p.ToldLevel)
			}
		}
		state.Outbox = slices.Delete(state.Outbox, 0, notes)
	}
}

// waits reports whether it is too early for the next try. A longer wait than a day comes from a clock that was wrong.
func (d *Delivery) waits(now time.Time) bool {
	wait := d.NextTry.Sub(now)
	return wait > 0 && wait <= 24*time.Hour
}

// send sends what waits, as far as the server is not muted and Telegram takes it.
func (s *Sender) send(ctx context.Context, state *State, now time.Time) {
	d := state.Messages
	if s.Telegram == nil || !d.MutedUntil.IsZero() || d.waits(now) {
		return
	}
	for range messagesPerRound {
		text, silent, told := s.message(state, now)
		if text == "" {
			break
		}
		date, err := s.Telegram.Send(ctx, s.ChatID, text, silent)
		s.answered(now, date)
		if err != nil {
			if s.failed(d, now, err); d.Reason == SendOtherError {
				told() // the same text would be refused for ever and stop the ones behind it
			}
			return
		}
		told()
		*d = Delivery{LastSent: now.UTC()}
		if state.Phone != nil && state.Phone.Move == "" {
			state.Phone.Move = MoveQuiet
		}
	}
	// Nothing waits, so a small request without the token shows whether a message would get out. It also tells the time.
	if now.Sub(s.seen) < heartbeatEvery-Every/2 || now.Sub(s.asked) < heartbeatEvery-Every/2 {
		return
	}
	s.asked = now
	date, _, err := outside(ctx, s.HTTP, http.MethodGet, s.Telegram.Base+"/", "", nil)
	s.answered(now, date)
	switch {
	case date.IsZero() && err != nil && d.FailingSince.IsZero():
		d.FailingSince, d.Reason = now.UTC(), SendNoWay
	case !date.IsZero() && d.Reason == SendNoWay:
		d.FailingSince, d.Reason = time.Time{}, ""
	case !date.IsZero() && d.Reason == SendOtherError && due(d.FailingSince, now):
		d.FailingSince, d.Reason = time.Time{}, "" // it was about one text, and that one is gone
	}
}

// failed notes why, and when to try again.
func (s *Sender) failed(d *Delivery, now time.Time, err error) {
	if d.FailingSince.IsZero() {
		d.FailingSince = now.UTC()
	}
	d.Reason = SendReason(err)
	var refused *TelegramError
	if errors.As(err, &refused) && refused.RetryAfter > 0 {
		d.NextTry = now.Add(refused.RetryAfter).UTC()
		return
	}
	d.Wait = min(max(2*d.Wait, firstWait), longestWait)
	d.NextTry = now.Add(d.Wait - Every/2).UTC() // rounds are not exactly a minute apart
}

// SendReason sorts the error of a message.
func SendReason(err error) string {
	var refused *TelegramError
	if !errors.As(err, &refused) || refused.Code >= http.StatusInternalServerError {
		return SendNoWay // it can be over in a minute
	}
	text := strings.ToLower(refused.Text)
	switch {
	case refused.Code == http.StatusUnauthorized || refused.Code == http.StatusNotFound:
		return SendBadToken
	case refused.Code == http.StatusTooManyRequests:
		return SendTooMany
	case refused.Code == http.StatusBadRequest && strings.Contains(text, "upgraded to a supergroup"):
		return SendMovedChat
	case refused.Code == http.StatusForbidden || refused.Code == http.StatusBadRequest && (strings.Contains(text, "chat") || strings.Contains(text, "peer_id")):
		return SendBadChat
	}
	return SendOtherError
}

// SendReasonText explains a reason to a person.
func SendReasonText(reason string) string {
	switch reason {
	case SendNoWay:
		return "the server does not reach Telegram"
	case SendBadToken:
		return "Telegram does not know the token of the bot any more"
	case SendBadChat:
		return "the bot cannot write to the chat: it was blocked or removed there, or the chat is a new one"
	case SendMovedChat:
		return "Telegram gave the group a new number when it became a supergroup"
	case SendTooMany:
		return "Telegram asked the bot to wait"
	}
	return "Telegram refused the message"
}

// beat sends a sign of life while Xray answers. It goes on while the messages are muted.
func (s *Sender) beat(ctx context.Context, state *State, now time.Time, alive bool) {
	if s.Heartbeat == "" {
		state.Signs = nil
		return
	}
	if state.Signs == nil {
		state.Signs = &Signs{}
	}
	if !alive || now.Sub(state.Signs.Last) < heartbeatEvery-Every/2 && now.After(state.Signs.Last) {
		return
	}
	date, _, err := outside(ctx, s.HTTP, http.MethodGet, s.Heartbeat, "", nil)
	s.answered(now, date)
	if err == nil {
		*state.Signs = Signs{Last: now.UTC()}
	} else if state.Signs.FailingSince.IsZero() {
		state.Signs.FailingSince = now.UTC()
	}
}

func (s *Sender) answered(now, date time.Time) {
	if !date.IsZero() {
		s.seen, s.clockOff = now, now.Sub(date)
	}
}

// outside returns what the last answers say about the way out and the clock; nil when they are old.
func (s *Sender) outside(now time.Time) (online *bool, clockOff *time.Duration) {
	if s.seen.IsZero() || now.Sub(s.seen) > 2*heartbeatEvery {
		return nil, nil
	}
	yes, off := true, s.clockOff
	return &yes, &off
}

// mutedUntil reads the end of the silence that `monitor mute` wrote. A time too far away does not count.
func mutedUntil(path string, now time.Time) time.Time {
	raw, err := os.ReadFile(path) // #nosec G304 -- a fixed path.
	if err != nil {
		return time.Time{}
	}
	seconds, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
	until := time.Unix(seconds, 0).UTC()
	if err != nil || !until.After(now) || until.After(now.Add(MuteAtMost+time.Hour)) {
		return time.Time{}
	}
	return until
}

// TestResult is what `xraykeeper-monitor test` prints.
type TestResult struct {
	Sent   bool   `json:"sent"`
	Reason string `json:"reason,omitempty"` // one of the Send constants
}

// Test sends one message now, also from a muted server. With buttons it has them too, so it also brings them back
// when the message with the state was deleted.
func (s *Sender) Test(ctx context.Context, phone *Phone) TestResult {
	if s.Telegram == nil {
		return TestResult{Reason: SendBadToken}
	}
	text := s.Label + ": a test of the monitoring. Messages about problems of this server come to this chat."
	var err error
	if phone != nil && phone.On {
		_, err = s.Telegram.sendKeys(ctx, s.ChatID, text, phone.keys(s.ChatID), false)
	} else {
		_, err = s.Telegram.Send(ctx, s.ChatID, text, false)
	}
	if err != nil {
		return TestResult{Reason: SendReason(err)}
	}
	return TestResult{Sent: true}
}
