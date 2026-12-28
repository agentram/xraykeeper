package monitor

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const testToken = "12345678:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

// falseTelegram answers like the Bot API. refuse is the answer to the next messages; "gone" hangs up.
type falseTelegram struct {
	*httptest.Server
	refuse string
	asked  int
	got    []string
	silent []bool
	beats  int
	now    func() time.Time
}

func newFalseTelegram(t *testing.T) *falseTelegram {
	t.Helper()
	f := &falseTelegram{}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.asked++
		w.Header().Set("Date", f.now().Format(http.TimeFormat))
		if f.refuse == "gone" {
			panic(http.ErrAbortHandler)
		}
		if r.URL.Path == "/beat" {
			f.beats++
			return
		}
		if !strings.HasPrefix(r.URL.Path, "/bot") {
			return
		}
		if f.refuse != "" {
			_, _ = io.WriteString(w, f.refuse)
			return
		}
		var message struct {
			Chat   string `json:"chat_id"`
			Text   string `json:"text"`
			Silent bool   `json:"disable_notification"`
		}
		if err := json.NewDecoder(r.Body).Decode(&message); err != nil || message.Chat != "42" || r.URL.Path != "/bot"+testToken+"/sendMessage" {
			t.Errorf("%s: %+v, %v", r.URL.Path, message, err)
		}
		f.got, f.silent = append(f.got, message.Text), append(f.silent, message.Silent)
		_, _ = io.WriteString(w, `{"ok":true,"result":{}}`)
	}))
	f.Config.ErrorLog = slog.NewLogLogger(slog.DiscardHandler, slog.LevelError)
	t.Cleanup(f.Close)
	return f
}

// Client asks without a connection, so an answer that the service does not wait for is over too when it goes on.
func (f *falseTelegram) Client() *http.Client { return &http.Client{Transport: f} }

func (f *falseTelegram) RoundTrip(r *http.Request) (_ *http.Response, err error) {
	defer func() {
		if recover() != nil {
			err = io.ErrUnexpectedEOF
		}
	}()
	w := httptest.NewRecorder()
	f.Config.Handler.ServeHTTP(w, r)
	return w.Result(), nil
}

// watched is the service of a server that a test breaks and repairs.
type watched struct {
	t        *testing.T
	telegram *falseTelegram
	w        *Watcher
	facts    Facts
	now      time.Time
}

func newWatched(t *testing.T) *watched {
	t.Helper()
	dir := t.TempDir()
	limits, err := NewLimits(nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{"meminfo": "MemAvailable: 500000 kB\n", "vmstat": "oom_kill 0\n", "stat": fmt.Sprintf("btime %d\n", start.Add(-time.Hour).Unix())} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s := &watched{t: t, telegram: newFalseTelegram(t), now: start, facts: Facts{Installed: true, DockerWorks: true, Agent: &Agent{Answers: true, XrayAnswers: true}}}
	s.telegram.now = func() time.Time { return s.now }
	client := s.telegram.Client()
	s.w = &Watcher{Engine: Engine{Limits: limits}, Logger: slog.New(slog.DiscardHandler), FactsPath: filepath.Join(dir, "facts"), StatePath: []string{filepath.Join(dir, "state")},
		Proc: dir, Root: dir, RepairsPaths: []string{filepath.Join(dir, "repairs")}, Now: func() time.Time { return s.now },
		Sender: Sender{Telegram: &Telegram{Token: testToken, Base: s.telegram.URL, HTTP: client}, ChatID: "42", Label: "main", HTTP: client, MutePath: filepath.Join(dir, "mute")}}
	return s
}

func (s *watched) rounds(n int) {
	s.t.Helper()
	for range n {
		s.now = s.now.Add(Every)
		s.facts.At = s.now
		if err := WriteFacts(s.w.FactsPath, s.facts); err != nil {
			s.t.Fatal(err)
		}
		s.w.Round(s.t.Context())
	}
}

// want compares the messages since the last call.
func (s *watched) want(want ...string) {
	s.t.Helper()
	if !slices.Equal(s.telegram.got, want) {
		s.t.Fatalf("after %s:\n got %q\nwant %q", s.now.Sub(start), s.telegram.got, want)
	}
	s.telegram.got, s.telegram.silent = nil, nil
}

// restart starts the service again from what it saved.
func (s *watched) restart(after time.Duration) {
	s.t.Helper()
	state, _ := LoadState(s.w.StatePath...)
	if state.Saved.IsZero() {
		s.t.Fatal("nothing was saved")
	}
	old := s.w
	s.w = &Watcher{Engine: Engine{State: state, Limits: old.Engine.Limits}, Logger: old.Logger, FactsPath: old.FactsPath, StatePath: old.StatePath, Proc: old.Proc, Root: old.Root,
		RepairsPaths: old.RepairsPaths, Now: old.Now, Sender: Sender{Telegram: old.Sender.Telegram, ChatID: old.Sender.ChatID, Label: old.Sender.Label, HTTP: old.Sender.HTTP, MutePath: old.Sender.MutePath, Heartbeat: old.Sender.Heartbeat}}
	s.now = s.now.Add(after)
}

func TestMessagesOfAProblem(t *testing.T) {
	s := newWatched(t)
	s.rounds(3)
	s.want()
	s.facts.Agent.XrayAnswers = false
	s.facts.Answers, s.facts.Containers = map[string]bool{"haproxy": false}, []Container{{Service: "haproxy"}}
	s.rounds(4)
	s.want("main: Xray does not answer. Next: xraykeeper server logs main --service xray\n\nmain: HAProxy does not answer. Next: xraykeeper server logs main --service haproxy")
	s.facts.Answers["haproxy"] = true
	s.rounds(60)
	s.want("main: over after 5 min: HAProxy does not answer")
	s.restart(0)
	s.rounds(1)
	s.now = s.now.Add(22 * time.Hour)
	s.rounds(59)
	s.want("main: still open since 2027-01-10 12:04 UTC: Xray does not answer. Next: xraykeeper server logs main --service xray")
	s.facts.Agent.XrayAnswers = true
	s.rounds(5)
	s.want("main: over after 24 h 5 min: Xray does not answer")
}

func TestWithoutAWayToTelegram(t *testing.T) {
	s := newWatched(t)
	s.rounds(1)
	s.telegram.refuse = "gone"
	s.facts.Agent.XrayAnswers = false
	s.rounds(4)
	s.telegram.asked = 0
	s.rounds(60)
	// 1, 2, 4, 8 minutes, then every 15.
	if s.telegram.asked > 8 {
		t.Fatalf("%d tries in an hour", s.telegram.asked)
	}
	if d := s.w.Engine.State.Messages; d.Reason != SendNoWay || d.FailingSince.IsZero() || d.FailingSince.After(start.Add(10*time.Minute)) {
		t.Fatalf("%+v", d)
	}
	s.facts.Agent.XrayAnswers = true
	s.rounds(5)
	s.telegram.refuse = ""
	s.rounds(15)
	s.want("main: Xray does not answer. It lasted from 2027-01-10 12:02 UTC to 2027-01-10 13:07 UTC and is over")
	if d := s.w.Engine.State.Messages; !d.FailingSince.IsZero() || d.Reason != "" || d.LastSent.IsZero() {
		t.Fatalf("%+v", d)
	}
}

// Nothing is wrong, and `monitor status` still has to say that a message would not get out.
func TestTelegramIsTriedWithoutAMessage(t *testing.T) {
	s := newWatched(t)
	s.telegram.refuse = "gone"
	s.rounds(1)
	if s.w.Engine.State.Messages.Reason != SendNoWay {
		t.Fatal("not noticed")
	}
	s.telegram.refuse = ""
	s.rounds(5)
	if d := s.w.Engine.State.Messages; d.Reason != "" || !d.FailingSince.IsZero() || len(s.telegram.got) != 0 {
		t.Fatalf("%+v", d)
	}
}

func TestTelegramSaysNo(t *testing.T) {
	s := newWatched(t)
	s.facts.Agent.XrayAnswers = false
	s.telegram.refuse = `{"ok":false,"error_code":429,"description":"Too Many Requests: retry after 600","parameters":{"retry_after":600}}`
	s.rounds(4)
	s.telegram.asked, s.telegram.refuse = 0, ""
	s.rounds(9)
	if s.telegram.asked != 0 || s.w.Engine.State.Messages.Reason != SendTooMany {
		t.Fatalf("asked %d times before retry_after", s.telegram.asked)
	}
	s.rounds(1)
	if len(s.telegram.got) != 1 {
		t.Fatal("the message is lost")
	}
	for refuse, reason := range map[string]string{
		`{"ok":false,"error_code":401,"description":"Unauthorized"}`:                                              SendBadToken,
		`{"ok":false,"error_code":403,"description":"Forbidden: bot was blocked by the user"}`:                    SendBadChat,
		`{"ok":false,"error_code":400,"description":"Bad Request: chat not found"}`:                               SendBadChat,
		`{"ok":false,"error_code":400,"description":"Bad Request: group chat was upgraded to a supergroup chat"}`: SendMovedChat,
		`{"ok":false,"error_code":400,"description":"Bad Request: something about this message"}`:                 SendOtherError,
		`{"ok":false,"error_code":400,"description":"Bad Request: PEER_ID_INVALID"}`:                              SendBadChat,
		`{"ok":false,"error_code":400,"description":"Bad Request: CHAT_WRITE_FORBIDDEN"}`:                         SendBadChat,
		`{"ok":false,"error_code":502,"description":"Bad Gateway"}`:                                               SendNoWay,
		`<html>the page of a hotel</html>`:                                                                        SendNoWay,
	} {
		s.telegram.refuse = refuse
		if got := s.w.Sender.Test(t.Context(), nil); got.Sent || got.Reason != reason {
			t.Errorf("%s: %+v", refuse, got)
		}
	}
}

func TestMessageWaitsWhileTelegramIsBroken(t *testing.T) {
	s := newWatched(t)
	s.telegram.refuse = `{"ok":false,"error_code":500,"description":"Internal Server Error"}`
	s.facts.Agent.XrayAnswers = false
	s.rounds(10)
	s.telegram.refuse = ""
	s.rounds(15)
	s.want("main: Xray does not answer. Next: xraykeeper server logs main --service xray")
}

// The clock was a month ahead when people heard about the problem, and is right again after a restart.
func TestReminderAfterAWrongClock(t *testing.T) {
	s := newWatched(t)
	s.facts.Agent.XrayAnswers = false
	s.rounds(4)
	s.telegram.got = nil
	s.w.Engine.State.Problems[0].Told = s.now.Add(30 * 24 * time.Hour)
	s.rounds(1)
	if len(s.telegram.got) != 1 || !strings.Contains(s.telegram.got[0], "still open") {
		t.Fatalf("%q", s.telegram.got)
	}
	s.telegram.got = nil
	s.rounds(60)
	s.want()
}

// The state goes to memory when the disk is full, and what waits goes out with the new token.
func TestTokenReplacedWhileMessagesWait(t *testing.T) {
	s := newWatched(t)
	s.w.StatePath = append(s.w.StatePath, filepath.Join(t.TempDir(), "missing", "state")) // a full disk
	s.telegram.refuse = `{"ok":false,"error_code":401,"description":"Unauthorized"}`
	s.facts.Agent.XrayAnswers = false
	s.rounds(10)
	s.telegram.refuse = ""
	s.restart(0)
	s.rounds(1)
	s.want("main: Xray does not answer. Next: xraykeeper server logs main --service xray")
}

func TestMute(t *testing.T) {
	s := newWatched(t)
	mute := func(until time.Time) {
		if err := os.WriteFile(s.w.Sender.MutePath, fmt.Appendf(nil, "%d\n", until.Unix()), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	mute(start.Add(30*time.Minute + time.Second))
	s.facts.Agent.XrayAnswers = false
	s.rounds(10)
	s.facts.Agent.XrayAnswers = true
	s.rounds(5) // began and ended in the meantime
	s.facts.Answers, s.facts.Containers = map[string]bool{"haproxy": false}, []Container{{Service: "haproxy"}}
	s.rounds(15)
	s.want()
	if s.w.Engine.State.Messages.MutedUntil.IsZero() {
		t.Fatal("status does not know it")
	}
	s.rounds(1)
	s.want("main: HAProxy does not answer. Next: xraykeeper server logs main --service haproxy")
	mute(s.now.Add(MuteAtMost + 2*time.Hour))
	s.facts.Answers["haproxy"] = true
	s.rounds(2)
	s.want("main: over after 17 min: HAProxy does not answer")
}

func TestPeopleOnceADayWithoutSound(t *testing.T) {
	s := newWatched(t)
	s.w.Sender.Label = "server 3"
	s.facts.People = &People{}
	s.rounds(5)
	s.want()
	s.facts.People = &People{Blocked: 2, Ending: 1}
	s.rounds(10)
	s.now = s.now.Add(23 * time.Hour)
	s.rounds(10)
	if !slices.Equal(s.telegram.silent, []bool{true}) {
		t.Fatalf("%v", s.telegram.silent)
	}
	s.want("server 3: 2 people blocked by the traffic limit, 1 person with an access that ends within 2 days. Next: xraykeeper user list --server <server>")
	s.rounds(60)
	if len(s.telegram.got) != 1 {
		t.Fatal("nothing the next day")
	}
}

func TestSignsOfLifeAndAway(t *testing.T) {
	s := newWatched(t)
	s.w.Sender.Heartbeat = s.telegram.URL + "/beat"
	s.rounds(20)
	if s.telegram.beats != 4 {
		t.Fatalf("%d signs of life in 20 minutes", s.telegram.beats)
	}
	s.facts.Agent.XrayAnswers = false
	s.rounds(20)
	if s.telegram.beats != 4 {
		t.Fatal("a sign of life while Xray does not answer")
	}
	s.facts.Agent.XrayAnswers = true
	s.rounds(4)
	s.telegram.got = nil

	s.restart(3 * time.Minute)
	s.rounds(1)
	s.want()
	s.restart(13 * time.Minute)
	s.rounds(1)
	s.want("main: the monitoring did not run for 14 min, until 2027-01-10 13:02 UTC; the server itself was on")
	s.restart(13 * time.Minute)
	if err := os.WriteFile(filepath.Join(s.w.Proc, "stat"), fmt.Appendf(nil, "btime %d\n", s.now.Add(-time.Minute).Unix()), 0o600); err != nil {
		t.Fatal(err)
	}
	s.rounds(1)
	s.want("main: the server was away for 14 min, until 2027-01-10 13:16 UTC")
}
