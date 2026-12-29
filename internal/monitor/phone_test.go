package monitor

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"xraykeeper/internal/clientprofile"
	"xraykeeper/internal/model"
	"xraykeeper/internal/xraycfg"
)

// chatMessage is a message in the false chat.
type chatMessage struct {
	id      int64
	text    string
	keys    [][]key
	picture bool
}

// queuedPress is a press with the time when Telegram got it.
type queuedPress struct {
	press
	at time.Time
	id int64
}

// wrote is a message to the bot.
type wrote struct {
	id, chat int64
	at       time.Time
}

// falseChat is one bot with one queue, as the server program of Telegram keeps it: a press stays 150 seconds,
// everybody who asks without an offset sees the first 100, and an offset drops the ones before it.
type falseChat struct {
	*httptest.Server
	t        *testing.T
	now      time.Time
	queue    []queuedPress
	messages []*chatMessage
	last     int64
	refuse   map[string]string // the answer to a method
	notes    []string          // the texts at the buttons
	silent   int
	wrote    []wrote // messages in the queue, before all presses
	long     string  // stands in every message
	short    int     // so many answers have only the oldest update
	updates  int64
	lose     map[string]bool // methods that work and whose answer does not arrive
	before   func(method string)
}

func newFalseChat(t *testing.T) *falseChat {
	t.Helper()
	c := &falseChat{t: t, now: start, refuse: map[string]string{}, lose: map[string]bool{}, last: 100}
	c.Server = httptest.NewServer(c)
	t.Cleanup(c.Close)
	return c
}

func (c *falseChat) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	method, found := strings.CutPrefix(r.URL.Path, "/bot"+testToken+"/")
	if !found {
		c.t.Errorf("request %s", r.URL.Path)
	}
	if answer := c.refuse[method]; answer != "" {
		if c.before != nil {
			c.before(method)
		}
		_, _ = io.WriteString(w, answer)
		return
	}
	var ask struct {
		Chat    string   `json:"chat_id"`
		Message int64    `json:"message_id"`
		Text    string   `json:"text"`
		Silent  bool     `json:"disable_notification"`
		Limit   int      `json:"limit"`
		Offset  *int64   `json:"offset"`
		Timeout *int     `json:"timeout"`
		Kinds   []string `json:"allowed_updates"`
		Markup  struct {
			Keys [][]key `json:"inline_keyboard"`
		} `json:"reply_markup"`
	}
	if method == "sendPhoto" || method == "editMessageMedia" {
		file, _, err := r.FormFile("photo")
		if err != nil {
			c.t.Error(err)
			return
		}
		png, _ := io.ReadAll(file)
		if !strings.HasPrefix(string(png), "\x89PNG") {
			c.t.Error("no picture")
		}
		ask.Chat, ask.Text = r.FormValue("chat_id"), r.FormValue("caption")
		if method == "editMessageMedia" {
			var media struct{ Type, Media, Caption string }
			if err := json.Unmarshal([]byte(r.FormValue("media")), &media); err != nil || media.Type != "photo" || media.Media != "attach://photo" {
				c.t.Errorf("%+v, %v", media, err)
			}
			ask.Text = media.Caption
			ask.Message, _ = strconv.ParseInt(r.FormValue("message_id"), 10, 64)
		}
	} else if err := json.NewDecoder(r.Body).Decode(&ask); err != nil {
		c.t.Error(err)
	}
	if ask.Chat != "42" && method != "getUpdates" && method != "answerCallbackQuery" && method != "setMyCommands" {
		c.t.Errorf("%s to the chat %q", method, ask.Chat)
	}
	if c.before != nil {
		c.before(method)
	}
	at := slices.IndexFunc(c.messages, func(m *chatMessage) bool { return m.id == ask.Message })
	var result any = true
	switch method {
	case "getUpdates":
		if ask.Timeout == nil || *ask.Timeout != 0 || !slices.Equal(ask.Kinds, []string{"callback_query", "message"}) {
			c.t.Errorf("getUpdates %+v", ask)
		}
		if ask.Offset != nil {
			c.wrote = slices.DeleteFunc(c.wrote, func(w wrote) bool { return w.id < *ask.Offset })
			c.queue = slices.DeleteFunc(c.queue, func(q queuedPress) bool { return q.id < *ask.Offset })
		}
		updates := []any{}
		for _, one := range c.wrote {
			if len(updates) >= ask.Limit {
				break
			}
			updates = append(updates, map[string]any{"update_id": one.id, "message": map[string]any{"text": "/start" + c.long, "date": one.at.Unix(), "chat": map[string]any{"id": one.chat, "type": "private"}}})
		}
		for _, one := range c.queue {
			if c.now.Sub(one.at) < 150*time.Second && len(updates) < ask.Limit {
				updates = append(updates, map[string]any{"update_id": one.id, "callback_query": one.press})
			}
		}
		if c.short > 0 && len(updates) > 1 { // another server asked just before
			c.short--
			updates = updates[:1]
		}
		result = updates
		w.Header().Set("Date", c.now.UTC().Format(http.TimeFormat))
	case "sendMessage", "sendPhoto":
		c.last++
		c.messages = append(c.messages, &chatMessage{c.last, ask.Text, ask.Markup.Keys, method == "sendPhoto"})
		if ask.Silent {
			c.silent++
		}
		result = map[string]any{"message_id": c.last}
	case "editMessageText", "editMessageMedia":
		if at < 0 {
			_, _ = io.WriteString(w, `{"ok":false,"error_code":400,"description":"Bad Request: message to edit not found"}`)
			return
		}
		m := c.messages[at]
		if m.text == ask.Text && fmt.Sprint(m.keys) == fmt.Sprint(ask.Markup.Keys) {
			_, _ = io.WriteString(w, `{"ok":false,"error_code":400,"description":"Bad Request: message is not modified: specified new message content is the same"}`)
			return
		}
		m.text, m.keys = ask.Text, ask.Markup.Keys
	case "deleteMessage":
		if at < 0 {
			_, _ = io.WriteString(w, `{"ok":false,"error_code":400,"description":"Bad Request: message to delete not found"}`)
			return
		}
		c.messages = slices.Delete(c.messages, at, at+1)
	case "setMyCommands":
	case "answerCallbackQuery":
		c.notes = append(c.notes, ask.Text)
	default:
		c.t.Errorf("method %s", method)
	}
	if c.lose[method] {
		_, _ = io.WriteString(w, "<html>") // no answer of Telegram
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": result})
}

// message returns the message of a server with buttons.
func (c *falseChat) message(label string) *chatMessage {
	c.t.Helper()
	for _, m := range c.messages {
		if strings.HasPrefix(m.text, label+": ") && !m.picture {
			return m
		}
	}
	c.t.Fatalf("no message of %s: %+v", label, c.messages)
	return nil
}

func (m *chatMessage) String() string { return fmt.Sprintf("%d %q %v", m.id, m.text, m.keys) }

func (m *chatMessage) button(t *testing.T, text string) string {
	t.Helper()
	for _, row := range m.keys {
		for _, one := range row {
			if one.Text == text {
				return one.Data
			}
		}
	}
	t.Fatalf("no button %q in %+v", text, m)
	return ""
}

// pressAs puts a press into the queue.
func (c *falseChat) pressAs(from, chat int64, kind string, message int64, data string) {
	var one press
	one.ID, one.Data = fmt.Sprintf("press-%d", c.updates), data
	one.From.ID, one.Message.Chat.ID, one.Message.Chat.Type, one.Message.ID = from, chat, kind, message
	c.updates++
	c.queue = append(c.queue, queuedPress{one, c.now, c.updates})
}

func (c *falseChat) write(chat int64, at time.Time) {
	c.updates++
	c.wrote = append(c.wrote, wrote{c.updates, chat, at})
}

func (c *falseChat) press(label, text string) string {
	c.t.Helper()
	m := c.message(label)
	data := m.button(c.t, text)
	c.pressAs(42, 42, "private", m.id, data)
	return data
}

// phoneServer is a server with the service, the program with root and a false Docker.
type phoneServer struct {
	t      *testing.T
	chat   *falseChat
	label  string
	skew   time.Duration // how wrong its clock is
	boot   string
	state  State
	sender Sender
	phone  *Phone
	root   Orderer
	docker *fakeDocker
	system []string // calls of systemctl
	status map[string]string
	files  string
	people model.UserStatusResponse
	today  []model.UserTraffic
	total  []model.UserTraffic
	facts  *Facts
}

func newPhoneServer(t *testing.T, chat *falseChat, label string, first byte) *phoneServer {
	t.Helper()
	s := &phoneServer{t: t, chat: chat, label: label, boot: "boot-1", files: t.TempDir(), status: map[string]string{}}
	now := func() time.Time { return chat.now.Add(s.skew) }
	repairer, docker := newRepairer(t)
	repairer.Now, s.docker = now, docker
	repairer.Systemctl = func(_ context.Context, args ...string) (string, error) {
		s.system = append(s.system, strings.Join(args, " "))
		return s.status[args[0]], nil
	}
	docker.containers["xraykeeper-haproxy"] = nil
	docker.containers["xraykeeper-agent"] = composeContainer(serviceAgent, "xraykeeper", "running", start.Add(-time.Hour))
	agent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer secret" {
			t.Errorf("%s %s", r.URL.Path, r.Header.Get("Authorization"))
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"/users/status": s.people, "/stats/daily": s.today, "/stats/total": s.total}[r.URL.Path])
	}))
	t.Cleanup(agent.Close)
	_, port, _ := net.SplitHostPort(agent.Listener.Addr().String())
	for _, dir := range []string{"orders", "answers", "core/delivery/bundles", "core/xray"} {
		if err := os.MkdirAll(filepath.Join(s.files, dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	s.write("core/.env", "XRAYKEEPER_AGENT_HOST_PORT="+port+"\nXRAYKEEPER_AGENT_TOKEN=secret\n")
	s.root = Orderer{Repairer: repairer, Config: Config{Remote: true, Links: true}, Owner: uint32(os.Getuid()),
		People: Peoples{Collector: Collector{Dir: s.path("core"), DockerSocket: repairer.DockerSocket, Answer: time.Second, Now: now, Systemctl: repairer.Systemctl},
			ServerPath: s.path("server.json"), AddressesPath: s.path("addresses.json")},
		Orders: s.path("orders"), Answers: s.path("answers"), Done: s.path("done.json")}
	s.sender = Sender{Telegram: &Telegram{Token: testToken, Base: chat.URL, HTTP: chat.Client()}, ChatID: "42", Label: label}
	s.start(first)
	return s
}

func (s *phoneServer) path(name string) string { return filepath.Join(s.files, name) }

func (s *phoneServer) write(name, text string) {
	s.t.Helper()
	if err := os.WriteFile(s.path(name), []byte(text), 0o600); err != nil {
		s.t.Fatal(err)
	}
}

// start starts the service, as after an update: only what it saved is there.
func (s *phoneServer) start(first byte) {
	s.t.Helper()
	var key ButtonKey
	key[0], key[4] = first, first
	s.phone = &Phone{On: true, Links: true, Key: key, Now: func() time.Time { return s.chat.now.Add(s.skew) }, Orders: s.path("orders"), Answers: s.path("answers"), Boot: func() string { return s.boot }, Facts: func() *Facts { return s.facts }, After: func(time.Duration) <-chan time.Time { return time.After(0) }}
	s.state, _ = LoadState(s.path("state.json"))
}

// step lets the service work, and root when it wrote an order.
func (s *phoneServer) step() {
	s.t.Helper()
	s.service()
	if waits, _ := filepath.Glob(s.path("orders/*.json")); len(waits) > 0 {
		s.work()
	}
}

func (s *phoneServer) service() {
	s.state.Saved = s.phone.Now()
	s.phone.step(s.t.Context(), &s.state, &s.sender, s.save)
}

func (s *phoneServer) save() kept {
	if s.state.Save(s.path("state.json")) != nil {
		return keptNowhere
	}
	return keptOnDisk
}

func (s *phoneServer) work() {
	s.t.Helper()
	if err := s.root.Run(s.t.Context()); err != nil {
		s.t.Fatal(err)
	}
}

func (s *phoneServer) reboots() int {
	n := 0
	for _, call := range s.system {
		if strings.HasSuffix(call, "reboot.target") {
			n++
		}
	}
	return n
}

// pass lets time go by in steps of a few seconds.
func (c *falseChat) pass(d time.Duration, servers ...*phoneServer) {
	for end := c.now.Add(d); c.now.Before(end); {
		c.now = c.now.Add(5 * time.Second)
		for _, s := range servers {
			s.step()
		}
	}
}

func TestAPressReachesOnlyItsServer(t *testing.T) {
	chat := newFalseChat(t)
	servers := []*phoneServer{newPhoneServer(t, chat, "one", 1), newPhoneServer(t, chat, "two", 2), newPhoneServer(t, chat, "three", 3)}
	servers[2].skew = time.Hour
	chat.pass(20*time.Second, servers...)
	if len(chat.messages) != 3 || chat.silent != 3 || chat.message("two").text != "two: no problems" {
		t.Fatalf("%+v", chat.messages)
	}
	for i, label := range []string{"two", "three"} {
		chat.press(label, "Restart VPN")
		chat.pass(20*time.Second, servers...)
		if len(servers[i+1].docker.restarts) != 0 {
			t.Fatal("no question came first")
		}
		chat.press(label, "Yes, restart")
		chat.pass(20*time.Second, servers...)
		if got := servers[i+1].docker.restarts; !slices.Equal(got, []string{"id-xray"}) || !strings.Contains(chat.message(label).text, "The VPN was restarted at") {
			t.Fatalf("%q, %q", got, chat.message(label).text)
		}
	}
	if len(servers[0].docker.restarts) != 0 || len(chat.messages) != 3 || strings.Contains(chat.message("one").text, "restarted") {
		t.Fatalf("%q %+v", servers[0].docker.restarts, chat.messages)
	}
	// All presses stay in the queue for 150 seconds and work once.
	chat.pass(5*time.Minute, servers...)
	if len(servers[1].docker.restarts) != 1 || len(servers[2].docker.restarts) != 1 {
		t.Fatal("a press worked again")
	}
}

func TestPressesThatDoNotCount(t *testing.T) {
	chat := newFalseChat(t)
	s, other := newPhoneServer(t, chat, "main", 1), newPhoneServer(t, chat, "other", 2)
	step := func() { chat.pass(20*time.Second, s, other) }
	step()
	m := chat.message("main")
	yes := func() string {
		return s.phone.Key.data("42", button{do: buttonRestartVPN, arg: randomNumber(), end: seconds(chat.now.Add(time.Minute))})
	}
	quiet := func(what string) {
		t.Helper()
		step()
		if len(s.docker.restarts)+len(other.docker.restarts) != 0 || s.state.Phone.Waiting != nil || len(chat.notes) != 0 {
			t.Fatalf("%s: %q, notes %q", what, s.docker.restarts, chat.notes)
		}
	}
	chat.pressAs(7, 42, "private", m.id, yes())
	quiet("another person")
	chat.pressAs(42, 7, "private", m.id, yes())
	quiet("another chat")
	chat.pressAs(42, 42, "group", m.id, yes())
	quiet("a group")
	chat.pressAs(42, -42, "supergroup", m.id, yes())
	quiet("a large group")
	changed := []byte(yes())
	changed[7] ^= 1 // what the button does
	chat.pressAs(42, 42, "private", m.id, string(changed))
	quiet("a changed button")
	chat.pressAs(42, 42, "private", m.id, "")
	chat.pressAs(42, 42, "private", m.id, strings.Repeat("A", 31))
	quiet("no button of ours")
	stolen := other.phone.Key
	copy(stolen[:buttonServer], s.phone.Key[:buttonServer]) // the number of a server is no secret, its key is
	chat.pressAs(42, 42, "private", m.id, stolen.data("42", button{do: buttonRestartVPN, end: seconds(chat.now.Add(time.Minute))}))
	quiet("a code of another server")
	chat.pressAs(42, 42, "private", m.id, s.phone.Key.data("43", button{do: buttonRestartVPN, end: seconds(chat.now.Add(time.Minute))}))
	quiet("a code for another chat")

	// A question that waits too long is gone, and its button does nothing, also when Telegram brings it late.
	chat.press("main", "Restart VPN")
	step()
	late := chat.message("main").button(t, "Yes, restart")
	chat.pass(questionFor, s, other)
	if text := chat.message("main").text; text != "main: no problems" {
		t.Fatalf("the question stays: %q", text)
	}
	chat.notes = nil
	chat.pressAs(42, 42, "private", m.id, late)
	step()
	if len(s.docker.restarts) != 0 || len(chat.notes) != 1 || !strings.Contains(chat.notes[0], "short time") {
		t.Fatalf("%q %q", s.docker.restarts, chat.notes)
	}
	// Two touches, one after the other, are one order.
	chat.press("main", "Restart VPN")
	step()
	chat.press("main", "Yes, restart")
	chat.press("main", "Yes, restart")
	step()
	data := chat.queue[len(chat.queue)-1].Data
	chat.pressAs(42, 42, "private", m.id, data)
	step()
	if len(s.docker.restarts) != 1 || chat.notes[len(chat.notes)-1] != "This was ordered already." {
		t.Fatalf("%q %q", s.docker.restarts, chat.notes)
	}
}

func TestARestartOfTheServerHappensOnce(t *testing.T) {
	chat := newFalseChat(t)
	s := newPhoneServer(t, chat, "main", 1)
	chat.pass(20*time.Second, s)
	first := chat.message("main").id
	chat.press("main", "Restart server")
	chat.pass(20*time.Second, s)
	chat.press("main", "Yes, restart")
	chat.pass(5*time.Second, s)
	if s.reboots() != 1 || s.system[len(s.system)-1] != "start --no-block --job-mode=replace-irreversibly reboot.target" || !strings.Contains(chat.message("main").text, "restarts now") {
		t.Fatalf("%q %q", s.system, chat.message("main").text)
	}
	// The server is back while the press is still in the queue. Its memory is empty and its disk is not.
	chat.now = chat.now.Add(40 * time.Second)
	s.boot = "boot-2"
	s.start(1)
	chat.pass(30*time.Second, s)
	if text := chat.message("main").text; !strings.Contains(text, "was away for 45 s") || s.reboots() != 1 || len(chat.message("main").keys) != 3 {
		t.Fatalf("%q, %q", text, s.system)
	}
	// The person waits for this, so it is a new message with a sound.
	if m := chat.message("main"); m.id == first || len(chat.messages) != 1 || chat.silent != 1 {
		t.Fatalf("%+v, %d without a sound", chat.messages, chat.silent)
	}
	// The disk of the service was full, so it forgot everything. Root did not.
	if err := os.Remove(s.path("state.json")); err != nil {
		t.Fatal(err)
	}
	s.start(1)
	chat.pass(20*time.Second, s)
	if s.reboots() != 1 {
		t.Fatal("the same press restarted the server twice")
	}
	// Another press within the hour is too early.
	chat.pass(5*time.Minute, s)
	again := func() {
		chat.press("main", "Restart server")
		chat.pass(20*time.Second, s)
		chat.press("main", "Yes, restart")
		chat.pass(20*time.Second, s)
	}
	again()
	if text := chat.message("main").text; s.reboots() != 1 || !strings.Contains(text, "allowed once in 1 h") {
		t.Fatalf("%q", text)
	}
	chat.pass(time.Hour, s)
	again()
	if s.reboots() != 2 {
		t.Fatal("after an hour nothing happened")
	}
	chat.pass(11*time.Minute, s)
	if text := chat.message("main").text; !strings.Contains(text, "did not restart") {
		t.Fatalf("%q", text)
	}
}

// The service stops between its note and the order: nothing happens, and it says so.
func TestAnOrderThatWasInterruptedIsNotRepeated(t *testing.T) {
	chat := newFalseChat(t)
	s := newPhoneServer(t, chat, "main", 1)
	chat.pass(20*time.Second, s)
	chat.press("main", "Restart VPN")
	chat.pass(20*time.Second, s)
	chat.press("main", "Yes, restart")
	s.phone.Orders = s.path("missing") // the program ends before the file is there
	chat.now = chat.now.Add(5 * time.Second)
	saved := State{}
	s.phone.step(t.Context(), &s.state, &s.sender, func() kept {
		if s.state.Phone.Waiting != nil {
			saved = s.state
			waiting := *s.state.Phone.Waiting
			saved.Phone = &PhoneState{Chat: s.state.Phone.Chat, Message: s.state.Phone.Message, Handled: slices.Clone(s.state.Phone.Handled), Waiting: &waiting}
		}
		return keptOnDisk
	})
	if err := saved.Save(s.path("state.json")); err != nil || saved.Phone == nil {
		t.Fatalf("not noted before the order: %v", err)
	}
	s.start(1)
	chat.pass(7*time.Minute, s)
	if len(s.docker.restarts) != 0 || !strings.Contains(chat.message("main").text, "no answer to the last order") {
		t.Fatalf("%q, %q", s.docker.restarts, chat.message("main").text)
	}
}

func TestNothingIsOrderedWithoutANote(t *testing.T) {
	chat := newFalseChat(t)
	s := newPhoneServer(t, chat, "main", 1)
	chat.pass(20*time.Second, s)
	chat.press("main", "Restart server")
	chat.pass(20*time.Second, s)
	chat.press("main", "Yes, restart")
	chat.now = chat.now.Add(5 * time.Second)
	s.phone.step(t.Context(), &s.state, &s.sender, func() kept { return keptInMemory }) // gone after the restart
	if waits, _ := os.ReadDir(s.path("orders")); len(waits) != 0 || !strings.Contains(chat.notes[len(chat.notes)-1], "cannot be noted") {
		t.Fatalf("%v %q", waits, chat.notes)
	}
	// Root cannot note it either.
	s.root.Done = s.path("missing/done.json")
	if got := s.root.do(t.Context(), Order{ID: randomID(), At: chat.now, Do: OrderRestartServer}); got.Result != OrderDisk || s.reboots() != 0 {
		t.Fatalf("%+v", got)
	}
	s.write("done.json", "{")
	s.root.Done = s.path("done.json")
	if got := s.root.do(t.Context(), Order{ID: randomID(), At: chat.now, Do: OrderRestartServer}); got.Result != OrderDisk || s.reboots() != 0 {
		t.Fatalf("%+v", got)
	}
}

// A server that sees a full page drops what stands before the first press, and leaves the press to the server it is for.
func TestAFloodLeavesThePressesOfOthers(t *testing.T) {
	chat := newFalseChat(t)
	one, two := newPhoneServer(t, chat, "one", 1), newPhoneServer(t, chat, "two", 2)
	chat.pass(20*time.Second, one, two)
	for round := range 5 {
		for range updatesAtMost - 1 {
			chat.write(7, chat.now)
		}
		chat.notes = nil
		chat.press("two", "Status")
		for range updatesAtMost {
			chat.press("one", "Status")
		}
		chat.pass(15*time.Second, one) // the other one waits after an error
		chat.pass(time.Minute, one, two)
		if len(chat.notes) != updatesAtMost+1 {
			t.Fatalf("round %d: %d presses worked", round, len(chat.notes))
		}
		chat.pass(5*time.Minute, one, two)
	}
}

func TestManyPressesAndAnotherProgram(t *testing.T) {
	chat := newFalseChat(t)
	s := newPhoneServer(t, chat, "main", 1)
	chat.pass(20*time.Second, s)
	m := chat.message("main")
	for range 30 {
		chat.pressAs(42, 42, "private", m.id, m.button(t, "Restart VPN"))
	}
	chat.pass(40*time.Second, s)
	if len(chat.notes) != 30 || len(s.docker.restarts) != 0 || !strings.Contains(chat.message("main").text, "restart the VPN?") {
		t.Fatalf("%d notes, %q", len(chat.notes), chat.message("main").text)
	}
	chat.now = chat.now.Add(pressKept)
	chat.pass(time.Minute, s)
	if len(s.state.Phone.Handled) != 0 {
		t.Fatalf("%d presses are remembered for ever", len(s.state.Phone.Handled))
	}
	// A clock that jumps forward does not make the same presses new, also after a start.
	s.start(1)
	s.skew = time.Hour
	chat.notes = nil
	chat.press("main", "Status")
	chat.pass(20*time.Second, s)
	s.start(1)
	s.skew = 5 * time.Hour
	chat.pass(20*time.Second, s)
	if len(chat.notes) != 1 {
		t.Fatalf("one press worked %d times", len(chat.notes))
	}
	s.skew = 0
	s.start(1)
	chat.pass(5*time.Minute, s)
	// Old messages hide the presses, also when Telegram shows only the first one. They are dropped, new ones are not.
	for range updatesAtMost {
		chat.write(7, chat.now.Add(-time.Hour))
	}
	chat.write(7, chat.now)
	chat.short = 2
	chat.press("main", "Status")
	chat.notes = nil
	chat.pass(40*time.Second, s)
	if len(chat.notes) != 1 || len(chat.wrote) != 1 {
		t.Fatalf("%q, %d messages", chat.notes, len(chat.wrote))
	}
	// A flood that Telegram got just now goes, too.
	for range updatesAtMost {
		chat.write(7, chat.now)
	}
	chat.press("main", "Status")
	chat.pass(40*time.Second, s)
	if len(chat.notes) != 2 {
		t.Fatalf("%q, %d messages", chat.notes, len(chat.wrote))
	}
	// Long messages of a stranger do not make an answer that nobody can read.
	chat.long = strings.Repeat("ж", 4096)
	for range 200 {
		chat.write(7, chat.now)
	}
	chat.press("main", "Status")
	chat.pass(90*time.Second, s)
	chat.long = ""
	if len(chat.notes) != 3 {
		t.Fatalf("%q, %d messages", chat.notes, len(chat.wrote))
	}
	// What a stranger writes changes nothing, and what the person writes brings the buttons to the end, once.
	before := chat.message("main").id
	chat.write(7, chat.now)
	chat.pass(20*time.Second, s)
	if chat.message("main").id != before {
		t.Fatal("a stranger moved the buttons")
	}
	chat.write(42, chat.now)
	chat.pass(time.Minute, s)
	if got := chat.message("main").id; got != before+1 {
		t.Fatalf("message %d after %d", got, before)
	}
	chat.pass(5*time.Minute, s)
	// Another program with a webhook is not over in the next round.
	asked := 0
	chat.refuse["getUpdates"] = `{"ok":false,"error_code":409,"description":"Conflict: can't use getUpdates method while webhook is active; use deleteWebhook to delete the webhook first"}`
	chat.pass(20*time.Second, s)
	chat.before = func(method string) {
		if method == "getUpdates" {
			asked++
		}
	}
	chat.pass(time.Hour, s)
	if asked < 4 || asked > 8 || s.state.Phone.Problem != PressesWebhook || !strings.Contains(chat.message("main").text, "webhook") {
		t.Fatalf("asked %d times in an hour, %q", asked, chat.message("main").text)
	}
	chat.refuse["getUpdates"] = ""
	chat.pass(longestWait+time.Minute, s)
	// Two servers asked at the same moment. That is over in the next round, and nothing is lost.
	chat.refuse["getUpdates"] = `{"ok":false,"error_code":409,"description":"Conflict: terminated by other getUpdates request"}`
	chat.press("main", "Restart VPN")
	chat.pass(20*time.Second, s)
	chat.refuse["getUpdates"] = ""
	chat.pass(20*time.Second, s)
	if !strings.Contains(chat.message("main").text, "restart the VPN?") {
		t.Fatalf("%q", chat.message("main").text)
	}
}

func TestTheMessageWithTheState(t *testing.T) {
	chat := newFalseChat(t)
	s := newPhoneServer(t, chat, "main", 1)
	chat.pass(20*time.Second, s)
	first := chat.message("main").id
	s.state.Problems = []Problem{{ID: "disk", Level: Critical, Text: "disk almost full"}}
	chat.pass(20*time.Second, s)
	if m := chat.message("main"); m.id != first || m.text != "main: open problems: 1\n- critical: disk almost full" {
		t.Fatalf("%+v", m)
	}
	s.start(1) // it finds its message again
	chat.pass(20*time.Second, s)
	if len(chat.messages) != 1 {
		t.Fatalf("%+v", chat.messages)
	}
	// Somebody deleted it: a new one within the hour, and no sooner than needed.
	chat.messages = nil
	chat.pass(panelEvery+10*time.Second, s)
	if len(chat.messages) != 1 || chat.message("main").id == first {
		t.Fatalf("%+v", chat.messages)
	}
	// A message of `monitor test` has the buttons too, and takes the place of the old one.
	if got := s.sender.Test(t.Context(), s.phone); !got.Sent || len(chat.messages) != 2 {
		t.Fatalf("%+v", got)
	}
	test := chat.messages[1]
	chat.pressAs(42, 42, "private", test.id, test.button(t, "Status"))
	chat.pass(20*time.Second, s)
	if len(chat.messages) != 1 || chat.messages[0].id != test.id || !strings.Contains(test.text, "Looked at 13:") {
		t.Fatalf("%+v", chat.messages)
	}
	// Another one takes the place while Telegram deletes nothing: the old one, maybe with names, goes later.
	if got := s.sender.Test(t.Context(), s.phone); !got.Sent {
		t.Fatalf("%+v", got)
	}
	old, test := test, chat.messages[1]
	chat.refuse["deleteMessage"] = `{"ok":false,"error_code":502,"description":"Bad Gateway"}`
	chat.pressAs(42, 42, "private", test.id, test.button(t, "Status"))
	chat.pass(20*time.Second, s)
	if len(chat.messages) != 2 || !slices.Equal(s.state.Phone.Old, []int64{old.id}) {
		t.Fatalf("%+v, %+v", chat.messages, s.state.Phone)
	}
	delete(chat.refuse, "deleteMessage")
	chat.pass(10*time.Minute, s)
	if len(chat.messages) != 1 || chat.messages[0].id != test.id || len(s.state.Phone.Old) != 0 {
		t.Fatalf("%+v, %+v", chat.messages, s.state.Phone)
	}
	// Telegram refuses for a while: one new try a minute, and no second message.
	chat.refuse["editMessageText"] = `{"ok":false,"error_code":429,"description":"Too Many Requests","parameters":{"retry_after":90}}`
	s.state.Problems = nil
	chat.pass(5*time.Minute, s)
	delete(chat.refuse, "editMessageText")
	chat.pass(2*time.Minute, s)
	if len(chat.messages) != 1 || test.text != "main: no problems" {
		t.Fatalf("%+v", chat.messages)
	}
	// Another bot or chat: the number means nothing there.
	s.state.Phone.Chat = "87654321/42"
	chat.pass(20*time.Second, s)
	if len(chat.messages) != 2 {
		t.Fatalf("%+v", chat.messages)
	}
	// Turned off: no buttons are left.
	s.phone.On = false
	if pause := s.phone.pause(&s.state, chat.now); pause >= Every {
		t.Fatalf("a round comes before it every time: %s", pause)
	}
	s.service()
	if m := chat.messages[1]; len(m.keys) != 0 || !strings.Contains(m.text, "turned off") || s.state.Phone != nil {
		t.Fatalf("%+v", m)
	}
}

// The buttons stay at the end of the chat, where the person looks.
func TestTheButtonsStayBelow(t *testing.T) {
	chat := newFalseChat(t)
	s := newPhoneServer(t, chat, "main", 1)
	s.state.Messages = &Delivery{}
	chat.pass(20*time.Second, s)
	problem := func() {
		s.sender.HTTP = chat.Client()
		s.state.Outbox = []Note{{Text: "disk almost full"}}
		s.sender.send(t.Context(), &s.state, chat.now)
	}
	problem()
	first := chat.message("main").id
	chat.pass(20*time.Second, s)
	if last := chat.messages[len(chat.messages)-1]; len(chat.messages) != 2 || last.id == first || len(last.keys) != 3 {
		t.Fatalf("%+v", chat.messages)
	}
	// A question does not run away below the finger.
	chat.pressAs(42, 42, "private", chat.messages[1].id, chat.messages[1].button(t, "Restart VPN"))
	chat.pass(5*time.Second, s)
	problem()
	asked := chat.messages[1]
	if chat.pass(20*time.Second, s); chat.messages[1] != asked || len(asked.keys) != 1 {
		t.Fatalf("%+v", chat.messages)
	}
	// Telegram does not delete a message of the day before yesterday, so that one loses its buttons.
	chat.refuse["deleteMessage"] = `{"ok":false,"error_code":400,"description":"Bad Request: message can't be deleted"}`
	chat.pass(questionFor, s)
	if last := chat.messages[len(chat.messages)-1]; len(chat.messages) != 4 || len(asked.keys) != 0 || !strings.Contains(asked.text, "are below") || len(last.keys) != 3 {
		t.Fatalf("%+v", chat.messages)
	}
	// Nothing new, nothing moves.
	last := chat.last
	if chat.pass(5*time.Minute, s); chat.last != last {
		t.Fatalf("%+v", chat.messages)
	}
}

func TestLinksFromThePhone(t *testing.T) {
	chat := newFalseChat(t)
	s := newPhoneServer(t, chat, "main", 1)
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	private, public := base64.RawURLEncoding.EncodeToString(key.Bytes()), base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())
	srv := model.Server{Name: "main", Host: "192.0.2.10", Country: "DE", RealityPublicKey: public, RealityPrivateKey: private, RealityShortIDs: "01", RealityServerName: "example.com", Enabled: true}
	raw, _ := json.Marshal(LinkServer(srv))
	s.write("server.json", string(raw))
	deployed := func(change ...string) {
		config := `{"inbounds":[{"tag":"api"},{"tag":"vless-reality","port":443,"streamSettings":{"realitySettings":{"serverNames":["example.com"],"shortIds":["01"],"privateKey":"` + private + `"}}}]}`
		s.write("core/xray/config.json", strings.NewReplacer(change...).Replace(config))
	}
	deployed()
	for i := range 10 {
		s.people.Users = append(s.people.Users, model.UserAccessStatus{Username: fmt.Sprintf("person-%d", 9-i), UUID: fmt.Sprintf("00000000-0000-4000-8000-00000000000%d", 9-i), Enabled: true, EffectiveEnabled: i != 9})
	}
	chat.pass(20*time.Second, s)
	open := func(presses ...string) {
		t.Helper()
		for _, text := range presses {
			chat.press("main", text)
			chat.pass(20*time.Second, s)
		}
	}
	const people, send = "People and links", "Send the link and QR code"
	open(people)
	if m := chat.message("main"); m.text != "main: people, page 1 of 2" || len(m.keys) != 9 || m.keys[0][0].Text != "person-0 · off" || len(m.keys[8]) != 2 {
		t.Fatalf("%+v", m)
	}
	open("▶", "person-9", send)
	link, err := clientprofile.Link(srv, model.User{Username: "person-9", UUID: "00000000-0000-4000-8000-000000000009"}, "")
	if err != nil {
		t.Fatal(err)
	}
	// The buttons come again below the link, without a sound.
	if len(chat.messages) != 2 || !chat.messages[0].picture || len(chat.messages[1].keys) != 3 || chat.silent != 2 || !strings.Contains(chat.messages[0].text, "the link of person-9\n\n"+link+"\n") ||
		!strings.Contains(chat.messages[0].text, "If this person has a subscription") || !strings.Contains(chat.messages[0].text, "is deleted at") {
		t.Fatalf("%+v", chat.messages)
	}
	if text := chat.message("main").text; !strings.Contains(text, "The link was sent.") || strings.Contains(text, "person") {
		t.Fatalf("%q", text)
	}
	// Neither names nor links are kept.
	for _, name := range []string{"state.json", "done.json"} {
		if raw, err := os.ReadFile(s.path(name)); err != nil || strings.Contains(string(raw), "person") || strings.Contains(string(raw), "vless") {
			t.Fatalf("%s: %s, %v", name, raw, err)
		}
	}
	// It goes after its time, also when the service started again.
	s.start(1)
	chat.pass(linkKept-time.Minute, s)
	if len(chat.messages) != 2 {
		t.Fatal("deleted too early")
	}
	chat.pass(2*time.Minute, s)
	if len(chat.messages) != 1 || len(s.state.Phone.Delete) != 0 {
		t.Fatalf("the link stays: %+v", chat.messages)
	}

	// The names go by themselves.
	open(people, "person-1")
	chat.pass(questionFor, s)
	if text := chat.message("main").text; strings.Contains(text, "person") || len(s.phone.page.People) != 0 {
		t.Fatalf("%q", text)
	}
	// The person got a new ID after the list was made: the old button gives nothing.
	open(people)
	s.people.Users[9].UUID = "00000000-0000-4000-8000-0000000000ff"
	open("person-0 · off", send)
	if text := chat.message("main").text; len(chat.messages) != 1 || !strings.Contains(text, "new link") {
		t.Fatalf("%q", text)
	}

	// The addresses of subscriptions: the present one, an outdated one, and one that nobody knows.
	token := strings.Repeat("t", 43)
	address := "https://vpn.example.com/sub/" + strings.Repeat("a", 32) + "/" + token
	addresses, _ := json.Marshal(map[string]string{PersonKey(s.people.Users[0].UUID): address, PersonKey(s.people.Users[1].UUID): ""})
	s.write("addresses.json", string(addresses))
	bundle := func(token string) {
		s.write("core/delivery/bundles/"+strings.Repeat("a", 32)+".json", `{"owner":"person-9","token_hash":"`+PersonKey(token)+`"}`)
	}
	bundle(token)
	ask := func(at int) *PersonLink {
		t.Helper()
		return s.root.People.link(t.Context(), personNumber(s.people.Users[at].UUID)).Link
	}
	if got := ask(0); got == nil || got.Link != address || got.Subscription != SubscriptionSent {
		t.Fatalf("%+v", got)
	}
	bundle("another")
	if got := ask(0); got == nil || got.Link != link || got.Subscription != SubscriptionUnknown {
		t.Fatalf("an address that does not work: %+v", got)
	}
	if got := ask(1); got == nil || !strings.HasPrefix(got.Link, "vless://") || got.Subscription != SubscriptionUnknown {
		t.Fatalf("%+v", got)
	}
	if got := ask(9); got == nil || got.Subscription != SubscriptionMaybe || !got.Off {
		t.Fatalf("%+v", got)
	}
	// The workspace has other settings than the server, so the link would not work. The address of a subscription does.
	for _, change := range [][]string{{"example.com", "example.org"}, {`"01"`, `"02"`}, {private, strings.Repeat("A", 43)}, {"vless-reality", "vless-xhttp-tls"}, {"443", "8443"}, {"{", "["}} {
		deployed(change...)
		if got := s.root.People.link(t.Context(), personNumber(s.people.Users[1].UUID)); got.Result != OrderDeploy || got.Link != nil {
			t.Fatalf("%q: %+v", change, got)
		}
	}
	deployed()
	s.root.People.Undeployed = true // for example another domain, which the settings of Xray do not have
	if got := s.root.People.link(t.Context(), personNumber(s.people.Users[1].UUID)); got.Result != OrderDeploy || got.Link != nil {
		t.Fatalf("%+v", got)
	}
	bundle(token)
	if got := ask(0); got == nil || got.Link != address {
		t.Fatalf("%+v", got)
	}
	// Another program could listen instead of an agent that was stopped.
	s.docker.containers["xraykeeper-agent"] = composeContainer(serviceAgent, "xraykeeper", "exited", start)
	if got := s.root.People.page(t.Context(), 0, false); got.Result != OrderFailed {
		t.Fatalf("%+v", got)
	}
}

// After a deploy whose last step failed the bot still has the former settings.
func TestLinksOfFormerSettingsAreNotGiven(t *testing.T) {
	pair := func(first byte) (client, server string) {
		seed := make([]byte, 64)
		seed[0] = first
		server = model.VLESSEncryptionServerPrefix + base64.RawURLEncoding.EncodeToString(seed)
		client, err := model.ClientEncryption(server)
		if err != nil {
			t.Fatal(err)
		}
		return client, server
	}
	client, server := pair(1)
	_, other := pair(2)
	base := model.Server{Name: "main", Role: model.ServerRoleVPN, Host: "192.0.2.10", Domain: "vpn.example.test", XrayVersion: "26.12.22", RealityPublicKey: "public", RealityPrivateKey: "private",
		RealityServerName: "www.example.net", RealityTarget: "www.example.net:443", RealityShortIDs: "ab", VLESSClientEncryption: client, VLESSServerDecryption: server, Hysteria2Obfs: "synthetic"}
	for profile, changes := range map[string]map[string]func(*model.Server){
		model.TransportProfileVLESSEncXHTTP: {"key": func(s *model.Server) { s.VLESSServerDecryption = other }, "port": func(s *model.Server) { s.ProfilePorts = "vless-xhttp-vlessenc=20001" }},
		model.TransportProfileHysteria2:     {"obfuscation": func(s *model.Server) { s.Hysteria2Obfs = "another" }, "no obfuscation": func(s *model.Server) { s.Hysteria2Obfs = "" }, "port": func(s *model.Server) { s.ProfilePorts = "hysteria2=20001" }},
		model.TransportProfileXHTTPTLS:      {"port": func(s *model.Server) { s.ProfilePorts = "main=20001" }},
		model.TransportProfileXHTTPReality:  {"port": func(s *model.Server) { s.ProfilePorts = "main=20001" }},
	} {
		srv := base
		srv.PrimaryProfile, srv.EnabledProfiles = profile, profile
		if profile == model.TransportProfileXHTTPTLS {
			srv.EnabledProfiles += "," + model.TransportProfileTLSSelfSNIWeb
		}
		if profile == model.TransportProfileXHTTPReality {
			srv.EnabledProfiles += "," + model.TransportProfileRealityTCPVision
			srv.RealityPrivateKey = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
			srv.RealityPublicKey = publicKey(srv.RealityPrivateKey)
		}
		gives := func(runs model.Server) bool {
			t.Helper()
			raw, err := xraycfg.RenderServerJSON(xraycfg.Spec{Domain: runs.Domain, RealityPrivateKey: runs.RealityPrivateKey, RealityPublicKey: runs.RealityPublicKey, RealityServerName: runs.RealityServerName,
				RealityTarget: runs.RealityTarget, ShortIDs: []string{runs.RealityShortIDs}, EnabledProfiles: strings.Split(runs.EnabledProfiles, ","), ProfilePorts: runs.ProfilePorts,
				VLESSServerDecryption: runs.VLESSServerDecryption, Hysteria2Obfs: runs.Hysteria2Obfs, Users: []model.User{{Username: "alice", UUID: "11111111-1111-1111-1111-111111111111", Email: "alice@global", Enabled: true}}})
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			if err := errors.Join(os.MkdirAll(filepath.Join(dir, "xray"), 0o700), os.WriteFile(filepath.Join(dir, "xray/config.json"), []byte(raw), 0o600)); err != nil {
				t.Fatal(err)
			}
			return Peoples{Collector: Collector{Dir: dir}}.deployed(LinkServer(srv))
		}
		if !gives(srv) {
			t.Errorf("%s: no link for the present settings", profile)
		}
		for name, change := range changes {
			runs := srv
			change(&runs)
			if gives(runs) {
				t.Errorf("%s: a link although the server has another %s", profile, name)
			}
		}
	}
}

// The screens of the menu, with names only where links are allowed.
func TestTheMenu(t *testing.T) {
	chat := newFalseChat(t)
	s := newPhoneServer(t, chat, "main", 1)
	limit := int64(100 << 30)
	soon, over, long := chat.now.Add(30*time.Hour), chat.now.Add(-30*time.Hour), chat.now.Add(-30*24*time.Hour)
	for i, one := range []model.UserAccessStatus{
		{Username: "anna", EffectiveEnabled: true, QuotaEnabled: true, Window30DQuotaByte: limit, Window30DUsageByte: limit / 4},
		{Username: "boris", EffectiveEnabled: true, QuotaEnabled: true, Window30DQuotaByte: limit, Window30DUsageByte: limit, BlockedByQuota: true, QuotaDay: 5},
		{Username: "clara", EffectiveEnabled: true, ExpiryAt: &soon},
		{Username: "dora", Expired: true, ExpiryAt: &over, ExpiryDate: "2027-01-01"},
		{Username: "emil", Expired: true, ExpiryAt: &long, ExpiryDate: "2026-12-01"},
		{Username: "fred", EffectiveEnabled: true, QuotaEnabled: true, Window30DQuotaByte: limit, Window30DUsageByte: limit * 9 / 10},
		{Username: "greta"},
	} {
		one.Enabled, one.Email, one.UUID = one.Username != "greta", one.Username+"@global", fmt.Sprintf("00000000-0000-4000-8000-00000000000%d", i)
		s.people.Users = append(s.people.Users, one)
	}
	s.today = []model.UserTraffic{{Email: "anna@global", UplinkBytes: 1 << 20, DownlinkBytes: 3 << 20}, {Email: "gone@global", DownlinkBytes: 4 << 20}}
	s.total = []model.UserTraffic{{Email: "anna@global", DownlinkBytes: 1 << 30}, {Email: "boris@global", DownlinkBytes: 5 << 30}, {Email: "clara@global"}}
	s.facts = &Facts{At: chat.now, DockerWorks: true, Traffic: &Traffic{AllowanceBytes: 2 << 40, UsedBytes: 1 << 40},
		Numbers:    &Numbers{All: 7, Access: 5, Active: 2, Blocked: 1, Near: 1, Ending: 1, Torrents: 12, TorrentPeople: 1, Up: 1 << 30, Down: 5 << 30},
		Containers: []Container{{Service: serviceXray, Started: chat.now.Add(-72 * time.Hour)}, {Service: serviceAgent, Started: chat.now.Add(-time.Hour)}, {Service: serviceWeb, Problem: "is missing"}, {Service: "other", Started: chat.now}}}
	chat.pass(20*time.Second, s)
	press := func(text string) *chatMessage {
		t.Helper()
		chat.press("main", text)
		chat.pass(20*time.Second, s)
		return chat.message("main")
	}
	says := func(m *chatMessage, parts ...string) {
		t.Helper()
		for _, part := range parts {
			if !strings.Contains(m.text, part) {
				t.Fatalf("%q is not in %q", part, m.text)
			}
		}
	}
	buttons := func(m *chatMessage) string {
		var all []string
		for _, row := range m.keys {
			for _, one := range row {
				all = append(all, one.Text)
			}
		}
		return strings.Join(all, "|")
	}
	const main = "Status|Services|Traffic|People and links|Help|Restart VPN|Restart server"
	m := press("Status")
	says(m, "no problems\n\nServices: 3 of 4 run\nPeople: 7, with access 5, active now 2\nLook at: 1 blocked by the limit, 1 near the limit, 1 ending within 2 days\nTraffic in all: 6.0 GB\nBitTorrent blocked in 7 days: 12 connections of 1 person\nTraffic of the month: 1.0 TB of 2.0 TB (50 %)")
	if buttons(m) != main {
		t.Fatal(buttons(m))
	}
	m = press("Traffic")
	says(m, "Today (UTC): 8.0 MB (↓ 7.0 MB, ↑ 1.0 MB)\n1. anna 4.0 MB\n\nIn all: 6.0 GB (↓ 6.0 GB, ↑ 0 B)\n1. boris 5.0 GB\n2. anna 1.0 GB\n\nThis month")
	if m = press("Back"); buttons(m) != main {
		t.Fatal(buttons(m))
	}

	if m = press("People and links"); buttons(m) != "⚠️ Need attention: 4|anna · 25 %|boris · blocked|clara · until "+soon.Format(time.DateOnly)+"|dora · ended|emil · ended|fred · 90 %|greta · off|Back" {
		t.Fatal(buttons(m))
	}
	if m = press("⚠️ Need attention: 4"); buttons(m) != "Show everybody|boris · blocked|clara · until "+soon.Format(time.DateOnly)+"|dora · ended|fred · 90 %|Back" {
		t.Fatal(buttons(m))
	}
	says(press("boris · blocked"), "main: boris\n\nAccess: blocked, the traffic limit is used up\nTraffic: 100 GB of 100 GB (100 %), counted from day 5 of the month")
	if m = press("Back to the list"); !strings.HasPrefix(buttons(m), "Show everybody") {
		t.Fatal(buttons(m))
	}
	says(press("dora · ended"), "Access: ended on 2027-01-01")
	// The service started again and does not know the list any more.
	card := chat.message("main")
	press("Back to the list")
	old := card.button(t, "fred · 90 %")
	s.start(1)
	chat.pressAs(42, 42, "private", card.id, old)
	if chat.pass(20*time.Second, s); !slices.Contains(chat.notes, "Open the list again.") {
		t.Fatalf("%q", chat.notes)
	}

	s.facts.Answers = map[string]bool{serviceXray: true, "other": false}
	m = press("Services")
	says(m, "✅ xray runs for 3 days", "✅ xraykeeper-agent runs for 1 h", "❌ xraykeeper-web is missing", "❌ other runs and does not answer")
	if buttons(m) != "Restart xray|Restart xraykeeper-agent|Back" {
		t.Fatal(buttons(m))
	}
	says(press("Restart xraykeeper-agent"), "restart xraykeeper-agent? The VPN goes on.")
	m = press("Yes, restart")
	if says(m, "xraykeeper-agent was restarted at"); len(s.docker.restarts) != 1 || !strings.Contains(s.docker.restarts[0], "xraykeeper-agent") {
		t.Fatalf("%q", s.docker.restarts)
	}
	// A person stopped it meanwhile.
	press("Services")
	press("Restart xray")
	s.docker.containers["xraykeeper-xray"] = composeContainer(serviceXray, "xraykeeper", "exited", start)
	if says(press("Yes, restart"), "xray is stopped or not on this server", "xraykeeper doctor main"); len(s.docker.restarts) != 1 {
		t.Fatalf("%q", s.docker.restarts)
	}
	says(press("Help"), "help", "Restart VPN, Restart server", "after 2 min")

	// Without links there are numbers and no names, also when somebody presses an old button.
	press("Back")
	press("People and links")
	person := chat.message("main").button(t, "anna · 25 %")
	s.phone.Links, s.root.Config.Links = false, false
	chat.pressAs(42, 42, "private", chat.message("main").id, person)
	chat.pass(20*time.Second, s)
	chat.pass(questionFor, s)
	if m = chat.message("main"); buttons(m) != "Status|Services|Traffic|Help|Restart VPN|Restart server" {
		t.Fatal(buttons(m))
	}
	if m = press("Traffic"); !strings.Contains(m.text, "In all: 6.0 GB (↓ 5.0 GB, ↑ 1.0 GB)") || strings.Contains(m.text, "anna") || strings.Contains(m.text, "Today") {
		t.Fatalf("%q", m.text)
	}
	for _, do := range []string{OrderTraffic, OrderPeople, OrderLink} {
		if got := s.root.do(t.Context(), Order{ID: randomID(), At: chat.now, Do: do}); got.Result != OrderOff {
			t.Fatalf("%s: %+v", do, got)
		}
	}
	if got := s.root.do(t.Context(), Order{ID: randomID(), At: chat.now, Do: OrderRestartOne, Service: 99}); got.Result != OrderFailed || len(s.docker.restarts) != 1 {
		t.Fatalf("%+v", got)
	}
	// Nothing is known yet.
	press("Back")
	s.facts = nil
	says(press("Services"), "Nothing is known yet")
	press("Back")
	says(press("Traffic"), "Nothing is known")
}

func TestALinkNeverStaysInTheChat(t *testing.T) {
	chat := newFalseChat(t)
	s := newPhoneServer(t, chat, "main", 1)
	chat.pass(20*time.Second, s)
	send := func() string {
		return s.phone.sendLink(t.Context(), &s.state, &s.sender, PersonLink{Name: "anna", Link: "vless://secret"}, chat.now, s.save)
	}
	// Telegram took the message, and its answer got lost, so nobody knows the number.
	chat.lose["sendPhoto"] = true
	if news := send(); !strings.Contains(news, "Try again") || len(chat.messages) != 2 || strings.Contains(fmt.Sprint(chat.messages), "secret") {
		t.Fatalf("%q, %q", news, chat.messages)
	}
	chat.lose["sendPhoto"] = false
	// The number is saved before the link is in the message, so a stop of the service in between loses nothing.
	chat.before = func(method string) {
		if saved, err := LoadState(s.path("state.json")); method == "editMessageMedia" && (err != nil || !saved.Phone.LinksLeft()) {
			t.Errorf("not saved before the link: %v", err)
		}
	}
	if news := send(); news != "The link was sent." || chat.messages[2].text == "" || !strings.Contains(chat.messages[2].text, "vless://secret") {
		t.Fatalf("%q, %q", news, chat.messages)
	}
	// Telegram is out of reach when the bot changes: the caller can say that the link stays.
	chat.refuse["deleteMessage"] = "<html>"
	if Leave(t.Context(), s.state, s.sender) {
		t.Fatal("a link stays, and nobody hears it")
	}
	chat.refuse["deleteMessage"] = ""
	if !Leave(t.Context(), s.state, s.sender) || strings.Contains(fmt.Sprint(chat.messages), "secret") {
		t.Fatalf("%q", chat.messages)
	}
}

// The messages come from the same bot as the buttons, so both wait when Telegram asks for it.
func TestTooManyRequestsCountForTheWholeBot(t *testing.T) {
	chat := newFalseChat(t)
	s := newPhoneServer(t, chat, "main", 1)
	s.state.Messages = &Delivery{}
	chat.pass(20*time.Second, s)
	chat.refuse["getUpdates"] = `{"ok":false,"error_code":429,"description":"Too Many Requests","parameters":{"retry_after":300}}`
	chat.pass(20*time.Second, s)
	if wait := s.state.Messages.NextTry.Sub(chat.now); wait < 4*time.Minute {
		t.Fatalf("the messages wait %s", wait)
	}
	chat.refuse["getUpdates"] = ""
	chat.pass(6*time.Minute, s)
	s.state.Messages = &Delivery{Reason: SendTooMany, NextTry: chat.now.Add(10 * time.Minute)}
	asked := 0
	chat.before = func(string) { asked++ }
	if chat.pass(9*time.Minute, s); asked != 0 {
		t.Fatalf("%d requests", asked)
	}
	if chat.pass(2*time.Minute, s); asked == 0 {
		t.Fatal("no request after the wait")
	}
	// The clock was wrong at that moment.
	s.state.Messages = &Delivery{Reason: SendTooMany, NextTry: chat.now.Add(48 * time.Hour)}
	asked = 0
	if chat.pass(2*time.Minute, s); asked == 0 || s.state.Messages.waits(chat.now) {
		t.Fatal("everything waits for two days")
	}
}

// Whatever happens, a link is not forgotten.
func TestALinkIsNoted(t *testing.T) {
	chat := newFalseChat(t)
	s := newPhoneServer(t, chat, "main", 1)
	chat.pass(20*time.Second, s)
	secret := PersonLink{Name: "anna", Link: "vless://secret"}
	s.phone.sendLink(t.Context(), &s.state, &s.sender, secret, chat.now, func() kept { return keptInMemory })
	if strings.Contains(fmt.Sprint(chat.messages), "secret") {
		t.Fatal("the link was sent without a note on the disk")
	}
	if news := s.phone.sendLink(t.Context(), &s.state, &s.sender, secret, chat.now, s.save); news != "The link was sent." {
		t.Fatal(news)
	}
	// The clock was three days behind, and Telegram does not answer at the moment.
	chat.refuse["deleteMessage"] = `{"ok":false,"error_code":502,"description":"Bad Gateway"}`
	chat.now = chat.now.Add(72 * time.Hour)
	chat.pass(2*time.Minute, s)
	chat.refuse["deleteMessage"] = ""
	if chat.pass(10*time.Minute, s); strings.Contains(fmt.Sprint(chat.messages), "secret") {
		t.Fatal("the link stays in the chat")
	}
	// Telegram does not delete a message that is older than two days, so the link leaves its text.
	if news := s.phone.sendLink(t.Context(), &s.state, &s.sender, secret, chat.now, s.save); news != "The link was sent." {
		t.Fatal(news)
	}
	chat.refuse["deleteMessage"] = `{"ok":false,"error_code":400,"description":"Bad Request: message can't be deleted"}`
	chat.now = chat.now.Add(72 * time.Hour)
	if chat.pass(10*time.Minute, s); strings.Contains(fmt.Sprint(chat.messages), "secret") || len(s.state.Phone.Delete) != 0 {
		t.Fatalf("the link stays in the chat: %+v", chat.messages)
	}
	// The same when the monitoring goes away before the service could do it.
	if news := s.phone.sendLink(t.Context(), &s.state, &s.sender, secret, chat.now, s.save); news != "The link was sent." {
		t.Fatal(news)
	}
	chat.now = chat.now.Add(72 * time.Hour)
	if clean := Leave(t.Context(), s.state, s.sender); !clean || strings.Contains(fmt.Sprint(chat.messages), "secret") {
		t.Fatalf("clean %t, %+v", clean, chat.messages)
	}
}

// A link with the keys of the post-quantum profile does not fit below a picture.
func TestALongLinkComesInTwoMessages(t *testing.T) {
	chat := newFalseChat(t)
	s := newPhoneServer(t, chat, "main", 1)
	chat.pass(20*time.Second, s)
	news := s.phone.sendLink(t.Context(), &s.state, &s.sender, PersonLink{Name: "anna", Link: "vless://" + strings.Repeat("a", 1800)}, chat.now, s.save)
	if news != "The link was sent." || len(chat.messages) != 3 || chat.messages[1].picture || !chat.messages[2].picture || len(s.state.Phone.Delete) != 2 {
		t.Fatalf("%q %+v", news, s.state.Phone.Delete)
	}
	// The monitoring is removed before the time is over.
	if !Leave(t.Context(), s.state, s.sender) || len(chat.messages) != 1 || len(chat.messages[0].keys) != 0 {
		t.Fatalf("%+v", chat.messages)
	}
}

func TestCopiedCountsLikeTelegram(t *testing.T) {
	if got := copied("ä 🇩🇪: vless://x\n", "vless://x"); len(got) != 1 || got[0] != (textPart{"code", 8, 9}) {
		t.Fatalf("%+v", got)
	}
}

// Somebody took the service over and writes what he wants.
func TestRootTakesOnlyOrders(t *testing.T) {
	chat := newFalseChat(t)
	s := newPhoneServer(t, chat, "main", 1)
	s.status["show"] = "LoadState=loaded\nActiveState=active\n"
	id := randomID()
	good := func(id, do string) string {
		return fmt.Sprintf(`{"id":%q,"at":%q,"do":%q}`, id, chat.now.Format(time.RFC3339), do)
	}
	secret := s.path("secret")
	s.write("secret", good(id, OrderRestartVPN))
	place := s.path("orders/" + id + ".json")
	for name, put := range map[string]func() error{
		"a link to another file":  func() error { return os.Symlink(secret, place) },
		"a second name of a file": func() error { return os.Link(secret, place) },
		"a pipe":                  func() error { return exec.CommandContext(t.Context(), "mkfifo", "-m", "600", place).Run() },
		"a folder":                func() error { return os.MkdirAll(filepath.Join(place, "full"), 0o700) },
		"a big file": func() error {
			return os.WriteFile(place, []byte(good(id, OrderRestartVPN)+strings.Repeat(" ", orderAtMost)), 0o600)
		},
		"another command":    func() error { return os.WriteFile(place, []byte(good(id, "restart-vpn; id")), 0o600) },
		"another name":       func() error { return os.WriteFile(place, []byte(good(randomID(), OrderRestartVPN)), 0o600) },
		"a path as the name": func() error { return os.WriteFile(place, []byte(good("../../secret", OrderRestartVPN)), 0o600) },
		"more fields": func() error {
			return os.WriteFile(place, []byte(strings.Replace(good(id, OrderRestartVPN), "{", `{"service":"x",`, 1)), 0o600)
		},
		"two orders": func() error {
			return os.WriteFile(place, []byte(good(id, OrderRestartVPN)+good(id, OrderRestartServer)), 0o600)
		},
		"an old order": func() error {
			return os.WriteFile(place, []byte(strings.Replace(good(id, OrderRestartVPN), "2027", "2026", 1)), 0o600)
		},
	} {
		if err := put(); err != nil {
			t.Fatal(name, err)
		}
		s.work()
		if _, err := os.Lstat(place); !errors.Is(err, os.ErrNotExist) || len(s.docker.restarts)+s.reboots() != 0 {
			t.Fatalf("%s: %v, %q", name, err, s.docker.restarts)
		}
	}
	if raw, err := os.ReadFile(secret); err != nil || string(raw) != good(id, OrderRestartVPN) {
		t.Fatalf("the other file was changed: %s, %v", raw, err)
	}
	owner := s.root.Owner
	s.root.Owner++
	s.write("orders/"+id+".json", good(id, OrderRestartVPN))
	if s.work(); len(s.docker.restarts) != 0 {
		t.Fatal("a file of another user")
	}
	s.root.Owner = owner

	// Right orders, as many as it likes: the limits are of root, and one name works once.
	order := func(id, do string) string {
		t.Helper()
		s.write("orders/"+id+".json", good(id, do))
		s.work()
		if do == OrderRestartServer {
			if answer, err := readAnswer(s.root.Answers, id); err == nil {
				return answer.Result
			}
			return OrderDone
		}
		answer, err := readAnswer(s.root.Answers, id)
		if err != nil {
			t.Fatal(err)
		}
		return answer.Result
	}
	if order(id, OrderRestartVPN) != OrderDone || order(id, OrderRestartVPN) != OrderAgain {
		t.Fatalf("%q", s.docker.restarts)
	}
	for range 5 {
		order(randomID(), OrderRestartVPN)
		order(randomID(), OrderRestartServer)
	}
	if len(s.docker.restarts) != 3 || s.reboots() != 1 {
		t.Fatalf("%q, %d restarts of the server", s.docker.restarts, s.reboots())
	}
	for range 35 {
		order(randomID(), OrderLink)
	}
	if got := order(randomID(), OrderLink); got != OrderTooMany {
		t.Fatal(got)
	}

	// The clock goes back by days, for example after a start without a network: a used order stays used, and what
	// was done in that future does not count for the limits.
	used := randomID()
	chat.now = chat.now.Add(2 * time.Hour)
	if got := order(used, OrderRestartServer); got != OrderDone || s.reboots() != 2 {
		t.Fatal(got)
	}
	chat.now = chat.now.Add(-72 * time.Hour)
	if got := order(used, OrderRestartServer); got != OrderAgain || s.reboots() != 2 {
		t.Fatal(got)
	}
	if got := order(randomID(), OrderRestartServer); got != OrderDone || s.reboots() != 3 {
		t.Fatal(got)
	}
	chat.now = chat.now.Add(72 * time.Hour)

	// What stops an order does not count.
	chat.now = chat.now.Add(2 * time.Hour)
	release, err := lockFile(s.root.LockPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := order(randomID(), OrderRestartServer); got != OrderBusy {
		t.Fatal(got)
	}
	release()
	s.status["show"] = "LoadState=loaded\nActiveState=inactive\n"
	if got := order(randomID(), OrderRestartVPN); got != OrderDocker || len(s.docker.restarts) != 3 {
		t.Fatalf("a stopped Docker: %s, %q", got, s.docker.restarts)
	}
	s.status["show"] = ""
	s.docker.containers["xraykeeper-xray"] = composeContainer(serviceXray, "xraykeeper", "exited", start)
	if got := order(randomID(), OrderRestartVPN); got != OrderStopped || len(s.docker.restarts) != 3 {
		t.Fatalf("a stopped Xray: %s, %q", got, s.docker.restarts)
	}
	s.docker.containers["xraykeeper-xray"] = composeContainer(serviceXray, "xraykeeper", "running", start)
	s.docker.containers["xraykeeper-haproxy"] = composeContainer(serviceHAProxy, "xraykeeper", "running", start)
	if got := order(randomID(), OrderRestartVPN); got != OrderDone || len(s.docker.restarts) != 5 {
		t.Fatalf("an entry server: %s, %q", got, s.docker.restarts)
	}
	if got := order(randomID(), OrderRestartServer); got != OrderDone || s.reboots() != 4 {
		t.Fatal(got)
	}

	s.root.Config.Links = false
	if got := order(randomID(), OrderPeople); got != OrderOff {
		t.Fatal(got)
	}
	s.root.Config = Config{}
	if got := order(randomID(), OrderRestartVPN); got != OrderOff {
		t.Fatal(got)
	}
}

func TestRestartOfTheVPNSaysWhatHappened(t *testing.T) {
	r, docker := newRepairer(t)
	o := Orderer{Repairer: r}
	ours := func(service, status string) map[string]any {
		return composeContainer(service, "xraykeeper", status, start.Add(-time.Hour))
	}
	for _, test := range []struct {
		xray, haproxy string
		fail, dead    bool
		want          string
		restarts      int
	}{
		{"running", "running", false, false, OrderDone, 2},
		{"running", "exited", false, false, OrderPartly, 1},
		{"running", "restarting", false, false, OrderPartly, 1},
		{"exited", "exited", false, false, OrderStopped, 0},
		{"paused", "", false, false, OrderStopped, 0},
		{"restarting", "", false, false, OrderNotUp, 0},
		{"exited", "dead", false, false, OrderNotUp, 0},
		{"running", "", true, false, OrderDone, 1}, // stopped by the restart, and started again
		{"running", "", true, true, OrderFailed, 1},
	} {
		docker.restarts, docker.fail, docker.dead = nil, test.fail, test.dead
		docker.containers["xraykeeper-xray"], docker.containers["xraykeeper-haproxy"] = ours(serviceXray, test.xray), nil
		if test.haproxy != "" {
			docker.containers["xraykeeper-haproxy"] = ours(serviceHAProxy, test.haproxy)
		}
		if got := o.restartVPN(t.Context()); got != test.want || len(docker.restarts) != test.restarts {
			t.Errorf("%+v: %s, %q", test, got, docker.restarts)
		}
	}
}

func TestTwoProgramsCleanTheAnswers(t *testing.T) {
	dir := t.TempDir()
	for i := range 300 {
		if err := os.WriteFile(filepath.Join(dir, strconv.Itoa(i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	results := make(chan error, 4)
	for range cap(results) {
		go func() { results <- CleanAnswers(dir, time.Now().Add(time.Hour)) }()
	}
	for range cap(results) {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
}

func TestAnswersGo(t *testing.T) {
	dir := t.TempDir()
	for name, age := range map[string]time.Duration{"old.json": 2 * time.Minute, "new.json": 0} {
		path := filepath.Join(dir, name)
		if err := errors.Join(os.WriteFile(path, nil, 0o600), os.Chtimes(path, start.Add(-age), start.Add(-age))); err != nil {
			t.Fatal(err)
		}
	}
	if err := CleanAnswers(dir, start.Add(-AnswersKept)); err != nil {
		t.Fatal(err)
	}
	if left, _ := os.ReadDir(dir); len(left) != 1 || left[0].Name() != "new.json" {
		t.Fatalf("%v", left)
	}
	if err := CleanAnswers(filepath.Join(dir, "missing"), start); err != nil {
		t.Fatal(err)
	}
}

func TestButtonsAreOffWithoutTheSetting(t *testing.T) {
	key := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(key, []byte(strings.Repeat("k", len(ButtonKey{}))), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		config Config
		on     bool
	}{
		{Config{ChatID: "42"}, false},
		{Config{ChatID: "42", Links: true}, false},
		{Config{ChatID: "-10042", Remote: true}, false},
		{Config{ChatID: "@channel", Remote: true}, false},
		{Config{ChatID: "42", Remote: true}, true},
	} {
		phone, err := ReadPhone(test.config, key)
		if phone.On != test.on || (err != nil) != (test.config.Remote && !test.on) {
			t.Errorf("%+v: %+v, %v", test.config, phone, err)
		}
	}
	if phone, err := ReadPhone(Config{ChatID: "42", Remote: true}, key+"-missing"); err == nil || phone.On {
		t.Fatal("buttons without a key")
	}
	if data := (ButtonKey{}).data("42", button{do: buttonRestartServer, arg: 1, end: 2}); len(data) != 31 {
		t.Fatalf("%d characters", len(data))
	}
	// The service starts without buttons and asks Telegram for nothing.
	chat := newFalseChat(t)
	s := newPhoneServer(t, chat, "main", 1)
	s.phone.On = false
	chat.refuse["getUpdates"] = "asked"
	chat.pass(time.Minute, s)
	if len(chat.messages) != 0 || s.state.Phone != nil || s.phone.pause(&s.state, start) != Every {
		t.Fatalf("%+v", chat.messages)
	}
}

// silentTelegram answers signs of life, and nothing that goes to Telegram.
type silentTelegram struct {
	signs []time.Time
	asked int
}

func (s *silentTelegram) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Host == "signs.example.com" {
		s.signs = append(s.signs, time.Now())
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody}, nil
	}
	s.asked++
	<-r.Context().Done()
	return nil, r.Context().Err()
}

func TestTheChecksGoOnWhenTelegramHangs(t *testing.T) {
	s := newWatched(t)
	synctest.Test(t, func(t *testing.T) {
		away := &silentTelegram{}
		client := &http.Client{Transport: away}
		s.w.Now, s.w.Lookup = time.Now, func(context.Context, string) error { return nil }
		s.w.Sender.HTTP, s.w.Sender.Heartbeat, s.w.Sender.Telegram.HTTP = client, "https://signs.example.com/", client
		s.w.Phone = &Phone{On: true, Boot: func() string { return "" }, Now: time.Now}
		// Something waits to be sent too, and something has to be deleted.
		s.w.Engine.State = State{Outbox: []Note{{Text: "hello"}}, Phone: &PhoneState{Chat: s.w.Sender.Telegram.bot() + "/42", Message: 1, Delete: []Outdated{{Message: 2}, {Message: 3}}}}
		ctx, stop := context.WithCancel(t.Context())
		defer stop()
		facts := func() {
			s.facts.At = time.Now()
			if err := WriteFacts(s.w.FactsPath, s.facts); err != nil {
				t.Error(err)
			}
		}
		facts()
		go s.w.Run(ctx)
		began := time.Now()
		for time.Since(began) < time.Hour {
			time.Sleep(Every)
			facts()
			if saved, err := LoadState(s.w.StatePath...); err != nil || time.Since(saved.Saved) > Every+stepAtMost {
				t.Fatalf("after %s the last round is %s old, %v", time.Since(began), time.Since(saved.Saved), err)
			}
		}
		for i, at := range away.signs {
			if i > 0 && at.Sub(away.signs[i-1]) > heartbeatEvery+stepAtMost {
				t.Errorf("no sign of life for %s", at.Sub(away.signs[i-1]))
			}
		}
		if len(away.signs) < 12 || away.asked > 40 {
			t.Errorf("%d signs of life, %d requests to Telegram", len(away.signs), away.asked)
		}
		stop()
		synctest.Wait()
	})
}

// The loop of the service looks after rounds and buttons.
func TestTheServiceAsksForPresses(t *testing.T) {
	chat := newFalseChat(t)
	s := newWatched(t)
	asked := make(chan struct{}, 10)
	chat.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/getUpdates") {
			asked <- struct{}{}
		}
		_, _ = io.WriteString(w, `{"ok":true,"result":[]}`)
	})
	s.w.Sender.Telegram.Base, s.w.Sender.Telegram.HTTP, s.w.Now, s.w.Logger = chat.URL, chat.Client(), time.Now, slog.New(slog.DiscardHandler)
	s.w.Lookup = func(context.Context, string) error { return nil }
	s.w.Phone = &Phone{On: true, Boot: func() string { return "" }, Now: time.Now}
	ctx, stop := context.WithCancel(t.Context())
	ended := make(chan struct{})
	go func() { s.w.Run(ctx); close(ended) }()
	select {
	case <-asked:
	case <-time.After(10 * time.Second):
		t.Error("nobody asked for presses")
	}
	stop()
	<-ended
}
