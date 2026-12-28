package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"xraykeeper/internal/errtext"
	"xraykeeper/internal/model"
	"xraykeeper/internal/monitor"
	"xraykeeper/internal/store/local"
)

const (
	botToken   = "12345678:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	otherToken = "87654321:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
	apiPrefix  = `url = "https://api.telegram.org/bot`
)

// falseBot answers the requests that the servers send to Telegram. opened puts the code of the link into the chat.
type falseBot struct {
	answer map[string]string
	opened func(link string) string
	asked  []string
	out    strings.Builder
}

func newFalseBot(t *testing.T, f *updateFixture) *falseBot {
	t.Helper()
	b := &falseBot{answer: map[string]string{"getMe": `{"ok":true,"result":{"username":"test_bot"}}`, "getWebhookInfo": `{"ok":true,"result":{"url":""}}`, "getUpdates": `{"ok":true,"result":[]}`}}
	previousAsk, previousRead, previousCan, previousLine := askTelegramFrom, readBotToken, canAsk, ask
	t.Cleanup(func() {
		askTelegramFrom, readBotToken, canAsk, ask = previousAsk, previousRead, previousCan, previousLine
	})
	readBotToken = func() (string, error) { return botToken, nil }
	canAsk = func() bool { return true }
	ask = func(io.Writer, string) string { return "" }
	askTelegramFrom = func(a *App, srv model.Server, config string) (string, error) {
		a.writer = io.MultiWriter(os.Stdout, &b.out)
		_, rest, found := strings.Cut(config, apiPrefix)
		token, rest, _ := strings.Cut(rest, "/")
		method, _, _ := strings.Cut(rest, `"`)
		if !found || token != botToken && token != otherToken || strings.Contains(config, "offset") {
			t.Errorf("request %q", config)
		}
		b.asked = append(b.asked, srv.Name+" "+method)
		answer := b.answer[method]
		if answer == "" {
			return "", errors.New("exit status 28")
		}
		if link := regexp.MustCompile(`https://t.me/test_bot\?start=(\S+)`).FindStringSubmatch(b.out.String()); link != nil && method == "getUpdates" && b.opened != nil {
			return b.opened(link[1]), nil
		}
		return answer, nil
	}
	b.opened = func(code string) string {
		return `{"ok":true,"result":[{"message":{"text":"/start other","chat":{"id":7,"type":"private"}}},{"message":{"text":"/start ` + code + `","chat":{"id":42,"type":"private"}}}]}`
	}
	previous := f.exec
	f.exec = func(server, cmd string) (string, bool) {
		if strings.Contains(cmd, monitor.MuteFile) {
			b.asked = append(b.asked, cmd)
			return "", true
		}
		if strings.Contains(cmd, "xraykeeper-monitor test") {
			b.asked = append(b.asked, server+" test")
			if b.answer["test"] != "" {
				return b.answer["test"], true
			}
			return `{"sent":true}`, true
		}
		return previous(server, cmd)
	}
	return b
}

func bots(t *testing.T, f *updateFixture, server int64) (shared, own *local.MonitorBot) {
	t.Helper()
	all, err := f.app.store.MonitorSettings(t.Context(), local.AllServers)
	if err != nil {
		t.Fatal(err)
	}
	one, err := f.app.store.MonitorSettings(t.Context(), server)
	if err != nil {
		t.Fatal(err)
	}
	return all.Bot, one.Bot
}

// Anybody can send /start, so it connects nobody, and the person hears what is missing.
func TestABareStartConnectsNobody(t *testing.T) {
	f, _ := monitorFixture(t)
	b := newFalseBot(t, f)
	asked := 0
	b.opened = func(code string) string {
		message := func(date time.Time, text string, chat int) string {
			return fmt.Sprintf(`{"message":{"date":%d,"text":%q,"chat":{"id":%d,"type":"private"}}}`, date.Unix(), text, chat)
		}
		answer := message(time.Now().Add(-time.Hour), "/start", 7)
		if asked++; asked > 1 {
			answer += "," + message(time.Now().Add(time.Second), "/start", 8)
		} else if strings.Contains(b.out.String(), "without the code") {
			t.Error("an old message counts")
		}
		if asked > 3 {
			answer += "," + message(time.Now(), "/start "+code, 42)
		}
		return `{"ok":true,"result":[` + answer + `]}`
	}
	if out, err := f.run(t, "monitor", "on", "main"); err != nil || strings.Count(out, "without the code") != 1 {
		t.Fatalf("%s, %v", out, err)
	}
	if shared, _ := bots(t, f, f.main.ID); shared == nil || shared.ChatID != "42" {
		t.Fatalf("%+v", shared)
	}
}

func TestMonitorOnConnectsTheBotOnce(t *testing.T) {
	f, _ := monitorFixture(t)
	b := newFalseBot(t, f)
	ask = func(io.Writer, string) string { return "https://signs.example.com/secret" }
	out, err := f.run(t, "monitor", "on", "main")
	if err != nil || !strings.Contains(out, "main: the test message was sent") || strings.Contains(out, botToken) {
		t.Fatalf("%s, %v", out, err)
	}
	shared, own := bots(t, f, f.main.ID)
	if own != nil || shared == nil || *shared != (local.MonitorBot{Token: botToken, ChatID: "42", Name: "test_bot"}) {
		t.Fatalf("%+v %+v", shared, own)
	}
	if settings, err := f.app.store.MonitorSettings(t.Context(), f.main.ID); err != nil || settings.Heartbeat != "https://signs.example.com/secret" {
		t.Fatalf("%+v, %v", settings, err)
	}
	// The next server gets the bot without a question, and nothing secret is in the commands.
	b.asked = nil
	readBotToken = func() (string, error) { t.Error("asked again"); return "", nil }
	if out, err := f.run(t, "monitor", "on", f.first.Name); err != nil || len(b.asked) != 1 || !strings.HasSuffix(b.asked[0], " test") {
		t.Fatalf("%s, %v, %v", out, b.asked, err)
	}
	if log, err := os.ReadFile(f.log); err != nil || strings.Contains(string(log), botToken) || strings.Contains(string(log), "signs.example.com") {
		t.Fatalf("a secret in a command: %v", err)
	}
	// A change of a limit sends no message.
	b.asked = nil
	if _, err := f.run(t, "monitor", "on", "main", "--set", "disk=20"); err != nil || len(b.asked) != 0 {
		t.Fatalf("%v, %v", b.asked, err)
	}

	readBotToken = func() (string, error) { return otherToken, nil }
	b.out.Reset()
	if out, err := f.run(t, "monitor", "token", "main"); err != nil {
		t.Fatalf("%s, %v", out, err)
	}
	if shared, own := bots(t, f, f.main.ID); shared.Token != botToken || own == nil || own.Token != otherToken {
		t.Fatalf("%+v %+v", shared, own)
	}
	// Without a bot for all servers, --shared would leave this one without messages.
	both, _ := f.app.store.MonitorSettings(t.Context(), local.AllServers)
	if err := f.app.saveSharedBot(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := f.run(t, "monitor", "token", "main", "--shared"); errtext.Code(err) != codeMonitorNoBot {
		t.Fatalf("err = %v", err)
	}
	if _, own := bots(t, f, f.main.ID); own == nil {
		t.Fatal("the bot of the server is gone")
	}
	if err := f.app.saveSharedBot(both.Bot); err != nil {
		t.Fatal(err)
	}
	if _, err := f.run(t, "monitor", "token", "main", "--shared"); err != nil {
		t.Fatal(err)
	}
	if _, own := bots(t, f, f.main.ID); own != nil {
		t.Fatalf("%+v", own)
	}
	if _, err := f.run(t, "monitor", "off", "main"); err != nil {
		t.Fatal(err)
	}
	if shared, _ := bots(t, f, f.main.ID); shared == nil {
		t.Fatal("the bot is gone although another server uses it")
	}
	if out, err := f.run(t, "monitor", "off", "--all"); err != nil || !strings.Contains(out, "forgot the token of @test_bot") {
		t.Fatalf("%s, %v", out, err)
	}
	if shared, _ := bots(t, f, f.main.ID); shared != nil {
		t.Fatal("the token is still here")
	}
}

func TestMonitorOnWithABotThatDoesNotFit(t *testing.T) {
	f, _ := monitorFixture(t)
	for name, test := range map[string]struct {
		change    func(*falseBot)
		code      string
		installed int
	}{
		"wrong token": {func(b *falseBot) { b.answer["getMe"] = `{"ok":false,"error_code":401,"description":"Unauthorized"}` }, codeMonitorTokenInvalid, 0},
		"webhook":     {func(b *falseBot) { b.answer["getWebhookInfo"] = `{"ok":true,"result":{"url":"https://example.com"}}` }, codeMonitorBotInUse, 0},
		"somebody else asks": {func(b *falseBot) {
			b.answer["getUpdates"] = `{"ok":false,"error_code":409,"description":"Conflict: terminated by other getUpdates request"}`
		}, codeMonitorBotInUse, 0},
		// The server looks and repairs, only without messages.
		"no way to Telegram": {func(b *falseBot) { b.answer["getMe"] = "" }, codeMonitorNoTelegram, 1},
		"nobody opens the link": {func(b *falseBot) {
			b.opened = func(string) string { return `{"ok":true,"result":[]}` }
			monitorPairFor = 100 * time.Millisecond
		}, codeMonitorNoChat, 1},
	} {
		t.Run(name, func(t *testing.T) {
			previous := monitorPairFor
			t.Cleanup(func() { monitorPairFor = previous })
			if err := os.WriteFile(f.log, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			b := newFalseBot(t, f)
			test.change(b)
			out, err := f.run(t, "monitor", "on", "main")
			if errtext.Code(err) != test.code || strings.Contains(out+fmt.Sprint(err), botToken) {
				t.Fatalf("%s, %v", out, err)
			}
			if n := f.commands(t, f.main, monitorInstallCommand); n != test.installed {
				t.Fatalf("%d installations", n)
			}
			if shared, _ := bots(t, f, f.main.ID); shared != nil {
				t.Fatal("the bot was saved")
			}
			if _, err := f.run(t, "monitor", "off", "main"); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestMonitorScriptsMuteAndStatus(t *testing.T) {
	f, look := monitorFixture(t)
	b := newFalseBot(t, f)
	canAsk = func() bool { return false }
	if _, err := f.run(t, "monitor", "mute", "main", "--for", "2h"); errtext.Code(err) != codeMonitorOff {
		t.Fatalf("%v", err)
	}
	if out, err := f.run(t, "monitor", "on", "main"); err != nil || len(b.asked) != 0 {
		t.Fatalf("a question without a terminal: %s, %v", out, err)
	}
	if _, err := f.run(t, "monitor", "test", "main"); errtext.Code(err) != codeMonitorNoBot {
		t.Fatalf("%v", err)
	}
	file := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(file, []byte(botToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := f.run(t, "monitor", "on", "main", "--token-file", file, "--chat-id", "-1001"); err != nil || !strings.Contains(out, "test message was sent") {
		t.Fatalf("%s, %v", out, err)
	}
	if shared, _ := bots(t, f, f.main.ID); shared.ChatID != "-1001" {
		t.Fatalf("%+v", shared)
	}
	b.answer["test"] = `{"sent":false,"reason":"chat"}`
	if _, err := f.run(t, "monitor", "test", "main"); errtext.Code(err) != codeMonitorTestFailed || !strings.Contains(err.Error(), "monitor token") {
		t.Fatalf("%v", err)
	}
	for _, long := range []string{"8d", "10s", "-1h", "soon"} {
		if _, err := f.run(t, "monitor", "mute", "main", "--for", long); err == nil {
			t.Errorf("--for %s was accepted", long)
		}
	}
	if out, err := f.run(t, "monitor", "mute", "main", "--for", "3d"); err != nil || !strings.Contains(b.asked[len(b.asked)-1], "+259200 seconds") {
		t.Fatalf("%s, %v", out, err)
	}

	since := time.Now().Add(-time.Hour).UTC().Truncate(time.Minute)
	*look = monitorStateOf(t, monitor.State{Saved: time.Now(), Messages: &monitor.Delivery{FailingSince: since, Reason: monitor.SendBadToken}, Signs: &monitor.Signs{FailingSince: since}})
	out, err := f.run(t, "monitor", "status", "main")
	if err != nil || !strings.Contains(out, "No message gets out since "+since.Format("2006-01-02 15:04 UTC")+": Telegram does not know the token") || !strings.Contains(out, "signs of life do not arrive") {
		t.Fatalf("%s, %v", out, err)
	}
	out, err = f.run(t, "monitor", "status", "main", "--json")
	var answer struct {
		Data struct{ Servers []monitorStatus }
	}
	if err != nil || json.Unmarshal([]byte(out), &answer) != nil || len(answer.Data.Servers) != 1 || answer.Data.Servers[0].Messages.State != "failing" || answer.Data.Servers[0].Messages.Bot != "test_bot" || strings.Contains(out, "12345678") {
		t.Fatalf("%s, %v", out, err)
	}
}

// The command that a server runs, against a server here.
func TestTelegramCommand(t *testing.T) {
	var got string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got = r.Method + " " + r.URL.Path + " " + string(body)
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer server.Close()
	cmd := exec.CommandContext(t.Context(), "sh", "-c", telegramCommand)
	cmd.Stdin = strings.NewReader("silent\nmax-time = 5\nurl = \"" + server.URL + "/bot" + botToken + "/getUpdates\"\ndata = \"timeout=2\"\n")
	if out, err := cmd.CombinedOutput(); err != nil || string(out) != `{"ok":true}` || got != "POST /bot"+botToken+"/getUpdates timeout=2" {
		t.Fatalf("%s, %v, %s", out, err, got)
	}
}

// The workspace of another computer knows the bot; this one would end the messages without a word.
func TestMonitorOnKeepsTheMessagesOfAnotherComputer(t *testing.T) {
	f, look := monitorFixture(t)
	*look = monitorStateOf(t, monitor.State{Saved: time.Now(), Messages: &monitor.Delivery{}})
	if _, err := f.run(t, "monitor", "on", "main"); errtext.Code(err) != codeMonitorNoBot || f.commands(t, f.main, monitorInstallCommand) != 0 {
		t.Fatalf("err = %v", err)
	}
	newFalseBot(t, f)
	if out, err := f.run(t, "monitor", "on", "main"); err != nil {
		t.Fatalf("%s, %v", out, err)
	}
}

func TestTheTokenGoesWithTheLastServer(t *testing.T) {
	f, _ := monitorFixture(t)
	if err := f.app.saveSharedBot(&local.MonitorBot{Token: botToken, ChatID: "42", Name: "test_bot"}); err != nil {
		t.Fatal(err)
	}
	servers, err := f.app.store.ListServers(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, srv := range servers {
		if err := f.app.store.DeleteServerByName(t.Context(), srv.Name); err != nil {
			t.Fatal(err)
		}
	}
	if out, err := f.run(t, "monitor", "off", "--all"); err != nil || !strings.Contains(out, "forgot the token of @test_bot") {
		t.Fatalf("%s, %v", out, err)
	}
}
