package cli

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"xraykeeper/internal/deploy"
	"xraykeeper/internal/errtext"
	"xraykeeper/internal/model"
	"xraykeeper/internal/monitor"
	"xraykeeper/internal/store/local"
)

const (
	codeMonitorOff          = "MONITOR_OFF"
	codeMonitorTokenInvalid = "MONITOR_TOKEN_INVALID" // #nosec G101 -- the name of an error.
	codeMonitorBotInUse     = "MONITOR_BOT_IN_USE"
	codeMonitorNoTelegram   = "MONITOR_TELEGRAM_UNREACHABLE"
	codeMonitorNoChat       = "MONITOR_NO_CHAT"
	codeMonitorNoBot        = "MONITOR_NO_BOT"
	codeMonitorTestFailed   = "MONITOR_TEST_FAILED"
	codeMonitorButtonsOn    = "MONITOR_BUTTONS_ON"
	codeMonitorNotPrivate   = "MONITOR_CHAT_NOT_PRIVATE"
)

var (
	// monitorPairFor is how long the link that connects the chat works. It is a guess: time to pick up the phone.
	monitorPairFor = 10 * time.Minute

	readBotToken = readTerminalPassword

	botName = regexp.MustCompile(`^[A-Za-z0-9_]{3,64}$`)
	chatID  = regexp.MustCompile(`^(-?[0-9]{1,20}|@[A-Za-z0-9_]{4,64})$`)
)

// telegramCommand makes a request to Telegram on the server, which also works where this computer cannot reach
// it. Everything secret is in the configuration on stdin, so no list of processes shows it.
const telegramCommand = `c=$(cat); printf '%s\n' "$c" | curl -q -K - || printf '%s\n' "$c" | curl -q --resolve ` + monitor.TelegramHost + `:443:` + monitor.TelegramSpareIP + ` -K -`

// askTelegramFrom sends the configuration of curl to a server. Tests replace it.
var askTelegramFrom = func(a *App, srv model.Server, config string) (string, error) {
	runner := a.reading("monitor.telegram")
	runner.HideOutput = true // messages of people to the bot
	res, err := runner.ExecInput(a.ctx, sshFromServer(srv), withRemoteTimeout(75, telegramCommand), strings.NewReader(config))
	return res.Stdout, err
}

// telegram calls a method of the bot from a server. Its errors do not hold the token.
func (a *App) telegram(srv model.Server, token, method string, wait int, result any) error {
	config := fmt.Sprintf("silent\nconnect-timeout = 5\nmax-time = %d\nurl = \"https://%s/bot%s/%s\"\n", wait+10, monitor.TelegramHost, token, method)
	if method == "getUpdates" {
		// No offset: it would take messages away from another program. A list of kinds would change what that one
		// gets, so only the search for the chat has one, after nobody else was found. Telegram keeps the list, and
		// a bot that had buttons before gives no messages without it.
		kinds := ""
		if result != nil {
			kinds = "&allowed_updates=%5B%22message%22%5D"
		}
		config += fmt.Sprintf("data = \"timeout=%d%s\"\n", wait, kinds)
	}
	out, err := askTelegramFrom(a, srv, config)
	if err == nil {
		err = monitor.ReadTelegram([]byte(out), result)
	}
	var refused *monitor.TelegramError
	switch {
	case a.ctx.Err() != nil:
		return a.ctx.Err()
	case err == nil:
		return nil
	case !errors.As(err, &refused):
		return &detailedError{code: codeMonitorNoTelegram, detail: fmt.Errorf("%s does not reach Telegram", srv.Name)}
	case refused.Code == 401 || refused.Code == 404:
		return &detailedError{code: codeMonitorTokenInvalid, detail: errors.New("the token is not known to Telegram; copy it from @BotFather again")}
	case refused.Code == 409:
		return botInUse()
	}
	return refused
}

func botInUse() error {
	return &detailedError{code: codeMonitorBotInUse, detail: errors.New("another program uses this bot, so it is left alone; make one with @BotFather only for the monitoring")}
}

type telegramUpdate struct {
	Message struct {
		Date int64  `json:"date"`
		Text string `json:"text"`
		Chat struct {
			ID   int64  `json:"id"`
			Type string `json:"type"`
		} `json:"chat"`
	} `json:"message"`
}

// checkBot returns the name of a bot that nobody else uses. The server is the first that reaches Telegram. The bot of
// the old monitoring is in use until that is gone, so nobody asks for its messages here.
func (a *App) checkBot(servers []model.Server, token string, old bool) (string, model.Server, error) {
	var me struct {
		Username string `json:"username"`
	}
	var srv model.Server
	var err error
	for _, srv = range servers {
		if err = a.telegram(srv, token, "getMe", 0, &me); errtext.Code(err) != codeMonitorNoTelegram {
			break
		}
	}
	if err != nil {
		return "", srv, err
	}
	if !botName.MatchString(me.Username) {
		return "", srv, errors.New("the name of the bot is missing in the answer of Telegram")
	}
	var hook struct {
		URL string `json:"url"`
	}
	if err := a.telegram(srv, token, "getWebhookInfo", 0, &hook); err != nil {
		return "", srv, err
	}
	if hook.URL != "" {
		return "", srv, botInUse()
	}
	if old {
		return me.Username, srv, nil
	}
	// Two programs that wait for messages of one bot interrupt each other. Three short waits are a guess: another
	// program asks again within seconds.
	for range 3 {
		if err := a.telegram(srv, token, "getUpdates", 2, nil); err != nil {
			return "", srv, err
		}
		a.sleep(time.Second)
	}
	return me.Username, srv, nil
}

// findChat waits until a person opens the link with the code. Only this chat gets the messages.
func (a *App) findChat(srv model.Server, token, name string) (string, error) {
	code := make([]byte, 16)
	if _, err := rand.Read(code); err != nil {
		return "", err
	}
	start := base64.RawURLEncoding.EncodeToString(code)
	fmt.Fprintf(a.output(), "Open this link on the phone or computer with your Telegram and press Start:\n\n  https://t.me/%[1]s?start=%[2]s\n\nOr send this message to @%[1]s:\n\n  /start %[2]s\n\nWaiting for %d minutes...\n", name, start, int(monitorPairFor.Minutes()))
	missed, asked, hinted := 0, time.Now(), false
	for deadline := time.Now().Add(monitorPairFor); time.Now().Before(deadline); {
		var updates []telegramUpdate
		if err := a.telegram(srv, token, "getUpdates", 20, &updates); err != nil {
			if missed++; errtext.Code(err) != codeMonitorNoTelegram || missed == 3 {
				return "", err
			}
		}
		for _, update := range updates {
			if chat := update.Message.Chat; chat.Type == "private" && update.Message.Text == "/start "+start {
				return strconv.FormatInt(chat.ID, 10), nil
			} else if !hinted && chat.Type == "private" && update.Message.Text == "/start" && update.Message.Date >= asked.Unix() {
				// Anybody can send this, so it connects nobody.
				hinted = true
				fmt.Fprintf(a.output(), "The bot got /start without the code, so it cannot know that it was you. Send it this message:\n\n  /start %s\n\n", start)
			}
		}
		if len(updates) >= 100 {
			return "", &detailedError{code: codeMonitorNoChat, detail: errors.New("the bot has too many unread messages to find yours; make a new bot with @BotFather, or name the chat with --token-file <file> --chat-id <number>")}
		}
		if len(updates) > 0 { // Telegram answers at once while there are unread messages
			a.sleep(2 * time.Second)
		}
	}
	return "", &detailedError{code: codeMonitorNoChat, detail: errors.New("nobody opened the link in time; run the command again for a new one")}
}

// botOptions are the flags that connect a bot.
type botOptions struct{ tokenFile, chat string }

func (o *botOptions) register(cmd *cobra.Command) {
	cmd.Flags().StringVar(&o.tokenFile, "token-file", "", "File with the token of the Telegram bot, instead of the question; - reads it from the input")
	cmd.Flags().StringVar(&o.chat, "chat-id", "", "Chat for the messages, instead of the link; for scripts and groups")
}

func (o *botOptions) check() error {
	if o.chat != "" && !chatID.MatchString(o.chat) {
		return usagef("--chat-id is the number of a chat, for example 123456789 or -1001234567890")
	}
	return nil
}

// connectBot asks for the token and finds the chat. It returns nil when the operator wants no messages. oldChats are the
// chats of old bots by the hash of their token; an empty one is not known here.
func (a *App) connectBot(servers []model.Server, options botOptions, oldChats map[string]string, question string) (*local.MonitorBot, error) {
	for attempt := 1; ; attempt++ {
		var raw string
		if options.tokenFile != "" {
			text, err := readTokenFile(options.tokenFile)
			if err != nil {
				return nil, err
			}
			raw = text
		} else {
			fmt.Fprint(a.output(), question)
			text, err := readBotToken()
			fmt.Fprintln(a.output())
			if err != nil {
				return nil, err
			}
			raw = text
		}
		token := strings.TrimSpace(raw)
		if token == "" && options.tokenFile == "" {
			return nil, nil
		}
		if err := a.refuseBotWithButtons(token); err != nil {
			return nil, err
		}
		name, srv := "", model.Server{}
		oldChat, old := oldChats[deploy.TokenHash(token)]
		err := monitor.CheckToken(token)
		if err != nil {
			err = &detailedError{code: codeMonitorTokenInvalid, detail: err}
		} else {
			fmt.Fprintln(a.output(), "Checking the bot...")
			name, srv, err = a.checkBot(servers, token, old)
		}
		if err != nil {
			if errtext.Code(err) == codeMonitorTokenInvalid && options.tokenFile == "" && attempt < 3 {
				fmt.Fprintln(a.output(), errtext.Message(err))
				continue
			}
			return nil, err
		}
		bot := &local.MonitorBot{Token: token, ChatID: firstNonEmpty(options.chat, oldChat), Name: name}
		if bot.ChatID == "" && old {
			return nil, &detailedError{code: codeMonitorBotInUse, detail: errors.New("the old monitoring uses this bot until it is gone, so a link cannot find your chat; run the command again with --token-file <file> --chat-id <number>, or make another bot with @BotFather")}
		}
		if bot.ChatID == "" {
			if bot.ChatID, err = a.findChat(srv, token, name); err != nil {
				return nil, err
			}
			fmt.Fprintln(a.output(), "The chat is connected.")
		}
		return bot, nil
	}
}

// refuseBotWithButtons stops before the bot is asked for messages while servers ask it for presses: Telegram would
// give only one of both.
func (a *App) refuseBotWithButtons(token string) error {
	servers, err := a.store.ListServers(a.ctx)
	if err != nil {
		return err
	}
	for _, srv := range servers {
		settings, err := a.store.MonitorSettings(a.ctx, srv.ID)
		if err != nil {
			return err
		}
		if !settings.On || !settings.Remote {
			continue
		}
		if bot, err := a.monitorBot(settings); err != nil {
			return err
		} else if bot != nil && bot.Token == token {
			return &detailedError{code: codeMonitorButtonsOn, detail: errors.New("servers get orders through this bot already, so it cannot be connected again; turn the buttons off first with `xraykeeper monitor on --all --no-remote`")}
		}
	}
	return nil
}

// needButtonChat refuses buttons without a bot, and in a chat that is not one person.
func (a *App) needButtonChat(srv model.Server, settings local.MonitorSettings) error {
	bot, err := a.monitorBot(settings)
	switch {
	case err != nil:
		return err
	case bot == nil:
		return &detailedError{code: codeMonitorNoBot, detail: fmt.Errorf("buttons need a Telegram bot; connect one with `xraykeeper monitor token --all`, then run `xraykeeper monitor on %s --remote`", srv.Name)}
	case !monitor.PrivateChat(bot.ChatID):
		return notPrivate(srv)
	}
	return nil
}

func notPrivate(srv model.Server) error {
	return &detailedError{code: codeMonitorNotPrivate, detail: fmt.Errorf("buttons work only in the chat of one person with the bot, not in a group; connect such a chat with `xraykeeper monitor token --all`, or turn the buttons off with `xraykeeper monitor on %s --no-remote`", srv.Name)}
}

func readTokenFile(path string) (string, error) {
	in := os.Stdin
	if path != "-" {
		file, err := os.Open(path) // #nosec G304 -- a file that the operator names.
		if err != nil {
			return "", err
		}
		defer file.Close()
		in = file
	}
	raw, err := io.ReadAll(io.LimitReader(in, 1<<10))
	return string(raw), err
}

// monitorBot returns the bot of a server: its own one, or the one for all servers.
func (a *App) monitorBot(settings local.MonitorSettings) (*local.MonitorBot, error) {
	if settings.Bot != nil {
		return settings.Bot, nil
	}
	shared, err := a.store.MonitorSettings(a.ctx, local.AllServers)
	return shared.Bot, err
}

// saveSharedBot keeps the bot for all servers; nil forgets it.
func (a *App) saveSharedBot(bot *local.MonitorBot) error {
	if bot == nil {
		return a.store.ClearMonitorSettings(a.ctx, local.AllServers)
	}
	return a.store.SaveMonitorSettings(a.ctx, local.AllServers, local.MonitorSettings{Bot: bot})
}

// testMonitor sends a message from the server itself, so it also proves the way from there.
func (a *App) testMonitor(srv model.Server) error {
	code, reason := a.sendTest(srv)
	next := "run `xraykeeper monitor test " + srv.Name + "` again later"
	switch {
	case code == "":
		fmt.Fprintf(a.output(), "%s: the test message was sent\n", srv.Name)
		return nil
	case reason == noTestAnswer:
		next = "run `xraykeeper monitor status " + srv.Name + "`"
	case code == codeMonitorTokenInvalid:
		next = "change it with `xraykeeper monitor token`"
	case reason == monitor.SendReasonText(monitor.SendBadChat), reason == monitor.SendReasonText(monitor.SendMovedChat):
		next = "connect the chat again with `xraykeeper monitor token`"
	}
	return &detailedError{code: code, detail: fmt.Errorf("no message from %s: %s; %s", srv.Name, reason, next)}
}

const noTestAnswer = "its monitoring could not send a test message"

// sendTest returns no code when Telegram took the message, and otherwise the code and the reason.
func (a *App) sendTest(srv model.Server) (code, reason string) {
	res, err := a.execRemote(a.newRunner("monitor.test"), sshFromServer(srv), 50*time.Second, withRemoteTimeout(40, deploy.TestMonitorCommand))
	var result monitor.TestResult
	if err == nil {
		err = json.Unmarshal([]byte(strings.TrimSpace(res.Stdout)), &result)
	}
	switch {
	case err != nil:
		return codeMonitorTestFailed, noTestAnswer
	case result.Sent:
		return "", ""
	}
	code = codeMonitorTestFailed
	switch result.Reason {
	case monitor.SendNoWay:
		code = codeMonitorNoTelegram
	case monitor.SendBadToken:
		code = codeMonitorTokenInvalid
	}
	return code, monitor.SendReasonText(result.Reason)
}

// needMonitor refuses a server without monitoring, and with bot also one without a bot.
func (a *App) needMonitor(srv model.Server, bot bool) error {
	settings, err := a.store.MonitorSettings(a.ctx, srv.ID)
	if err != nil {
		return err
	}
	if !settings.On {
		return &detailedError{code: codeMonitorOff, detail: fmt.Errorf("the monitoring of %s is off; turn it on with `xraykeeper monitor on %s`", srv.Name, srv.Name)}
	}
	if !bot {
		return nil
	}
	if has, err := a.monitorBot(settings); err != nil || has != nil {
		return err
	}
	return &detailedError{code: codeMonitorNoBot, detail: fmt.Errorf("%s sends no messages yet; connect a Telegram bot with `xraykeeper monitor token --all`", srv.Name)}
}

func (a *App) monitorTestCmd() *cobra.Command {
	var all bool
	cmd := &cobra.Command{
		Use:   "test <server> [server...]",
		Short: "Send a test message from servers",
		Args:  a.serversOrAll(&all),
		RunE: func(_ *cobra.Command, args []string) error {
			return a.eachMonitored(args, all, func(srv model.Server) error {
				if err := a.needMonitor(srv, true); err != nil {
					return err
				}
				if a.dryRun {
					fmt.Fprintf(a.output(), "%s: would send a test message\n", srv.Name)
					return nil
				}
				return a.testMonitor(srv)
			})
		},
	}
	cmd.Flags().BoolVar(&all, "all", false, "Every server in use")
	markFlag(cmd, "all", terminalFlag)
	return cmd
}

func (a *App) monitorMuteCmd() *cobra.Command {
	var all, end bool
	var long string
	cmd := &cobra.Command{
		Use:   "mute <server> [server...]",
		Short: "Keep the messages of servers back for a time",
		Long: `Keep the messages of servers back for a time, 7 days at most.

The server goes on looking and repairing, and the signs of life go on. A problem that is still open at the end
of the time is sent then; one that began and ended in between is not.`,
		Example: "  xraykeeper monitor mute main --for 2h\n  xraykeeper monitor mute --all --for 3d\n  xraykeeper monitor mute main --end",
		Args:    a.serversOrAll(&all),
		RunE: func(_ *cobra.Command, args []string) error {
			d, err := muteTime(long)
			if end == (long != "") || err != nil {
				return usagef("say how long with --for, for example 2h or 3d, from 1 minute to 7 days; --end ends the silence")
			}
			return a.eachMonitored(args, all, func(srv model.Server) error {
				if err := a.needMonitor(srv, false); err != nil {
					return err
				}
				if a.dryRun {
					fmt.Fprintf(a.output(), "%s: would change the silence. Nothing was changed.\n", srv.Name)
					return nil
				}
				if _, err := a.execRemote(a.newRunner("monitor.mute"), sshFromServer(srv), 25*time.Second, withRemoteTimeout(15, deploy.MuteMonitorCommand(d))); err != nil {
					return fmt.Errorf("mute the monitoring of %s: %w", srv.Name, err)
				}
				if end {
					fmt.Fprintf(a.output(), "%s: messages come again\n", srv.Name)
				} else {
					fmt.Fprintf(a.output(), "%s: no messages until %s\n", srv.Name, time.Now().Add(d).UTC().Format("2006-01-02 15:04 UTC"))
				}
				return nil
			})
		},
	}
	cmd.Flags().BoolVar(&all, "all", false, "Every server in use")
	markFlag(cmd, "all", terminalFlag)
	cmd.Flags().StringVar(&long, "for", "", "How long, for example 30m, 2h or 3d; 7 days at most")
	cmd.Flags().BoolVar(&end, "end", false, "End the silence now")
	return cmd
}

// muteTime reads 30m, 2h or 3d.
func muteTime(text string) (time.Duration, error) {
	if text == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(text)
	if days, found := strings.CutSuffix(text, "d"); found {
		var n int
		n, err = strconv.Atoi(days)
		d = time.Duration(min(max(n, 0), 8)) * 24 * time.Hour
	}
	if err != nil || d < time.Minute || d > monitor.MuteAtMost {
		return 0, errors.New("not a time from 1 minute to 7 days")
	}
	return d, nil
}

func (a *App) monitorTokenCmd() *cobra.Command {
	var all, shared bool
	var options botOptions
	cmd := &cobra.Command{
		Use:   "token <server> [server...]",
		Short: "Connect another Telegram bot",
		Long: `Connect another Telegram bot, or the first one.

With --all the bot is for all servers, now and later; servers with a bot of their own keep it. With names the bot
is only for these servers, and --shared takes them back to the bot for all. Messages that wait go to the new bot.`,
		Example: "  xraykeeper monitor token --all\n  xraykeeper monitor token main\n  xraykeeper monitor token main --shared",
		Args:    a.serversOrAll(&all),
		RunE: func(_ *cobra.Command, args []string) error {
			if err := options.check(); err != nil {
				return err
			}
			if shared && (all || options != (botOptions{})) {
				return usagef("--shared needs only the names of servers")
			}
			servers, err := a.monitoredServers(args, all)
			if err != nil {
				return err
			}
			if a.dryRun {
				fmt.Fprintf(a.output(), "Would change the bot of %d servers. Nothing was changed.\n", len(servers))
				return nil
			}
			var bot *local.MonitorBot
			if shared {
				if all, err := a.monitorBot(local.MonitorSettings{}); err != nil {
					return err
				} else if all == nil {
					return &detailedError{code: codeMonitorNoBot, detail: errors.New("there is no bot for all servers, so nothing was changed; connect one with `xraykeeper monitor token --all`")}
				}
			} else {
				if options.tokenFile == "" && !canAsk() {
					return usagef("add --token-file: nobody can type the token here, because this is not a terminal")
				}
				if bot, err = a.connectBot(servers, options, nil, "Token of the bot from @BotFather (not shown): "); err != nil {
					return err
				}
				if bot == nil {
					return errors.New("no token; nothing was changed")
				}
				for _, srv := range servers {
					// Before the bot is saved: --all is for these servers too.
					if settings, err := a.store.MonitorSettings(a.ctx, srv.ID); err != nil {
						return err
					} else if settings.Remote && !monitor.PrivateChat(bot.ChatID) {
						return notPrivate(srv)
					}
				}
			}
			if all {
				if err := a.saveSharedBot(bot); err != nil {
					return err
				}
			}
			return a.eachServer(servers, func(srv model.Server) error {
				err := a.monitorOn(srv, func(settings *local.MonitorSettings) {
					if !all {
						settings.Bot = bot
					}
				})
				if err != nil {
					return err
				}
				return a.testMonitor(srv)
			})
		},
	}
	cmd.Flags().BoolVar(&all, "all", false, "The bot for all servers")
	cmd.Flags().BoolVar(&shared, "shared", false, "Use the bot for all servers again")
	options.register(cmd)
	return cmd
}

// monitoredServers returns the servers where the monitoring is on, for --all; or the named ones.
func (a *App) monitoredServers(names []string, all bool) ([]model.Server, error) {
	servers, err := a.monitorTargets(names, all)
	if err != nil {
		return nil, err
	}
	var on []model.Server
	for _, srv := range servers {
		err := a.needMonitor(srv, false)
		switch {
		case err == nil:
			on = append(on, srv)
		case !all || errtext.Code(err) != codeMonitorOff:
			return nil, err
		}
	}
	if len(on) == 0 {
		return nil, &detailedError{code: codeMonitorOff, detail: errors.New("no server has the monitoring; turn it on with `xraykeeper monitor on --all`")}
	}
	return on, nil
}
