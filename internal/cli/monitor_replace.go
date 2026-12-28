package cli

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os/signal"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"xraykeeper/internal/deploy"
	"xraykeeper/internal/doctor"
	"xraykeeper/internal/errtext"
	"xraykeeper/internal/model"
	"xraykeeper/internal/ssh"
	"xraykeeper/internal/store/local"
)

// The small monitoring takes the place of Prometheus, Alertmanager, Grafana, their helpers and the old Telegram bot.
// The old one works until the new one has sent a message, and the containers of the VPN are not touched.

const (
	oldMonitoringCheckName = "Lighter monitoring"

	// oldMonitoringEnds is the notice of the commands that go with the old monitoring.
	oldMonitoringEnds = "note: `server monitor up`, `server monitor telegram-setup` and the menu of this bot end with version 3.0.0; `xraykeeper monitor on <server>` is the lighter monitoring that takes their place"
)

// replaceUndoTimeout is for the way back after a new monitoring that does not work: its removal takes 90 seconds at most.
const replaceUndoTimeout = 2 * time.Minute

// replaceOptions are the flags about the old monitoring.
type replaceOptions struct{ yes, history bool }

func (o *replaceOptions) register(cmd *cobra.Command) {
	cmd.Flags().BoolVar(&o.yes, "replace", false, "Put this monitoring in the place of Prometheus and Grafana without a question")
	cmd.Flags().BoolVar(&o.history, "delete-data", false, "Also delete the history of Prometheus and Grafana, after a question of its own")
}

// replacement is what happens to the old monitoring of one server.
type replacement struct {
	old deploy.OldMonitoring
	// err says why this server stays as it is.
	err     error
	history bool // the volumes go too
	bot     oldBot
}

// oldBot is the bot of the old monitoring as this computer saved it.
type oldBot struct {
	token, name string
	chats       []string
	err         error
}

// replaces reports whether the server still has containers of the old monitoring.
func (r *replacement) replaces() bool { return r != nil && (r.err != nil || len(r.old.Containers) > 0) }

// messages reports whether the old monitoring sends messages.
func (r *replacement) messages() bool { return r.old.Token || r.bot.token != "" }

// replacePlan is the plan for all named servers.
type replacePlan struct {
	servers map[int64]*replacement
	// shared is the bot for all servers before this command.
	shared *local.MonitorBot
	// bot becomes the bot for all servers, because there was none.
	bot *local.MonitorBot
	// oldChats are the chats of the bots that the servers use now, by the hash of the token; "" is not known here.
	oldChats map[string]string
	// stop is set when the operator said no.
	stop bool
	// worked is set when a server uses the bot, so it stays saved.
	worked bool
}

func (p *replacePlan) replaces() bool {
	for _, r := range p.servers {
		if r.replaces() {
			return true
		}
	}
	return false
}

// reading is a runner for commands that change nothing: they answer in a preview too.
func (a *App) reading(operation string) *ssh.Runner {
	if a.dryRun {
		return a.newReader()
	}
	return a.newRunner(operation)
}

func (a *App) lookAtOldMonitoring(srv model.Server) (deploy.OldMonitoring, error) {
	return a.lookAtOldMonitoringFor(srv, deploy.OldMonitoringTimeout)
}

func (a *App) lookAtOldMonitoringFor(srv model.Server, long time.Duration) (deploy.OldMonitoring, error) {
	res, err := a.execRemote(a.reading("monitor.old"), sshFromServer(srv), long+10*time.Second, withRemoteTimeout(int(long.Seconds()), deploy.OldMonitoringCommand()))
	if err != nil {
		return deploy.OldMonitoring{}, err
	}
	return deploy.ParseOldMonitoring(res.Stdout)
}

// changeOldMonitoring runs a command that removes something. A preview does not come here.
func (a *App) changeOldMonitoring(srv model.Server, operation, command string) (string, error) {
	res, err := a.execRemote(a.newRunner(operation), sshFromServer(srv), deploy.OldMonitoringTimeout+10*time.Second, withRemoteTimeout(int(deploy.OldMonitoringTimeout.Seconds()), command))
	return res.Stdout, err
}

// planReplace looks for the old monitoring on the servers, shows what would happen and asks once. Without an answer
// and without --replace the servers are left to monitorRefuses. The Desk asks nothing, so it gets the refusal too.
func (a *App) planReplace(servers []model.Server, shared *local.MonitorBot, replace replaceOptions, options botOptions) (*replacePlan, error) {
	plan := &replacePlan{servers: map[int64]*replacement{}, shared: shared, oldChats: map[string]string{}}
	if a.internal {
		return plan, nil
	}
	asks := canAsk() && a.result == nil
	if replace.history && !asks && !a.dryRun {
		return nil, usagef("--delete-data asks before it deletes the history for good, and nobody can answer here; run it in a terminal and without --json")
	}
	var found []model.Server
	for _, srv := range servers {
		look, err := a.lookAtMonitor(srv)
		if err != nil {
			continue // turning it on says so
		}
		if err := monitorRefuses(srv, look); err != nil && errtext.Code(err) != codeMonitorOldStack {
			continue
		}
		stack := len(look.OldStack) > 0
		if !stack && !replace.yes && !replace.history || stack && !replace.yes && !asks && !a.dryRun {
			continue
		}
		r := &replacement{}
		if r.old, err = a.lookAtOldMonitoring(srv); err != nil {
			plan.servers[srv.ID] = &replacement{err: fmt.Errorf("nothing was changed, because %s did not say what it has of the old monitoring: %w", srv.Name, err)}
			continue
		}
		if !stack && !replace.yes {
			r.old.Images = nil
		}
		r.history = replace.history && len(r.old.History) > 0
		if len(r.old.Containers) == 0 && len(r.old.Going()) == 0 && !r.history {
			continue
		}
		plan.servers[srv.ID] = r
		found = append(found, srv)
	}
	if len(found) == 0 {
		return plan, nil
	}
	if err := a.planOldBots(plan, found, options); err != nil {
		return nil, err
	}
	if err := a.printReplacePlan(plan, found, options, asks); err != nil {
		return nil, err
	}
	if a.dryRun {
		return plan, nil
	}
	able := slices.DeleteFunc(slices.Clone(found), func(srv model.Server) bool {
		r := plan.servers[srv.ID]
		return r.err != nil || !r.replaces()
	})
	if len(able) > 0 && !replace.yes && !askYes(a.output(), "Replace the old monitoring now?") {
		fmt.Fprintln(a.output(), "Nothing was changed.")
		plan.stop = true
		return plan, nil
	}
	a.askAboutHistory(plan, found)
	return plan, nil
}

// planOldBots reads the saved bots of the old monitoring and chooses one when there is no bot yet.
func (a *App) planOldBots(plan *replacePlan, found []model.Server, options botOptions) error {
	known := map[string]oldBot{}
	for _, srv := range found {
		r := plan.servers[srv.ID]
		if !r.replaces() {
			continue
		}
		saved, err := a.settingsOf(srv)
		if err != nil {
			return err
		}
		r.bot.token = saved.get(setBotToken)
		chats := firstNonEmpty(saved.get(setNotifyChatIDs), saved.get(setOwnerUserID))
		if ids, err := parseTelegramIDsOrdered(chats); err == nil {
			for _, id := range ids {
				r.bot.chats = append(r.bot.chats, fmt.Sprint(id))
			}
		}
		if hash := r.old.TokenHash; hash != "" && plan.oldChats[hash] == "" {
			plan.oldChats[hash] = strings.Join(r.bot.chats[:min(1, len(r.bot.chats))], "")
		}
		if r.bot.token == "" {
			continue
		}
		bot, asked := known[r.bot.token]
		if !asked {
			// Nothing but its name: the old service waits for its messages.
			if bot.name, bot.err = a.botNameFrom(srv, r.bot.token); a.ctx.Err() != nil {
				return a.ctx.Err()
			}
			known[r.bot.token] = bot
		}
		r.bot.name, r.bot.err = bot.name, bot.err
		if plan.bot == nil && plan.shared == nil && options.tokenFile == "" && r.bot.err == nil && len(r.bot.chats) > 0 {
			settings, err := a.store.MonitorSettings(a.ctx, srv.ID)
			if err != nil {
				return err
			}
			if settings.Bot == nil {
				plan.bot = &local.MonitorBot{Token: r.bot.token, ChatID: r.bot.chats[0], Name: r.bot.name}
			}
		}
	}
	return nil
}

// botNameFrom asks Telegram for the name of a bot and touches nothing else of it.
func (a *App) botNameFrom(srv model.Server, token string) (string, error) {
	var me struct {
		Username string `json:"username"`
	}
	if err := a.telegram(srv, token, "getMe", 0, &me); err != nil {
		return "", err
	}
	if !botName.MatchString(me.Username) {
		return "", errors.New("the name of the bot is missing in the answer of Telegram")
	}
	return me.Username, nil
}

// noBotLeft refuses a change that would end the messages.
func noBotLeft(srv model.Server) error {
	return &detailedError{code: codeMonitorNoBot, detail: fmt.Errorf("the old monitoring of %[1]s sends messages with a Telegram bot, and the new one has no bot, so nothing was changed there. Give it one with `xraykeeper monitor on %[1]s --replace --token-file <file> --chat-id <number>`; the bot of the old monitoring is fine", srv.Name)}
}

func (a *App) printReplacePlan(plan *replacePlan, found []model.Server, options botOptions, asks bool) error {
	out := a.output()
	stays := firstBot(plan.shared, plan.bot)
	var unused []string
	stack := false
	for _, srv := range found {
		r := plan.servers[srv.ID]
		if !r.replaces() {
			fmt.Fprintf(out, "%s: the containers of the old monitoring are gone already.\n", srv.Name)
			printOldRest(a, r)
			continue
		}
		settings, err := a.store.MonitorSettings(a.ctx, srv.ID)
		if err != nil {
			return err
		}
		bot := firstBot(settings.Bot, stays)
		if bot == nil && options.tokenFile == "" && r.messages() {
			switch {
			case errtext.Code(r.bot.err) == codeMonitorNoTelegram:
				r.err = fmt.Errorf("nothing was changed, because the new monitoring could not send messages: %w", r.bot.err)
			case !asks:
				r.err = noBotLeft(srv)
			}
		}
		if r.err != nil {
			fmt.Fprintf(out, "%s: stays as it is: %s\n", srv.Name, errtext.Message(r.err))
			continue
		}
		stack = true
		fmt.Fprintf(out, "%s: the small monitoring takes the place of Prometheus and Grafana.\n", srv.Name)
		names := make([]string, len(r.old.Containers))
		for i, name := range r.old.Containers {
			names[i] = strings.TrimPrefix(name, "xraykeeper-")
		}
		memory := ""
		if r.old.Memory > 0 {
			memory = fmt.Sprintf(" (%s of memory now)", megabytes(r.old.Memory))
		}
		fmt.Fprintf(out, "  Goes:  containers %s%s, with the page of Grafana and the menu of the old bot\n", strings.Join(names, ", "), memory)
		printOldRest(a, r)
		fmt.Fprintln(out, "  Stays: the VPN, which is not restarted, and the saved settings and token")
		switch {
		case options.tokenFile != "":
			fmt.Fprintln(out, "  Messages: through the bot of --token-file")
		case bot != nil:
			fmt.Fprintf(out, "  Messages: through @%s to the chat %s\n", bot.Name, bot.ChatID)
		case r.messages():
			fmt.Fprintln(out, "  Messages: this computer cannot use the token of the old bot; you give it, or the one of another bot, in the next step")
		case asks:
			fmt.Fprintln(out, "  Messages: the old monitoring has no bot; you can connect one in the next step")
		default:
			fmt.Fprintln(out, "  Messages: none, as before")
		}
		if bot != nil && len(r.bot.chats) > 1 {
			fmt.Fprintf(out, "  Chats: the old bot writes to %d chats, the new monitoring only to this one\n", len(r.bot.chats))
		}
		if bot != nil && r.bot.name != "" && r.bot.token != bot.Token && !slices.Contains(unused, "@"+r.bot.name) {
			unused = append(unused, "@"+r.bot.name)
		}
	}
	if !stack {
		return nil
	}
	if len(unused) > 0 {
		fmt.Fprintf(out, "Nothing here needs %s any more afterwards; you can delete old bots with @BotFather.\n", strings.Join(unused, ", "))
	}
	fmt.Fprint(out, `The new one is installed first and sends a test message. When that fails, it is removed and the old one stays.
When the command stops later, run it again with --replace: it goes on from there.
The way back: xraykeeper monitor off <server>, then xraykeeper server monitor up <server>.
Graphs on your own computer: https://github.com/agentram/xraykeeper/blob/main/docs/grafana.md
`)
	if a.dryRun {
		fmt.Fprintln(out, "Nothing was changed.")
	}
	return nil
}

// printOldRest shows what happens to the images and the history.
func printOldRest(a *App, r *replacement) {
	out := a.output()
	if going := r.old.Going(); len(going) > 0 {
		names := make([]string, len(going))
		for i, image := range going {
			names[i] = fmt.Sprintf("%s (%s)", image.Name, megabytes(image.Bytes))
		}
		fmt.Fprintf(out, "  Goes:  images %s\n", strings.Join(names, ", "))
	}
	for _, image := range r.old.Images {
		if why := map[string]string{deploy.ImageUsed: "another container uses it", deploy.ImageFound: "it was there before XrayKeeper", deploy.ImageLocal: "it cannot be downloaded again"}[image.State]; why != "" {
			fmt.Fprintf(out, "  Stays: image %s: %s\n", image.Name, why)
		}
	}
	switch {
	case r.history:
		fmt.Fprintf(out, "  Asked separately: the history, %s\n", historyText(r.old.History))
	case len(r.old.History) > 0:
		fmt.Fprintf(out, "  Stays: the history, %s; --delete-data deletes it, now or later\n", historyText(r.old.History))
	}
}

func historyText(volumes []deploy.OldHistory) string {
	var size int64
	var since time.Time
	for _, volume := range volumes {
		size += volume.MB
		if !volume.Created.IsZero() && (since.IsZero() || volume.Created.Before(since)) {
			since = volume.Created
		}
	}
	if since.IsZero() {
		return fmt.Sprintf("%d MB", size)
	}
	return fmt.Sprintf("%d MB, begun on %s (%d days ago)", size, since.UTC().Format("2006-01-02"), int(time.Since(since).Hours()/24))
}

func megabytes(bytes int64) string { return fmt.Sprintf("%d MB", (bytes+500_000)/1_000_000) }

func firstBot(bots ...*local.MonitorBot) *local.MonitorBot {
	for _, bot := range bots {
		if bot != nil {
			return bot
		}
	}
	return nil
}

// askAboutHistory asks for the volumes of all servers at once, because nothing brings them back.
func (a *App) askAboutHistory(plan *replacePlan, found []model.Server) {
	var lines []string
	for _, srv := range found {
		if r := plan.servers[srv.ID]; r.err == nil && r.history {
			lines = append(lines, fmt.Sprintf("  %s: %s", srv.Name, historyText(r.old.History)))
		}
	}
	if len(lines) == 0 || askYes(a.output(), "The history of Prometheus and Grafana:\n"+strings.Join(lines, "\n")+"\nNothing brings it back, also not the way back to the old monitoring. Delete it?") {
		return
	}
	fmt.Fprintln(a.output(), "The history stays.")
	for _, r := range plan.servers {
		r.history = false
	}
}

// replaceMonitoring turns the new monitoring on and removes the old one, in this order.
func (a *App) replaceMonitoring(srv model.Server, plan *replacePlan, change func(*local.MonitorSettings)) error {
	r := plan.servers[srv.ID]
	if r.err != nil || a.dryRun {
		return r.err
	}
	before, err := a.store.MonitorSettings(a.ctx, srv.ID)
	if err != nil {
		return err
	}
	settings := before
	settings.On = true
	change(&settings)
	if err := checkMonitorSettings(a, srv, settings); err != nil {
		return err
	}
	bot, err := a.monitorBot(settings)
	if err != nil {
		return err
	}
	if bot == nil && r.messages() {
		return noBotLeft(srv)
	}
	lease, release, err := a.lockServer(srv)
	if err != nil {
		return err
	}
	defer release()
	defer a.useContext(lease)()
	look, err := a.lookAtMonitor(srv)
	if err != nil {
		return err
	}
	if err := monitorRefuses(srv, look); err != nil && errtext.Code(err) != codeMonitorOldStack {
		return err
	}
	old, err := a.lookAtOldMonitoring(srv)
	if err != nil {
		return err
	}
	if len(old.Others) == 0 {
		return fmt.Errorf("the Docker of %[1]s shows no containers of the VPN, so nothing was changed; look with `xraykeeper doctor %[1]s` first", srv.Name)
	}

	if err := a.refuseOutdated(srv); err != nil {
		return err
	}
	if err := a.markChange(srv); err != nil {
		return err
	}
	// The old bot asks Telegram for messages until it is gone, and Telegram gives them to only one of both. See
	// buttonsWait for the rest.
	quiet := settings
	if !look.Remote {
		quiet.Remote, quiet.Links = false, false
	}
	err = a.installMonitor(srv, quiet, look, nil)
	if err == nil && bot != nil {
		if code, reason := a.sendTest(srv); code != "" {
			err = &detailedError{code: code, detail: errors.New("no test message: " + reason)}
		}
	}
	if err == nil {
		err = a.store.SaveMonitorSettings(a.ctx, srv.ID, quiet)
	}
	if err != nil {
		return a.undoNewMonitor(srv, before, firstBot(before.Bot, plan.shared), look, err)
	}
	plan.worked = true
	if bot != nil {
		fmt.Fprintf(a.output(), "%s: the new monitoring is on, and its test message was sent\n", srv.Name)
	} else {
		fmt.Fprintf(a.output(), "%s: the new monitoring is on, without messages\n", srv.Name)
	}

	unfinished := func(err error) error { return unfinishedReplace(srv, r, settings, err) }
	if _, err := a.changeOldMonitoring(srv, "monitor.old.remove", deploy.RemoveOldMonitoringCommand(r.old.Containers, r.history)); err != nil {
		return unfinished(err)
	}
	after, err := a.lookAtOldMonitoring(srv)
	if err != nil {
		return unfinished(err)
	}
	if len(after.Containers) > 0 {
		return unfinished(fmt.Errorf("still there: %s", strings.Join(after.Containers, ", ")))
	}
	vpn := "the ones of the VPN are the same as before"
	for _, name := range slices.Sorted(maps.Keys(old.Others)) {
		same, now := old.Others[name], after.Others[name]
		restarted := same.Started != now.Started
		same.Started = now.Started
		if now != same {
			return unfinished(fmt.Errorf("the container %s is not the same as before, which this command does not do; look with `xraykeeper doctor %s` first", name, srv.Name))
		}
		if restarted {
			vpn = name + " restarted meanwhile, which this command does not do"
		}
	}
	fmt.Fprintf(a.output(), "%s: the containers of the old monitoring are removed, and %s\n", srv.Name, vpn)
	if err := a.removeOldRest(srv, r, after); err != nil {
		return unfinished(err)
	}
	return nil
}

// untilSignal lets a signal end the steps of a replacement, so that the way back still runs. The result ends that.
func (a *App) untilSignal(plan *replacePlan) func() {
	signals := stopSignals()
	if a.dryRun || !plan.replaces() || len(signals) == 0 {
		return func() {}
	}
	ctx, stop := signal.NotifyContext(a.ctx, signals...)
	back := a.useContext(ctx)
	return func() { back(); stop() }
}

// buttonsWait returns the change without the buttons, and why, while an old bot asks Telegram for the messages of the
// same bot: Telegram gives them to only one program.
func (a *App) buttonsWait(srv model.Server, plan *replacePlan, change func(*local.MonitorSettings)) (func(*local.MonitorSettings), error) {
	before, err := a.store.MonitorSettings(a.ctx, srv.ID)
	after := before
	change(&after)
	if err != nil || !after.Remote || before.Remote || a.dryRun || a.internal {
		return change, err
	}
	bot, err := a.monitorBot(after)
	if err != nil || bot == nil {
		return change, err
	}
	old, err := a.oldBotLeft(plan, bot.Token)
	if err != nil || old == "" {
		return change, err
	}
	why := fmt.Errorf("the buttons of %[1]s are not on, because the old monitoring of %[2]s perhaps still uses @%[3]s, and Telegram gives the presses to only one program. Run `xraykeeper monitor on %[2]s --replace` first, then `xraykeeper monitor on %[1]s%[4]s`", srv.Name, old, bot.Name, buttonFlags(after))
	return func(settings *local.MonitorSettings) {
			change(settings)
			settings.Remote, settings.Links = false, false
		},
		partialError{&detailedError{code: codeMonitorBotInUse, detail: why}}
}

// oldBotLeft names a server whose old monitoring uses the bot, or that does not say so.
func (a *App) oldBotLeft(plan *replacePlan, token string) (string, error) {
	servers, err := a.store.ListServers(a.ctx)
	if err != nil {
		return "", err
	}
	for _, srv := range servers {
		r := plan.servers[srv.ID]
		saved, _, err := a.store.DeploySettings(a.ctx, srv.ID)
		if err != nil {
			return "", err
		}
		settings, err := a.store.MonitorSettings(a.ctx, srv.ID)
		if err != nil {
			return "", err
		}
		// A server with the small monitoring lost its old bot, unless this command says something else.
		if r == nil && (settings.On || !srv.Enabled || srv.LastDeployAt == nil) || saved.Values[setBotToken] != token && (r == nil || r.old.TokenHash != deploy.TokenHash(token)) {
			continue
		}
		if look, err := a.lookAtMonitor(srv); err != nil || look.NoDocker || slices.Contains(look.OldStack, telegramBotService) {
			return srv.Name, nil
		}
	}
	return "", nil
}

// buttonsAfterReplace turns on the buttons that waited for the old bot.
func (a *App) buttonsAfterReplace(srv model.Server, r *replacement, change func(*local.MonitorSettings)) error {
	settings, err := a.store.MonitorSettings(a.ctx, srv.ID)
	if err != nil {
		return err
	}
	before := settings.Remote
	if change(&settings); before || !settings.Remote {
		return nil
	}
	if err := a.monitorOn(srv, change); err != nil {
		return unfinishedReplace(srv, r, settings, err)
	}
	return nil
}

func buttonFlags(settings local.MonitorSettings) string {
	switch {
	case settings.Links:
		return " --remote --links"
	case settings.Remote:
		return " --remote"
	}
	return ""
}

// undoNewMonitor takes the new monitoring back after it did not work. The old one was not touched. One that was there
// before this command stays, with the settings from before when this computer has them.
func (a *App) undoNewMonitor(srv model.Server, before local.MonitorSettings, bot *local.MonitorBot, look deploy.MonitorLook, cause error) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(a.ctx), replaceUndoTimeout)
	defer cancel()
	defer a.useContext(ctx)()
	switch {
	case before.On:
		err := error(nil)
		if bot == nil { // a renewal without a bot would refuse to end the messages of the new one
			_, err = deploy.RemoveMonitor(a.ctx, a.newRunner("monitor.off"), sshFromServer(srv))
		}
		if err == nil {
			look, err = a.lookAtMonitor(srv)
		}
		if err == nil {
			err = a.installMonitorWith(srv, before, bot, look, nil)
		}
		if err != nil {
			return fmt.Errorf("the monitoring of %s could not be changed, and the old one goes on: %w. Its settings from before could not be brought back: %w", srv.Name, cause, err)
		}
	case look.Installed():
		return fmt.Errorf("the small monitoring was on %s before and stays, and the old one goes on: %w. `xraykeeper monitor off %s` removes the small one", srv.Name, cause, srv.Name)
	default:
		if _, err := deploy.RemoveMonitor(a.ctx, a.newRunner("monitor.off"), sshFromServer(srv)); err != nil {
			return fmt.Errorf("the new monitoring of %[1]s does not work, and the old one goes on: %[2]w. The new one could not be removed: %[3]w; run `xraykeeper monitor off %[1]s`", srv.Name, cause, err)
		}
	}
	return fmt.Errorf("the new monitoring of %s does not work, so it was taken back and the old one goes on: %w", srv.Name, cause)
}

// unfinishedReplace names the command that goes on: the new monitoring works, and something of the old one is left.
func unfinishedReplace(srv model.Server, r *replacement, settings local.MonitorSettings, cause error) error {
	again := "xraykeeper monitor on " + srv.Name + " --replace" + buttonFlags(settings)
	if r.history {
		again += " --delete-data"
	}
	return partialError{fmt.Errorf("the new monitoring of %s works, but not everything of the old one is gone: %w. Run `%s`; it goes on from there", srv.Name, cause, again)}
}

// removeOldRest removes the images that the plan named and that still nobody else needs, and the history when the
// operator said so. now is the server without the old containers.
func (a *App) removeOldRest(srv model.Server, r *replacement, now deploy.OldMonitoring) error {
	images := slices.DeleteFunc(now.Going(), func(i deploy.OldMonitoringImage) bool {
		return !slices.ContainsFunc(r.old.Going(), func(planned deploy.OldMonitoringImage) bool { return planned.ID == i.ID })
	})
	if len(images) > 0 {
		out, err := a.changeOldMonitoring(srv, "monitor.old.images", deploy.RemoveOldImagesCommand(images))
		if err != nil {
			return err
		}
		gone := deploy.RemovedOldImages(images, out)
		var size int64
		for _, image := range gone {
			size += image.Bytes
		}
		fmt.Fprintf(a.output(), "%s: %d of %d images of the old monitoring are removed (%s)\n", srv.Name, len(gone), len(images), megabytes(size))
		for _, image := range images {
			if !slices.ContainsFunc(gone, func(i deploy.OldMonitoringImage) bool { return i.ID == image.ID }) {
				fmt.Fprintf(a.output(), "%s: image %s stays, because Docker says that something else needs it\n", srv.Name, image.Name)
			}
		}
	}
	if r.history {
		if _, err := a.changeOldMonitoring(srv, "monitor.old.history", deploy.RemoveOldHistoryCommand()); err != nil {
			return fmt.Errorf("the history could not be deleted: %w", err)
		}
		fmt.Fprintf(a.output(), "%s: the history of Prometheus and Grafana is deleted\n", srv.Name)
	}
	return nil
}

// removeOldLeftovers ends a replacement whose containers are gone already.
func (a *App) removeOldLeftovers(srv model.Server, r *replacement) error {
	if r == nil || a.dryRun {
		return nil
	}
	lease, release, err := a.lockServer(srv)
	if err != nil {
		return err
	}
	defer release()
	defer a.useContext(lease)()
	settings, err := a.store.MonitorSettings(a.ctx, srv.ID)
	if err != nil {
		return err
	}
	now, err := a.lookAtOldMonitoring(srv)
	if err == nil && len(now.Containers) > 0 {
		err = errors.New("somebody started it again")
	}
	if err == nil {
		err = a.removeOldRest(srv, r, now)
	}
	if err != nil {
		return unfinishedReplace(srv, r, settings, err)
	}
	return nil
}

// forgetBotOf takes back a bot that this command saved when no server uses it in the end.
func (a *App) forgetBotOf(plan *replacePlan) {
	if a.dryRun || plan.worked || !plan.replaces() {
		return
	}
	defer a.useContext(context.WithoutCancel(a.ctx))()
	if err := a.saveSharedBot(nil); err != nil {
		a.warn("workspace", "warning: the token of the bot is still saved here: %v", err)
	}
}

// checkOldMonitoring tells that a lighter monitoring exists. It is a note: the old one works. Beside the small one it
// is what a replacement left.
func (a *App) checkOldMonitoring(srv model.Server, small bool) doctor.Check {
	if small {
		return doctor.Check{Name: oldMonitoringCheckName, Status: doctor.StatusWarn, Message: "containers of Prometheus and Grafana are left beside the small monitoring",
			Hint: fmt.Sprintf("Run `xraykeeper monitor on %s --replace`. It goes on from there.", srv.Name)}
	}
	memory := ""
	if old, err := a.lookAtOldMonitoringFor(srv, 15*time.Second); err == nil && old.Memory > 0 {
		memory = " and uses " + megabytes(old.Memory) + " of memory"
	}
	return doctor.Check{Name: oldMonitoringCheckName, Status: doctor.StatusPass,
		Message: fmt.Sprintf("Prometheus with Grafana is on this server%s; `xraykeeper monitor on %s` shows a plan to put the small monitoring in its place", memory, srv.Name)}
}
