package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"xraykeeper/internal/deploy"
	"xraykeeper/internal/doctor"
	"xraykeeper/internal/errtext"
	"xraykeeper/internal/logx"
	"xraykeeper/internal/model"
	"xraykeeper/internal/monitor"
	"xraykeeper/internal/ssh"
	"xraykeeper/internal/store/local"
	"xraykeeper/internal/subscription"
)

const (
	monitorCheckName = "Problems found by the monitoring"

	codeMonitorOldStack    = "MONITOR_OLD_STACK"
	codeMonitorNoDocker    = "MONITOR_NO_DOCKER"
	codeMonitorNoSystemd   = "MONITOR_NO_SYSTEMD"
	codeMonitorNotDeployed = "MONITOR_NOT_DEPLOYED"
	codeMonitorOn          = "MONITOR_ON"
)

// monitorSilent is after how long without a sign of life the service does not work. It saves its state
// every minute; five missed rounds are the same as for the facts of the timer.
const monitorSilent = monitor.Silent

// monitorCmd builds `monitor`: the small service that finds problems on the server itself.
func (a *App) monitorCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "monitor",
		Short: "Let servers find problems by themselves",
		Long: `Let servers find problems by themselves.

A small service on the server looks every minute whether Xray answers, the containers run, and the memory,
the disk, the certificate and the monthly traffic are fine. It needs no container and opens no port. With a
Telegram bot it sends a message when a problem begins and when it is over.`,
	}
	cmd.AddCommand(a.monitorOnCmd(), a.monitorOffCmd(), a.monitorStatusCmd(), a.monitorTestCmd(), a.monitorMuteCmd(), a.monitorTokenCmd())
	return cmd
}

func (a *App) monitorOnCmd() *cobra.Command {
	var all, repair, noRepair bool
	var buttons buttonOptions
	var set []string
	var heartbeat string
	var bot botOptions
	var replace replaceOptions
	cmd := &cobra.Command{
		Use:   "on <server> [server...]",
		Short: "Install the monitoring on servers, or change its limits",
		Long: `Install the monitoring on servers, or change its limits.

The first time it asks for the token of a Telegram bot from @BotFather and shows a link that connects your chat;
without a token the server only looks. The bot is for all servers.

The server also restarts a service of XrayKeeper that runs but does not answer, three times in six hours at
most. It never restarts itself. --no-repair turns that off, --repair turns it on again.

--remote puts a menu into your chat with the bot: status, services, traffic, and restarts. With --links it also shows the
people and sends their links, so names and links pass through Telegram. Both are off by default.

On a server with Prometheus and Grafana it shows a plan and asks before it takes their place: they go only after
the new monitoring has sent a message. --dry-run shows the plan and changes nothing.

Running it again repairs the monitoring and keeps its settings. --set changes a limit, for example --set disk=20
or --set xray-for=5m; --set disk=default takes the change back. The limits are:

` + limitList(),
		Example: "  xraykeeper monitor on main\n  xraykeeper monitor on --all --set disk=20\n  xraykeeper monitor on main --heartbeat https://hc-ping.com/<id>",
		Args:    a.serversOrAll(&all),
		RunE: func(cmd *cobra.Command, args []string) error {
			changes, err := parseLimits(set)
			if err != nil {
				return usageError{err}
			}
			if err := bot.check(); err != nil {
				return err
			}
			beat := cmd.Flags().Changed("heartbeat")
			if heartbeat == "none" {
				heartbeat = ""
			} else if beat {
				if err := monitor.CheckHeartbeat(heartbeat); err != nil {
					return usageError{err}
				}
			}
			servers, err := a.monitorTargets(args, all)
			if err != nil {
				return err
			}
			if beat && heartbeat != "" && len(servers) > 1 {
				return usagef("every server needs an address of its own for the signs of life; turn them on one after another")
			}
			if err := buttons.check(); err != nil {
				return err
			}
			plain := len(set) == 0 && !repair && !noRepair && !beat
			return a.monitorOnServers(servers, bot, plain, buttons, replace, func(settings *local.MonitorSettings) {
				changeLimits(settings, changes)
				buttons.change(settings)
				if repair || noRepair {
					settings.NoRepair = noRepair
				}
				if beat {
					settings.Heartbeat = heartbeat
				}
			})
		},
	}
	cmd.Flags().BoolVar(&all, "all", false, "Every server in use")
	cmd.Flags().BoolVar(&noRepair, "no-repair", false, "Only report a service that hangs, do not restart it")
	cmd.Flags().BoolVar(&repair, "repair", false, "Restart a service that hangs (the default), after --no-repair")
	cmd.MarkFlagsMutuallyExclusive("repair", "no-repair")
	cmd.Flags().StringVar(&heartbeat, "heartbeat", "", "Address (https) that gets a sign of life every 5 minutes while Xray answers; none turns it off")
	bot.register(cmd)
	buttons.register(cmd)
	replace.register(cmd)
	cmd.Flags().StringArrayVar(&set, "set", nil, "Change a limit: <limit>=<value>; can be repeated")
	onlyInTerminal(cmd)
	return cmd
}

// buttonOptions are the flags about orders from the chat.
type buttonOptions struct{ remote, noRemote, links, noLinks bool }

func (o *buttonOptions) register(cmd *cobra.Command) {
	cmd.Flags().BoolVar(&o.remote, "remote", false, "A menu in the chat: status, services, traffic, restarts")
	cmd.Flags().BoolVar(&o.noRemote, "no-remote", false, "No buttons in the chat (the default), after --remote")
	cmd.Flags().BoolVar(&o.links, "links", false, "With --remote: also the people, with link and QR code")
	cmd.Flags().BoolVar(&o.noLinks, "no-links", false, "No links through the chat (the default), after --links")
}

func (o buttonOptions) check() error {
	switch {
	case o.remote && o.noRemote, o.links && o.noLinks:
		return usagef("a button cannot be turned on and off at once")
	case o.links && !o.remote:
		return usagef("--links needs --remote")
	}
	return nil
}

func (o buttonOptions) change(settings *local.MonitorSettings) {
	settings.Remote = (settings.Remote || o.remote) && !o.noRemote
	settings.Links = settings.Remote && (settings.Links || o.links) && !o.noLinks
}

func (a *App) monitorOffCmd() *cobra.Command {
	var all bool
	cmd := &cobra.Command{
		Use:   "off <server> [server...]",
		Short: "Remove the monitoring from servers",
		Long:  "Remove the monitoring from servers. With --all this computer also forgets the token of the Telegram bot.",
		Args:  a.serversOrAll(&all),
		RunE: func(_ *cobra.Command, args []string) error {
			err := a.eachMonitored(args, all, a.monitorOff)
			if all && errtext.Code(err) == "NO_ENABLED_SERVERS" {
				err = nil // the last server is gone, and the token of the bot is still here
			}
			if err != nil || !all || a.dryRun {
				return err
			}
			return a.forgetBot()
		},
	}
	cmd.Flags().BoolVar(&all, "all", false, "Every server in use")
	onlyInTerminal(cmd)
	return cmd
}

// onlyInTerminal keeps the options of a command out of the Desk.
func onlyInTerminal(cmd *cobra.Command) {
	cmd.Flags().VisitAll(func(flag *pflag.Flag) { markFlag(cmd, flag.Name, terminalFlag) })
}

func (a *App) monitorStatusCmd() *cobra.Command {
	var all bool
	cmd := &cobra.Command{
		Use:   "status [server...]",
		Short: "Show the open problems of servers",
		Long:  "Show the open problems of the named servers, or of every server in use. Nothing is changed.",
		RunE: func(_ *cobra.Command, args []string) error {
			if all && len(args) > 0 {
				return usagef("name the servers or pass --all")
			}
			servers, err := a.monitorTargets(args, len(args) == 0)
			if err != nil {
				return err
			}
			jobs := make([]func() monitorStatus, len(servers))
			for i, srv := range servers {
				jobs[i] = func() monitorStatus { return a.monitorStatusOf(srv) }
			}
			rows := runReadOnly(a.ctx, jobs)
			if a.show(map[string]any{"servers": rows}) {
				return nil
			}
			if a.internal {
				a.sharedData, err = json.Marshal(map[string]any{"servers": rows})
				return err
			}
			for _, row := range rows {
				fmt.Fprint(a.output(), row.text())
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&all, "all", false, "Every server in use; the default without names")
	return cmd
}

func (a *App) serversOrAll(all *bool) cobra.PositionalArgs {
	return func(_ *cobra.Command, args []string) error {
		if a.internal && len(args) != 1 {
			return usagef("an operation of the Desk is for one server")
		}
		if *all == (len(args) > 0) {
			return usagef("name the servers or pass --all")
		}
		return nil
	}
}

// limitList is the table of the help text. Limits that explain themselves have no text.
func limitList() string {
	var b strings.Builder
	for _, limit := range monitor.AllLimits {
		value := limit.Default
		if value != "" && limit.Unit != monitor.Duration {
			value += " " + string(limit.Unit)
		}
		fmt.Fprintf(&b, "  %-22s %-12s %s\n", limit.Name, value, limit.Text)
	}
	return strings.TrimRight(b.String(), "\n")
}

// parseLimits reads the values of --set. An empty value stands for the default.
func parseLimits(set []string) (map[string]string, error) {
	changes := map[string]string{}
	for _, pair := range set {
		name, value, found := strings.Cut(pair, "=")
		name, value = strings.TrimSpace(name), strings.TrimSpace(value)
		if !found || value == "" {
			return nil, fmt.Errorf("--set %s is not <limit>=<value>", pair)
		}
		if value == "default" {
			value = ""
		}
		known := slices.ContainsFunc(monitor.AllLimits, func(l monitor.Limit) bool { return l.Name == name })
		if value != "" || !known {
			if err := monitor.CheckLimit(name, value); err != nil {
				return nil, err
			}
		}
		changes[name] = value
	}
	return changes, nil
}

// monitorTargets returns the named servers, or every server in use where XrayKeeper is installed.
func (a *App) monitorTargets(names []string, all bool) ([]model.Server, error) {
	var servers []model.Server
	if !all {
		for _, name := range names {
			srv, err := a.store.GetServerByName(a.ctx, name)
			if err != nil {
				return nil, err
			}
			if !slices.ContainsFunc(servers, func(s model.Server) bool { return s.ID == srv.ID }) {
				servers = append(servers, *srv)
			}
		}
		return servers, nil
	}
	list, err := a.store.ListServers(a.ctx)
	if err != nil {
		return nil, err
	}
	for _, srv := range list {
		if srv.Enabled && srv.LastDeployAt != nil {
			servers = append(servers, srv)
		}
	}
	if len(servers) == 0 {
		return nil, &detailedError{code: "NO_ENABLED_SERVERS", detail: errors.New("no server in use has XrayKeeper installed")}
	}
	return servers, nil
}

// eachMonitored changes one server after another. A server that fails does not stop the others.
func (a *App) eachMonitored(names []string, all bool, change func(model.Server) error) error {
	servers, err := a.monitorTargets(names, all)
	if err != nil {
		return err
	}
	return a.eachServer(servers, change)
}

func (a *App) eachServer(servers []model.Server, change func(model.Server) error) error {
	var failed []error
	for _, srv := range servers {
		if err := change(srv); err != nil {
			if len(servers) == 1 {
				return err
			}
			failed = append(failed, fmt.Errorf("%s: %w", srv.Name, err))
		}
	}
	if len(failed) == 0 {
		return nil
	}
	err := &detailedError{code: errtext.Code(failed[0]), detail: errors.Join(failed...)}
	if len(failed) < len(servers) {
		return partialError{err}
	}
	return err
}

// changeLimits puts the values of --set into the settings.
func changeLimits(settings *local.MonitorSettings, changes map[string]string) {
	settings.Limits = maps.Clone(settings.Limits)
	for name, value := range changes {
		if value == "" {
			delete(settings.Limits, name)
			continue
		}
		if settings.Limits == nil {
			settings.Limits = map[string]string{}
		}
		settings.Limits[name] = value
	}
}

// monitorOnServers asks for the bot when there is none, and installs the monitoring. Without a way to Telegram the
// servers still look and repair, and the command fails.
func (a *App) monitorOnServers(servers []model.Server, options botOptions, plain bool, buttons buttonOptions, replace replaceOptions, change func(*local.MonitorSettings)) error {
	shared, err := a.store.MonitorSettings(a.ctx, local.AllServers)
	if err != nil {
		return err
	}
	if options.tokenFile != "" && shared.Bot != nil {
		token, err := readTokenFile(options.tokenFile)
		if err != nil || strings.TrimSpace(token) != shared.Bot.Token || options.chat != "" && options.chat != shared.Bot.ChatID {
			return usagef("there is a bot already; `xraykeeper monitor token --all` changes it, and `xraykeeper monitor token <server>` gives one server its own")
		}
		options = botOptions{} // the same command again, after a step that failed
	}
	if options.tokenFile == "" && options.chat != "" {
		return usagef("--chat-id needs --token-file")
	}
	plan, err := a.planReplace(servers, shared.Bot, replace, options)
	if err != nil || plan.stop {
		return err
	}
	if shared.Bot == nil {
		defer a.forgetBotOf(plan)
	}
	if plan.bot != nil && !a.dryRun {
		if err := a.saveSharedBot(plan.bot); err != nil {
			return err
		}
		shared.Bot = plan.bot
	}
	wanted, first := options.tokenFile != "", map[int64]bool{}
	for _, srv := range servers {
		settings, err := a.store.MonitorSettings(a.ctx, srv.ID)
		if err != nil {
			return err
		}
		first[srv.ID] = !settings.On
		wanted = wanted || shared.Bot == nil && settings.Bot == nil && (first[srv.ID] || plain) && !a.internal && canAsk()
	}
	connected, noMessages := false, error(nil)
	if wanted && !a.dryRun {
		// A server that cannot have the monitoring must not cost the operator the questions first.
		var able []model.Server
		for _, srv := range servers {
			if r := plan.servers[srv.ID]; r.replaces() {
				if r.err == nil {
					able = append(able, srv)
				}
			} else if look, err := a.lookAtMonitor(srv); err == nil && monitorRefuses(srv, look) == nil {
				able = append(able, srv)
			}
		}
		if len(able) > 0 {
			bot, err := a.connectBot(able, options, plan.oldChats, "A Telegram bot can write to you when something breaks and when it is over. Make one with @BotFather.\nToken of the bot (not shown; Enter: no messages): ")
			switch {
			case errtext.Code(err) == codeMonitorNoTelegram, errtext.Code(err) == codeMonitorNoChat:
				noMessages = err
			case err != nil:
				return err
			case bot != nil:
				if err := a.saveSharedBot(bot); err != nil {
					return err
				}
				connected = true
			}
			if connected && len(servers) == 1 && options.tokenFile == "" {
				if address := a.askHeartbeat(); address != "" {
					given := change
					change = func(settings *local.MonitorSettings) { given(settings); settings.Heartbeat = address }
				}
			}
		}
	}
	if noMessages != nil && buttons.remote { // the rest is worth having
		given := change
		change = func(settings *local.MonitorSettings) { given(settings); settings.Remote, settings.Links = false, false }
	}
	if noMessages == nil && !a.dryRun && options.tokenFile == "" && buttons == (buttonOptions{}) && a.wantsButtons(servers, first, connected) {
		given := change
		change = func(settings *local.MonitorSettings) { given(settings); settings.Remote = true }
	}
	turnOn := func(srv model.Server, change func(*local.MonitorSettings)) error {
		if err := a.monitorOn(srv, change); err != nil || a.dryRun {
			return err
		}
		plan.worked = true
		if !first[srv.ID] && !connected {
			return nil
		}
		if a.needMonitor(srv, true) != nil {
			return nil // no bot
		}
		if err := a.testMonitor(srv); err != nil {
			return partialError{err}
		}
		return nil
	}
	defer a.untilSignal(plan)()
	// First, because an old bot takes the presses away from the buttons of every server with the same bot.
	replaced := map[int64]error{}
	for _, srv := range servers {
		if plan.servers[srv.ID].replaces() {
			replaced[srv.ID] = a.replaceMonitoring(srv, plan, change)
		}
	}
	err = a.eachServer(servers, func(srv model.Server) error {
		r := plan.servers[srv.ID]
		if err := replaced[srv.ID]; err != nil || r.replaces() && a.dryRun {
			return err
		}
		change, wait := a.buttonsWait(srv, plan, change)
		if r.replaces() {
			if wait != nil {
				return wait
			}
			return a.buttonsAfterReplace(srv, r, change)
		}
		if err := turnOn(srv, change); err != nil {
			return err
		}
		if err := a.removeOldLeftovers(srv, r); err != nil {
			return err
		}
		return wait
	})
	if err == nil && noMessages != nil {
		return partialError{&detailedError{code: errtext.Code(noMessages), detail: fmt.Errorf("the monitoring is on, but without messages: %w; try `xraykeeper monitor token --all` later", noMessages)}}
	}
	return err
}

// wantsButtons offers the buttons once: when the bot is new, or the monitoring of a server is.
func (a *App) wantsButtons(servers []model.Server, first map[int64]bool, connected bool) bool {
	if a.internal || !canAsk() {
		return false
	}
	asked := false
	for _, srv := range servers {
		settings, err := a.store.MonitorSettings(a.ctx, srv.ID)
		if err != nil || a.needButtonChat(srv, settings) != nil {
			return false
		}
		asked = asked || !settings.Remote && (connected || first[srv.ID])
	}
	return asked && askYes(a.output(), "A menu in the chat shows the state and restarts the VPN or the whole server when you have only your phone. Whoever can open\nyour Telegram can press them too. Turn them on?")
}

// askHeartbeat asks once for the address of the signs of life.
func (a *App) askHeartbeat() string {
	for {
		address := ask(a.output(), "A server that is off cannot write. A service like healthchecks.io can: it misses the signs of life. It learns the\naddress of the server and when it works.\nAddress for the signs of life (Enter: none): ")
		if address == "" {
			return ""
		}
		err := monitor.CheckHeartbeat(address)
		if err == nil {
			return address
		}
		fmt.Fprintln(a.output(), err)
	}
}

// forgetBot deletes the token here when no server uses it any more.
func (a *App) forgetBot() error {
	servers, err := a.store.ListServers(a.ctx)
	if err != nil {
		return err
	}
	for _, srv := range servers {
		if settings, err := a.store.MonitorSettings(a.ctx, srv.ID); err != nil || settings.On {
			return err
		}
	}
	shared, err := a.store.MonitorSettings(a.ctx, local.AllServers)
	if err != nil || shared.Bot == nil {
		return err
	}
	if err := a.saveSharedBot(nil); err != nil {
		return err
	}
	fmt.Fprintf(a.output(), "This computer forgot the token of @%s. You can delete the bot with @BotFather.\n", shared.Bot.Name)
	return nil
}

// monitorRefuses says why a server cannot have the monitoring.
func monitorRefuses(srv model.Server, look deploy.MonitorLook) error {
	switch {
	case !look.Systemd:
		return &detailedError{code: codeMonitorNoSystemd, detail: fmt.Errorf("%s does not use systemd, which the monitoring needs", srv.Name)}
	case !look.Deployed:
		return &detailedError{code: codeMonitorNotDeployed, detail: fmt.Errorf("XrayKeeper is not installed on %s; run `xraykeeper server init %s` first", srv.Name, srv.Name)}
	case look.NoDocker && !look.Installed():
		return &detailedError{code: codeMonitorNoDocker, detail: fmt.Errorf("the Docker of %s does not answer, so nobody knows whether the monitoring with Prometheus is there, and nothing was changed; look with `xraykeeper doctor %s` first", srv.Name, srv.Name)}
	case len(look.OldStack) > 0:
		return &detailedError{code: codeMonitorOldStack, detail: fmt.Errorf("%s still has the monitoring with Prometheus and Grafana, and both together are too much for a small server; `xraykeeper monitor on %s` in a terminal shows a plan and replaces it, and --replace does it without a question", srv.Name, srv.Name)}
	}
	return nil
}

func (a *App) monitorOn(srv model.Server, change func(*local.MonitorSettings)) error {
	settings, err := a.store.MonitorSettings(a.ctx, srv.ID)
	if err != nil {
		return err
	}
	settings.On = true
	change(&settings)
	if err := checkMonitorSettings(a, srv, settings); err != nil {
		return err
	}
	if a.dryRun {
		fmt.Fprintf(a.output(), "%s: would install or renew the monitoring. Nothing was changed.\n", srv.Name)
		return nil
	}
	lease, release, err := a.lockServer(srv)
	if err != nil {
		return err
	}
	defer release()
	defer a.useContext(lease)()
	// Another computer could have turned the buttons off.
	if err := a.refuseOutdated(srv); err != nil {
		return err
	}
	look, err := a.lookAtMonitor(srv)
	if err != nil {
		return err
	}
	if err := monitorRefuses(srv, look); err != nil {
		return err
	}
	if err := a.installMonitor(srv, settings, look, a.markChange); err != nil {
		return err
	}
	if err := a.store.SaveMonitorSettings(a.ctx, srv.ID, settings); err != nil {
		return err
	}
	fmt.Fprintf(a.output(), "%s: the monitoring is on. See the problems with `xraykeeper monitor status %s`.\n", srv.Name, srv.Name)
	if settings.Remote && !look.Remote {
		fmt.Fprintf(a.output(), "%s: the message with the buttons comes into the chat within a minute.\n", srv.Name)
	}
	return nil
}

func checkMonitorSettings(a *App, srv model.Server, settings local.MonitorSettings) error {
	if _, err := monitor.NewLimits(settings.Limits); err != nil {
		return usageError{err}
	}
	if settings.Remote {
		return a.needButtonChat(srv, settings)
	}
	return nil
}

func (a *App) monitorOff(srv model.Server) error {
	if a.dryRun {
		fmt.Fprintf(a.output(), "%s: would remove the monitoring. Nothing was changed.\n", srv.Name)
		return nil
	}
	lease, release, err := a.lockServer(srv)
	if err != nil {
		return err
	}
	defer release()
	defer a.useContext(lease)()
	if err := a.refuseOutdated(srv); err != nil {
		return err
	}
	if err := a.markChange(srv); err != nil {
		return err
	}
	linkInChat, err := deploy.RemoveMonitor(a.ctx, a.newRunner("monitor.off"), sshFromServer(srv))
	if err != nil {
		return err
	}
	a.warnLinkInChat(srv, linkInChat)
	if err := a.store.ClearMonitorSettings(a.ctx, srv.ID); err != nil {
		return err
	}
	fmt.Fprintf(a.output(), "%s: the monitoring is removed\n", srv.Name)
	return nil
}

func (a *App) warnLinkInChat(srv model.Server, linkInChat bool) {
	if linkInChat {
		a.warn(srv.Name, "warning: the bot of %s sent the link of a person in the last minutes and could not delete it. Delete that message in the chat", srv.Name)
	}
}

// lookAtMonitor asks the server what it has. It changes nothing.
func (a *App) lookAtMonitor(srv model.Server) (deploy.MonitorLook, error) {
	res, err := a.execRemote(a.reading("monitor.look"), sshFromServer(srv), 25*time.Second, withRemoteTimeout(15, deploy.LookAtMonitorCommand()))
	if err != nil {
		return deploy.MonitorLook{}, err
	}
	return deploy.ParseMonitorLook(res.Stdout)
}

// installMonitor copies the program and its configuration, unless the server has exactly these already. record
// notes the change on the server first; nil when a deploy did.
func (a *App) installMonitor(srv model.Server, settings local.MonitorSettings, look deploy.MonitorLook, record func(model.Server) error) error {
	bot, err := a.monitorBot(settings)
	if err != nil {
		return err
	}
	return a.installMonitorWith(srv, settings, bot, look, record)
}

func (a *App) installMonitorWith(srv model.Server, settings local.MonitorSettings, bot *local.MonitorBot, look deploy.MonitorLook, record func(model.Server) error) error {
	program, err := a.ensureMonitorBinary(srv)
	if err != nil {
		return err
	}
	config, token := monitor.Config{Label: monitorLabel(srv), Set: settings.Limits, NoRepair: settings.NoRepair, Heartbeat: settings.Heartbeat, Remote: settings.Remote, Links: settings.Links}, ""
	if bot != nil {
		config.ChatID, token = bot.ChatID, bot.Token
	} else if look.State != nil && look.State.Messages != nil {
		return &detailedError{code: codeMonitorNoBot, detail: fmt.Errorf("%[1]s sends messages with a Telegram bot that this computer does not know, and would send no more, so nothing was changed. Give the token of the bot with `xraykeeper monitor on %[1]s --token-file <file>`; for a server without messages run `xraykeeper monitor off %[1]s` first", srv.Name)}
	}
	if settings.Links {
		state, err := a.store.ServerDeployState(a.ctx, srv.ID)
		if err != nil {
			return err
		}
		config.Undeployed = state.Deploy == model.DeployPending
	}
	pkg, err := deploy.PackMonitor(program, config, token, srv)
	if err != nil {
		return err
	}
	defer pkg.Remove()
	if !look.Runs || look.Repairs == settings.NoRepair || look.Remote != settings.Remote || look.Links != settings.Links || look.Mark != pkg.Mark {
		if record != nil {
			if err := record(srv); err != nil {
				return err
			}
		}
		linkInChat, err := deploy.InstallMonitor(a.ctx, a.newRunner("monitor.on"), sshFromServer(srv), pkg)
		if err != nil {
			return err
		}
		a.warnLinkInChat(srv, linkInChat)
	}
	a.sendAddresses(srv, settings)
	return nil
}

// sendAddresses gives a server with the button for links the present addresses of the subscriptions of its people.
// Without them the bot sends the plain link and says so, so a problem is only named.
func (a *App) sendAddresses(srv model.Server, settings local.MonitorSettings) {
	if a.dryRun || !settings.On || !settings.Links {
		return
	}
	err := func() error {
		delivers, err := a.store.SubscriptionDelivery(a.ctx, srv.ID)
		if err != nil {
			return err
		}
		if !delivers { // any more
			_, err := a.execRemote(a.newRunner("monitor.addresses"), sshFromServer(srv), 30*time.Second, deploy.RemoveAddressesCommand)
			return err
		}
		addresses, err := a.subscriptionAddresses(srv)
		if err != nil {
			return err
		}
		dir, err := os.MkdirTemp("", "xraykeeper-addresses-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(dir)
		raw, err := json.Marshal(addresses)
		if err != nil {
			return err
		}
		file := filepath.Join(dir, "addresses.json")
		if err := os.WriteFile(file, raw, 0o600); err != nil {
			return err
		}
		return deploy.SendAddresses(a.ctx, a.newRunner("monitor.addresses"), sshFromServer(srv), file)
	}()
	if err != nil {
		a.warn(srv.Name, "warning: the button for links does not have the present addresses of subscriptions: %v. Try `xraykeeper monitor on %s`", err, srv.Name)
	}
}

// subscriptionAddresses returns the addresses for the people of one server. An empty one is not known here.
func (a *App) subscriptionAddresses(srv model.Server) (map[string]string, error) {
	out := map[string]string{}
	store, err := subscription.Open(a.managedBundleDir())
	if errors.Is(err, os.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	defer store.Close()
	bundles, err := store.Managed()
	if err != nil {
		return nil, err
	}
	users, err := a.store.ListUsers(a.ctx, srv.ID)
	if err != nil {
		return nil, err
	}
	for _, user := range users {
		for _, bundle := range bundles {
			if bundle.Disabled || !bundle.BelongsTo(user.Username, user.UUID) {
				continue
			}
			key := monitor.PersonKey(user.UUID)
			token, err := a.store.SubscriptionToken(a.ctx, bundle.ID)
			if err != nil {
				return nil, err
			}
			if !bundle.TokenFits(token) {
				out[key] = ""
				continue
			}
			if out[key], err = subscription.URL("https://"+strings.TrimSpace(srv.Domain), bundle.ID, token); err != nil {
				return nil, err
			}
			break
		}
	}
	return out, nil
}

// monitorLabel names the server in messages, which leave the server: an address or a domain does not.
func monitorLabel(srv model.Server) string {
	if _, err := netip.ParseAddr(srv.Name); err == nil || strings.ContainsAny(srv.Name, ".:") {
		return fmt.Sprintf("server %d", srv.ID)
	}
	return srv.Name
}

// renewMonitor ends a deploy or an update of a server with monitoring. The VPN works without it, so a
// problem is only named.
func (a *App) renewMonitor(srv model.Server) {
	if a.dryRun {
		return // nothing answers in a preview
	}
	// The deploy can have brought other keys and ports, and the links of the bot are made with them.
	if now, err := a.store.GetServerByID(a.ctx, srv.ID); err == nil {
		srv = *now
	}
	settings, err := a.store.MonitorSettings(a.ctx, srv.ID)
	if err != nil || !settings.On {
		if err != nil {
			a.warn(srv.Name, "warning: %v", err)
		}
		return
	}
	look, err := a.lookAtMonitor(srv)
	if err == nil && look.Mark == "" && len(look.OldStack) > 0 {
		a.warn(srv.Name, "warning: %[1]s has the monitoring with Prometheus and Grafana again, so the small one was not put beside it; `xraykeeper monitor on %[1]s` takes its place", srv.Name)
		return
	}
	if err == nil {
		// What another computer turned off stays off. Without any monitoring there, for example on a new
		// installation, all of it comes back.
		if remote, links := settings.Remote, settings.Links; look.Mark != "" {
			settings.Remote = settings.Remote && look.Buttons
			settings.Links = settings.Links && settings.Remote && look.Links
			if settings.Remote != remote || settings.Links != links {
				a.warn(srv.Name, "warning: buttons in the chat are off on %s although this computer has them on, so they stay off. `xraykeeper monitor on %s --remote`, or with --links too, turns them on; --no-remote ends this message", srv.Name, srv.Name)
			}
		}
		err = a.installMonitor(srv, settings, look, nil)
	}
	if err != nil {
		a.warn(srv.Name, "warning: the monitoring was not renewed: %v. The VPN works; try `xraykeeper monitor on %s`", err, srv.Name)
	}
}

// takeMonitorSwitches keeps what another computer turned off on the server, so that the next deploy from here does
// not turn it on again.
func (a *App) takeMonitorSwitches(srv model.Server) error {
	settings, err := a.store.MonitorSettings(a.ctx, srv.ID)
	if err != nil || !settings.On {
		return err
	}
	look, err := a.lookAtMonitor(srv)
	if err != nil {
		return err
	}
	if !look.Installed() {
		fmt.Fprintf(a.output(), "%[1]s has no monitoring any more, and it stays off; `xraykeeper monitor on %[1]s` turns it on\n", srv.Name)
		return a.store.ClearMonitorSettings(a.ctx, srv.ID)
	}
	settings.Remote = settings.Remote && look.Buttons
	settings.Links = settings.Links && settings.Remote && look.Links
	settings.NoRepair = settings.NoRepair || !look.Repairs
	return a.store.SaveMonitorSettings(a.ctx, srv.ID, settings)
}

// refuseBesideMonitor keeps the monitoring with Prometheus away from a server with the small service, which another
// computer could have turned on.
func (a *App) refuseBesideMonitor(srv model.Server) error {
	settings, err := a.store.MonitorSettings(a.ctx, srv.ID)
	if err != nil {
		return err
	}
	if !settings.On {
		look, err := a.lookAtMonitor(srv)
		if err != nil && !a.dryRun {
			return fmt.Errorf("nothing was changed, because %s did not say whether it has the small monitoring: %w", srv.Name, err)
		}
		if !look.Installed() {
			return nil
		}
	}
	return &detailedError{code: codeMonitorOn, detail: fmt.Errorf("%s has the small monitoring already, and both together are too much for a small server; run `xraykeeper monitor off %s` first", srv.Name, srv.Name)}
}

// monitorStatus is one server in `monitor status`; docs/scripts.md lists the fields.
type monitorStatus struct {
	Server string `json:"server"`
	// State is off, works, silent (installed, but it does not work) or unknown.
	State    string            `json:"state"`
	LastSeen *time.Time        `json:"last_seen,omitempty"`
	Limits   map[string]string `json:"changed_limits,omitempty"`
	Problems []monitorProblem  `json:"problems"`
	// Repairs says whether the server restarts a service that hangs, and Repaired what it did in the last day.
	Repairs  bool            `json:"repairs"`
	Repaired []monitorRepair `json:"repaired,omitempty"`
	// Remote says whether buttons in the chat restart the VPN and the server, and Links whether they send links.
	Remote bool `json:"remote"`
	Links  bool `json:"links"`
	// ButtonsProblem is why presses do not reach the server: messages or webhook.
	ButtonsProblem string `json:"buttons_problem,omitempty"`
	// People are numbers: blocked by the traffic limit, and with an access that ends within two days.
	People   *monitor.People `json:"people,omitempty"`
	Messages monitorMessages `json:"messages"`
	Signs    *monitorSigns   `json:"heartbeat,omitempty"`
	// OldStack is set when the server has the monitoring with Prometheus and Grafana.
	OldStack bool `json:"old_monitoring,omitempty"`
	// Error says why the server could not be asked.
	Error     string `json:"error,omitempty"`
	ErrorCode string `json:"error_code,omitempty"`
}

// monitorMessages is how the messages of a server get out.
type monitorMessages struct {
	// State is off, works, failing or muted.
	State string `json:"state"`
	// Bot is the name of the bot, and OwnBot says that only this server uses it.
	Bot          string     `json:"bot,omitempty"`
	OwnBot       bool       `json:"own_bot,omitempty"`
	LastSent     *time.Time `json:"last_sent,omitempty"`
	FailingSince *time.Time `json:"failing_since,omitempty"`
	Reason       string     `json:"reason,omitempty"`
	MutedUntil   *time.Time `json:"muted_until,omitempty"`
}

// monitorSigns are the signs of life, without their address.
type monitorSigns struct {
	Last         *time.Time `json:"last,omitempty"`
	FailingSince *time.Time `json:"failing_since,omitempty"`
}

func timeOrNil(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

type monitorProblem struct {
	Check   string        `json:"check"`
	Level   monitor.Level `json:"level"`
	Text    string        `json:"text"`
	Started time.Time     `json:"started"`
	// Hidden is set when another problem hides whether it is still there.
	Hidden bool   `json:"hidden,omitempty"`
	Next   string `json:"next,omitempty"`
}

type monitorRepair struct {
	monitor.Repair
	Text string `json:"text"`
}

func (a *App) monitorStatusOf(srv model.Server) monitorStatus {
	row := monitorStatus{Server: srv.Name, State: "unknown", Problems: []monitorProblem{}, Messages: monitorMessages{State: "off"}}
	settings, err := a.store.MonitorSettings(a.ctx, srv.ID)
	if err != nil {
		row.Error = err.Error()
		return row
	}
	if bot, err := a.monitorBot(settings); err == nil && bot != nil && settings.On {
		row.Messages.Bot, row.Messages.OwnBot = bot.Name, settings.Bot != nil
	}
	row.Limits = settings.Limits
	look, err := a.lookAtMonitor(srv)
	if err != nil {
		row.Error, row.ErrorCode = logx.Sanitize(errtext.Message(err)), errtext.Code(err)
		return row
	}
	row.fill(srv.Name, look, settings.On)
	return row
}

func (row *monitorStatus) fill(name string, look deploy.MonitorLook, on bool) {
	row.OldStack = len(look.OldStack) > 0
	switch {
	case !look.Installed() && !on:
		row.State = "off"
		return
	case !look.Runs || look.State == nil || look.Now.Sub(look.State.Saved) > monitorSilent:
		row.State = "silent"
	default:
		row.State = "works"
	}
	row.Repairs, row.Remote, row.Links = look.Repairs, look.Remote, look.Links
	if look.State == nil {
		return
	}
	row.People = look.State.People
	if phone := look.State.Phone; look.Remote && phone != nil && monitor.PressesText(phone.Problem) != "" {
		row.ButtonsProblem = phone.Problem
	}
	if d := look.State.Messages; d != nil {
		m := &row.Messages
		m.State, m.LastSent, m.FailingSince, m.MutedUntil, m.Reason = "works", timeOrNil(d.LastSent), timeOrNil(d.FailingSince), timeOrNil(d.MutedUntil), printableLine(d.Reason)
		switch {
		case m.FailingSince != nil:
			m.State = "failing"
		case m.MutedUntil != nil:
			m.State = "muted"
		}
	}
	if signs := look.State.Signs; signs != nil {
		row.Signs = &monitorSigns{Last: timeOrNil(signs.Last), FailingSince: timeOrNil(signs.FailingSince)}
	}
	for _, repair := range look.State.Repairs {
		text := repair.Text(monitor.RepairsLately(look.State.Repairs, repair.Service, repair.At))
		row.Repaired = append(row.Repaired, monitorRepair{repair, printableLine(text)})
	}
	seen := look.State.Saved
	row.LastSeen = &seen
	for _, p := range look.State.Problems {
		row.Problems = append(row.Problems, monitorProblem{Check: p.ID, Level: p.Level, Text: printableLine(p.Text), Started: p.Started, Hidden: p.Hidden, Next: printableLine(p.ForServer(name))})
	}
}

// printableLine keeps a text of the server from doing anything in the terminal.
func printableLine(text string) string {
	return strings.Map(func(r rune) rune {
		if r < ' ' || r >= 0x7f && r < 0xa0 {
			return -1
		}
		return r
	}, text)
}

func (row monitorStatus) text() string {
	var b strings.Builder
	switch row.State {
	case "off":
		if row.OldStack {
			return fmt.Sprintf("%s: Prometheus and Grafana watch this server; `xraykeeper monitor on %s` puts the small monitoring in their place\n", row.Server, row.Server)
		}
		return fmt.Sprintf("%s: the monitoring is off; turn it on with `xraykeeper monitor on %s`\n", row.Server, row.Server)
	case "unknown":
		return fmt.Sprintf("%s: not known: %s\n", row.Server, row.Error)
	case "silent":
		seen := "never"
		if row.LastSeen != nil {
			seen = row.LastSeen.Format("2006-01-02 15:04 UTC")
		}
		fmt.Fprintf(&b, "%s: the monitoring does not work (last sign of life: %s); repair it with `xraykeeper monitor on %s`\n", row.Server, seen, row.Server)
	default:
		if len(row.Problems) == 0 {
			fmt.Fprintf(&b, "%s: no problems\n", row.Server)
		} else {
			fmt.Fprintf(&b, "%s: open problems: %d\n", row.Server, len(row.Problems))
		}
	}
	for _, p := range row.Problems {
		note := ""
		if p.Hidden {
			note = " (not known at the moment)"
		}
		fmt.Fprintf(&b, "  %s since %s: %s%s\n", p.Level, p.Started.Format("2006-01-02 15:04 UTC"), p.Text, note)
		if p.Next != "" {
			fmt.Fprintf(&b, "    Next: %s\n", p.Next)
		}
	}
	for _, r := range row.Repaired {
		fmt.Fprintf(&b, "  repair at %s: %s\n", r.At.Format("2006-01-02 15:04 UTC"), r.Text)
	}
	if !row.Repairs {
		fmt.Fprintf(&b, "  A service that hangs is not restarted; `xraykeeper monitor on %s --repair` changes that.\n", row.Server)
	}
	if row.Remote {
		what := "show the state and restart the VPN and the server"
		if row.Links {
			what += ", and show people and send their links"
		}
		fmt.Fprintf(&b, "  Buttons in the chat %s; `xraykeeper monitor on %s --no-remote` turns them off.\n", what, row.Server)
		if why := monitor.PressesText(row.ButtonsProblem); why != "" {
			fmt.Fprintf(&b, "  %s\n", why)
		}
	}
	const minute = "2006-01-02 15:04 UTC"
	switch m := row.Messages; {
	case m.State == "off" && m.Bot == "":
		fmt.Fprintf(&b, "  No messages; connect a Telegram bot with `xraykeeper monitor token --all`.\n")
	case m.State == "failing":
		fmt.Fprintf(&b, "  No message gets out since %s: %s\n    Next: xraykeeper monitor test %s\n", m.FailingSince.Format(minute), monitor.SendReasonText(m.Reason), row.Server)
	case m.State == "muted":
		fmt.Fprintf(&b, "  No messages until %s; `xraykeeper monitor mute %s --end` ends that.\n", m.MutedUntil.Format(minute), row.Server)
	}
	if s := row.Signs; s != nil && s.FailingSince != nil {
		fmt.Fprintf(&b, "  The signs of life do not arrive since %s.\n", s.FailingSince.Format(minute))
	}
	if row.OldStack {
		fmt.Fprintf(&b, "  Prometheus and Grafana are still there; `xraykeeper monitor on %s --replace` removes them.\n", row.Server)
	}
	if text := row.People.String(); text != "" {
		fmt.Fprintf(&b, "  %s\n    Next: xraykeeper user list --server %s\n", text, row.Server)
	}
	return b.String()
}

// checkMonitor shows the open problems in doctor. They only warn: doctor looks itself at what stops an update.
func (a *App) checkMonitor(runner *ssh.Runner, cfg ssh.Config, srv model.Server) []doctor.Check {
	settings, err := a.store.MonitorSettings(a.ctx, srv.ID)
	if err != nil {
		return []doctor.Check{{Name: monitorCheckName, Status: doctor.StatusWarn, Message: err.Error()}}
	}
	res, err := a.execRemote(runner, cfg, 25*time.Second, withRemoteTimeout(15, deploy.LookAtMonitorCommand()))
	var look deploy.MonitorLook
	if err == nil {
		look, err = deploy.ParseMonitorLook(res.Stdout)
	}
	if err != nil {
		if !settings.On {
			return nil
		}
		return []doctor.Check{{Name: monitorCheckName, Status: doctor.StatusSkip, Message: "not known: the server did not say"}}
	}
	row := monitorStatus{}
	row.fill(srv.Name, look, settings.On)
	var checks []doctor.Check
	if row.OldStack {
		checks = append(checks, a.checkOldMonitoring(srv, look.Installed()))
	}
	check := doctor.Check{Name: monitorCheckName, Status: doctor.StatusPass, Message: "none"}
	switch {
	case row.State == "off":
		return checks
	case row.State == "silent":
		check.Status, check.Message = doctor.StatusWarn, "the monitoring does not work"
		check.Hint = fmt.Sprintf("Run `xraykeeper monitor on %s`. It repairs the monitoring and keeps its limits.", srv.Name)
	case len(row.Problems) > 0:
		texts := make([]string, len(row.Problems))
		for i, p := range row.Problems {
			texts[i] = p.Text
			check.Details = append(check.Details, fmt.Sprintf("%s since %s: %s", p.Level, p.Started.Format("2006-01-02 15:04 UTC"), p.Text))
		}
		check.Status, check.Message = doctor.StatusWarn, strings.Join(texts, "; ")
		check.Hint = fmt.Sprintf("Run `%s`. A problem that is over leaves the list after two minutes.", row.Problems[0].Next)
	}
	if m := row.Messages; m.State == "failing" && row.State == "works" {
		text := fmt.Sprintf("no message gets out since %s: %s", m.FailingSince.Format("2006-01-02 15:04 UTC"), monitor.SendReasonText(m.Reason))
		if check.Status == doctor.StatusPass {
			check.Status, check.Message, check.Hint = doctor.StatusWarn, text, fmt.Sprintf("Run `xraykeeper monitor test %s`.", srv.Name)
		} else {
			check.Details = append(check.Details, text)
		}
	}
	return append(checks, check)
}
