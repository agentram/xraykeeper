package cli

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"xraykeeper/internal/deploy"
	"xraykeeper/internal/doctor"
	"xraykeeper/internal/errtext"
	"xraykeeper/internal/model"
	"xraykeeper/internal/monitor"
	"xraykeeper/internal/ssh"
	"xraykeeper/internal/store/local"
)

const (
	monitorCheckName = "Problems found by the monitoring"

	codeMonitorOldStack    = "MONITOR_OLD_STACK"
	codeMonitorNoSystemd   = "MONITOR_NO_SYSTEMD"
	codeMonitorNotDeployed = "MONITOR_NOT_DEPLOYED"
	codeMonitorOn          = "MONITOR_ON"
)

// monitorSilent is after how long without a sign of life the service does not work. It saves its state
// every minute; five missed rounds are the same as for the facts of the timer.
const monitorSilent = 5 * time.Minute

// monitorCmd builds `monitor`: the small service that finds problems on the server itself.
func (a *App) monitorCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "monitor",
		Short: "Let servers find problems by themselves",
		Long: `Let servers find problems by themselves.

A small service on the server looks every minute whether Xray answers, the containers run, and the memory,
the disk, the certificate and the monthly traffic are fine. It needs no container and opens no port.`,
	}
	cmd.AddCommand(a.monitorOnCmd(), a.monitorOffCmd(), a.monitorStatusCmd())
	return cmd
}

func (a *App) monitorOnCmd() *cobra.Command {
	var all bool
	var set []string
	cmd := &cobra.Command{
		Use:   "on <server> [server...]",
		Short: "Install the monitoring on servers, or change its limits",
		Long: `Install the monitoring on servers, or change its limits.

Running it again repairs the monitoring and keeps the limits. --set changes a limit, for example --set disk=20
or --set xray-for=5m; --set disk=default takes the change back. The limits are:

` + limitList(),
		Example: "  xraykeeper monitor on main\n  xraykeeper monitor on --all --set disk=20",
		Args:    serversOrAll(&all),
		RunE: func(_ *cobra.Command, args []string) error {
			changes, err := parseLimits(set)
			if err != nil {
				return usageError{err}
			}
			return a.eachMonitored(args, all, func(srv model.Server) error { return a.monitorOn(srv, changes) })
		},
	}
	cmd.Flags().BoolVar(&all, "all", false, "Every server in use")
	cmd.Flags().StringArrayVar(&set, "set", nil, "Change a limit: <limit>=<value>; can be repeated")
	return cmd
}

func (a *App) monitorOffCmd() *cobra.Command {
	var all bool
	cmd := &cobra.Command{
		Use:   "off <server> [server...]",
		Short: "Remove the monitoring from servers",
		Args:  serversOrAll(&all),
		RunE: func(_ *cobra.Command, args []string) error {
			return a.eachMonitored(args, all, a.monitorOff)
		},
	}
	cmd.Flags().BoolVar(&all, "all", false, "Every server in use")
	return cmd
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
			for _, row := range rows {
				fmt.Fprint(a.output(), row.text())
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&all, "all", false, "Every server in use; the default without names")
	return cmd
}

func serversOrAll(all *bool) cobra.PositionalArgs {
	return func(_ *cobra.Command, args []string) error {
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
	err = &detailedError{code: errtext.Code(failed[0]), detail: errors.Join(failed...)}
	if len(failed) < len(servers) {
		return partialError{err}
	}
	return err
}

func (a *App) monitorOn(srv model.Server, changes map[string]string) error {
	settings, err := a.store.MonitorSettings(a.ctx, srv.ID)
	if err != nil {
		return err
	}
	settings.On = true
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
	if _, err := monitor.NewLimits(settings.Limits); err != nil {
		return usageError{err}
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
	look, err := a.lookAtMonitor(srv)
	if err != nil {
		return err
	}
	switch {
	case !look.Systemd:
		return &detailedError{code: codeMonitorNoSystemd, detail: fmt.Errorf("%s does not use systemd, which the monitoring needs", srv.Name)}
	case !look.Deployed:
		return &detailedError{code: codeMonitorNotDeployed, detail: fmt.Errorf("XrayKeeper is not installed on %s; run `xraykeeper server init %s` first", srv.Name, srv.Name)}
	case len(look.OldStack) > 0:
		return &detailedError{code: codeMonitorOldStack, detail: fmt.Errorf("%s still has the monitoring with Prometheus and Grafana, and both together are too much for a small server; run `xraykeeper server monitor down %s` first", srv.Name, srv.Name)}
	}
	if err := a.installMonitor(srv, settings, look); err != nil {
		return err
	}
	if err := a.store.SaveMonitorSettings(a.ctx, srv.ID, settings); err != nil {
		return err
	}
	fmt.Fprintf(a.output(), "%s: the monitoring is on. See the problems with `xraykeeper monitor status %s`.\n", srv.Name, srv.Name)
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
	if err := deploy.RemoveMonitor(a.ctx, a.newRunner("monitor.off"), sshFromServer(srv)); err != nil {
		return err
	}
	if err := a.store.ClearMonitorSettings(a.ctx, srv.ID); err != nil {
		return err
	}
	fmt.Fprintf(a.output(), "%s: the monitoring is removed\n", srv.Name)
	return nil
}

// lookAtMonitor asks the server what it has. It changes nothing.
func (a *App) lookAtMonitor(srv model.Server) (deploy.MonitorLook, error) {
	res, err := a.execRemote(a.newRunner("monitor.look"), sshFromServer(srv), 25*time.Second, withRemoteTimeout(15, deploy.LookAtMonitorCommand()))
	if err != nil {
		return deploy.MonitorLook{}, err
	}
	return deploy.ParseMonitorLook(res.Stdout)
}

// installMonitor copies the program and its configuration, unless the server has exactly these already.
func (a *App) installMonitor(srv model.Server, settings local.MonitorSettings, look deploy.MonitorLook) error {
	program, err := a.ensureMonitorBinary(srv)
	if err != nil {
		return err
	}
	pkg, err := deploy.PackMonitor(program, monitor.Config{Label: monitorLabel(srv), Set: settings.Limits})
	if err != nil {
		return err
	}
	defer pkg.Remove()
	if look.Runs && look.Mark == pkg.Mark {
		return nil
	}
	return deploy.InstallMonitor(a.ctx, a.newRunner("monitor.on"), sshFromServer(srv), pkg)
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
	settings, err := a.store.MonitorSettings(a.ctx, srv.ID)
	if err != nil || !settings.On {
		if err != nil {
			a.warn(srv.Name, "warning: %v", err)
		}
		return
	}
	look, err := a.lookAtMonitor(srv)
	if err == nil {
		err = a.installMonitor(srv, settings, look)
	}
	if err != nil {
		a.warn(srv.Name, "warning: the monitoring was not renewed: %v. The VPN works; try `xraykeeper monitor on %s`", err, srv.Name)
	}
}

// refuseBesideMonitor keeps the monitoring with Prometheus away from a server with the small service.
func (a *App) refuseBesideMonitor(srv model.Server) error {
	settings, err := a.store.MonitorSettings(a.ctx, srv.ID)
	if err != nil || !settings.On {
		return err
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
	Error    string            `json:"error,omitempty"`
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

func (a *App) monitorStatusOf(srv model.Server) monitorStatus {
	row := monitorStatus{Server: srv.Name, State: "unknown", Problems: []monitorProblem{}}
	settings, err := a.store.MonitorSettings(a.ctx, srv.ID)
	if err != nil {
		row.Error = err.Error()
		return row
	}
	row.Limits = settings.Limits
	look, err := a.lookAtMonitor(srv)
	if err != nil {
		row.Error = errtext.Message(err)
		return row
	}
	row.fill(srv.Name, look, settings.On)
	return row
}

func (row *monitorStatus) fill(name string, look deploy.MonitorLook, on bool) {
	switch {
	case !look.Installed() && !on:
		row.State = "off"
		return
	case !look.Runs || look.State == nil || look.Now.Sub(look.State.Saved) > monitorSilent:
		row.State = "silent"
	default:
		row.State = "works"
	}
	if look.State == nil {
		return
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
	check := doctor.Check{Name: monitorCheckName, Status: doctor.StatusPass, Message: "none"}
	switch {
	case row.State == "off":
		return nil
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
	return []doctor.Check{check}
}
