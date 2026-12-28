package cli

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"xraykeeper/internal/errtext"
	"xraykeeper/internal/model"
	"xraykeeper/internal/operations"
	"xraykeeper/internal/operations/api"
	"xraykeeper/internal/progress"
	"xraykeeper/internal/protect"
	"xraykeeper/internal/ssh"
)

const protectAction = "server.protect"

// Stable codes of `server protect`.
const (
	protectConfirm  = "PROTECT_CONFIRM_REQUIRED"
	protectRunning  = "PROTECT_RUNNING"
	protectReverted = "PROTECT_REVERTED"
	protectFailed   = "PROTECT_FAILED"
)

// protectUndoAfter is when the server takes a change back that no new connection confirmed. Tests shorten it.
var protectUndoAfter = 5 * time.Minute

const (
	protectPackagesTimeout = 10 * time.Minute
	protectChangeTimeout   = 2 * time.Minute
	protectUndoTimeout     = time.Minute
	protectConfirmTries    = 5
	protectConfirmDelay    = 2 * time.Second
)

// protectNothing ends a plan without changes; setup looks for it.
const protectNothing = "nothing to change"

// protectDone ends the result of a run after which every part is in force.
const protectDone = "The server is protected."

type protectOptions struct {
	skip, allow string
	yes         bool
}

func (a *App) newServerProtectCmd() *cobra.Command {
	var options protectOptions
	cmd := &cobra.Command{
		Use:   "protect <server>",
		Short: "Protect a server: logins only with a key, firewall, security updates, swap, settings of the system",
		Long: `Protect a server: SSH logins only with a key, a firewall (ufw), security updates that install
themselves, a swap file on a server with little memory, and settings of the system for a server that runs for months:
the table of connections, the size of the journal, a restart after a crash of the kernel, containers that go on while
Docker restarts, the clock, and fail2ban where logins with a password stay on.

It shows a plan and asks once. It changes only what is missing, so it can run again. The port of SSH and the
rules that the firewall has already stay as they are, and so do settings that somebody made.

The server takes a change of the SSH logins and of the firewall back by itself after 5 minutes, unless a new
connection with your key works before. --dry-run shows the plan and changes nothing.`,
		Example: "  xraykeeper --dry-run server protect main\n  xraykeeper server protect main --allow 8443/tcp\n  xraykeeper server protect main --skip swap,updates --yes",
		Args:    cobra.ExactArgs(1),
	}
	// The command itself runs as an operation, which cannot ask. Without a yes it says what is missing.
	cmd.PreRunE = func(cmd *cobra.Command, args []string) error {
		if a.internal || a.dryRun || options.yes || !canAskProtect() {
			return nil
		}
		srv, err := a.store.GetServerByName(a.ctx, args[0])
		if err != nil {
			return nil // the command itself reports it
		}
		out := a.output()
		if asJSON, _ := cmd.Flags().GetBool(jsonFlag); asJSON {
			out = os.Stderr
		}
		plan, facts, err := a.planProtection(*srv, options)
		if err != nil || facts.Unfinished == "" && !plan.Changes() {
			return nil
		}
		printProtection(out, srv.Name, plan)
		if !askProtect(out) {
			a.cleanUp()
			return protectNotConfirmed(srv.Name)
		}
		return cmd.Flags().Set("yes", "true")
	}
	cmd.RunE = func(_ *cobra.Command, args []string) error {
		srv, err := a.store.GetServerByName(a.ctx, args[0])
		if err != nil {
			return err
		}
		return a.serverProtect(*srv, options)
	}
	cmd.Flags().StringVar(&options.skip, "skip", "", "Parts to leave out, separated by commas: "+strings.Join(protect.Parts, ",")+"; or one setting of the system, for example greeting")
	cmd.Flags().StringVar(&options.allow, "allow", "", "More ports to open in the firewall, for example 8443/tcp,51820/udp")
	cmd.Flags().BoolVar(&options.yes, "yes", false, "Make the changes without a question")
	return cmd
}

// canAskProtect and askProtect ask the operator once. Tests replace them.
var (
	canAskProtect = func() bool { return term.IsTerminal(int(os.Stdin.Fd())) }
	askProtect    = func(out io.Writer) bool {
		fmt.Fprint(out, "Make these changes? [yes/no]: ")
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		return slices.Contains([]string{"y", "yes"}, strings.ToLower(strings.TrimSpace(line)))
	}
)

func protectNotConfirmed(server string) error {
	return &detailedError{code: protectConfirm, detail: fmt.Errorf("nothing was changed on %s, because the plan was not confirmed", server)}
}

// protectionResult is the data of --json.
type protectionResult struct {
	Server string `json:"server"`
	protect.Plan
}

func (a *App) serverProtect(srv model.Server, options protectOptions) error {
	plan, facts, err := a.planProtection(srv, options)
	if err != nil {
		return err
	}
	if a.dryRun || facts.Unfinished == "" && !plan.Changes() {
		a.showProtection(srv, plan, false)
		return nil
	}
	if !options.yes {
		a.showProtection(srv, plan, true)
		return protectNotConfirmed(srv.Name)
	}
	if facts.Unfinished != "" {
		stays, err := a.takeProtectionBack(srv)
		switch {
		case errors.Is(err, errReturnFailed):
			return &detailedError{code: protectFailed, detail: fmt.Errorf("an earlier change of %s did not end: %w", srv.Name, err)}
		case err != nil:
			return &detailedError{code: protectRunning, detail: fmt.Errorf("an earlier change of %s did not end, and it could not be taken back: %w", srv.Name, err)}
		case !stays:
			return &detailedError{code: protectReverted, detail: fmt.Errorf("an earlier change of %s did not end, because the server could not take it back; it is taken back now", srv.Name)}
		case !plan.Changes():
			a.showProtection(srv, plan, false)
			return nil
		}
	}
	var failures map[string]error
	err = progress.Step(a.ctx, srv.Name, "protect", func() error {
		failures = a.applyProtection(srv, plan)
		return a.ctx.Err()
	})
	if err != nil && len(failures) == 0 {
		return err
	}
	result, err := a.protectionAfter(srv, plan, failures)
	a.showProtection(srv, result, err != nil)
	return err
}

// planProtection reads the server and decides what has to be done. It changes nothing.
func (a *App) planProtection(srv model.Server, options protectOptions) (protect.Plan, protect.Facts, error) {
	var plan protect.Plan
	var facts protect.Facts
	skip, err := protect.ParseParts(options.skip)
	if err != nil {
		return plan, facts, &detailedError{code: "INVALID_PARAMS", detail: fmt.Errorf("--skip: %w", err)}
	}
	allow, err := protect.ParsePorts(options.allow)
	if err != nil {
		return plan, facts, &detailedError{code: "INVALID_PARAMS", detail: fmt.Errorf("--allow: %w", err)}
	}
	facts, err = a.readProtection(a.newReader(), sshFromServer(srv))
	if err != nil {
		return plan, facts, fmt.Errorf("read the protection of %s: %w", srv.Name, err)
	}
	if facts.Unfinished == protect.Running {
		return plan, facts, &detailedError{code: protectRunning, detail: fmt.Errorf("a change of the protection of %s is not confirmed yet; the server takes it back within %d minutes", srv.Name, int(protectUndoAfter.Minutes()))}
	}
	wanted := protect.Options{SSHPort: srv.SSHPort, Ports: firewallPorts(srv), Allow: allow, Skip: skip}
	plan = protect.NewPlan(facts, wanted)
	if plan.Guarded() {
		if err := a.keyLogin(srv, "true", nil); err != nil {
			a.log().Debug("log in with nothing but the key", "server", srv.Name, "error", err)
			wanted.NoKeyLogin = true
			plan = protect.NewPlan(facts, wanted)
		}
	}
	switch facts.Unfinished {
	case protect.Left:
		plan.Notes = append(plan.Notes, "an earlier change did not end; the command takes it back first, and has to run again after that")
	case protect.Settled:
		plan.Notes = append(plan.Notes, "an earlier change was confirmed and stays; the command only removes the files that it saved")
	}
	return plan, facts, nil
}

func (a *App) readProtection(runner *ssh.Runner, cfg ssh.Config) (protect.Facts, error) {
	res, err := a.execRemote(runner, cfg, 40*time.Second, withRemoteTimeout(30, protect.Script))
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 124 {
		return protect.Facts{}, errors.New("the server did not finish the check in 30 seconds; try again. When `sudo true` takes seconds there, sudo looks for the name of the server: add the line `127.0.1.1 <name>` to its /etc/hosts")
	}
	if err != nil {
		return protect.Facts{}, err
	}
	facts, ok := protect.Parse(res.Stdout)
	if !ok {
		return facts, errors.New("the server answered, but the check did not finish")
	}
	return facts, nil
}

// firewallPorts are the ports that the profiles of a server need, also those of an entry and of the
// servers of its pool. The certificate service listens on the host itself, so without a rule for port 80
// no certificate comes.
func firewallPorts(srv model.Server) []protect.Port {
	var ports []protect.Port
	add := func(port protect.Port) {
		if !slices.Contains(ports, port) {
			ports = append(ports, port)
		}
	}
	// The compose files publish it with every profile.
	add(protect.Port{Number: srv.MainPort(), Network: "tcp"})
	if srv.UsesCertificate() {
		add(certificatePort)
	}
	for _, name := range srv.NormalizedEnabledProfiles() {
		profile, _ := model.LookupTransportProfile(name)
		add(protect.Port{Number: srv.TransportProfilePort(name), Network: profile.Network()})
	}
	return ports
}

var certificatePort = protect.Port{Number: 80, Network: "tcp"}

// keyLogin runs a script over a new connection that uses nothing but the key. A connection that is open
// already says nothing about the next login.
func (a *App) keyLogin(srv model.Server, script string, output *string) error {
	defer a.useContext(ssh.WithoutMux(a.ctx))()
	cfg := sshFromServer(srv)
	cfg.KeyOnly = true
	runner := a.newRunner("server.protect")
	runner.DryRun = a.offlineSSH
	res, err := a.execRemote(runner, cfg, 30*time.Second, script)
	if output != nil {
		*output = res.Stdout
	}
	return err
}

// settingKey names a setting of the system among the parts.
func settingKey(name string) string { return protect.PartSystem + " (" + name + ")" }

// applyProtection makes the planned changes and returns what went wrong, by part or setting.
func (a *App) applyProtection(srv model.Server, plan protect.Plan) map[string]error {
	failures := map[string]error{}
	fail := func(err error, parts ...string) {
		for _, part := range parts {
			if err != nil && plan.Changes(part) && failures[part] == nil {
				failures[part] = err
			}
		}
	}
	runner, cfg := a.newRunner("server.protect"), sshFromServer(srv)
	run := func(timeout time.Duration, script string) error {
		_, err := a.execRemote(runner, cfg, timeout+10*time.Second, withRemoteTimeout(int(timeout.Seconds()), protect.AsRoot(script)))
		return err
	}
	if script := plan.PackagesScript(); script != "" {
		// Before the timer starts: a slow download must not use up its time.
		if err := run(protectPackagesTimeout, script); err != nil {
			for _, part := range []string{protect.PartFirewall, protect.PartUpdates} {
				if plan.Installs(part) {
					fail(fmt.Errorf("install the packages: %w", err), part)
				}
			}
		}
	}
	if plan.Changes(protect.PartUpdates) && failures[protect.PartUpdates] == nil {
		fail(run(protectUndoTimeout, protect.UpdatesScript), protect.PartUpdates)
	}
	if plan.Changes(protect.PartSwap) {
		fail(run(protectChangeTimeout, protect.SwapScript), protect.PartSwap)
	}
	for _, setting := range plan.Step(protect.PartSystem).Settings {
		if setting.State != protect.Planned {
			continue
		}
		timeout := protectChangeTimeout
		if setting.Installs() {
			timeout = protectPackagesTimeout
		}
		// Each one stands alone: it takes itself back, and the others go on.
		if err := run(timeout, setting.Script()); err != nil {
			failures[settingKey(setting.Name)] = err
		}
	}
	if plan.Guarded() && failures[protect.PartFirewall] == nil {
		fail(a.guardedChange(srv, plan), protect.PartSSH, protect.PartFirewall)
	} else if plan.Guarded() {
		fail(errors.New("not changed, because the firewall could not be installed; `--skip firewall` leaves it out"), protect.PartSSH)
	}
	return failures
}

// guardedChange changes the SSH logins and the firewall. The server takes them back by itself when this
// program or the connection dies; only a login over a new connection keeps them.
func (a *App) guardedChange(srv model.Server, plan protect.Plan) error {
	runner, cfg := a.newRunner("server.protect"), sshFromServer(srv)
	// Without the limit of `timeout`: it would end the wait for the change, but not the change.
	res, err := a.execRemote(runner, cfg, protectChangeTimeout, protect.AsRoot(plan.GuardedScript(protectUndoAfter)))
	if err != nil {
		if strings.Contains(res.Stdout, protect.Busy) {
			return &detailedError{code: protectRunning, detail: fmt.Errorf("another change of the protection of %s is not confirmed yet", srv.Name)}
		}
		return a.protectionFailed(srv, plan, err)
	}
	var problem error
	// The answer to a confirmation can get lost, so a server that has nothing to confirm any more says only
	// that; protectionAfter looks at what is in force.
	for attempt := range protectConfirmTries {
		if attempt > 0 {
			a.sleep(protectConfirmDelay)
		}
		if a.ctx.Err() != nil {
			problem = errors.New("the command was interrupted or lost the connection")
			break
		}
		var answer string
		problem = a.keyLogin(srv, protect.AsRoot(protect.ConfirmScript), &answer)
		switch {
		case strings.Contains(answer, protect.Confirmed):
			return nil
		case strings.Contains(answer, protect.TakenBack):
			return &detailedError{code: protectReverted, detail: fmt.Errorf("the change of %s was not confirmed in time, so the server took it back", srv.Name)}
		case problem == nil:
			problem = errors.New("the server did not confirm the change")
		}
	}
	return a.protectionFailed(srv, plan, fmt.Errorf("a new connection with your key did not work after the change: %w", problem))
}

// protectionFailed takes the change back now, if the server can still be reached.
func (a *App) protectionFailed(srv model.Server, plan protect.Plan, cause error) error {
	code, state := protectReverted, "everything is as before"
	stays, err := a.takeProtectionBack(srv)
	switch {
	case stays:
		return nil // only the answer to the confirmation was lost
	case errors.Is(err, errReturnFailed):
		return &detailedError{code: protectFailed, detail: fmt.Errorf("%w; %w", cause, err)}
	case err != nil:
		state = fmt.Sprintf("the server does not answer, and takes the change back by itself within %d minutes", int(protectUndoAfter.Minutes()))
	}
	if rules := plan.StayingRules(); rules != "" {
		state += ". The new rules of ufw stay (" + rules + "); they do nothing while it is off"
	}
	return &detailedError{code: code, detail: fmt.Errorf("%w; %s", cause, state)}
}

// errReturnFailed is a return that the server started and could not finish.
var errReturnFailed = fmt.Errorf("the server answered, but the return failed. It tries again for a few minutes and at its next start; what it saved is in %s on the server", protect.StateDir)

// takeProtectionBack reports whether the change stays, because it was confirmed before.
func (a *App) takeProtectionBack(srv model.Server) (stays bool, err error) {
	// Also after an interruption.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(a.ctx), protectUndoTimeout)
	defer cancel()
	defer a.useContext(ctx)()
	res, err := a.execRemote(a.newRunner("server.protect"), sshFromServer(srv), protectUndoTimeout, protect.AsRoot(protect.UndoScript))
	switch {
	case strings.Contains(res.Stdout, protect.ReturnFailed):
		return false, errReturnFailed
	case err != nil:
		return false, err
	case strings.Contains(res.Stdout, protect.Confirmed):
		return true, nil
	case !strings.Contains(res.Stdout, protect.TakenBack):
		return false, errors.New("the server did not confirm that")
	}
	return false, nil
}

// protectionAfter reads the server again: only what it says now counts as done.
func (a *App) protectionAfter(srv model.Server, before protect.Plan, failures map[string]error) (protect.Plan, error) {
	result := before
	result.Steps = slices.Clone(before.Steps)
	facts, readErr := a.readProtection(a.newReader(), sshFromServer(srv))
	now := before.Again(facts)
	done, code := 0, ""
	var problems []string
	parts := map[string][]string{} // that share a problem, as the logins and the firewall can
	// outcome says what became of a planned change, and why it failed.
	outcome := func(name string, after protect.State, text string, settled bool) (protect.State, string) {
		err := failures[name]
		switch {
		case err != nil && readErr == nil && after == protect.Ready && settled:
			err = nil // it is in force, and nothing takes it back: only an answer was lost
		case err != nil:
		case readErr != nil:
			err = fmt.Errorf("the result could not be read: %w", readErr)
		case after != protect.Ready:
			err = fmt.Errorf("the server does not show the change: %s", text)
		}
		if err == nil {
			done++
			return protect.Done, ""
		}
		problem := errtext.Message(errorDetail(err))
		if code == "" {
			code = errtext.Code(err)
		}
		if parts[problem] == nil {
			problems = append(problems, problem)
		}
		parts[problem] = append(parts[problem], name)
		return protect.Failed, problem
	}
	for i, step := range result.Steps {
		if step.State != protect.Planned {
			continue
		}
		after := now.Step(step.Part)
		if step.Part == protect.PartSystem {
			step.Settings = slices.Clone(step.Settings)
			for j, setting := range step.Settings {
				if setting.State != protect.Planned {
					continue
				}
				is := after.Setting(setting.Name)
				step.Settings[j].State, step.Settings[j].Next = outcome(settingKey(setting.Name), is.State, is.Text, true)
			}
			result.Steps[i] = step.Summed()
			continue
		}
		guarded := step.Part == protect.PartSSH || step.Part == protect.PartFirewall
		state, next := outcome(step.Part, after.State, after.Text, !guarded || facts.Unfinished == "")
		result.Steps[i].State = state
		if state == protect.Failed {
			result.Steps[i].Next = next
		}
	}
	for i, text := range problems {
		problems[i] = strings.Join(parts[text], " and ") + ": " + text
	}
	if result.Step(protect.PartFirewall).State == protect.Done {
		result.Notes = append(result.Notes, a.closedOutside(srv, facts)...)
	}
	if len(problems) == 0 {
		return result, nil
	}
	err := error(&detailedError{code: cmp.Or(code, protectFailed), detail: errors.New(strings.Join(problems, "\n"))})
	if done > 0 {
		err = partialError{err}
	}
	return result, err
}

// dialPort opens a connection from this computer. Tests replace it.
var dialPort = func(ctx context.Context, address string) error {
	conn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", address)
	if err == nil {
		_ = conn.Close()
	}
	return err
}

// closedOutside names the ports of the VPN that are in use on the server and cannot be reached from here.
// Nobody can tell that for UDP.
func (a *App) closedOutside(srv model.Server, facts protect.Facts) []string {
	var notes []string
	for _, port := range firewallPorts(srv) {
		used := slices.ContainsFunc(facts.Listeners, func(l protect.Listener) bool { return l.Port == port.Number && l.Network == port.Network && l.Public() })
		if port.Network != "tcp" || !used {
			continue
		}
		if err := dialPort(a.ctx, net.JoinHostPort(srv.Host, strconv.Itoa(port.Number))); err != nil {
			notes = append(notes, fmt.Sprintf("port %s does not answer from this computer; allow it in the firewall in the panel of your provider, if there is one", port))
		}
	}
	return notes
}

func (a *App) showProtection(srv model.Server, plan protect.Plan, failed bool) {
	if a.show(protectionResult{srv.Name, plan}) {
		return
	}
	if a.internal && a.live == nil && failed {
		// A failed job keeps only its warnings, and here they say what happened to each part.
		var text strings.Builder
		printProtection(&text, srv.Name, plan)
		a.warnings = append(a.warnings, strings.TrimSpace(text.String()))
		return
	}
	// A program that reads the result of a job gets the same values.
	a.sharedData, _ = json.Marshal(protectionResult{srv.Name, plan})
	printProtection(a.output(), srv.Name, plan)
}

var protectTitles = map[string]string{protect.PartSSH: "SSH logins", protect.PartFirewall: "Firewall", protect.PartUpdates: "Security updates", protect.PartSwap: "Swap", protect.PartSystem: "System settings"}

var protectStates = map[protect.State]string{
	protect.Ready: "ok", protect.Planned: "will change", protect.Skipped: "left out", protect.Kept: "stays as it is", protect.Done: "done", protect.Failed: "failed",
}

func printProtection(out io.Writer, server string, plan protect.Plan) {
	fmt.Fprintf(out, "Protection of %s:\n", server)
	previous := ""
	for _, step := range plan.Steps {
		text := ": " + step.Text
		if step.State == protect.Skipped {
			text = ""
		}
		fmt.Fprintf(out, "  [%s] %s%s\n", protectStates[step.State], protectTitles[step.Part], text)
		if step.Next != "" && step.Next != previous {
			fmt.Fprintf(out, "      %s\n", step.Next)
		}
		previous = step.Next
		for _, setting := range step.Settings {
			text := ": " + setting.Text
			if setting.State == protect.Skipped {
				text = ""
			}
			fmt.Fprintf(out, "      [%s] %s%s\n", protectStates[setting.State], setting.Title(), text)
			if setting.Next != "" {
				fmt.Fprintf(out, "          %s\n", setting.Next)
			}
		}
	}
	if len(plan.Closes) > 0 {
		title := "These ports are in use, and the firewall closes them for other computers:"
		if plan.Step(protect.PartFirewall).State == protect.Failed {
			title = "These ports are in use, and the firewall would close them for other computers:"
		}
		fmt.Fprintln(out, title)
		var keep []string
		for _, port := range plan.Closes {
			name := port.Process
			if name == "" {
				name = "unknown program"
			}
			fmt.Fprintf(out, "  %s (%s)\n", port.Port, name)
			if !slices.Contains(keep, port.String()) {
				keep = append(keep, port.String())
			}
		}
		fmt.Fprintf(out, "  To keep one open, name it, for example: --allow %s\n", strings.Join(keep, ","))
	}
	for _, note := range plan.Notes {
		fmt.Fprintf(out, "note: %s\n", note)
	}
	if plan.Guarded() {
		fmt.Fprintf(out, "The server takes the change of the SSH logins and of the firewall back by itself after %d minutes, unless a new connection with your key works before.\n", int(protectUndoAfter.Minutes()))
	}
	acted := slices.ContainsFunc(plan.Steps, func(s protect.Step) bool {
		return s.State == protect.Done || s.State == protect.Failed || slices.ContainsFunc(s.Settings, func(s protect.Setting) bool { return s.State == protect.Done })
	})
	switch {
	case !acted && plan.Unfinished():
		// The note above tells what happens to the earlier change.
	case !acted && !plan.Changes():
		text := protectNothing
		if slices.ContainsFunc(plan.Steps, func(s protect.Step) bool { return s.State == protect.Kept }) {
			text += "; look at what stays as it is"
		}
		fmt.Fprintln(out, text)
	case protectionComplete(plan):
		fmt.Fprintln(out, protectDone)
	}
}

// protectionComplete reports whether every part is in force now.
func protectionComplete(plan protect.Plan) bool {
	return !slices.ContainsFunc(plan.Steps, func(s protect.Step) bool { return s.State != protect.Ready && s.State != protect.Done })
}

// openPorts adds ports to a firewall that `server protect` turned on. It never removes one, because another
// program may use it. The deploy itself worked, so a problem is only named.
func (a *App) openPorts(srv model.Server, ports []protect.Port) {
	if a.dryRun || a.offlineSSH {
		return
	}
	runner, cfg := a.newRunner("server.protect"), sshFromServer(srv)
	facts, err := a.readProtection(runner, cfg)
	if err != nil {
		a.log().Debug("read the firewall", "server", srv.Name, "error", err)
		return
	}
	missing := facts.Firewall.MissingPorts(ports)
	if len(missing) == 0 {
		return
	}
	texts := make([]string, len(missing))
	for i, port := range missing {
		texts[i] = port.String()
	}
	list := strings.Join(texts, ", ")
	if _, err := a.execRemote(runner, cfg, time.Minute, withRemoteTimeout(45, protect.AsRoot(protect.AllowScript(missing)))); err != nil {
		a.warn(srv.Name, "warning: the firewall does not let in %s yet: %v; run `xraykeeper server protect %s`", list, err, srv.Name)
		return
	}
	a.say(srv.Name, "opened %s in the firewall", list)
}

// protectionNote tells a program that shows a plan what the operator has to know before.
func protectionNote() *operations.AccessPreview {
	text := fmt.Sprintf("This changes who can log in to the server itself: passwords stop working for SSH, and a firewall closes the ports that no rule opens. Keys keep working. The server takes this back by itself after %d minutes when a new connection with the key fails.", int(protectUndoAfter.Minutes()))
	return changePlan{notes: []operations.AccessNote{{Code: api.NoteServerLogin, Text: text}}}.preview()
}
