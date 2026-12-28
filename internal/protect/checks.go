package protect

import (
	"fmt"
	"strconv"
	"strings"

	"xraykeeper/internal/doctor"
)

// ConntrackWarnPercent is the fill of the table that the alert of the monitoring starts at, too.
const ConntrackWarnPercent = 70

const guide = "https://github.com/agentram/xraykeeper/blob/main/docs/first-server.md#protect-the-server"

const hint = "Run `xraykeeper server protect <server>`: it shows what it would change and asks first."

// Names of the checks, in the order of Checks.
var checkNames = []string{"SSH logins", "Firewall", "Security updates", "Swap", "Tracked connections", "System settings"}

// NotKnown returns the checks for a server whose facts could not be read.
func NotKnown(reason string) []doctor.Check {
	checks := make([]doctor.Check, len(checkNames))
	for i, name := range checkNames {
		checks[i] = doctor.Check{Name: name, Status: doctor.StatusSkip, Message: "not known: " + reason}
	}
	return checks
}

// Checks judges the facts. A missing protection is a warning, never a failure, and a fact that is
// not known is neither.
func (f Facts) Checks() []doctor.Check {
	reason := "the server did not tell"
	if !f.Root {
		reason = "reading it needs administrator rights"
	}
	checks := NotKnown(reason)
	for i, judge := range []func(*doctor.Check){f.ssh, f.firewall, f.updates, f.swap, f.conntrack, f.settings} {
		judge(&checks[i])
	}
	return checks
}

func warn(check *doctor.Check, message, hint string) {
	check.Status, check.Message, check.Hint = doctor.StatusWarn, message, hint
}

func pass(check *doctor.Check, message string) {
	check.Status, check.Message = doctor.StatusPass, message
}

func (f Facts) ssh(check *doctor.Check) {
	if !f.SSH.Known {
		return
	}
	ports := make([]string, len(f.SSH.Ports))
	for i, port := range f.SSH.Ports {
		ports[i] = strconv.Itoa(port)
	}
	check.Details = []string{"ports=" + strings.Join(ports, ","), "root_login=" + f.SSH.RootLogin}
	if f.SSH.PasswordLogin {
		warn(check, "a password is enough to log in, so anybody can try passwords", hint)
		return
	}
	if len(f.SSH.NotLoaded) > 0 {
		warn(check, "the settings turn passwords off, but sshd did not read them since they changed", loadSettings)
		return
	}
	message := "a password is not enough to log in"
	if note := f.SSH.matchNote(); note != "" {
		message += "; but " + note
	}
	pass(check, message)
}

func (f Facts) firewall(check *doctor.Check) {
	firewall := f.Firewall
	switch {
	case !firewall.Known:
	case firewall.Other != "":
		pass(check, "on ("+firewall.Other+")")
	case firewall.On():
		pass(check, "on (ufw); it does not filter the ports of containers")
	case firewall.UFWActive:
		warn(check, "ufw is on, but lets in everything that no rule refuses", hint)
	default:
		warn(check, "there is no firewall on the server",
			hint+" A firewall in the panel of your provider also does it; doctor cannot see that one.")
	}
}

func (f Facts) updates(check *doctor.Check) {
	switch {
	case !f.Updates.Known:
	case f.Updates.Automatic:
		pass(check, "install themselves")
	case f.Updates.Installed:
		warn(check, "do not install themselves: unattended-upgrades is there, but turned off", hint)
	default:
		warn(check, "do not install themselves", hint)
	}
}

func (f Facts) swap(check *doctor.Check) {
	if !f.Memory.Known {
		return
	}
	check.Details = []string{fmt.Sprintf("memory=%d MiB", f.Memory.Total/1024), fmt.Sprintf("swap=%d MiB", f.Memory.Swap/1024)}
	switch {
	case f.Memory.NeedsSwap():
		warn(check, fmt.Sprintf("none, and the server has only %d MiB of memory", f.Memory.Total/1024),
			"An update can run out of it. "+hint)
	case f.Memory.Swap == 0:
		pass(check, "none; the server has enough memory")
	default:
		pass(check, fmt.Sprintf("%d MiB", f.Memory.Swap/1024))
	}
}

func (f Facts) conntrack(check *doctor.Check) {
	table := f.Conntrack
	if !table.Known {
		return
	}
	message := fmt.Sprintf("%d%% of the table is used (%d of %d)", table.Percent(), table.Count, table.Limit)
	if table.Percent() >= ConntrackWarnPercent {
		if f.Root && f.Systemd && f.conntrackSetting().State == Planned {
			warn(check, message+"; when it is full, new connections fail", hint)
			return
		}
		warn(check, message+"; when it is full, new connections fail",
			fmt.Sprintf("Raise the limit on the server: `echo net.netfilter.nf_conntrack_max=%d | sudo tee /etc/sysctl.d/99-conntrack.conf && sudo sysctl --system`", table.Limit*2))
		return
	}
	pass(check, message)
}

// settings judges what the part "system" of a plan would do.
func (f Facts) settings(check *doctor.Check) {
	if !f.Root {
		return
	}
	step := NewPlan(f, Options{}).Step(PartSystem)
	if !f.Systemd {
		check.Message = step.Text // it stays skipped
		return
	}
	var missing []string
	unknown := len(step.Settings) == 0
	for _, setting := range step.Settings {
		switch {
		case setting.Comfort(): // only a plan names it
		case setting.State == Planned:
			missing = append(missing, setting.Title())
			check.Details = append(check.Details, setting.Name+": "+setting.Text)
		case setting.unknown:
			unknown = true
			check.Details = append(check.Details, setting.Name+": not known: "+setting.Text)
		case setting.State == Kept:
			check.Details = append(check.Details, setting.Name+": "+setting.Text)
		}
	}
	switch {
	case len(missing) > 0:
		warn(check, "missing: "+strings.Join(missing, ", "), hint)
	case !unknown:
		pass(check, "nothing is missing")
	}
}
