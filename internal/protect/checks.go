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

// Names of the checks, in the order of Checks.
var checkNames = []string{"SSH logins", "Firewall", "Security updates", "Swap", "Tracked connections"}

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
	for i, judge := range []func(*doctor.Check){f.ssh, f.firewall, f.updates, f.swap, f.conntrack} {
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
		warn(check, "a password is enough to log in, so anybody can try passwords",
			"Check that you can log in with your key, then turn off logins with a password: "+guide)
		return
	}
	pass(check, "a password is not enough to log in")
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
		warn(check, "ufw is on, but lets in everything that no rule refuses",
			"Allow the port of SSH, then run `sudo ufw default deny incoming` on the server: "+guide)
	default:
		warn(check, "there is no firewall on the server",
			"Allow the port of SSH first, then turn on ufw. A firewall in the panel of your provider also does it; doctor cannot see that one. "+guide)
	}
}

func (f Facts) updates(check *doctor.Check) {
	const hint = "Install the package `unattended-upgrades` on the server and turn it on: " + guide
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
			"Add a swap file of 1 GB, so that an update does not run out of memory: "+guide)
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
		warn(check, message+"; when it is full, new connections fail",
			fmt.Sprintf("Raise the limit on the server: `echo net.netfilter.nf_conntrack_max=%d | sudo tee /etc/sysctl.d/99-conntrack.conf && sudo sysctl --system`", table.Limit*2))
		return
	}
	pass(check, message)
}
