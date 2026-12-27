package cli

import (
	"xraykeeper/internal/doctor"
	"xraykeeper/internal/protect"
	"xraykeeper/internal/ssh"
)

// checkProtection tells which protection of the server is missing. These checks only warn: a server
// without protection works, and an update of it must not stop.
func (a *App) checkProtection(runner *ssh.Runner, cfg ssh.Config) []doctor.Check {
	facts, err := a.readProtection(runner, cfg)
	if err != nil {
		return protect.NotKnown("the check did not run to its end")
	}
	return facts.Checks()
}
