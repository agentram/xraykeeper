package cli

import (
	"time"

	"xraykeeper/internal/doctor"
	"xraykeeper/internal/protect"
	"xraykeeper/internal/ssh"
)

// checkProtection tells which protection of the server is missing. These checks only warn: a server
// without protection works, and an update of it must not stop.
func (a *App) checkProtection(runner *ssh.Runner, cfg ssh.Config) []doctor.Check {
	res, err := a.execRemote(runner, cfg, 40*time.Second, withRemoteTimeout(30, protect.Script))
	if err != nil {
		return protect.NotKnown("the check did not run")
	}
	facts, ok := protect.Parse(res.Stdout)
	if !ok {
		return protect.NotKnown("the check did not finish")
	}
	return facts.Checks()
}
