package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"testing"
	"time"

	"xraykeeper/internal/errtext"
	"xraykeeper/internal/model"
	"xraykeeper/internal/operations"
	"xraykeeper/internal/operations/api"
	"xraykeeper/internal/protect"
	"xraykeeper/internal/ssh"
)

// protectedHost answers like a server whose protection can change.
type protectedHost struct {
	// portFree says that nothing listens on the port of a new profile.
	portFree            bool
	passwords, firewall bool // what is on
	rules               []string
	unfinished          string
	keyFails            string // refuse logins with nothing but the key: "always" or "after"
	changed, confirmed  int
	undone, allowed     int
	otherChange         bool
	notLoaded           bool            // somebody edited the settings of sshd
	fault               string          // of the network or of the return, after the change
	missing             map[string]bool // settings of the system: "journal" and "panic"
	journalFails        bool
	dockerOff           bool // somebody turned live-restore off
}

// system are the facts of the settings: everything is there, unless it is missing.
func (h *protectedHost) system() string {
	facts := "CONNTRACK_count=60\nCONNTRACK_max=65536\nCONNTRACK_silent=86400\nSYSCTL_READ=1\nCONNTRACK_BOOT=1\nWRITABLE=conntrack\nWRITABLE=panic\nJOURNAL_READ=1\nJOURNAL_DISK=20000000\nTIME_KEEPER=chrony\n"
	if h.missing["panic"] {
		facts += "KERNEL_PANIC=0\n"
	} else {
		facts += "KERNEL_PANIC=10\n"
	}
	facts += "GREETING=1\nCONGESTION=bbr\nTIME=Timezone=Etc/UTC\n"
	if !h.missing["journal"] {
		facts += "JOURNAL=/etc/systemd/journald.conf SystemMaxUse 1G\n"
	}
	if h.dockerOff {
		facts += "DOCKER=1\nDOCKER_SERVICE=1\nDOCKER_ARGS_READ=1\nDOCKER_INFO=false inactive\nDOCKER_JSON=false\n"
	}
	return facts
}

func (h *protectedHost) facts() string {
	facts := "ROOT=1\nSYSTEMD=1\nDISK_FREE=9000000\nSSHD_READ=1\nSSH_UNIT=ssh.service\nSSH_LOADED_READ=1\nSSH_MATCH_READ=1\nSSHD=listenaddress 0.0.0.0:22\nSSHD=kbdinteractiveauthentication no\nIPTABLES_READ=1\nNFT_READ=1\nUFW=1\nUFW_STATUS_READ=1\nUFW_RULE_READ=1\nAPT=1\nUNATTENDED=1\nPERIODIC=Update-Package-Lists 1\nPERIODIC=Unattended-Upgrade 1\nMemTotal=4000000\nSwapTotal=0\nLISTEN_READ=1\nLISTEN=tcp LISTEN 0 5 0.0.0.0:22 0.0.0.0:*\nLISTEN=tcp LISTEN 0 5 0.0.0.0:443 0.0.0.0:*\nLISTEN=tcp LISTEN 0 5 0.0.0.0:8081 0.0.0.0:* users:((\"python3\",pid=9,fd=3))\n" + h.system()
	if h.passwords {
		facts += "SSHD=passwordauthentication yes\n"
	} else {
		facts += "SSHD=passwordauthentication no\n"
	}
	if h.firewall {
		facts += "UFW_STATUS=Status: active\nUFW_STATUS=Default: deny (incoming), allow (outgoing), deny (routed)\n"
	} else {
		facts += "UFW_STATUS=Status: inactive\n"
	}
	if h.notLoaded {
		facts += "SSH_NEWER=/etc/ssh/sshd_config\n"
	}
	for _, rule := range h.rules {
		facts += "UFW_RULE=" + rule + "\n"
	}
	if h.unfinished != "" {
		facts += "UNFINISHED=" + h.unfinished + "\n"
	}
	return facts + "END=1\n"
}

func (h *protectedHost) open(ports ...string) {
	for _, port := range ports {
		h.rules = append(h.rules, "ufw allow "+port+" comment 'xraykeeper'")
	}
}

// answer reports false for a command that has nothing to do with the protection.
func (h *protectedHost) answer(cfg ssh.Config, cmd string) (ssh.Result, error, bool) {
	refused := cfg.KeyOnly && (h.keyFails == "always" || h.keyFails == "after" && h.changed > 0)
	lost := errors.New("connection timed out")
	switch {
	case refused:
		return ssh.Result{}, errors.New("permission denied"), true
	case h.fault == "slow":
		return ssh.Result{}, fmt.Errorf("ssh exec: %w", exec.Command("sh", "-c", "exit 124").Run()), true
	case h.fault == "network" && h.changed > 0:
		return ssh.Result{}, lost, true
	case cfg.KeyOnly && cmd == "true":
	case cfg.KeyOnly:
		h.confirmed++
		switch {
		case h.fault == "answer" && h.confirmed == 1:
			return ssh.Result{}, lost, true
		case h.fault == "answer":
			return ssh.Result{Stdout: protect.TakenBack + "\n"}, nil, true
		case h.fault == "too late":
			h.passwords, h.firewall = true, false
			return ssh.Result{Stdout: protect.TakenBack + "\n"}, nil, true
		}
		return ssh.Result{Stdout: protect.Confirmed + "\n"}, nil, true
	case h.portFree && strings.Contains(cmd, "PORT_LISTEN"):
		return ssh.Result{Stdout: "PORT_LISTEN=0\n"}, nil, true
	case strings.Contains(cmd, "UFW_STATUS"):
		return ssh.Result{Stdout: h.facts()}, nil, true
	case strings.Contains(cmd, "SystemMaxUse=200M"):
		if h.journalFails {
			return ssh.Result{}, errors.New("journald did not start"), true
		}
		h.missing["journal"] = false
	case strings.Contains(cmd, `>"$now"`):
		h.missing["panic"] = false
	case strings.Contains(cmd, "--on-active="):
		if h.otherChange {
			return ssh.Result{Stdout: protect.Busy + "\n"}, errors.New("exit status 1"), true
		}
		h.changed++
		h.passwords, h.firewall = h.notLoaded, true
		h.open("22/tcp", "443/tcp")
	case strings.Contains(cmd, protect.TakenBack):
		h.undone++
		if h.fault == "return" {
			h.unfinished = protect.Left
			return ssh.Result{Stdout: protect.ReturnFailed + "\n"}, errors.New("exit status 1"), true
		}
		if h.unfinished == protect.Settled {
			h.unfinished = ""
			return ssh.Result{Stdout: protect.Confirmed + "\n"}, nil, true
		}
		h.passwords, h.firewall, h.unfinished = true, false, ""
		return ssh.Result{Stdout: protect.TakenBack + "\n"}, nil, true
	case strings.Contains(cmd, "ufw allow 13179/tcp"):
		h.allowed++
		h.open("13179/tcp")
	default:
		return ssh.Result{}, nil, false
	}
	return ssh.Result{}, nil, true
}

func newProtectFixture(t *testing.T, host *protectedHost) *updateFixture {
	t.Helper()
	f := newUpdateFixture(t)
	next := f.app.remoteExecHook
	f.app.remoteExecHook = func(cfg ssh.Config, timeout time.Duration, cmd string) (ssh.Result, error) {
		if result, err, ok := host.answer(cfg, cmd); ok {
			return result, err
		}
		return next(cfg, timeout, cmd)
	}
	oldDial, oldCan, oldAsk := dialPort, canAskProtect, askProtect
	t.Cleanup(func() { dialPort, canAskProtect, askProtect = oldDial, oldCan, oldAsk })
	dialPort = func(context.Context, string) error { return nil }
	canAskProtect = func() bool { return false }
	return f
}

func TestServerProtectOnASlowServer(t *testing.T) {
	f := newProtectFixture(t, &protectedHost{fault: "slow"})
	out, err := f.run(t, "--dry-run", "server", "protect", "main")
	if err == nil || !strings.Contains(err.Error(), "did not finish the check in 30 seconds") || !strings.Contains(err.Error(), "/etc/hosts") {
		t.Fatalf("%v\n%s", err, out)
	}
}

func TestServerProtect(t *testing.T) {
	host := &protectedHost{passwords: true}
	f := newProtectFixture(t, host)
	dialed := []string{}
	dialPort = func(_ context.Context, address string) error {
		dialed = append(dialed, address)
		return errors.New("timeout")
	}

	out, err := f.run(t, "--dry-run", "server", "protect", "main")
	if err != nil || host.changed != 0 || !strings.Contains(out, "[will change] SSH logins") || !strings.Contains(out, "8081/tcp (python3)") || !strings.Contains(out, "--allow 8081/tcp") {
		t.Fatalf("dry run: %v\n%s", err, out)
	}
	out, err = f.run(t, "server", "protect", "main")
	if errtext.Code(err) != protectConfirm || exitStatus(err) != exitUsage || host.changed != 0 || !strings.Contains(out, "[will change] Firewall") {
		t.Fatalf("without a yes: %v\n%s", err, out)
	}

	out, err = f.run(t, "server", "protect", "main", "--yes")
	if err != nil || host.changed != 1 || host.confirmed != 1 || host.undone != 0 || !strings.Contains(out, "[done] SSH logins") || !strings.Contains(out, "[done] Firewall") {
		t.Fatalf("%v, %+v\n%s", err, host, out)
	}
	if len(dialed) != 1 || !strings.HasSuffix(dialed[0], ":443") || !strings.Contains(out, "port 443/tcp does not answer from this computer; allow it in the firewall in the panel of your provider") {
		t.Fatalf("looked at %v\n%s", dialed, out)
	}
	if f.commands(t, f.main, "snapshot /opt/xraykeeper-backups/") != 0 {
		t.Fatal("the command made a backup of the VPN")
	}

	out, err = f.run(t, "server", "protect", "main", "--json")
	var document struct {
		Data struct {
			Server string
			Steps  []protect.Step
		}
	}
	if err != nil || host.changed != 1 || json.Unmarshal([]byte(out), &document) != nil || document.Data.Server != "main" || len(document.Data.Steps) != 5 || document.Data.Steps[0].State != protect.Ready {
		t.Fatalf("second run: %v\n%s", err, out)
	}
}

// Each setting of the system stands alone: one that fails or stays does not stop or hide the others.
func TestServerProtectChangesSettings(t *testing.T) {
	host := &protectedHost{passwords: true, missing: map[string]bool{"journal": true, "panic": true}, journalFails: true, dockerOff: true}
	f := newProtectFixture(t, host)
	out, err := f.run(t, "--dry-run", "server", "protect", "main")
	if err != nil || !host.missing["panic"] || !strings.Contains(out, "[will change] System settings: 2 of 10 settings change") || !strings.Contains(out, "      [will change] Journal: at most 200 MB") || !strings.Contains(out, "[stays as it is] Restart of Docker") {
		t.Fatalf("dry run: %v\n%s", err, out)
	}
	out, err = f.run(t, "server", "protect", "main", "--yes")
	if errtext.Code(err) != protectFailed || exitStatus(err) != exitPartial || host.changed != 1 || !strings.Contains(err.Error(), "system (journal): journald did not start") ||
		!strings.Contains(out, "[failed] System settings") || !strings.Contains(out, "[failed] Journal") || !strings.Contains(out, "[done] Restart after a crash") || !strings.Contains(out, "[done] SSH logins") {
		t.Fatalf("%v\n%s", err, out)
	}
	host.journalFails = false
	out, err = f.run(t, "server", "protect", "main", "--yes")
	if err != nil || !strings.Contains(out, "[done] Journal") || strings.Contains(out, protectNothing) || strings.Contains(out, protectDone) {
		t.Fatalf("one setting stays: %v\n%s", err, out)
	}
	if out, err = f.run(t, "server", "protect", "main"); err != nil || !strings.Contains(out, protectNothing) {
		t.Fatalf("another run: %v\n%s", err, out)
	}
	host.missing["panic"] = true
	if out, err = f.run(t, "server", "protect", "main", "--skip", "system"); err != nil || !strings.Contains(out, "[left out] System settings\n") || !host.missing["panic"] {
		t.Fatalf("left out: %v\n%s", err, out)
	}
}

func TestServerProtectAsksOnce(t *testing.T) {
	for _, yes := range []bool{true, false} {
		host := &protectedHost{passwords: true}
		f := newProtectFixture(t, host)
		asked := 0
		canAskProtect = func() bool { return true }
		askProtect = func(io.Writer) bool { asked++; return yes }
		out, err := f.run(t, "server", "protect", "main")
		if asked != 1 || (err == nil) != yes || (host.changed == 1) != yes || !strings.Contains(out, "[will change] SSH logins") {
			t.Errorf("yes %v: asked %d times, %v, %+v\n%s", yes, asked, err, host, out)
		}
		if !yes && errtext.Code(err) != protectConfirm {
			t.Errorf("a no ends with %v", err)
		}
	}
}

func TestServerProtectNeverLeavesAnUnprovenChange(t *testing.T) {
	t.Run("the key does not work before", func(t *testing.T) {
		host := &protectedHost{passwords: true, keyFails: "always"}
		out, err := newProtectFixture(t, host).run(t, "server", "protect", "main", "--yes")
		if err != nil || host.changed != 0 || !strings.Contains(out, "[stays as it is] SSH logins") || !strings.Contains(out, "[stays as it is] Firewall") || !strings.Contains(out, "ssh-copy-id") {
			t.Fatalf("%v, %+v\n%s", err, host, out)
		}
	})
	t.Run("the key does not work after", func(t *testing.T) {
		host := &protectedHost{passwords: true, keyFails: "after"}
		out, err := newProtectFixture(t, host).run(t, "server", "protect", "main", "--yes")
		if errtext.Code(err) != protectReverted || exitStatus(err) != exitFailed || host.changed != 1 || host.undone != 1 || !strings.Contains(out, "[failed] SSH logins") || !strings.Contains(err.Error(), "everything is as before") {
			t.Fatalf("%v, %+v\n%s", err, host, out)
		}
	})
	t.Run("a change is not confirmed yet", func(t *testing.T) {
		host := &protectedHost{passwords: true, unfinished: protect.Running}
		if _, err := newProtectFixture(t, host).run(t, "server", "protect", "main", "--yes"); errtext.Code(err) != protectRunning || exitStatus(err) != exitConflict || host.changed+host.undone != 0 {
			t.Fatalf("%v, %+v", err, host)
		}
	})
	t.Run("another change starts at the same time", func(t *testing.T) {
		host := &protectedHost{passwords: true, otherChange: true}
		if _, err := newProtectFixture(t, host).run(t, "server", "protect", "main", "--yes"); errtext.Code(err) != protectRunning || host.undone != 0 {
			t.Fatalf("%v, %+v", err, host)
		}
	})
	t.Run("an earlier change was left", func(t *testing.T) {
		host := &protectedHost{unfinished: protect.Left, firewall: true}
		f := newProtectFixture(t, host)
		if out, err := f.run(t, "--dry-run", "server", "protect", "main"); err != nil || host.undone != 0 || !strings.Contains(out, "takes it back first") {
			t.Fatalf("dry run: %v, %+v\n%s", err, host, out)
		}
		if out, err := f.run(t, "server", "protect", "main"); errtext.Code(err) != protectConfirm || host.undone != 0 || !strings.Contains(out, "takes it back first") {
			t.Fatalf("without a yes: %v, %+v\n%s", err, host, out)
		}
		if _, err := f.run(t, "server", "protect", "main", "--yes"); errtext.Code(err) != protectReverted || host.undone != 1 || host.changed != 0 {
			t.Fatalf("%v, %+v", err, host)
		}
	})
}

func TestServerProtectAfterAFault(t *testing.T) {
	for name, test := range map[string]struct {
		host         protectedHost
		code, text   string
		done, undone bool
	}{
		// The server confirmed the change, and only the word about it did not arrive.
		"the answer is lost": {protectedHost{passwords: true, fault: "answer"}, "", "The server is protected.", true, false},
		"the timer was first": {
			protectedHost{passwords: true, fault: "too late"}, protectReverted, "was not confirmed in time", false, false},
		"the network is gone": {
			protectedHost{passwords: true, fault: "network"}, protectReverted, "takes the change back by itself within 5 minutes. The new rules of ufw stay (22/tcp, 443/tcp)", false, false},
		"the return fails": {
			protectedHost{passwords: true, fault: "return", keyFails: "after"}, protectFailed, "the return failed. It tries again for a few minutes and at its next start; what it saved is in " + protect.StateDir, false, true},
		"an earlier return fails": {
			protectedHost{unfinished: protect.Left, fault: "return"}, protectFailed, "what it saved is in " + protect.StateDir, false, true},
		"an earlier change was confirmed": {
			protectedHost{passwords: true, unfinished: protect.Settled}, "", "an earlier change was confirmed and stays", true, true},
	} {
		t.Run(name, func(t *testing.T) {
			host := test.host
			out, err := newProtectFixture(t, &host).run(t, "server", "protect", "main", "--yes")
			if err != nil {
				out += err.Error()
			}
			if errtext.Code(err) != test.code || !strings.Contains(out, test.text) || strings.Contains(out, "[done] SSH logins") != test.done || (host.undone > 0) != test.undone {
				t.Errorf("%v, %+v\n%s", err, host, out)
			}
		})
	}
}

// Desk sees before the start that the login changes, and gets the plan of a job that nobody confirmed.
func TestDeskProtectsAServer(t *testing.T) {
	host := &protectedHost{passwords: true}
	f := newProtectFixture(t, host)
	action, found := operations.Action{}, false
	for _, a := range commandCatalog(NewRootCmd()) {
		if a.ID == protectAction {
			action, found = a, true
		}
	}
	if !found || !action.Mutation || !action.Destructive || action.Title != "Protect server" || !remoteMutation(protectAction) {
		t.Fatalf("catalog: %+v", action)
	}
	request := operations.Request{Action: protectAction, Arguments: []string{"main"}}
	result, err := f.desk(t, request)
	if errtext.Code(err) != protectConfirm || host.changed != 0 || !strings.Contains(result.Text, "[will change] SSH logins") {
		t.Fatalf("%v: %q", err, result.Text)
	}
	request.Values = map[string]string{"yes": "true"}
	result, err = f.desk(t, request)
	if err != nil || host.changed != 1 || !strings.Contains(result.Text, "[done] SSH logins") || len(result.Data) == 0 {
		t.Fatalf("%v: %+v", err, result)
	}
	note := protectionNote()
	if len(note.NoteDetails) != 1 || note.NoteDetails[0].Code != api.NoteServerLogin {
		t.Fatalf("%+v", note)
	}
}

func TestDeployOpensPortsOfNewProfiles(t *testing.T) {
	for name, test := range map[string]struct {
		rule    string
		on      bool
		allowed int
	}{
		"our firewall":           {"ufw allow 443/tcp comment 'xraykeeper'", true, 1},
		"our firewall is off":    {"ufw allow 443/tcp comment 'xraykeeper'", false, 0},
		"a firewall of somebody": {"ufw allow 443/tcp", true, 0},
	} {
		host := &protectedHost{firewall: test.on, rules: []string{test.rule}}
		f := newProtectFixture(t, host)
		f.app.openPorts(*f.main, []protect.Port{{Number: 443, Network: "tcp"}, {Number: 13179, Network: "tcp"}})
		if host.allowed != test.allowed {
			t.Errorf("%s: opened %d times", name, host.allowed)
		}
	}
	// The deploy itself asks for it.
	host := &protectedHost{firewall: true, rules: []string{"ufw allow 443/tcp comment 'xraykeeper'"}}
	f := newProtectFixture(t, host).installed()
	enable := []string{"server", "profile", "enable", "main", model.TransportProfilePlainXHTTP}
	if out, err := f.run(t, enable...); err == nil || !strings.Contains(err.Error(), "another program on main uses port 13179/tcp") {
		t.Fatalf("%v\n%s", err, out)
	}
	host.portFree = true
	if out, err := f.run(t, enable...); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	host.portFree = false
	if out, err := f.run(t, "deploy", "main"); err != nil || host.allowed != 1 || !strings.Contains(out, "opened 13179/tcp in the firewall") {
		t.Fatalf("%v, %+v\n%s", err, host, out)
	}
}

func TestFirewallPorts(t *testing.T) {
	srv := model.Server{PrimaryProfile: model.TransportProfileHysteria2, EnabledProfiles: model.TransportProfileHysteria2}
	got := []string{}
	for _, port := range firewallPorts(srv) {
		got = append(got, port.String())
	}
	if strings.Join(got, " ") != "443/tcp 80/tcp 443/udp" {
		t.Errorf("%v", got)
	}
}
