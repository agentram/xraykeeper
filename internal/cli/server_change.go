package cli

import (
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"xraykeeper/internal/defaults"
	"xraykeeper/internal/deploy"
	"xraykeeper/internal/errtext"
	"xraykeeper/internal/model"
	"xraykeeper/internal/ssh"
	"xraykeeper/internal/util"
	"xraykeeper/internal/version"
)

// A server keeps the ID of its last change in a file. A workspace keeps the ID of every change that
// it made. When the server names a change that this workspace does not know, somebody changed the
// server from another workspace, for example from a second computer, and a change from here would
// take that back. IDs are random, so two computers that start from the same state cannot make the
// same one. The command line and XrayKeeper Desk of one computer share the workspace and never
// refuse each other.

// stateOutdated is the stable code of the refusal.
const stateOutdated = "STATE_OUTDATED"

// serverNewer is the stable code for a server that a newer version of XrayKeeper deployed.
const serverNewer = "SERVER_NEWER"

// olderVersionFlag lets this version change such a server.
const olderVersionFlag = "allow-older-version"

// changeUnreadable is the stable code for a server that answers, but not with its last change.
const changeUnreadable = "CHANGE_UNREADABLE"

const changeTimeout = 25 * time.Second

// sendsState lists the operations that write the state of this workspace to a server, or compare it
// with the server. A cleanup is not one: it removes everything, whatever this workspace knows.
func sendsState(action string) bool {
	return action == "server.restore" || returnsToBackup(action) || accessMutation(action)
}

// needsRelease lists the operations of sendsState that an older version must not do by accident. A return to
// a backup brings the version of the backup along.
func needsRelease(action string) bool {
	return sendsState(action) && action != "server.restore"
}

// olderVersionFlags adds the flag to the commands that it is for. An update never goes back to an older
// version, so it has none.
func (a *App) olderVersionFlags(cmd *cobra.Command) {
	for _, child := range cmd.Commands() {
		a.olderVersionFlags(child)
	}
	id := actionID(cmd)
	if cmd.RunE != nil && id != "update.apply" && (needsRelease(id) || cmd.Annotations[severalPeopleKey] != "") {
		cmd.Flags().BoolVar(&a.allowOlder, olderVersionFlag, false, "Go on when a newer version of XrayKeeper deployed the server")
	}
}

// lastChangeCommand prints the last change of the server, or nothing when it has none.
func lastChangeCommand() string {
	return fmt.Sprintf("set -e; sudo -n true; if sudo -n test -e %[1]s; then sudo -n head -c 200 %[1]s; fi", deploy.RemoteChangeFile)
}

// writeChangeCommand replaces the record. The release in it stays: it is the one that deployed the server,
// and this change is no deploy.
func writeChangeCommand(change string) string {
	// An empty host stays empty, so that an installation still finds nothing there.
	return fmt.Sprintf("set -e; sudo -n true; sudo -n test -f %[1]s/docker-compose.yml || exit 0; release=$(sudo -n head -c 200 %[2]s 2>/dev/null | awk 'NR==1 {print $3}'); printf '%%s\\n' '%[3]s'\"${release:+ $release}\" | sudo -n tee %[2]s.new >/dev/null; sudo -n mv -f %[2]s.new %[2]s", deploy.RemoteDir, deploy.RemoteChangeFile, change)
}

// serverChange is the record of the last change: the ID, the time, and since 2.4.0 the release that deployed
// the server. Versions before 2.4.0 write and read only the first two.
type serverChange struct{ id, at, release string }

func (a *App) readLastChange(runner *ssh.Runner, srv model.Server) (serverChange, error) {
	res, err := a.execRemote(runner, sshFromServer(srv), changeTimeout, lastChangeCommand())
	if err != nil {
		err = fmt.Errorf("read the last change of %s: %w", srv.Name, err)
		if errtext.Code(err) == "" { // an SSH problem has its own code
			err = &detailedError{code: changeUnreadable, detail: err}
		}
		return serverChange{}, err
	}
	fields := append(strings.Fields(res.Stdout), "", "", "")
	return serverChange{fields[0], fields[1], fields[2]}, nil
}

// changeID returns the ID in the record of a change.
func changeID(record string) string {
	id, _, _ := strings.Cut(strings.TrimSpace(record), " ")
	return id
}

// refuseOutdated stops a change of a server that was changed from another workspace. A server
// without a recorded change accepts the next one.
func (a *App) refuseOutdated(srv model.Server) error {
	if a.offlineSSH {
		return nil
	}
	last, err := a.readLastChange(a.newReader(), srv)
	if err != nil {
		return err
	}
	return a.refuseUnknownChange(srv, last)
}

// refuseChange is refuseOutdated for a deploy or a change of users. It also stops an older version than the
// one that deployed the server: that would take away what only the newer one knows.
func (a *App) refuseChange(srv model.Server) error {
	if a.offlineSSH {
		return nil
	}
	last, err := a.readLastChange(a.newReader(), srv)
	if err != nil {
		return err
	}
	if err := a.refuseUnknownChange(srv, last); err != nil || a.allowOlder {
		return err
	}
	release := last.release
	if release == "" {
		// The server does not say it, for example after a change by a version before 2.4.0.
		if release, err = a.deployedCore(srv.ID); err != nil {
			return err
		}
	}
	if order, ok := defaults.CompareVersions(release, version.Current()); !ok || order <= 0 {
		return nil
	}
	return &detailedError{code: serverNewer, detail: fmt.Errorf("XrayKeeper %s deployed %s, and this is %s; nothing was changed there. Update XrayKeeper on this computer. To go on with the older version on purpose, add --%s", release, srv.Name, version.Current(), olderVersionFlag)}
}

func (a *App) refuseUnknownChange(srv model.Server, last serverChange) error {
	id, at := last.id, last.at
	if id == "" {
		return nil
	}
	known, err := a.store.KnowsChange(a.ctx, id)
	if err != nil || known {
		return err
	}
	if !a.dryRun {
		// With other keys this workspace is not an older copy: the server belongs to somebody else.
		if err := a.requireOwnServer(srv); err != nil {
			return err
		}
	}
	when := ""
	if t, err := time.Parse(time.RFC3339, at); err == nil {
		when = " at " + t.UTC().Format("2006-01-02 15:04 UTC")
	}
	return &detailedError{code: stateOutdated, detail: fmt.Errorf("%s was changed from another computer or workspace%s, and this one does not have that change; nothing was changed there", srv.Name, when)}
}

// refuseServers checks the servers of one operation before the first of them changes. A
// server that does not answer is no reason to stop: it is checked again when its turn comes.
func (a *App) refuseServers(ids []int64) error {
	errs := make([]error, len(ids))
	var wg sync.WaitGroup
	for i, id := range ids {
		srv, err := a.store.GetServerByID(a.ctx, id)
		if err != nil {
			return err
		}
		wg.Go(func() { errs[i] = a.refuseChange(*srv) })
	}
	wg.Wait()
	for _, err := range errs {
		if code := errtext.Code(err); code == stateOutdated || code == serverNewer {
			return err
		}
	}
	return nil
}

// newChange returns the record of a change that starts now. This workspace knows it before any
// server does, so an interrupted change never locks this workspace out.
func (a *App) newChange() (string, error) {
	id := strings.ToLower(rand.Text())
	if err := a.store.AddKnownChange(a.ctx, id); err != nil {
		return "", fmt.Errorf("save the change in the workspace: %w", err)
	}
	return id + " " + util.NowUTC().Format(time.RFC3339), nil
}

// markChange records on a server that this workspace changes it.
func (a *App) markChange(srv model.Server) error {
	if a.dryRun || a.offlineSSH {
		return nil
	}
	change, err := a.newChange()
	if err != nil {
		return err
	}
	if _, err := a.execRemote(a.newRunner("server.change"), sshFromServer(srv), changeTimeout, writeChangeCommand(change)); err != nil {
		return fmt.Errorf("record the change on %s: %w", srv.Name, err)
	}
	return nil
}

// markBundle puts the change into a deploy: it reaches the server together with the new files, and
// a return to the backup takes it back.
func (a *App) markBundle(bundle *deploy.Bundle) error {
	if a.dryRun {
		return nil
	}
	change, err := a.newChange()
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(bundle.Dir, filepath.Base(deploy.RemoteChangeFile)), []byte(change+" "+version.Current()+"\n"), 0o644) // #nosec G306 -- A random ID, a time and a version, no secret.
}

func (a *App) newServerTakeOverCmd() *cobra.Command {
	var confirm string
	cmd := &cobra.Command{Use: "take-over <server>", Short: "Go on from this computer after the server was changed from another one", Args: cobra.ExactArgs(1),
		Long: `Go on from this computer after the server was changed from another one.

Without --confirm it only shows the difference. With it, changes from this computer are accepted
again, and the next deploy or user change replaces what the other computer changed. The IDs of the
users and the addresses of their subscriptions come from the server, so that an old one does not
return. Nothing changes on the server now.`,
		RunE: func(_ *cobra.Command, args []string) error {
			srv, err := a.store.GetServerByName(a.ctx, args[0])
			if err != nil {
				return err
			}
			last, err := a.readLastChange(a.newReader(), *srv)
			if err != nil {
				return err
			}
			outdated := a.refuseOutdated(*srv)
			if outdated == nil {
				fmt.Fprintf(a.output(), "%s accepts changes from this computer already\n", srv.Name)
				return nil
			}
			if errtext.Code(outdated) != stateOutdated {
				return outdated
			}
			a.printUserDifference(*srv)
			if confirm != "" && confirm != srv.Name {
				return usagef("--confirm must be the name of the server, %s", srv.Name)
			}
			if confirm == "" || a.dryRun {
				a.printAddressDifference(*srv)
				fmt.Fprintf(a.output(), "nothing changed. The other computer may have newer users, keys and settings. To drop them and go on from here, run `xraykeeper server take-over %s --confirm %s`\n", srv.Name, srv.Name)
				return nil
			}
			// Read everything first: when something is missing, nothing changes.
			addresses, err := a.deliveredAddresses(*srv)
			if err != nil {
				return fmt.Errorf("the subscriptions on %s could not be read, so nothing was changed: %w", srv.Name, err)
			}
			if err := a.takeMonitorSwitches(*srv); err != nil {
				return fmt.Errorf("the monitoring of %s could not be read, so nothing was changed: %w", srv.Name, err)
			}
			taken, err := a.takeServerIDs(*srv)
			if err != nil {
				return err
			}
			ended, err := a.takeAddresses(addresses, false)
			if err != nil {
				return err
			}
			if len(ended) > 0 {
				fmt.Fprintf(a.output(), "the subscriptions of these users have another address on %s, or none any more, and the address that this computer had does not come back: %s\n", srv.Name, nameList(ended, len(ended)))
			}
			if len(taken) > 0 {
				fmt.Fprintf(a.output(), "these users have another ID on %s, and this computer has it now too: %s\n", srv.Name, nameList(taken, len(taken)))
			}
			if err := a.store.AddKnownChange(a.ctx, last.id); err != nil {
				return err
			}
			fmt.Fprintf(a.output(), "%s accepts changes from this computer again. The next deploy or user change replaces what the other computer changed; to do it now, run `xraykeeper deploy %s`\n", srv.Name, srv.Name)
			return nil
		}}
	cmd.Flags().StringVar(&confirm, "confirm", "", "Name of the server, to confirm")
	return cmd
}

// printAddressDifference names the people whose subscription loses the address that this computer has. One that
// was issued here and did not reach the server yet is among them.
func (a *App) printAddressDifference(srv model.Server) {
	addresses, err := a.deliveredAddresses(srv)
	var ended []string
	if err == nil {
		ended, err = a.takeAddresses(addresses, true)
	}
	if err != nil {
		fmt.Fprintf(a.output(), "warning: the subscriptions on %s could not be compared: %v\n", srv.Name, err)
		return
	}
	if len(ended) > 0 {
		fmt.Fprintf(a.output(), "with another subscription address on %s, or none; the address that this computer has ends for good: %s\n", srv.Name, nameList(ended, len(ended)))
	}
}

// printUserDifference names the users that the next deploy or user change from here removes, adds
// or changes.
func (a *App) printUserDifference(srv model.Server) {
	status, err := a.fetchUserStatus(srv)
	var users, other []model.User
	if err == nil {
		users, err = a.store.ListUsers(a.ctx, srv.ID)
	}
	if err == nil {
		other, err = a.otherIDs(srv, identities(status.Users))
	}
	if err != nil {
		fmt.Fprintf(a.output(), "warning: the users of %s could not be compared: %v\n", srv.Name, err)
		return
	}
	same := func(u model.User, live model.UserAccessStatus) bool {
		return u.UUID == live.UUID && u.Email == live.Email
	}
	newID := func(email string) bool {
		return slices.ContainsFunc(other, func(u model.User) bool { return u.Email == email })
	}
	var removed, added, changed []string
	for _, live := range status.Users {
		if live.UUID != "" && live.Email != proxyServiceEmail() && !newID(live.Email) && !slices.ContainsFunc(users, func(u model.User) bool { return same(u, live) }) {
			removed = append(removed, live.Username)
		}
	}
	for _, u := range users {
		i := slices.IndexFunc(status.Users, func(live model.UserAccessStatus) bool { return same(u, live) })
		switch {
		case newID(u.Email):
		case i < 0:
			added = append(added, u.Username)
		case !userApplied(a.asServed(u, status.Users[i]), status.Users[i]):
			changed = append(changed, u.Username)
		}
	}
	for _, part := range []struct {
		what  string
		names []string
	}{
		{"with another ID on the server; this computer takes these IDs, so an old one does not come back", userNameList(other)},
		{"on the server but not on this computer; the next deploy or user change removes them", removed},
		{"on this computer but not on the server; the next deploy adds them", added},
		{"with another access, end date or limit on the server; the next deploy or user change replaces these", changed},
	} {
		if len(part.names) > 0 {
			fmt.Fprintf(a.output(), "users %s: %s\n", part.what, strings.Join(part.names, ", "))
		}
	}
	if len(other)+len(removed)+len(added)+len(changed) == 0 {
		fmt.Fprintln(a.output(), "the users are the same; keys, profiles and settings can differ")
	}
}
