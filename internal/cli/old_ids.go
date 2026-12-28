package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"xraykeeper/internal/backup"
	"xraykeeper/internal/deploy"
	"xraykeeper/internal/doctor"
	"xraykeeper/internal/model"
	"xraykeeper/internal/operations"
	"xraykeeper/internal/store/local"
	"xraykeeper/internal/subscription"
)

// An old ID must not work any more. A server that was down when the ID ended still has it, and so has a
// server that came back from an image of its disk or was changed from another computer.

// waitingRemovals names the people of a server whose old access it still has to end.
func (a *App) waitingRemovals(serverID int64) ([]string, error) {
	pending, err := a.store.ListPendingUserChanges(a.ctx, serverID)
	if err != nil || len(pending) == 0 {
		return nil, err
	}
	users, err := a.store.ListUsers(a.ctx, serverID)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, p := range pending {
		has := slices.ContainsFunc(users, func(u model.User) bool { return u.UUID == p.UUID && u.Email == p.Email && effectiveUserEnabled(u) })
		if p.Access && !has && !slices.Contains(names, p.Username) {
			names = append(names, p.Username)
		}
	}
	return names, nil
}

const serverIDsCheckName = "IDs of the users"

// checkServerIDs finds IDs that work on the server and that this workspace does not have.
func (a *App) checkServerIDs(srv model.Server) doctor.Check {
	check := doctor.Check{Name: serverIDsCheckName, Status: doctor.StatusPass, Message: "the server has only IDs that this workspace knows"}
	status, err := a.fetchUserStatus(srv)
	var users []model.User
	if err == nil {
		users, err = a.store.ListUsers(a.ctx, srv.ID)
	}
	var pending []local.PendingUserChange
	if err == nil {
		pending, err = a.store.ListPendingUserChanges(a.ctx, srv.ID)
	}
	if err != nil {
		check.Status, check.Message = doctor.StatusSkip, "the users of the server could not be read"
		return check
	}
	var names []string
	for _, live := range status.Users {
		known := slices.ContainsFunc(users, func(u model.User) bool { return u.UUID == live.UUID && u.Email == live.Email })
		// The check of the waiting changes names these already.
		waits := slices.ContainsFunc(pending, func(p local.PendingUserChange) bool { return p.UUID == live.UUID && p.Email == live.Email })
		if live.UUID != "" && live.Email != proxyServiceEmail() && (live.EffectiveEnabled || live.HasRuntimeIdentity) && !known && !waits {
			names = append(names, live.Username)
		}
	}
	if len(names) > 0 {
		check.Status, check.Message = doctor.StatusFail, "the server lets people in with IDs that this workspace does not have"
		check.Details = []string{"users: " + nameList(names, len(names))}
		check.Hint = fmt.Sprintf("After a restored disk image, or when they were removed or got a new link: run `xraykeeper deploy %s`. When another computer changed this server, make the change there.", srv.Name)
	}
	return check
}

// retryRemovalAfter bounds how often Desk makes a backup of a server that answers and still refuses the
// change. It is a guess.
const retryRemovalAfter = time.Hour

// finishRemovals ends old access on the servers that answer again. later holds the servers that refused.
func (d *deskControl) finishRemovals(ctx context.Context, later map[int64]time.Time) {
	err := operations.WithWriter(d.dataDir, func() error {
		a, err := d.instance(ctx, operations.Target{ID: "workspace"}, newLinkAction)
		if err != nil {
			return err
		}
		defer a.store.Close()
		servers, err := a.listEnabledServers()
		if err != nil {
			return err
		}
		for _, srv := range servers {
			names, err := a.waitingRemovals(srv.ID)
			if err != nil {
				return err
			}
			if len(names) == 0 || time.Now().Before(later[srv.ID]) || srv.LastDeployAt == nil {
				continue
			}
			if _, err := a.fetchUserStatus(srv); err != nil {
				continue // it is still down
			}
			if err := d.finishRemovalsOn(ctx, srv); err != nil {
				later[srv.ID] = time.Now().Add(retryRemovalAfter)
				d.template.log().Warn("old access of people could not be ended", "server", srv.Name, "users", nameList(names, len(names)), "error", err)
			}
		}
		return nil
	})
	if err != nil && ctx.Err() == nil && !errors.Is(err, operations.ErrBusy) {
		d.template.log().Warn("the waiting user changes could not be read", "error", err)
	}
}

// finishRemovalsOn does on one server what the repeated command does: lock, backup, change, check.
func (d *deskControl) finishRemovalsOn(ctx context.Context, srv model.Server) error {
	ctx, end := d.BeginJob(ctx)
	defer end()
	target := operations.Target{ID: fmt.Sprintf("node-%d", srv.ID), Name: srv.Name}
	plan := operations.Plan{Action: newLinkAction, Mutation: true, Targets: []operations.Target{target}}
	lease, release, err := d.Lock(ctx, plan, target)
	if err != nil {
		return err
	}
	defer release()
	d.userArchive = nil
	if err := d.Backup(lease, plan, target); err != nil {
		return err
	}
	a, err := d.instance(lease, target, newLinkAction)
	if err != nil {
		return err
	}
	defer a.store.Close()
	a.restoreArchive = d.restoreArchives[target.ID]
	d.restoreArchives = nil
	a.unattended = true
	if err := a.applyPendingUsers(srv); err != nil {
		return err
	}
	if err := a.verifyUsers(srv, newLinkAction, ""); err != nil {
		return err
	}
	return a.clearAppliedUsers()
}

type identity struct{ uuid, email string }

func identities(users []model.UserAccessStatus) []identity {
	out := make([]identity, len(users))
	for i, u := range users {
		out[i] = identity{u.UUID, u.Email}
	}
	return out
}

// otherIDs returns the people of this workspace who have another ID on the server, with that ID. One that
// this workspace ended itself, and that the server only has to lose yet, does not count.
func (a *App) otherIDs(srv model.Server, live []identity) ([]model.User, error) {
	users, err := a.store.ListUsers(a.ctx, srv.ID)
	if err != nil {
		return nil, err
	}
	pending, err := a.store.ListPendingUserChanges(a.ctx, srv.ID)
	if err != nil {
		return nil, err
	}
	var other []model.User
	for _, u := range users {
		i := slices.IndexFunc(live, func(l identity) bool { return l.email == u.Email && l.uuid != "" && l.uuid != u.UUID })
		if i < 0 || slices.ContainsFunc(pending, func(p local.PendingUserChange) bool { return p.UUID == live[i].uuid && p.Email == u.Email }) {
			continue
		}
		u.UUID = live[i].uuid
		other = append(other, u)
	}
	return other, nil
}

// takeServerIDs gives this workspace the IDs that people have on a server which another computer changed.
// Its own ID can be one that ended there, and the next deploy would bring it back. It returns whom it changed.
func (a *App) takeServerIDs(srv model.Server) ([]string, error) {
	status, err := a.fetchUserStatus(srv)
	live := identities(status.Users)
	if err != nil {
		// The agent can be the reason to go on from here, and the configuration has the IDs too.
		config, configErr := a.readServerConfig(srv)
		if configErr != nil {
			return nil, fmt.Errorf("the IDs of the people on %s could not be read, so nothing was changed: %w", srv.Name, errors.Join(err, configErr))
		}
		for _, u := range config.dropUsers(func(string, string) bool { return false }) {
			live = append(live, identity{u.UUID, u.Email})
		}
	}
	other, err := a.otherIDs(srv, live)
	if err != nil {
		return nil, err
	}
	change := userChange{action: "new-link", many: true}
	for _, u := range other {
		change.people = append(change.people, changedPerson{username: u.Username, uuid: u.UUID})
	}
	if len(change.people) == 0 {
		return nil, nil
	}
	target := a.operationTarget
	// The ID is the same on every server. A server without the person gets it with its next deploy.
	a.operationTarget, a.resumingChange = 0, true
	defer func() { a.operationTarget, a.resumingChange = target, false }()
	plan, err := a.planUserChange(change)
	if err != nil {
		return nil, err
	}
	a.beforeUserSave = func() error {
		_, _, err := backup.LocalBackup(a.dataDir, filepath.Join(a.dataDir, "backups"), backup.ReasonUser)
		return err
	}
	defer func() { a.beforeUserSave = nil }()
	return change.names(), a.saveUserChanges(plan.changes)
}

// deliveredAddressesScript prints the ID, the token hash and "disabled" of each subscription on a server.
// The files are written with one field in a line.
func deliveredAddressesScript() string {
	return fmt.Sprintf(`set -e
d=%s/bundles
sudo test -d "$d" || exit 0
sudo find "$d" -mindepth 1 -maxdepth 1 -type f -name '*.json' -exec sh -c 'for f; do
  printf "%%s %%s %%s\n" "$(basename "$f" .json)" "$(sed -n "s/^  \"token_hash\": \"\([0-9a-f]*\)\",*$/\1/p" "$f")" "$(sed -n "s/^  \"disabled\": true,*$/disabled/p" "$f")"
done' sh {} +`, deploy.RemoteDeliveryDir)
}

// deliveredAddresses returns the token hash of each subscription that a server delivers, by its ID. One
// that is disabled there has an empty hash. A server that does not deliver subscriptions has none, or old ones.
func (a *App) deliveredAddresses(srv model.Server) (map[string]string, error) {
	if on, err := a.store.SubscriptionDelivery(a.ctx, srv.ID); err != nil || !on {
		return nil, err
	}
	res, err := a.execRemote(a.newReader(), sshFromServer(srv), deliveryPushTimeout, deliveredAddressesScript())
	if err != nil {
		return nil, err
	}
	addresses := map[string]string{}
	for _, line := range strings.Split(res.Stdout, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || !deliveryBundleName.MatchString(fields[0]+".json") {
			continue
		}
		addresses[fields[0]] = ""
		if len(fields) == 2 && deliveryClaimValue.MatchString(fields[1]) {
			addresses[fields[0]] = fields[1]
		}
	}
	return addresses, nil
}

// takeAddresses gives the subscriptions of this workspace the addresses that a server delivers. A
// subscription that the server does not have ended there. It returns whose address ended here, or would end
// when it is only a preview.
func (a *App) takeAddresses(addresses map[string]string, preview bool) ([]string, error) {
	if len(addresses) == 0 {
		return nil, nil // the server delivers nothing, so it knows nothing about the addresses
	}
	store, err := subscription.Open(a.managedBundleDir())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer store.Close()
	bundles, err := store.All()
	if err != nil {
		return nil, err
	}
	var ended []string
	for _, b := range bundles {
		changed := !b.Disabled && !b.HasTokenHash(addresses[b.ID])
		if !preview {
			if changed, err = store.TakeAddress(b.ID, addresses[b.ID]); err != nil {
				return ended, err
			}
		}
		if changed && !slices.Contains(ended, b.Owner) {
			ended = append(ended, b.Owner)
		}
	}
	slices.Sort(ended)
	return ended, nil
}
