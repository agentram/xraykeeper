package cli

import (
	"fmt"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"xraykeeper/internal/doctor"
	"xraykeeper/internal/model"
	"xraykeeper/internal/roster"
)

// newServerDisableCmd builds `server disable`, which takes a server out of use locally.
func (a *App) newServerDisableCmd() *cobra.Command {
	var allow bool
	cmd := &cobra.Command{
		Use:   "disable <server>",
		Short: "Take a server out of use without contacting it",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			srv, err := a.store.GetServerByName(a.ctx, args[0])
			if err != nil {
				return err
			}
			if err := a.deliveryHostGuard(*srv, "taking it out of use"); err != nil {
				return err
			}
			deps, err := a.store.ServerDependents(a.ctx, srv.ID)
			if err != nil {
				return err
			}
			if len(deps.Proxies) > 0 {
				return fmt.Errorf("server %s is a backend of HA proxy %s; detach it first with `xraykeeper server backend detach`", srv.Name, strings.Join(deps.Proxies, ", "))
			}
			plan, err := a.planServerAccess(func(s *roster.State) { s.ServerOut(srv.ID) })
			if err != nil {
				return err
			}
			a.sayAccess(plan.preview())
			if len(plan.withoutServer) > 0 && !allow {
				return withoutServerError(plan.withoutServer)
			}
			if a.dryRun {
				fmt.Fprintf(a.output(), "dry-run: would take server %s out of use\n", srv.Name)
				a.dryRunSummary()
				return nil
			}
			plan.changes.DisableServer = srv.ID
			if err := a.store.SaveUserChanges(a.ctx, plan.changes); err != nil {
				return err
			}
			fmt.Fprintf(a.output(), "server %s is out of use: user changes and subscriptions skip it\n", srv.Name)
			fmt.Fprintf(a.output(), "warning: the server was not contacted; while it runs, it keeps serving the users it has, also those you remove later. Stop it with `xraykeeper server cleanup %s`\n", srv.Name)
			return nil
		},
	}
	allowNoServerFlag(cmd, &allow)
	return cmd
}

// newServerEnableCmd builds `server enable`, which takes a server back into use.
func (a *App) newServerEnableCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "enable <server>",
		Short: "Take a server back into use with the current users",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			srv, err := a.store.GetServerByName(a.ctx, args[0])
			if err != nil {
				return err
			}
			if srv.Enabled {
				fmt.Fprintf(a.output(), "server %s is already in use\n", srv.Name)
				return nil
			}
			switch a.extraUsers {
			case "", extraUsersKeep, extraUsersRemove:
			default:
				return usagef("--extra-users must be %s or %s", extraUsersKeep, extraUsersRemove)
			}
			if a.dryRun {
				a.sayAccess(a.deployedAccess(*srv, true).preview())
			}
			removed, outside, err := a.takeServerIntoUse(*srv)
			if err != nil {
				return err
			}
			if a.dryRun {
				fmt.Fprintf(a.output(), "dry-run: would take server %s into use\n", srv.Name)
			} else {
				fmt.Fprintf(a.output(), "server %s is in use again\n", srv.Name)
			}
			if len(removed) > 0 {
				fmt.Fprintf(a.output(), "users deleted, because no other server in use has them: %s\n", strings.Join(removed, ", "))
			}
			if len(outside) > 0 {
				fmt.Fprintf(a.output(), "users taken off the server, because their groups do not have it: %s\n", nameList(outside, len(outside)))
			}
			if a.dryRun {
				a.dryRunSummary()
				return nil
			}
			if check, waits := a.checkWaitingUsers(*srv, true); waits {
				fmt.Fprintf(a.output(), "%s: %s\n", check.Message, strings.Join(check.Details, "; "))
			}
			next := "xraykeeper deploy "
			if srv.LastDeployAt == nil {
				next = "xraykeeper server init "
			}
			fmt.Fprintf(a.output(), "run `%s%s` to give the server the current users\n", next, srv.Name)
			return nil
		},
	}
	cmd.Flags().StringVar(&a.extraUsers, "extra-users", "", "What to do with users that no server in use has: keep or remove")
	return cmd
}

// checkUserLists warns when servers in use have different users. Versions before 1.24.0 could
// leave this when a server was down during a change, and a deploy then adds the missing ones.
func (a *App) checkUserLists() (doctor.Check, bool) {
	servers, err := a.listEnabledServers()
	if err != nil {
		return doctor.Check{}, false
	}
	servers = slices.DeleteFunc(servers, func(srv model.Server) bool { return srv.LastDeployAt == nil })
	access, err := a.store.Access(a.ctx)
	if err != nil {
		return doctor.Check{}, false
	}
	on := map[string][]string{}
	var details []string
	for _, srv := range servers {
		users, err := a.store.ListUsers(a.ctx, srv.ID)
		if err != nil {
			return doctor.Check{}, false
		}
		for _, u := range users {
			if !access.Allows(u.Username, srv.ID) {
				details = append(details, fmt.Sprintf("%s: on %s, which no group of this user has; a deploy takes the user off", u.Username, srv.Name))
				continue
			}
			on[u.Username] = append(on[u.Username], srv.Name)
		}
	}
	for name, has := range on {
		wanted := 0
		for _, srv := range servers {
			if access.Allows(name, srv.ID) {
				wanted++
			}
		}
		if len(has) < wanted {
			details = append(details, fmt.Sprintf("%s: only on %s", name, strings.Join(has, ", ")))
		}
	}
	if len(details) == 0 {
		return doctor.Check{}, false
	}
	slices.Sort(details)
	return doctor.Check{
		Name:    "User lists",
		Status:  doctor.StatusWarn,
		Message: "servers in use have different users; a deploy adds the missing ones",
		Details: details,
		Hint:    "Remove a user that must not have access with `xraykeeper user rm --username <name>` before the next deploy.",
	}, true
}

// checkWaitingUsers finds saved changes that the server does not have yet. An ID that still works there
// although the person lost it is a failure for the doctor command. It is only a warning for an update or a
// deploy, which must not go back because of it.
func (a *App) checkWaitingUsers(srv model.Server, alone bool) (doctor.Check, bool) {
	pending, err := a.store.ListPendingUserChanges(a.ctx, srv.ID)
	if err != nil || len(pending) == 0 {
		return doctor.Check{}, false
	}
	old, err := a.waitingRemovals(srv.ID)
	if err != nil {
		return doctor.Check{}, false
	}
	if len(old) > 0 {
		status := doctor.StatusWarn
		if alone {
			status = doctor.StatusFail
		}
		return doctor.Check{
			Name:    "User changes",
			Status:  status,
			Message: "saved user changes wait for this server, and people who lost their access or got a new link can still use the old one there",
			Details: []string{"users: " + nameList(old, len(old))},
			Hint:    fmt.Sprintf("Run `xraykeeper deploy %s`.", srv.Name),
		}, true
	}
	seen := map[string]bool{}
	var names []string
	for _, p := range pending {
		if !seen[p.Username] {
			seen[p.Username] = true
			names = append(names, p.Username)
		}
	}
	return doctor.Check{
		Name:    "User changes",
		Status:  doctor.StatusWarn,
		Message: "saved user changes wait for this server",
		Details: []string{"users: " + strings.Join(names, ", ")},
		Hint:    fmt.Sprintf("Run `xraykeeper deploy %s` to apply them.", srv.Name),
	}, true
}
