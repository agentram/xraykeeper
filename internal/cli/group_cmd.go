package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"xraykeeper/internal/app"
	"xraykeeper/internal/app/dto"
	"xraykeeper/internal/model"
	"xraykeeper/internal/operations"
	"xraykeeper/internal/operations/api"
	"xraykeeper/internal/roster"
	"xraykeeper/internal/store/local"
)

func (a *App) newGroupCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "group", Short: "Choose which servers people can use",
		Long: "Choose which servers people can use.\n\n" +
			"A group has servers and people. A person in groups can use the servers of all these groups; a person without\n" +
			"a group can use every server in use. An HA pool is named by its entry, and its backends follow."}
	cmd.AddCommand(a.newGroupListCmd(), a.newGroupShowCmd(), a.newGroupCreateCmd(), a.newGroupRenameCmd(), a.newGroupRemoveCmd(), a.newGroupServersCmd(), a.newGroupUsersCmd())
	return cmd
}

// plannedMutation lists the operations on groups and on several people. They save the wanted state of all
// people first and then bring each server to it. The command itself plans them; see prepareCommand.
func plannedMutation(action string) bool {
	switch action {
	case "group.create", "group.rename", "group.remove", "group.servers", "group.users", newLinkAction:
		return true
	}
	return strings.HasPrefix(action, "user.many.")
}

// accessMutation reports whether the action changes the people of several servers.
func accessMutation(action string) bool {
	return plannedMutation(action) || userGlobalMutation(subscriptionUserAction(action))
}

func allowNoServerFlag(cmd *cobra.Command, allow *bool) {
	cmd.Flags().BoolVar(allow, "allow-no-server", false, "Go on when a person has no server in use after this")
}

const groupsUsage = "Groups of the user, separated by commas (default: none, which gives every server)"

func groupFlags(cmd *cobra.Command, groups *string, allow *bool) {
	cmd.Flags().StringVar(groups, "group", "", groupsUsage)
	allowNoServerFlag(cmd, allow)
}

// runGroupChange previews, saves or applies a change of the groups, as runUserChange does for users.
func (a *App) runGroupChange(allowNoServer bool, change func(*roster.State) error) error {
	if a.operationTarget != 0 {
		srv, err := a.store.GetServerByID(a.ctx, a.operationTarget)
		if err != nil {
			return err
		}
		return a.applyPendingUsers(*srv)
	}
	before, err := a.accessState()
	if err != nil {
		return err
	}
	after := before.Copy()
	if err := change(&after); err != nil {
		return err
	}
	plan, err := a.planAccess(before, after)
	if err != nil {
		return err
	}
	if len(plan.withoutServer) > 0 && !allowNoServer {
		return withoutServerError(plan.withoutServer)
	}
	if err := a.addWaiting(&plan, before, after); err != nil {
		return err
	}
	if closes, err := a.store.GroupsCloseToOlder(a.ctx); err != nil {
		return err
	} else if closes && len(after.Groups) > 0 {
		plan.notes = append(plan.notes, operations.AccessNote{Code: api.NoteWorkspaceRelease, Release: model.GroupsRelease,
			Text: fmt.Sprintf("From now on this workspace opens only in XrayKeeper %[1]s or later, also after the last group is removed. The command line and XrayKeeper Desk before %[1]s refuse it, so update them on every computer that uses it.", model.GroupsRelease)})
	}
	if a.planning != nil {
		*a.planning = plan
		return nil
	}
	if a.dryRun {
		preview := plan.preview()
		if preview == nil {
			fmt.Fprintln(a.output(), "nobody gets or loses a server")
		}
		a.sayAccess(preview)
		a.dryRunSummary()
		return nil
	}
	if a.savingUserChange {
		return a.saveUserChanges(plan.changes)
	}
	a.sayAccess(plan.preview())
	if err := a.saveUserChanges(plan.changes); err != nil {
		return err
	}
	for _, srv := range plan.targets {
		if err := a.applyPendingUsers(srv); err != nil {
			return fmt.Errorf("%s: %w", srv.Name, err)
		}
		if err := a.clearAppliedUsers(); err != nil {
			return err
		}
	}
	return nil
}

// addWaiting adds the servers that still have to apply an earlier change of these people, so a repeated
// command finishes it.
func (a *App) addWaiting(plan *changePlan, before, after roster.State) error {
	pending, err := a.store.ListPendingUserChanges(a.ctx, 0)
	if err != nil {
		return err
	}
	members := map[string]bool{}
	for _, group := range slices.Concat(before.Groups, after.Groups) {
		for _, name := range group.People {
			members[name] = true
		}
	}
	for _, srv := range after.Servers {
		known := slices.ContainsFunc(plan.targets, func(s model.Server) bool { return s.ID == srv.ID })
		if srv.Enabled && !known && slices.ContainsFunc(pending, func(p local.PendingUserChange) bool { return p.ServerID == srv.ID && members[p.Username] }) {
			plan.targets = append(plan.targets, srv)
			plan.waitsFor(srv.ID)
		}
	}
	plan.noteWaiting(after.Servers)
	return nil
}

func (a *App) newGroupCreateCmd() *cobra.Command {
	var servers, users string
	var allow bool
	cmd := &cobra.Command{Use: "create <group>", Short: "Create a group with its servers and people", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			return a.runGroupChange(allow, func(state *roster.State) error {
				name := args[0]
				if err := model.CheckGroupName(name); err != nil {
					return groupError("GROUP_INVALID", "%w", err)
				}
				if _, err := state.Group(name); err == nil {
					if !a.resumingChange {
						return groupError("GROUP_EXISTS", "there is a group %q already", name)
					}
				} else {
					state.Groups = append(state.Groups, model.Group{Name: name, Servers: []int64{}, People: []string{}})
				}
				if err := a.changeGroupServers(state, name, servers, ""); err != nil {
					return err
				}
				return a.changeGroupPeople(state, name, users, "")
			})
		},
	}
	cmd.Flags().StringVar(&servers, "servers", "", "Servers, separated by commas")
	cmd.Flags().StringVar(&users, "users", "", "People, separated by commas")
	allowNoServerFlag(cmd, &allow)
	return cmd
}

func (a *App) newGroupRenameCmd() *cobra.Command {
	return &cobra.Command{Use: "rename <group> <new-name>", Short: "Rename a group", Args: cobra.ExactArgs(2),
		RunE: func(_ *cobra.Command, args []string) error {
			return a.runGroupChange(false, func(state *roster.State) error {
				if err := model.CheckGroupName(args[1]); err != nil {
					return groupError("GROUP_INVALID", "%w", err)
				}
				group, err := state.Group(args[0])
				other, taken := state.Group(args[1])
				if err != nil {
					if a.resumingChange && taken == nil {
						return nil
					}
					return err
				}
				if taken == nil && other.ID != group.ID {
					return groupError("GROUP_EXISTS", "there is a group %q already", other.Name)
				}
				group.Name = args[1]
				return nil
			})
		},
	}
}

func (a *App) newGroupRemoveCmd() *cobra.Command {
	var allow bool
	cmd := &cobra.Command{Use: "remove <group>", Short: "Remove a group; its people keep their other groups, or get every server", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			return a.runGroupChange(allow, func(state *roster.State) error {
				if _, err := state.Group(args[0]); err != nil {
					if a.resumingChange {
						return nil
					}
					return err
				}
				state.Groups = slices.DeleteFunc(state.Groups, func(g model.Group) bool { return model.SameGroupName(g.Name, args[0]) })
				return nil
			})
		},
	}
	allowNoServerFlag(cmd, &allow)
	return cmd
}

func (a *App) newGroupServersCmd() *cobra.Command {
	var add, remove string
	var allow bool
	cmd := &cobra.Command{Use: "servers <group>", Short: "Add servers to a group or take them out", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			return a.runGroupChange(allow, func(state *roster.State) error {
				if err := needChange(add, remove); err != nil {
					return err
				}
				return a.changeGroupServers(state, args[0], add, remove)
			})
		},
	}
	cmd.Flags().StringVar(&add, "add", "", "Servers to add, separated by commas")
	cmd.Flags().StringVar(&remove, "remove", "", "Servers to take out, separated by commas")
	allowNoServerFlag(cmd, &allow)
	return cmd
}

func (a *App) newGroupUsersCmd() *cobra.Command {
	var add, remove string
	var allow bool
	cmd := &cobra.Command{Use: "users <group>", Short: "Put people into a group or take them out", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			return a.runGroupChange(allow, func(state *roster.State) error {
				if err := needChange(add, remove); err != nil {
					return err
				}
				return a.changeGroupPeople(state, args[0], add, remove)
			})
		},
	}
	cmd.Flags().StringVar(&add, "add", "", "People to put in, separated by commas")
	cmd.Flags().StringVar(&remove, "remove", "", "People to take out, separated by commas; without another group they get every server")
	allowNoServerFlag(cmd, &allow)
	return cmd
}

func needChange(add, remove string) error {
	if strings.TrimSpace(add+remove) == "" {
		return groupError("GROUP_INVALID", "name what to change with --add or --remove")
	}
	return nil
}

func (a *App) changeGroupServers(state *roster.State, name, add, remove string) error {
	group, err := state.Group(name)
	if err != nil {
		return err
	}
	for _, list := range []struct {
		raw string
		add bool
	}{{add, true}, {remove, false}} {
		names, err := parseNames(list.raw)
		if err != nil {
			return groupError("GROUP_INVALID", "%w", err)
		}
		for _, name := range names {
			srv, err := state.Server(name)
			has := slices.Contains(group.Servers, srv.ID)
			switch {
			case err != nil && (srv.ID == 0 || list.add || !has):
				return err
			case list.add && !has:
				group.Servers = append(group.Servers, srv.ID)
			case !list.add:
				group.Servers = slices.DeleteFunc(group.Servers, func(id int64) bool { return id == srv.ID })
			}
		}
	}
	slices.Sort(group.Servers)
	return nil
}

func (a *App) changeGroupPeople(state *roster.State, name, add, remove string) error {
	group, err := state.Group(name)
	if err != nil {
		return err
	}
	added, err := parseNames(add)
	if err != nil {
		return groupError("GROUP_INVALID", "%w", err)
	}
	removed, err := parseNames(remove)
	if err != nil {
		return groupError("GROUP_INVALID", "%w", err)
	}
	people, err := a.canonicalGlobalUsers()
	if err != nil {
		return &detailedError{code: "IDENTITY_CONFLICT", detail: err}
	}
	var unknown, outside []string
	for _, name := range added {
		if _, ok := people[name]; !ok {
			unknown = append(unknown, name)
		}
	}
	for _, name := range removed {
		if !slices.Contains(group.People, name) && !a.resumingChange {
			outside = append(outside, name)
		}
	}
	if len(unknown) > 0 {
		return groupError("USER_NOT_FOUND", "no server in use has these users: %s", nameList(unknown, len(unknown)))
	}
	if len(outside) > 0 {
		return groupError("USER_NOT_IN_GROUP", "these users are not in the group %q: %s", group.Name, nameList(outside, len(outside)))
	}
	group.People = roster.DropNames(roster.AddNames(group.People, added), removed)
	return nil
}

func (a *App) newGroupListCmd() *cobra.Command {
	return &cobra.Command{Use: "list", Short: "List the groups", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			state, err := a.accessState()
			if err != nil {
				return err
			}
			views := app.GroupViews(state.Groups, state.Links, state.Servers)
			if a.show(map[string]any{"groups": views}) {
				return nil
			}
			if len(views) == 0 {
				fmt.Fprintln(a.output(), "no groups; everybody can use every server in use")
				return nil
			}
			table := tabwriter.NewWriter(a.output(), 0, 0, 2, ' ', 0)
			fmt.Fprintln(table, "GROUP\tPEOPLE\tSERVERS")
			for _, view := range views {
				fmt.Fprintf(table, "%s\t%d\t%s\n", view.Name, view.PeopleTotal, groupServerNames(view))
			}
			return table.Flush()
		},
	}
}

func (a *App) newGroupShowCmd() *cobra.Command {
	return &cobra.Command{Use: "show <group>", Short: "Show the servers and the people of a group", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			state, err := a.accessState()
			if err != nil {
				return err
			}
			group, err := state.Group(args[0])
			if err != nil {
				return err
			}
			view := app.GroupViews([]model.Group{*group}, state.Links, state.Servers)[0]
			if a.show(view) {
				return nil
			}
			fmt.Fprintf(a.output(), "group: %s\nservers: %s\npeople (%d): %s\n", view.Name, groupServerNames(view), view.PeopleTotal, strings.Join(view.People, ", "))
			return nil
		},
	}
}

func groupServerNames(view dto.Group) string {
	var names []string
	for _, srv := range view.Servers {
		name := srv.Name
		switch {
		case srv.Follows && !srv.InUse:
			name += " (HA pool, out of use)"
		case srv.Follows:
			name += " (HA pool)"
		case !srv.InUse:
			name += " (out of use)"
		}
		names = append(names, name)
	}
	if len(names) == 0 {
		return "none"
	}
	return strings.Join(names, ", ")
}

func printJSON(out io.Writer, value any) error {
	raw, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, string(raw))
	return err
}

// accessResult says what a finished change of a group left.
func (a *App) accessResult(request operations.Request) string {
	if strings.HasPrefix(request.Action, "user.many.") {
		return a.manyResult(request)
	}
	if !plannedMutation(request.Action) || len(request.Arguments) == 0 {
		return ""
	}
	name := request.Arguments[0]
	if request.Action == "group.rename" && len(request.Arguments) > 1 {
		name = request.Arguments[1]
	}
	state, err := a.accessState()
	if err != nil {
		return ""
	}
	group, err := state.Group(name)
	if err != nil {
		return fmt.Sprintf("group %s removed", name)
	}
	view := app.GroupViews([]model.Group{*group}, state.Links, state.Servers)[0]
	return fmt.Sprintf("group %s: %s; servers: %s", view.Name, counted(view.PeopleTotal, "user"), groupServerNames(view))
}
