package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/spf13/cobra"

	"xraykeeper/internal/model"
	"xraykeeper/internal/roster"
)

// newUserAddCmd builds the `user add` command that provisions a user across enabled servers.
func (a *App) newUserAddCmd(many bool) *cobra.Command {
	who := peopleFlags{many: many}
	var add struct {
		uuid   string
		email  string
		expiry string
		quota  int64
		notes  string
		tags   string
		groups string

		allowNoServer bool
	}
	cmd := &cobra.Command{
		Use:   "add",
		Short: "Add user",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if many {
				common := map[string]string{"expiry": strings.TrimSpace(add.expiry), "quota-bytes": strconv.FormatInt(add.quota, 10), "notes": add.notes, "tags": add.tags, "group": add.groups}
				return a.addPeople(who.list, common, add.allowNoServer)
			}
			username, err := requiredFlagValue("--username", who.username)
			if err != nil {
				return err
			}
			add.uuid = strings.TrimSpace(add.uuid)
			if add.quota < 0 {
				return usagef("--quota-bytes must be >= 0")
			}
			if add.uuid == "" {
				add.uuid = uuid.NewString()
			} else if _, err := uuid.Parse(add.uuid); err != nil {
				return usagef("--uuid must be a valid UUID")
			}
			email := strings.TrimSpace(add.email)
			if email == "" {
				email = defaultUserEmail(username)
			}
			expiry, err := model.ParseExpiryDate(add.expiry)
			if err != nil {
				return usageError{err}
			}

			var quota *int64
			if add.quota > 0 {
				quota = &add.quota
			}

			template := model.User{
				Username:         username,
				UUID:             add.uuid,
				Email:            email,
				Enabled:          true,
				ExpiryDate:       expiry,
				TrafficLimitByte: quota,
				QuotaEnabled:     true,
				Notes:            add.notes,
				TagsCSV:          add.tags,
			}

			groups, err := parseNames(add.groups)
			if err != nil {
				return err
			}
			if err := a.refuseUserLike(username, email); err != nil {
				return err
			}
			return a.runUserChange(userChange{action: "add", people: []changedPerson{{username: username, user: template, groups: groups}}, allowNoServer: add.allowNoServer})
		},
	}
	who.register(cmd)
	if !many {
		cmd.Flags().StringVar(&add.uuid, "uuid", "", "UUID (auto if empty)")
		cmd.Flags().StringVar(&add.email, "email", "", "Email used by Xray stats (shared across servers)")
	}
	cmd.Flags().StringVar(&add.expiry, "expiry", "", "Expiry date YYYY-MM-DD")
	cmd.Flags().Int64Var(&add.quota, "quota-bytes", 0, "Rolling 30d traffic quota in bytes (default 300GB when unset)")
	cmd.Flags().StringVar(&add.notes, "notes", "", "Notes")
	cmd.Flags().StringVar(&add.tags, "tags", "", "Comma separated tags")
	groupFlags(cmd, &add.groups, &add.allowNoServer)
	return cmd
}

// addPeople is "user add" for a list.
func (a *App) addPeople(list string, common map[string]string, allowNoServer bool) error {
	rows, err := roster.Parse(list)
	if err != nil {
		return roster.Unreadable(err)
	}
	if a.dryRun && a.planning == nil {
		// Only the operation gives the IDs, so a preview uses its own.
		for _, row := range rows {
			if row.Values["uuid"] == "" {
				row.Values["uuid"] = uuid.NewString()
			}
		}
	}
	people, found := newPeople(rows, common)
	if len(rows) == 0 {
		return roster.Unreadable(errors.New("the list has no people"))
	}
	if a.operationTarget == 0 {
		if err := a.refusePeopleLike(people, found); err != nil {
			return err
		}
	}
	return a.runUserChange(userChange{action: "add", people: people, many: true, found: found, allowNoServer: allowNoServer})
}

// newUserExpirySetCmd builds the `user expiry-set` command.
func (a *App) newUserExpirySetCmd(many bool) *cobra.Command {
	who := peopleFlags{many: many}
	var set struct{ date, renew string }
	cmd := &cobra.Command{
		Use:   "expiry-set",
		Short: "Set the end date of access",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			people, err := who.people(a)
			if err != nil {
				return err
			}
			expiry, err := model.ParseExpiryDate(set.date)
			if err != nil {
				return usageError{err}
			}
			change := userChange{action: "expiry-set", people: people, many: many, expiry: expiry, found: &roster.Problems{}}
			for i, person := range people {
				own := person.row.Values["expiry"]
				if people[i].expiry, err = model.ParseExpiryDate(own); err != nil {
					change.found.Add(person.row, fmt.Errorf("user %s: %q is not a date like 2030-12-31", person.username, own))
				} else if own == "" && expiry == nil {
					return usagef("--date is required, or an end date for everybody in the column expiry of a file")
				}
			}
			if set.renew != "" {
				period, err := model.ParsePeriod(set.renew)
				if err != nil {
					return usagef("--renew: %w", err)
				}
				change.renew = &period
			}
			return a.runUserChange(change)
		},
	}
	who.register(cmd)
	cmd.Flags().StringVar(&set.date, "date", "", "Expiry date YYYY-MM-DD")
	cmd.Flags().StringVar(&set.renew, "renew", "", "Move the end date on by this period each time it comes, for example 1m or 30d")
	if !many {
		markFlag(cmd, "date", neededFlag)
		markFlag(cmd, "renew", terminalFlag)
	}
	return cmd
}

// newUserExpiryClearCmd builds the `user expiry-clear` command.
func (a *App) newUserExpiryClearCmd(many bool) *cobra.Command {
	who := peopleFlags{many: many}
	cmd := &cobra.Command{
		Use:   "expiry-clear",
		Short: "Clear user expiration date",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			people, err := who.people(a)
			if err != nil {
				return err
			}
			return a.runUserChange(userChange{action: "expiry-clear", people: people, many: many})
		},
	}
	who.register(cmd)
	return cmd
}

// newUserRemoveCmd builds the `user remove` command.
func (a *App) newUserRemoveCmd(many bool) *cobra.Command {
	who := peopleFlags{many: many}
	cmd := &cobra.Command{
		Use:   "rm",
		Short: "Remove user",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			people, err := who.people(a)
			if err != nil {
				return err
			}
			return a.runUserChange(userChange{action: "rm", people: people, many: many})
		},
	}
	who.register(cmd)
	return cmd
}

// newUserEnableCmd builds the `user enable` command.
func (a *App) newUserEnableCmd() *cobra.Command {
	return a.newUserSetEnabledCmd(true, false)
}

// newUserDisableCmd builds the `user disable` command.
func (a *App) newUserDisableCmd() *cobra.Command {
	return a.newUserSetEnabledCmd(false, false)
}

// newUserSetEnabledCmd opens user set enabled cmd storage and applies required initialization.
func (a *App) newUserSetEnabledCmd(enable, many bool) *cobra.Command {
	who := peopleFlags{many: many}
	name := "disable"
	short := "Disable user"
	if enable {
		name = "enable"
		short = "Enable user"
	}
	cmd := &cobra.Command{
		Use:   name,
		Short: short,
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			people, err := who.people(a)
			if err != nil {
				return err
			}
			return a.runUserChange(userChange{action: name, people: people, many: many, skipMissing: a.skipMissingUsers})
		},
	}
	who.register(cmd)
	return cmd
}

// newUserListCmd builds the `user list` command.
func (a *App) newUserListCmd() *cobra.Command {
	var list struct{ server string }
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List users",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			server, err := requiredFlagValue("--server", list.server)
			if err != nil {
				return err
			}
			list.server = server
			srv, err := a.store.GetServerByName(a.ctx, list.server)
			if err != nil {
				return err
			}
			users, err := a.store.ListUsers(a.ctx, srv.ID)
			if err != nil {
				return err
			}
			now := time.Now().UTC()
			quotaByEmail := map[string]model.QuotaUserStatus{}
			status, quotaErr := a.fetchQuotaStatus(*srv, "")
			if quotaErr == nil {
				for _, row := range status.Users {
					quotaByEmail[row.Email] = row
				}
			}
			if quotaErr != nil {
				a.note("quota runtime unavailable: %v", quotaErr)
			}
			networks := map[string]int{}
			var torrents []string
			if quotaErr == nil {
				if live, err := a.fetchUserStatus(*srv); err == nil {
					networks = sourceNetworks(live.Users)
					for _, u := range live.Users {
						if u.TorrentsBlocked > 0 {
							torrents = append(torrents, fmt.Sprintf("%s (%d)", u.Username, u.TorrentsBlocked))
						}
					}
				}
			}
			if a.show(map[string]any{"server": srv.Name, "users": userList(users, quotaByEmail, networks, now), "allowance": status.Allowance}) {
				return nil
			}
			rows := buildUserAuditRows(users, quotaByEmail, networks, now)
			fmt.Fprintln(a.output(), renderUserAuditTable(rows))
			if slices.ContainsFunc(rows, func(row userAuditRow) bool { return strings.HasSuffix(row.Networks, "(many)") }) {
				fmt.Fprintf(a.output(), "many: more than %d networks in 24 hours. The link can be in other hands, or the person travels: `xraykeeper user diagnose --help`; a new link: `xraykeeper user new-link <name>`\n", unusualNetworks)
			}
			if len(torrents) > 0 {
				fmt.Fprintf(a.output(), "BitTorrent connections blocked in 7 days: %s\n", strings.Join(torrents, ", "))
			}
			if status.Allowance != nil {
				fmt.Fprintf(a.output(), "all users together: %s\n", status.Allowance)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&list.server, "server", "", "Server name")
	_ = cmd.MarkFlagRequired("server")
	return cmd
}

// newUserShowCmd builds the `user show` command.
func (a *App) newUserShowCmd() *cobra.Command {
	var show struct{ server, username string }
	cmd := &cobra.Command{
		Use:   "show",
		Short: "Show user",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			server, err := requiredFlagValue("--server", show.server)
			if err != nil {
				return err
			}
			username, err := requiredFlagValue("--username", show.username)
			if err != nil {
				return err
			}
			show.server = server
			show.username = username
			srv, err := a.store.GetServerByName(a.ctx, show.server)
			if err != nil {
				return err
			}
			u, err := a.store.GetUser(a.ctx, srv.ID, show.username)
			if err != nil {
				return err
			}
			now := time.Now().UTC()
			out := map[string]any{
				"server":            srv.Name,
				"username":          u.Username,
				"email":             u.Email,
				"uuid":              u.UUID,
				"enabled":           u.Enabled,
				"expiry_date":       model.ExpiryDateString(u.ExpiryDate),
				"renewal":           string(u.Renewal),
				"quota_day":         u.QuotaDay,
				"expired":           model.IsExpiredAt(u.ExpiryDate, now),
				"effective_enabled": model.IsEffectivelyEnabled(u.Enabled, u.ExpiryDate, now),
				"notes":             u.Notes,
				"tags":              u.TagsCSV,
			}
			status, err := a.fetchQuotaStatus(*srv, u.Email)
			if err != nil {
				out["quota_error"] = err.Error()
			} else if len(status.Users) > 0 {
				quota := status.Users[0]
				out["quota"] = quota
				out["quota_summary"] = quotaSummary(quota)
			}
			b, _ := json.MarshalIndent(out, "", "  ")
			fmt.Fprintln(a.output(), string(b))
			return nil
		},
	}
	cmd.Flags().StringVar(&show.server, "server", "", "Server name")
	cmd.Flags().StringVar(&show.username, "username", "", "Username")
	_ = cmd.MarkFlagRequired("server")
	_ = cmd.MarkFlagRequired("username")
	return cmd
}

// defaultUserEmail builds stable global email identity for users without explicit email.
func defaultUserEmail(username string) string {
	return fmt.Sprintf("%s@global", strings.TrimSpace(username))
}
