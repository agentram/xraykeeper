package cli

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"xraykeeper/internal/defaults"
	"xraykeeper/internal/model"
	"xraykeeper/internal/roster"
)

// newUserQuotaPeriodCmd builds `user quota-period`. A limit counts the last 30 days, or a month that
// starts on a day.
func (a *App) newUserQuotaPeriodCmd(many bool) *cobra.Command {
	who := peopleFlags{many: many}
	var day string
	cmd := &cobra.Command{
		Use:   "quota-period",
		Short: "Count the traffic limit from a day of the month, or for 30 days",
		Args:  cobra.NoArgs,
	}
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		number, err := parseMonthDay(day)
		if err != nil {
			return err
		}
		if !many {
			several, err := a.severalPeople(cmd, args)
			if err != nil {
				return err
			}
			return a.runSeveral(cmd, several)
		}
		people, err := who.people(a)
		if err != nil {
			return err
		}
		return a.runUserChange(userChange{action: "quota-period", people: people, many: true, day: number})
	}
	who.register(cmd)
	cmd.Flags().StringVar(&day, "day", "", "Day of the month (1-28) on which the traffic starts from zero at 00:00 UTC, or rolling for the last 30 days")
	_ = cmd.MarkFlagRequired("day")
	return cmd
}

func parseMonthDay(raw string) (int, error) {
	raw = strings.TrimSpace(raw)
	if strings.EqualFold(raw, "rolling") {
		return 0, nil
	}
	day, err := strconv.Atoi(raw)
	if err != nil || day == 0 {
		return 0, usagef("--day takes a day of the month from 1 to %d, or rolling", model.MaxMonthDay)
	}
	if err := model.CheckMonthDay(day); err != nil {
		return 0, usageError{err}
	}
	return day, nil
}

// newUserExtendCmd builds `user extend`. It works out the new end date of everybody and sets it, so an
// operation that goes on after a stop does not extend twice.
func (a *App) newUserExtendCmd() *cobra.Command {
	var who peopleFlags
	var period string
	cmd := &cobra.Command{
		Use:   "extend",
		Short: "Extend access by a period",
		RunE: func(cmd *cobra.Command, args []string) error {
			by, err := model.ParsePeriod(period)
			if err != nil {
				return usagef("--period: %w", err)
			}
			several, err := a.severalPeople(cmd, args)
			if err != nil {
				return err
			}
			if err := a.extendPeople(several, by); err != nil {
				return err
			}
			return a.runSeveral(cmd, several)
		},
	}
	who.register(cmd)
	cmd.Annotations[severalPeopleKey] = "user many expiry-set"
	cmd.Flags().StringVar(&period, "period", "", "How much longer, for example 30d, 1m or 1y")
	_ = cmd.MarkFlagRequired("period")
	return cmd
}

// extendPeople gives everybody in the list of an `expiry-set` a new end date. Access that has ended goes
// on from today.
func (a *App) extendPeople(several *cobra.Command, by model.Period) error {
	list, _ := several.Flags().GetString("people")
	group, _ := several.Flags().GetString("group")
	people, err := (&peopleFlags{many: true, list: list, group: group}).people(a)
	if err != nil {
		return err
	}
	ends, err := a.accessEnds()
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	found := &roster.Problems{}
	rows := make([]roster.Row, len(people))
	var text []string
	for i, person := range people {
		rows[i] = roster.Rows([]string{person.username})[0]
		u, known := ends[person.username]
		switch {
		case !known:
			found.Add(person.row, &detailedError{code: "USER_ASSIGNMENT_CONFLICT", detail: fmt.Errorf("user %s does not exist", person.username)})
			continue
		case u.Renewal != "":
			found.Add(person.row, fmt.Errorf("the access of user %s renews itself every %s, so there is nothing to extend", person.username, u.Renewal.Period()))
			continue
		case u.ExpiryDate == nil:
			found.Add(person.row, fmt.Errorf("user %s has no end date; set one with `xraykeeper user expiry-set %s --date <date>`", person.username, person.username))
			continue
		}
		from := *u.ExpiryDate
		if from.Before(today) {
			from = today
		}
		end := by.After(from, 1)
		rows[i].Values["expiry"] = model.ExpiryDateString(&end)
		text = append(text, fmt.Sprintf("%s: %s -> %s", person.username, expiryPreview(u.ExpiryDate), expiryPreview(&end)))
	}
	if err := found.Err(); err != nil {
		return err
	}
	for i, line := range text {
		if i == roster.MaxProblems {
			fmt.Fprintf(a.output(), "and %d more\n", len(text)-i)
			break
		}
		fmt.Fprintln(a.output(), line)
	}
	return errors.Join(several.Flags().Set("people", roster.Encode(rows)), several.Flags().Set("group", ""))
}

// accessEnds returns one record of everybody. When the servers have different end dates, it is the one
// with the last.
func (a *App) accessEnds() (map[string]model.User, error) {
	users, err := a.store.ListPeopleWithoutServer(a.ctx)
	if err != nil {
		return nil, err
	}
	servers, err := a.listEnabledServers()
	if err != nil {
		return nil, err
	}
	for _, srv := range servers {
		rows, err := a.store.ListUsers(a.ctx, srv.ID)
		if err != nil {
			return nil, err
		}
		users = append(users, rows...)
	}
	out := map[string]model.User{}
	for _, u := range users {
		if last, ok := out[u.Username]; !ok || last.ExpiryDate != nil && (u.ExpiryDate == nil || u.ExpiryDate.After(*last.ExpiryDate)) {
			out[u.Username] = u
		}
	}
	return out, nil
}

// refuseOldMonth names the servers whose agent would go on counting 30 days.
func (a *App) refuseOldMonth(servers []model.Server) error {
	var old []string
	for _, srv := range servers {
		if srv.LastDeployAt == nil {
			continue
		}
		knows, err := a.knowsMonth(srv.ID)
		if err != nil {
			return err
		}
		if !knows {
			old = append(old, srv.Name)
		}
	}
	if len(old) == 0 {
		return nil
	}
	return &codedError{code: "SERVER_UPDATE_REQUIRED", detail: fmt.Errorf("%s can count only the last 30 days until XrayKeeper %s or later is installed there: run %s", strings.Join(old, ", "), model.LimitsRelease, deployCommands(old))}
}

// knowsMonth reports whether the last deploy of the server brought an agent that counts from a day of
// the month.
func (a *App) knowsMonth(serverID int64) (bool, error) {
	core, err := a.deployedCore(serverID)
	order, ok := defaults.CompareVersions(core, model.LimitsRelease)
	return core != "" && (!ok || order >= 0), err
}

// asServed is the user as the agent of the server can report it, given what it reports. An older one ignores
// the day. After a restore nobody knows which version runs there, so both answers are right.
func (a *App) asServed(u model.User, live model.UserAccessStatus) model.User {
	if u.QuotaDay == 0 {
		return u
	}
	core, err := a.deployedCore(u.ServerID)
	if err != nil || core == "" && live.QuotaDay != 0 {
		return u
	}
	if knows, err := a.knowsMonth(u.ServerID); err == nil && !knows {
		u.QuotaDay = 0
	}
	return u
}

// monthText tells from which day a limit counts, or nothing for 30 days.
func monthText(u model.User) string {
	if u.QuotaDay == 0 {
		return ""
	}
	return fmt.Sprintf(" from day %d of the month", u.QuotaDay)
}

func sinceText(day int, now time.Time) string {
	if day == 0 {
		return ""
	}
	return " since " + model.MonthStart(day, now).Format("01-02")
}

// endPreview is expiryPreview with the renewal.
func endPreview(u model.User) string {
	if u.Renewal == "" {
		return expiryPreview(u.ExpiryDate)
	}
	return expiryPreview(u.ExpiryDate) + ", then +" + u.Renewal.Period()
}

// periodState adds the traffic month and the renewal to the state of a user, only when they are set: a
// job of an older version did not have them.
func periodState(u model.User) string {
	if u.QuotaDay == 0 && u.Renewal == "" {
		return ""
	}
	return fmt.Sprintf("/%d/%s", u.QuotaDay, u.Renewal)
}

// stillEnds puts the first end date of a renewal back, so that two snapshots differ only after a change
// and not after a renewal.
func stillEnds(users []model.User) []model.User {
	for i, u := range users {
		if first, err := u.Renewal.First(); err == nil {
			users[i].ExpiryDate = &first
		}
	}
	return users
}
