package cli

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"xraykeeper/internal/model"
	"xraykeeper/internal/operations"
	"xraykeeper/internal/roster"
)

// maxPeopleList bounds a list that is read from a file or from the input.
const maxPeopleList = 4 << 20

// peopleFlags are the people that a user command changes: one username, or a list in the operations for
// several people.
type peopleFlags struct {
	many     bool
	username string
	list     string
	group    string
}

// Annotations of flags. A terminal flag is resolved before the operation starts, so Desk does not get
// it. A needed flag is required by the operation, while the terminal has other ways to say it.
const (
	terminalFlag = "xraykeeper.terminal"
	neededFlag   = "xraykeeper.needed"
	// A Desk flag is hidden in the terminal, which has other flags for it.
	deskFlag = "xraykeeper.desk"
)

func markFlag(cmd *cobra.Command, name, mark string) {
	_ = cmd.Flags().SetAnnotation(name, mark, []string{"true"})
}

// severalPeopleKey names the operation for several people in the annotations of a user command.
const severalPeopleKey = "xraykeeper.several"

func (p *peopleFlags) register(cmd *cobra.Command) {
	action := cmd.Name()
	if p.many {
		usage := "Usernames, one in a line"
		if action == "add" {
			usage = "CSV text with a header line; columns: " + strings.Join(roster.Columns, ", ")
		} else {
			cmd.Flags().StringVar(&p.group, "group", "", "Groups whose people change, separated by commas")
		}
		cmd.Flags().StringVar(&p.list, "people", "", usage)
		return
	}
	cmd.Flags().StringVar(&p.username, "username", "", "Username")
	markFlag(cmd, "username", neededFlag)
	cmd.Flags().String("file", "", "Read the people from a CSV file; - reads the standard input")
	markFlag(cmd, "file", terminalFlag)
	if action == "add" {
		new(linkFiles).register(cmd, "links")
	} else {
		cmd.Flags().String("group", "", "Change the people of these groups, separated by commas")
		markFlag(cmd, "group", terminalFlag)
	}
	cmd.Use = action + " [name...]"
	cmd.Args = func(cmd *cobra.Command, args []string) error {
		names, flags := withoutUnit(cmd, args), cmd.Flags()
		if len(names) > 0 && flags.Changed("username") {
			return usagef("unexpected argument %q; give the names as arguments or one name with --username", names[0])
		}
		if len(names) == 0 && !flags.Changed("username") && !flags.Changed("file") && (action == "add" || !flags.Changed("group")) {
			return usagef("required flag \"username\" not set; it takes one name, and names can also be arguments or come from --file")
		}
		return nil
	}
	if cmd.Annotations == nil {
		cmd.Annotations = map[string]string{}
	}
	cmd.Annotations[severalPeopleKey] = "user many " + action
}

// people returns whom a change that is no "add" is about.
func (p *peopleFlags) people(a *App) ([]changedPerson, error) {
	if !p.many {
		username, err := requiredFlagValue("--username", p.username)
		return onePerson(username), err
	}
	rows, err := roster.Parse(p.list)
	if err != nil {
		return nil, roster.Unreadable(err)
	}
	groups, err := parseNames(p.group)
	if err != nil {
		return nil, roster.Unreadable(err)
	}
	if len(groups) > 0 {
		state, err := a.accessState()
		if err != nil {
			return nil, err
		}
		for _, name := range groups {
			group, err := state.Group(name)
			if err != nil {
				return nil, err
			}
			rows = append(rows, roster.Rows(group.People)...)
		}
	}
	seen := map[string]bool{}
	var people []changedPerson
	for _, row := range rows {
		if name := row.Name(); name != "" && !seen[name] {
			seen[name] = true
			people = append(people, changedPerson{username: name, row: row})
		}
	}
	if len(people) == 0 {
		return nil, roster.Unreadable(usagef("the list has no people"))
	}
	return people, nil
}

// severalPeople returns the operation that does the same for a list of people, or nil when the command
// is about one person. args become part of the list.
func (a *App) severalPeople(command *cobra.Command, args []string) (*cobra.Command, error) {
	path := command.Annotations[severalPeopleKey]
	if path == "" {
		return nil, nil
	}
	flags := command.Flags()
	args = withoutUnit(command, args)
	add := command.Name() == "add"
	file, _ := flags.GetString("file")
	username, _ := flags.GetString("username")
	group := ""
	if !add {
		group, _ = flags.GetString("group")
	}
	names := slices.Clone(args)
	if strings.TrimSpace(username) != "" {
		names = append(names, username)
	}
	links := add && flags.Changed("links")
	if add && !links && flags.Changed("qr") {
		return nil, usagef("--qr needs --links with a folder")
	}
	// The operation for one user knows neither of these.
	period := strings.HasPrefix(command.Name(), "quota-period") || command.Name() == "extend" || flags.Changed("renew")
	if file == "" && group == "" && len(names) <= 1 && !period && (!links || len(names) == 0) {
		if len(args) == 1 {
			return nil, flags.Set("username", args[0])
		}
		return nil, nil
	}
	rows := roster.Rows(names)
	if file != "" {
		text, err := readPeople(command, file)
		if err != nil {
			return nil, err
		}
		listed, err := roster.Parse(text)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", file, err)
		}
		rows = append(rows, listed...)
	}
	if len(rows) == 0 && group == "" {
		return nil, usagef("%s has no people", file)
	}
	for _, name := range []string{"email", "uuid"} {
		if !flags.Changed(name) {
			continue
		}
		if len(rows) == 1 {
			rows[0].Values[name] = flags.Lookup(name).Value.String()
		} else {
			return nil, usagef("--%s is for one user; give several users this value in a column of a file", name)
		}
	}
	target, _, err := command.Root().Find(strings.Fields(path))
	if err != nil {
		return nil, err
	}
	var changed []*pflag.Flag
	flags.Visit(func(flag *pflag.Flag) { changed = append(changed, flag) })
	for _, flag := range changed {
		if flag.Name == "username" || flag.Name == "file" || flag.Name == "group" && !add || target.Flags().Lookup(flag.Name) == nil {
			continue
		}
		if err := target.Flags().Set(flag.Name, flag.Value.String()); err != nil {
			return nil, err
		}
	}
	if err := target.Flags().Set("people", roster.Encode(rows)); err != nil {
		return nil, err
	}
	if group != "" {
		if err := target.Flags().Set("group", group); err != nil {
			return nil, err
		}
	}
	target.SetContext(command.Context())
	return target, nil
}

// withoutUnit drops the unit of "--monthly-gb 400 GB", which is no name.
func withoutUnit(cmd *cobra.Command, args []string) []string {
	if n := len(args); cmd.Name() == "quota-set" && n > 0 && strings.EqualFold(args[n-1], "gb") && cmd.Flags().Changed("monthly-gb") {
		return args[:n-1]
	}
	return args
}

func readPeople(command *cobra.Command, file string) (string, error) {
	input := command.InOrStdin()
	if file != "-" {
		f, err := os.Open(file) // #nosec G304 -- the operator names the file.
		if err != nil {
			return "", err
		}
		defer f.Close()
		input = f
	}
	raw, err := io.ReadAll(io.LimitReader(input, maxPeopleList+1))
	if err != nil {
		return "", fmt.Errorf("read the people from %s: %w", file, err)
	}
	if len(raw) > maxPeopleList {
		return "", fmt.Errorf("%s is larger than %d MiB", file, maxPeopleList>>20)
	}
	return string(raw), nil
}

// newPeople reads the people of "user many add". The flags of the command count for everybody who has no
// own value. It finds every problem that the list alone shows.
func newPeople(rows []roster.Row, common map[string]string) ([]changedPerson, *roster.Problems) {
	found := &roster.Problems{}
	seen, ids := map[string]roster.Row{}, map[string]bool{}
	var people []changedPerson
	for _, row := range rows {
		value := func(column string) string { return cmp.Or(row.Values[column], common[column]) }
		name := row.Name()
		if name == "" {
			found.Add(row, errors.New("the username is missing"))
			continue
		}
		if _, ok := seen[name]; ok {
			found.Add(row, fmt.Errorf("user %s is in the list twice", name))
			continue
		}
		seen[name] = row
		u := model.User{Username: name, UUID: value("uuid"), Email: cmp.Or(value("email"), defaultUserEmail(name)), Enabled: true, QuotaEnabled: true, Notes: value("notes"), TagsCSV: value("tags")}
		if _, err := uuid.Parse(u.UUID); err != nil {
			found.Add(row, fmt.Errorf("user %s: the uuid is not valid", name))
			continue
		}
		if ids[strings.ToLower(u.UUID)] {
			found.Add(row, fmt.Errorf("user %s: another user of the list has the same uuid", name))
			continue
		}
		ids[strings.ToLower(u.UUID)] = true
		var err error
		if u.ExpiryDate, err = model.ParseExpiryDate(value("expiry")); err != nil {
			found.Add(row, fmt.Errorf("user %s: %q is not a date like 2030-12-31", name, value("expiry")))
			continue
		}
		if raw := value("quota-bytes"); raw != "" && raw != "0" {
			limit, err := strconv.ParseInt(raw, 10, 64)
			if err != nil || limit < 0 {
				found.Add(row, fmt.Errorf("user %s: quota-bytes must be a number of bytes", name))
				continue
			}
			u.TrafficLimitByte = &limit
		}
		groups, err := parseNames(value("group"))
		if err != nil {
			found.Add(row, fmt.Errorf("user %s: %w", name, err))
			continue
		}
		check := u
		check.ServerID = 1 // the check asks for a number
		if err := check.Validate(); err != nil {
			found.Add(row, fmt.Errorf("user %s: %w", name, err))
			continue
		}
		people = append(people, changedPerson{username: name, user: u, groups: groups, row: row})
	}
	return people, found
}

// refusePeopleLike is refuseUserLike for a list: Xray ignores letter case, so two users must not differ
// only in it.
func (a *App) refusePeopleLike(people []changedPerson, found *roster.Problems) error {
	users, err := a.store.ListPeopleWithoutServer(a.ctx)
	if err != nil {
		return err
	}
	servers, err := a.listEnabledServers()
	if err != nil {
		return err
	}
	for _, srv := range servers {
		rows, err := a.store.ListUsers(a.ctx, srv.ID)
		if err != nil {
			return err
		}
		users = append(users, rows...)
	}
	taken := map[string]string{} // name or email as Xray compares it -> username
	for _, u := range users {
		taken["name "+model.XrayKey(u.Username)], taken["email "+model.XrayKey(u.Email)] = u.Username, u.Username
	}
	for _, p := range people {
		for _, key := range []string{"name " + model.XrayKey(p.username), "email " + model.XrayKey(p.user.Email)} {
			if other, ok := taken[key]; ok && other != p.username {
				found.Add(p.row, groupError("USER_ASSIGNMENT_CONFLICT", "users %s and %s are the same to Xray, which ignores letter case; choose another name and email", other, p.username))
				break
			}
		}
		taken["name "+model.XrayKey(p.username)], taken["email "+model.XrayKey(p.user.Email)] = p.username, p.username
	}
	return nil
}

// fixPeople writes down whom an operation is about: a new person gets the ID, and a group becomes its
// people. The operation then does the same when it goes on after a stop.
func (d *deskControl) fixPeople(a *App, request *operations.Request) error {
	if request.Action == newLinkAction && request.Values["uuid"] == "" {
		again, _ := strconv.ParseBool(request.Values["again"])
		id, err := a.idForNewLink(strings.TrimSpace(request.Values["username"]), again)
		if err != nil {
			return err
		}
		if request.Values == nil {
			request.Values = map[string]string{}
		}
		request.Values["uuid"] = id
		return nil
	}
	if !strings.HasPrefix(request.Action, "user.many.") {
		return nil
	}
	if request.Action == "user.many.add" {
		rows, err := roster.Parse(request.Values["people"])
		if err != nil {
			return roster.Unreadable(err)
		}
		for _, row := range rows {
			if row.Values["uuid"] == "" {
				row.Values["uuid"] = uuid.NewString()
			}
		}
		request.Values["people"] = roster.Encode(rows)
		return nil
	}
	flags := peopleFlags{many: true, list: request.Values["people"], group: request.Values["group"]}
	people, err := flags.people(a)
	if err != nil {
		return err
	}
	rows := make([]roster.Row, len(people))
	for i, p := range people {
		rows[i] = roster.Row{Line: p.row.Line, Values: map[string]string{"username": p.username}}
	}
	if request.Action == "user.many.expiry-set" {
		for i, p := range people {
			if value := p.row.Values["expiry"]; value != "" {
				rows[i].Values["expiry"] = value
			}
		}
	}
	request.Values["people"] = roster.Encode(rows)
	delete(request.Values, "group")
	return nil
}

func (a *App) newUserManyCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "many", Short: "The operations for several users", Hidden: true}
	several := map[string]string{
		"add":          "Add several users from a list",
		"rm":           "Remove several users",
		"enable":       "Enable several users",
		"disable":      "Disable several users",
		"expiry-set":   "Set the end date of access of several users",
		"expiry-clear": "Remove the end date of access of several users",
		"quota-set":    "Set the traffic limit of several users",
		"quota-period": "Count the traffic limit of several users from a day of the month, or for 30 days",
	}
	cmd.AddCommand(a.newUserAddCmd(true), a.newUserExpirySetCmd(true), a.newUserExpiryClearCmd(true), a.newUserQuotaSetCmd(true), a.newUserQuotaPeriodCmd(true), a.newUserSetEnabledCmd(true, true), a.newUserSetEnabledCmd(false, true), a.newUserRemoveCmd(true))
	for _, child := range cmd.Commands() {
		child.Short = several[child.Name()]
	}
	return cmd
}

// manyResult says what a finished change of several people did.
func (a *App) manyResult(request operations.Request) string {
	rows, err := roster.Parse(request.Values["people"])
	if err != nil {
		return ""
	}
	have := "have"
	if len(rows) == 1 {
		have = "has"
	}
	done := map[string]string{"add": "added", "rm": "removed", "enable": "enabled", "disable": "disabled", "expiry-set": have + " a new end date", "expiry-clear": have + " no end date now", "quota-set": have + " a new traffic limit",
		"quota-period": have + " another traffic period"}
	return counted(len(rows), "user") + " " + done[strings.TrimPrefix(request.Action, "user.many.")]
}
