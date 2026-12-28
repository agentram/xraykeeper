package cli

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"xraykeeper/internal/errtext"
	"xraykeeper/internal/model"
	"xraykeeper/internal/operations"
	"xraykeeper/internal/operations/api"
	"xraykeeper/internal/roster"
	"xraykeeper/internal/stats"
	"xraykeeper/internal/store/local"
	"xraykeeper/internal/telegrambot"
)

// A user change is saved for all servers first: the local database holds the wanted state,
// and pending_user_changes lists the servers that may still run an older one. Each server
// then applies everything that waits for it, so a server that was down catches up with the
// same command, with the next change or with a deploy, and nobody returns from it.

// userChange is one change of people that applies to every server that they may use.
type userChange struct {
	action string // name of the user command
	people []changedPerson
	// many is set for the operations on a list of people. They find every problem before they change
	// anything, and say less about each person.
	many bool
	// found are the problems that the list alone shows.
	found   *roster.Problems
	expiry  *time.Time
	quota   *int64
	enforce bool // of "quota-set"
	day     int  // of "quota-period"
	// renew makes the end date move on by this period.
	renew *model.Period
	// allowNoServer lets a new person have no server at all.
	allowNoServer bool
	// skipMissing leaves out servers without the user, as disabling a subscription does.
	skipMissing bool
	// newAddress of "new-link" also ends the address of the subscription.
	newAddress bool
	// notes are for the operator to read before the change.
	notes []operations.AccessNote
}

type changedPerson struct {
	username string
	user     model.User // the new user of "add"
	groups   []string   // that "add" puts the person in
	expiry   *time.Time // an own end date, instead of the one of the change
	uuid     string     // the ID that "new-link" gives
	row      roster.Row // where the person is in a list
}

func (c userChange) changesQuota() bool { return c.action == "quota-set" || c.action == "quota-period" }

// onePerson is the list for a change of a single user.
func onePerson(username string) []changedPerson { return []changedPerson{{username: username}} }

func (c userChange) names() []string {
	names := make([]string, len(c.people))
	for i, p := range c.people {
		names[i] = p.username
	}
	return names
}

// apply returns u as the change wants it.
func (c userChange) apply(person changedPerson, u model.User, now time.Time) model.User {
	switch c.action {
	case "enable", "disable":
		u.Enabled = c.action == "enable"
	case "expiry-set", "expiry-clear":
		end := cmp.Or(person.expiry, c.expiry)
		u.Renewal = ""
		if c.renew != nil && end != nil {
			u.Renewal = model.NewRenewal(*c.renew, *end)
			if next, err := u.Renewal.End(now); err == nil {
				end = &next
			}
		}
		u, _ = userAfterExpiryUpdate(u, end, now)
	case "quota-period":
		u.QuotaDay = c.day
	case "quota-set":
		u.QuotaEnabled, u.TrafficLimitByte = c.enforce, cloneInt64Ptr(c.quota)
		if !u.QuotaEnabled {
			u.QuotaBlocked, u.QuotaBlockedAt = false, nil
		}
	case "new-link":
		u.UUID = person.uuid
	}
	return u
}

// turnsOn reports that a new end date also enables a person whom somebody disabled.
func (c userChange) turnsOn(before, after model.User) bool {
	return (c.action == "expiry-set" || c.action == "expiry-clear") && !before.Enabled && after.Enabled
}

// repairs lists the fields that may differ between servers before the change, because it sets
// them everywhere. Older versions could leave such a difference when a server was down.
func (c userChange) repairs(field string) bool {
	switch c.action {
	case "rm":
		return true
	case "enable", "disable":
		return field == "enabled"
	case "expiry-set", "expiry-clear":
		return field == "expiry_date" || field == "renewal" || field == "enabled" && (c.expiry == nil || c.expiry.After(time.Now()))
	case "new-link":
		return field == "uuid"
	}
	return false
}

// runUserChange previews, saves or applies a change, depending on how the command runs. The
// operation coordinator saves it once for all servers and then applies it server by server.
func (a *App) runUserChange(change userChange) error {
	var targets []model.Server
	if a.operationTarget != 0 {
		srv, err := a.store.GetServerByID(a.ctx, a.operationTarget)
		if err != nil {
			return err
		}
		targets = []model.Server{*srv}
	} else {
		plan, err := a.planUserChange(change)
		if err != nil {
			return err
		}
		if a.planning != nil {
			*a.planning = plan
			return nil
		}
		if a.dryRun {
			return a.previewUserChange(change, plan)
		}
		if err := a.saveUserChanges(plan.changes); err != nil {
			return err
		}
		if a.savingUserChange {
			return nil
		}
		targets = plan.targets
	}
	for _, srv := range targets {
		err := a.applyPendingUsers(srv)
		a.notifyUserChange(srv, change, err)
		if err != nil {
			return fmt.Errorf("%s: %w", srv.Name, err)
		}
		if a.operationTarget == 0 {
			// The coordinator forgets the change only after it verified the server.
			if err := a.clearAppliedUsers(); err != nil {
				return err
			}
		}
	}
	a.printUserChange(change, len(targets))
	return nil
}

func (a *App) printUserChange(change userChange, servers int) {
	if change.many {
		return // the operation says it once for all servers
	}
	where := ""
	if servers > 1 {
		where = fmt.Sprintf(" on %d servers", servers)
	}
	username := change.people[0].username
	switch change.action {
	case "add":
		fmt.Fprintf(a.output(), "user added%s: %s\n", where, username)
	case "rm":
		fmt.Fprintf(a.output(), "user removed%s\n", where)
	case "enable", "disable":
		fmt.Fprintf(a.output(), "user %s %sd%s\n", username, change.action, where)
	case "expiry-set":
		fmt.Fprintf(a.output(), "expiry updated for user %s%s\n", username, where)
	case "expiry-clear":
		fmt.Fprintf(a.output(), "expiry cleared for user %s%s\n", username, where)
	case "quota-set":
		fmt.Fprintf(a.output(), "quota updated for user %s%s\n", username, where)
	}
}

// changePlan is what a change writes to local state, and the servers that it changes.
type changePlan struct {
	changes local.UserChanges
	targets []model.Server
	// gains and losses say who gets and who loses which server; withoutServer has no server in use
	// after the change.
	gains, losses []serverPeople
	withoutServer []string
	// notes are for the operator to read before the change.
	notes []operations.AccessNote
	// turnedOn were disabled and get access again by a new end date. again are the servers that wait
	// for a change that the workspace has already.
	turnedOn []string
	again    map[int64]bool
	// off and on are the people of a server whose access ends or starts without a record coming or going.
	off, on map[int64][]string
}

type serverPeople struct {
	server model.Server
	people []string
}

func (a *App) userChangeServers(change userChange) ([]model.Server, error) {
	if len(a.changeTargets) == 0 {
		return a.resolveChangeServers(change.names(), change.repairs)
	}
	servers := make([]model.Server, 0, len(a.changeTargets))
	for _, id := range a.changeTargets {
		srv, err := a.store.GetServerByID(a.ctx, id)
		if err != nil {
			return nil, err
		}
		servers = append(servers, *srv)
	}
	return servers, nil
}

// planUserChange compares the change with the local state. It changes nothing.
func (a *App) planUserChange(change userChange) (changePlan, error) {
	var plan changePlan
	servers, err := a.userChangeServers(change)
	if err != nil {
		return plan, err
	}
	state, err := a.accessState()
	if err != nil {
		return plan, err
	}
	before := state.Groups
	found := change.found
	if found == nil {
		found = &roster.Problems{}
	}
	joins := map[string][]string{}
	var groups []string
	for _, person := range change.people {
		for _, name := range person.groups {
			if joins[name] == nil {
				groups = append(groups, name)
			}
			joins[name] = append(joins[name], person.username)
		}
	}
	for _, name := range groups {
		if err := state.Join([]string{name}, joins[name]); err != nil {
			if !change.many {
				return plan, err
			}
			found.Add(roster.Row{}, errorDetail(err))
		}
	}
	// A repeated or resumed change finds the people in their groups.
	if !reflect.DeepEqual(before, state.Groups) {
		plan.changes.Groups, plan.changes.SetGroups = state.Groups, true
	}
	if change.day > 0 {
		if err := a.refuseOldMonth(servers); err != nil {
			return plan, err
		}
	}
	access := state.Access()
	rows := map[int64]map[string]*model.User{}
	for _, srv := range servers {
		if rows[srv.ID], err = a.usersByName(srv.ID); err != nil {
			return plan, err
		}
	}
	without, err := a.store.ListPeopleWithoutServer(a.ctx)
	if err != nil {
		return plan, err
	}
	pending, err := a.store.ListPendingUserChanges(a.ctx, 0)
	if err != nil {
		return plan, err
	}
	waits := map[string]map[int64]bool{}
	for _, p := range pending {
		if waits[p.Username] == nil {
			waits[p.Username] = map[int64]bool{}
		}
		waits[p.Username][p.ServerID] = true
	}
	used := map[int64]bool{}
	for _, person := range change.people {
		var targets []model.Server
		for _, srv := range servers {
			// A removal also goes where the person had access before a change of the groups.
			if access.Allows(person.username, srv.ID) || change.skipMissing || change.action == "rm" && (rows[srv.ID][person.username] != nil || waits[person.username][srv.ID]) {
				targets = append(targets, srv)
				used[srv.ID] = true
			}
		}
		var parked *model.User
		if i := slices.IndexFunc(without, func(u model.User) bool { return u.Username == person.username }); i >= 0 {
			parked = &without[i]
		}
		if err := a.planPerson(change, person, targets, rows, waits[person.username], parked, &plan); err != nil {
			if !change.many {
				return plan, err
			}
			found.Add(person.row, errorDetail(err))
		}
	}
	if err := found.Err(); err != nil {
		return plan, err
	}
	if len(plan.withoutServer) > 0 && !change.allowNoServer {
		return plan, withoutServerError(plan.withoutServer)
	}
	if change.action == "new-link" {
		if err := a.planNewIDs(change, without, &plan); err != nil {
			return plan, err
		}
	}
	if change.action == "rm" {
		if err := a.removeFromDisabledServers(change.names(), &plan.changes); err != nil {
			return plan, err
		}
		for _, name := range change.names() {
			if len(access.GroupsOf(name)) > 0 || slices.ContainsFunc(without, func(u model.User) bool { return u.Username == name }) {
				plan.changes.Forget = append(plan.changes.Forget, name)
			}
		}
	}
	for _, srv := range servers {
		if used[srv.ID] {
			plan.targets = append(plan.targets, srv)
		}
	}
	if change.many {
		plan.count(change, servers)
	}
	plan.notes = append(plan.notes, change.notes...)
	plan.noteEffects(servers)
	if change.day > 0 || change.renew != nil {
		closes, err := a.store.GroupsCloseToOlder(a.ctx)
		if err != nil {
			return plan, err
		}
		if closes {
			plan.notes = append(plan.notes, operations.AccessNote{Code: api.NoteWorkspaceRelease, Release: model.LimitsRelease,
				Text: fmt.Sprintf("From now on this workspace opens only in XrayKeeper %[1]s or later. The command line and XrayKeeper Desk before %[1]s refuse it, so update them on every computer that uses it.", model.LimitsRelease)})
		}
	}
	return plan, nil
}

// count sums up a change of several people for the preview.
func (p *changePlan) count(change userChange, servers []model.Server) {
	added, removed, changed := map[int64][]string{}, map[int64][]string{}, map[string]bool{}
	for _, u := range p.changes.Add {
		added[u.ServerID] = append(added[u.ServerID], u.Username)
	}
	for _, u := range p.changes.Delete {
		removed[u.ServerID] = append(removed[u.ServerID], u.Username)
	}
	for _, u := range p.changes.Update {
		changed[u.Username] = true
	}
	for _, u := range p.changes.WithoutServer {
		changed[u.Username] = true
	}
	for _, srv := range servers {
		added[srv.ID] = append(added[srv.ID], p.on[srv.ID]...)
		removed[srv.ID] = append(removed[srv.ID], p.off[srv.ID]...)
		if users := added[srv.ID]; len(users) > 0 {
			p.gains = append(p.gains, serverPeople{srv, users})
		}
		if users := removed[srv.ID]; len(users) > 0 {
			p.losses = append(p.losses, serverPeople{srv, users})
		}
	}
	if change.action != "add" && change.action != "rm" {
		total, changes := len(change.people), len(changed)
		p.notes = append(p.notes, operations.AccessNote{Code: api.NotePeopleCount, Total: &total, Changed: &changes, Text: fmt.Sprintf("%s in the list, and %d of them change", counted(total, "user"), changes)})
	}
}

// switched remembers a person whose access on a server ends or starts while the record stays.
func (p *changePlan) switched(server int64, before, after model.User) {
	was, is := effectiveUserEnabled(before), effectiveUserEnabled(after)
	if was == is {
		return
	}
	if p.on == nil {
		p.on, p.off = map[int64][]string{}, map[int64][]string{}
	}
	if is {
		p.on[server] = append(p.on[server], after.Username)
	} else {
		p.off[server] = append(p.off[server], after.Username)
	}
}

// waitsFor remembers a server that gets a change again.
func (p *changePlan) waitsFor(server int64) {
	if p.again == nil {
		p.again = map[int64]bool{}
	}
	p.again[server] = true
}

// noteEffects says what the operator does not expect from the command itself.
func (p *changePlan) noteEffects(servers []model.Server) {
	if n := len(p.turnedOn); n > 0 {
		people := p.turnedOn[:min(n, accessPreviewNames)]
		p.notes = append(p.notes, operations.AccessNote{Code: api.NoteAccessTurnedOn, People: people, PeopleTotal: n,
			Text: "disabled now, and the new end date turns the access on again: " + nameList(people, n)})
	}
	p.noteWaiting(servers)
}

func (p *changePlan) noteWaiting(servers []model.Server) {
	var names []string
	for _, srv := range servers {
		if p.again[srv.ID] {
			names = append(names, srv.Name)
		}
	}
	if len(names) > 0 {
		p.notes = append(p.notes, operations.AccessNote{Code: api.NoteServerWaits, Servers: names,
			Text: "saved already, but still waiting on these servers, which get it now: " + strings.Join(names, ", ")})
	}
}

func (a *App) usersByName(serverID int64) (map[string]*model.User, error) {
	users, err := a.store.ListUsers(a.ctx, serverID)
	if err != nil {
		return nil, err
	}
	byName := make(map[string]*model.User, len(users))
	for i := range users {
		byName[users[i].Username] = &users[i]
	}
	return byName, nil
}

// planPerson adds the change of one person to the plan. parked is the record of a person whom no server
// in use has.
func (a *App) planPerson(change userChange, person changedPerson, targets []model.Server, users map[int64]map[string]*model.User, waits map[int64]bool, parked *model.User, plan *changePlan) error {
	changes := &plan.changes
	rows := make([]*model.User, len(targets))
	var on, missing, waiting []string
	var identities []model.User
	for i, srv := range targets {
		if waits[srv.ID] {
			waiting = append(waiting, srv.Name)
		}
		u := users[srv.ID][person.username]
		if u == nil {
			missing = append(missing, srv.Name)
			continue
		}
		rows[i] = u
		on = append(on, srv.Name)
		if !slices.ContainsFunc(identities, func(v model.User) bool { return v.UUID == u.UUID && v.Email == u.Email }) {
			identities = append(identities, *u)
		}
	}
	if !a.resumingChange && !change.skipMissing {
		if err := assignmentConflict(change.action, person.username, on, missing, waiting, parked != nil); err != nil {
			return err
		}
	}
	now := time.Now().UTC()
	// The end of a subscription asks about every server, so there can be targets that do not have the person.
	recorded := parked != nil && len(on) == 0 && change.action != "add" && change.action != "rm"
	if len(targets) == 0 || recorded {
		switch change.action {
		case "add":
			if parked == nil {
				add := person.user
				add.ServerID = 1 // the check asks for a number, and there is no server
				if err := add.Validate(); err != nil {
					return err
				}
				changes.WithoutServer = append(changes.WithoutServer, person.user)
				plan.withoutServer = append(plan.withoutServer, person.username)
			}
		case "rm":
		default:
			if recorded {
				after := change.apply(person, *parked, now)
				if change.turnsOn(*parked, after) {
					plan.turnedOn = append(plan.turnedOn, person.username)
				}
				if !sameUser(*parked, after) {
					changes.WithoutServer = append(changes.WithoutServer, after)
				}
			}
		}
		return nil
	}
	updates := len(changes.Update)
	turnedOn := false
	again := func(srv model.Server) {
		if waits[srv.ID] && !a.resumingChange {
			plan.waitsFor(srv.ID)
		}
	}
	unchanged := map[int]model.Server{}
	pending := func(srv model.Server, u model.User, access bool) {
		changes.Pending = append(changes.Pending, local.PendingUserChange{ServerID: srv.ID, Username: u.Username, UUID: u.UUID, Email: u.Email, Access: access, Quota: change.changesQuota()})
	}
	for i, srv := range targets {
		u := rows[i]
		switch {
		case change.action == "add" && u == nil:
			add := person.user
			add.ServerID = srv.ID
			// As the store saves it, so a preview fails where the change would.
			add.QuotaEnabled = true
			if err := add.Validate(); err != nil {
				return err
			}
			changes.Add = append(changes.Add, &add)
			pending(srv, add, true)
		case change.action == "add":
			if u.UUID != person.user.UUID {
				return &codedError{code: "IDENTITY_CONFLICT", detail: fmt.Errorf("user %s on %s has another ID", person.username, srv.Name)}
			}
			again(srv)
		case change.action == "rm" && u != nil:
			changes.Delete = append(changes.Delete, *u)
			pending(srv, *u, true)
		case change.action == "rm":
			// A server without a record may still run the user of an older partial removal.
			again(srv)
			for _, identity := range identities {
				pending(srv, identity, true)
			}
		case u != nil:
			after := change.apply(person, *u, now)
			if sameUser(*u, after) {
				unchanged[i] = srv
				again(srv)
				continue
			}
			turnedOn = turnedOn || change.turnsOn(*u, after)
			plan.switched(srv.ID, *u, after)
			changes.Update = append(changes.Update, &after)
			if u.UUID != after.UUID {
				// The email stays, so the server has to lose the old ID before it gets the new one.
				pending(srv, *u, true)
				pending(srv, after, true)
				continue
			}
			pending(srv, after, effectiveUserEnabled(*u) != effectiveUserEnabled(after))
		}
	}
	if turnedOn {
		plan.turnedOn = append(plan.turnedOn, person.username)
	}
	if !a.resumingChange && (len(changes.Update) > updates || len(waiting) == 0) {
		// The record can already say what the change wants while the server does not, for example
		// after an older version failed there. Only a repeat that finishes other servers skips it.
		for i, srv := range unchanged {
			pending(srv, *rows[i], !change.changesQuota())
		}
	}
	return nil
}

// removeFromDisabledServers saves the removal for servers out of use as well, so the people do
// not return with them.
func (a *App) removeFromDisabledServers(usernames []string, changes *local.UserChanges) error {
	servers, err := a.store.ListServers(a.ctx)
	if err != nil {
		return err
	}
	for _, srv := range servers {
		if srv.Enabled || slices.ContainsFunc(changes.Delete, func(u model.User) bool { return u.ServerID == srv.ID }) {
			continue
		}
		users, err := a.usersByName(srv.ID)
		if err != nil {
			return err
		}
		for _, username := range usernames {
			if u := users[username]; u != nil {
				changes.Delete = append(changes.Delete, *u)
				changes.Pending = append(changes.Pending, local.PendingUserChange{ServerID: srv.ID, Username: u.Username, UUID: u.UUID, Email: u.Email, Access: true})
			}
		}
	}
	return nil
}

func sameUser(a, b model.User) bool {
	return a.UUID == b.UUID && a.Enabled == b.Enabled && a.QuotaEnabled == b.QuotaEnabled && a.QuotaBlocked == b.QuotaBlocked &&
		limitOf(a) == limitOf(b) && normalizeTimePtr(a.ExpiryDate) == normalizeTimePtr(b.ExpiryDate) && a.Renewal == b.Renewal && a.QuotaDay == b.QuotaDay
}

// codedError keeps a stable code for XrayKeeper Desk and scripts, and the details for a person.
type codedError struct {
	code   string
	detail error
}

func (e *codedError) Error() string { return e.code }
func (e *codedError) Unwrap() error { return e.detail }

// Code names the cause for other programs.
func (e *codedError) Code() string { return e.code }

// errorDetail returns a coded error with its text for a person, or err itself.
func errorDetail(err error) error {
	var coded *codedError
	if errors.As(err, &coded) && coded.detail != nil {
		return &detailedError{code: coded.code, detail: coded.detail}
	}
	return err
}

// detailedError prints its detail and keeps the code.
type detailedError struct {
	code   string
	detail error
}

func (e *detailedError) Error() string { return e.detail.Error() }
func (e *detailedError) Unwrap() error { return e.detail }
func (e *detailedError) Code() string  { return e.code }

// assignmentConflict refuses a change that does not fit where the user exists now. noServer is set for a
// person whom no server in use has.
func assignmentConflict(action, username string, on, missing, waiting []string, noServer bool) error {
	var detail error
	switch {
	case noServer && action == "add":
		detail = fmt.Errorf("user %s already exists and has no server; `xraykeeper group show <group>` tells which servers a group has", username)
	case noServer && len(on) == 0 && action != "rm" && len(missing) > 0:
		detail = fmt.Errorf("user %s waits for %s; %s adds the user there", username, strings.Join(missing, ", "), deployCommands(missing))
	case noServer:
		return nil
	case action == "add" && len(on) > 0:
		detail = fmt.Errorf("user %s already exists on %s", username, strings.Join(on, ", "))
		if len(waiting) > 0 {
			detail = fmt.Errorf("%w; the last change still waits on %s: run %s", detail, strings.Join(waiting, ", "), deployCommands(waiting))
		}
	case action == "add", action == "rm" && len(on)+len(waiting) > 0:
		return nil
	case len(on) == 0:
		detail = fmt.Errorf("user %s does not exist", username)
	case action != "rm" && len(missing) > 0:
		detail = fmt.Errorf("user %s does not exist on %s; %s adds the user there", username, strings.Join(missing, ", "), deployCommands(missing))
	default:
		return nil
	}
	return &codedError{code: "USER_ASSIGNMENT_CONFLICT", detail: detail}
}

func deployCommands(servers []string) string {
	commands := make([]string, len(servers))
	for i, name := range servers {
		commands[i] = "`xraykeeper deploy " + name + "`"
	}
	return strings.Join(commands, " and ")
}

// changedThing names what an operation changes, for a message.
func changedThing(plan operations.Plan) string {
	if plan.Action != newLinkAction && plannedMutation(plan.Action) && len(plan.Request.Arguments) > 0 {
		return "group " + plan.Request.Arguments[0]
	}
	if strings.HasPrefix(plan.Action, "user.many.") {
		rows, _ := roster.Parse(plan.Request.Values["people"])
		return counted(len(rows), "user")
	}
	return "user " + strings.TrimSpace(plan.Request.Values["username"])
}

// waitingUser is the user whose change a server has to finish, or empty for a change of many people.
func waitingUser(plan operations.Plan) string {
	return strings.TrimSpace(plan.Request.Values["username"])
}

// serversWaitingFor names the targets that have not applied the last change of the user, or of anybody
// when username is empty.
func (a *App) serversWaitingFor(username string, targets []model.Server) ([]string, error) {
	rows, err := a.store.ListPendingUserChanges(a.ctx, 0)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, srv := range targets {
		if slices.ContainsFunc(rows, func(p local.PendingUserChange) bool {
			return p.ServerID == srv.ID && (username == "" || p.Username == username)
		}) {
			names = append(names, srv.Name)
		}
	}
	return names, nil
}

func (a *App) saveUserChanges(changes local.UserChanges) error {
	if changes.Empty() {
		return nil
	}
	if a.changedSincePlan && len(changes.Add)+len(changes.Update)+len(changes.Delete)+len(changes.WithoutServer)+len(changes.Forget) > 0 || a.changedSincePlan && changes.SetGroups {
		return operations.ErrStale
	}
	if a.beforeUserSave != nil {
		if err := a.beforeUserSave(); err != nil {
			return fmt.Errorf("back up the workspace before the change: %w", err)
		}
	}
	if err := a.store.SaveUserChanges(a.ctx, changes); err != nil {
		return err
	}
	a.log().Info("user change saved in local state", "added", len(changes.Add), "updated", len(changes.Update), "removed", len(changes.Delete))
	if len(changes.Moves) > 0 {
		if err := a.moveSubscriptions(); err != nil {
			a.log().Warn("the subscriptions get the new ID with the next refresh", "code", "SUBSCRIPTION_SYNC_PENDING")
		}
	}
	return nil
}

// previewUserChange prints what the change would do.
func (a *App) previewUserChange(change userChange, plan changePlan) error {
	if change.many {
		a.sayAccess(plan.preview())
		a.dryRunSummary()
		return nil
	}
	if a.result != nil {
		a.sayAccess(plan.preview())
	} else {
		for _, note := range plan.notes {
			// The servers that wait have their own line below.
			if note.Code != api.NoteServerWaits {
				fmt.Fprintln(a.output(), note.Text)
			}
		}
	}
	targets, changes := plan.targets, plan.changes
	names := map[int64]string{}
	servers, err := a.store.ListServers(a.ctx)
	if err != nil {
		return err
	}
	for _, srv := range servers {
		names[srv.ID] = srv.Name
	}
	for _, u := range changes.Add {
		fmt.Fprintf(a.output(), "dry-run: would add user %s (%s) on %s: enabled=%t expiry=%s quota=%s\n",
			u.Username, u.Email, names[u.ServerID], u.Enabled, expiryPreview(u.ExpiryDate), quotaPreview(*u))
	}
	for _, u := range changes.Delete {
		fmt.Fprintf(a.output(), "dry-run: would remove user %s (%s) from %s\n", u.Username, u.Email, names[u.ServerID])
	}
	for _, u := range changes.WithoutServer {
		fmt.Fprintf(a.output(), "dry-run: would keep user %s (%s) without a server: enabled=%t expiry=%s quota=%s\n",
			u.Username, u.Email, u.Enabled, expiryPreview(u.ExpiryDate), quotaPreview(u))
	}
	for _, srv := range targets {
		if change.action == "add" || change.action == "rm" {
			break
		}
		users, err := a.usersByName(srv.ID)
		if err != nil {
			return err
		}
		for _, person := range change.people {
			u := users[person.username]
			if u == nil {
				continue
			}
			after := change.apply(person, *u, time.Now().UTC())
			switch change.action {
			case "enable", "disable":
				fmt.Fprintf(a.output(), "dry-run: would set user %s on %s: enabled %t -> %t\n", u.Username, srv.Name, u.Enabled, after.Enabled)
			case "expiry-set", "expiry-clear":
				fmt.Fprintf(a.output(), "dry-run: would set user %s on %s: expiry %s -> %s, enabled %t -> %t\n",
					u.Username, srv.Name, endPreview(*u), endPreview(after), u.Enabled, after.Enabled)
			case "quota-set":
				fmt.Fprintf(a.output(), "dry-run: would set user %s on %s: quota %s -> %s\n", u.Username, srv.Name, quotaPreview(*u), quotaPreview(after))
			case "new-link":
				if u.UUID != after.UUID {
					fmt.Fprintf(a.output(), "dry-run: would give user %s a new ID on %s; the old link stops there\n", u.Username, srv.Name)
				}
			}
		}
	}
	for _, username := range change.names() {
		waiting, err := a.serversWaitingFor(username, targets)
		if err != nil {
			return err
		}
		if len(waiting) > 0 {
			fmt.Fprintf(a.output(), "dry-run: would finish an earlier change of user %s on %s\n", username, strings.Join(waiting, ", "))
		}
	}
	a.dryRunSummary()
	return nil
}

// applyPendingUsers brings a server to the wanted state of every user that waits there and
// remembers in a.appliedUsers what it applied.
func (a *App) applyPendingUsers(srv model.Server) error {
	a.appliedUsers = nil
	pending, err := a.store.ListPendingUserChanges(a.ctx, srv.ID)
	if err != nil || len(pending) == 0 {
		return err
	}
	if err := a.refuseOtherInstall(srv); err != nil {
		return err
	}
	// The change writes the whole Xray configuration, so it needs the settings of the server too.
	if err := a.keepServerSettings(srv); err != nil {
		return err
	}
	users, err := a.store.ListUsers(a.ctx, srv.ID)
	if err != nil {
		return err
	}
	var remove, add, quotas []model.User
	for _, p := range pending {
		wanted := model.User{ServerID: p.ServerID, Username: p.Username, UUID: p.UUID, Email: p.Email}
		i := slices.IndexFunc(users, func(u model.User) bool { return u.Username == p.Username && u.UUID == p.UUID && u.Email == p.Email })
		effective := i >= 0 && effectiveUserEnabled(users[i])
		if effective {
			wanted = users[i]
		}
		switch {
		case p.Access && effective:
			add = append(add, wanted)
		case p.Access:
			remove = append(remove, wanted)
		}
		if p.Quota && effective {
			quotas = append(quotas, wanted)
		}
	}
	// Between a change of the profiles and the deploy the server still runs the old ones.
	live, unknown := a.deployedServer(srv)
	covered := withProfiles(srv, slices.Concat(live.NormalizedEnabledProfiles(), srv.NormalizedEnabledProfiles()))
	if unknown != nil {
		unknown = fmt.Errorf("the connection profiles that %s runs could not be read, so its Xray configuration was not changed: %w; `xraykeeper deploy %s` applies the change together with the saved settings", srv.Name, unknown, srv.Name)
		if len(remove) == 0 {
			return unknown
		}
		covered = withProfiles(srv, allProfiles())
	}
	redeploy := func(failed []model.User, cause error) error {
		if a.unattended {
			return fmt.Errorf("%s did not take the change of %s: %w; `xraykeeper deploy %s` applies it and restarts the connections", srv.Name, userNames(failed), cause, srv.Name)
		}
		a.log().Warn("runtime user change failed, running deploy fallback", "server", srv.Name, "username", userNames(failed), "error", cause)
		a.deployForUser = true
		defer func() { a.deployForUser = false }()
		if err := a.initOrDeployServer(srv, false); err != nil {
			return fmt.Errorf("fallback deploy failed: %w", err)
		}
		return a.releaseChangedQuotas(srv, quotas)
	}
	if err := a.markChange(srv); err != nil {
		return err
	}
	// Removals go first: a new identity can reuse the email of a removed one.
	if failed, err := a.applyRuntimeUsers(live, remove, false, runtimeInboundTagsForServer(covered)...); err != nil {
		return redeploy(failed, err)
	}
	if unknown != nil {
		// Nobody waits for a deploy to lose access. The configuration still has these people, so the
		// agent has to take them out again after a restart of Xray.
		if err := a.syncPolicies(covered, remove...); err != nil {
			return errors.Join(unknown, err)
		}
		return fmt.Errorf("the people whom you removed or disabled have no access to %s now, but a restart of Xray can bring it back for a short time, or until the deploy when a new user has the same name: %w", srv.Name, unknown)
	}
	if len(quotas) > 0 {
		// The limits go before the configuration, which leaves out users that are over them.
		if err := a.syncQuotaPolicy(live); err != nil {
			return err
		}
		if err := a.releaseChangedQuotas(srv, quotas); err != nil {
			return err
		}
	}
	if err := a.persistConfigOnly(live); err != nil {
		return err
	}
	if err := a.syncPolicies(covered); err != nil {
		return err
	}
	// The agent refuses to add a user whom its policy still calls disabled, so additions
	// follow the policies.
	if failed, err := a.applyRuntimeUsers(live, add, true); err != nil {
		// Xray refuses an email it already has. Replace these users before the last resort, which
		// restarts Xray for everybody.
		if _, err = a.applyRuntimeUsers(live, failed, false); err == nil {
			failed, err = a.applyRuntimeUsers(live, failed, true)
		}
		if err != nil {
			return redeploy(failed, err)
		}
	}
	a.appliedUsers = pending
	return nil
}

// releaseChangedQuotas lifts the traffic block of users whose limit changed.
func (a *App) releaseChangedQuotas(srv model.Server, users []model.User) error {
	if len(users) > fewUsers {
		blocked, err := a.blockedByQuota(srv)
		if err != nil {
			return err
		}
		var calls []agentPost
		for _, u := range users {
			if !u.QuotaEnabled || blocked[u.Email] {
				calls = append(calls, agentPost{"/quota/reset", map[string]string{"email": u.Email}})
			}
		}
		for _, err := range a.postAgentCalls(srv, calls) {
			if err != nil {
				return err
			}
		}
		return nil
	}
	for _, u := range users {
		blocked, err := a.isUserBlockedByQuota(srv, u.Email)
		if err != nil {
			return err
		}
		if u.QuotaEnabled && !blocked {
			continue
		}
		if _, err := a.fetchRemoteAgent(srv, "POST", a.agentURL("/quota/reset"), map[string]string{"email": u.Email}); err != nil {
			return err
		}
	}
	return nil
}

// clearAppliedUsers forgets what the last apply or deploy of this command finished.
func (a *App) clearAppliedUsers() error {
	applied := a.appliedUsers
	a.appliedUsers = nil
	return a.store.ClearPendingUserChanges(a.ctx, applied)
}

// changedNames keeps a message about many people short.
func changedNames(change userChange) string {
	names := change.names()
	if len(names) <= 10 {
		return "username=" + strings.Join(names, ",")
	}
	return fmt.Sprintf("users=%d (%s and %d more)", len(names), strings.Join(names[:10], ","), len(names)-10)
}

// notifyUserChange reports an added or removed user to Telegram.
func (a *App) notifyUserChange(srv model.Server, change userChange, err error) {
	event := map[string]string{"add": "user_add", "rm": "user_remove"}[change.action]
	if event == "" || err == nil && len(a.appliedUsers) == 0 {
		// Another command, or a repeat that found nothing to do on this server.
		return
	}
	if errtext.Code(err) == "SERVER_IN_USE" {
		return // the bot there belongs to another workspace
	}
	note := telegrambot.NotifyEvent{Event: event, Status: "success", Severity: "info", Source: "xraykeeper-cli", Message: "server=" + srv.Name + " " + changedNames(change)}
	if err != nil {
		note.Status, note.Severity, note.Message = "failure", "error", err.Error()
	}
	a.sendTelegramNotifyEvent(srv, note)
}

// savedChangeStopped tells an operator who stopped the command that the change is saved.
func (a *App) savedChangeStopped(plan operations.Plan) error {
	ctx := context.WithoutCancel(a.ctx) // Ctrl-C has ended the command's own context
	store, err := local.OpenReadOnly(ctx, a.dataDir)
	if err != nil {
		return nil
	}
	defer store.Close()
	reader := &App{ctx: ctx, store: store}
	servers, err := reader.listEnabledServers()
	if err != nil {
		return nil
	}
	waiting, err := reader.serversWaitingFor(waitingUser(plan), servers)
	if err != nil || len(waiting) == 0 {
		return nil
	}
	return fmt.Errorf("stopped; the change of %s is saved and waits on %s: finish it with %s", changedThing(plan), strings.Join(waiting, ", "), deployCommands(waiting))
}

// takeServerIntoUse gives a disabled server the users of the enabled ones and enables it.
// removed are extra users, and outside are those whose groups do not have the server.
func (a *App) takeServerIntoUse(srv model.Server) (removed, outside []string, err error) {
	if !a.acceptingServer {
		if err := a.refuseUnacceptedServer(srv); err != nil {
			return nil, nil, err
		}
	}
	peers, err := a.listEnabledServersByRole(srv.NormalizedRole())
	if err != nil {
		return nil, nil, err
	}
	peers = append(peers, srv)
	if err := ensureRealityParityForServers(peers); err != nil {
		return nil, nil, err
	}
	if srv.IsVPN() {
		if err := ensureVLESSEncryptionParityForServers(peers); err != nil {
			return nil, nil, err
		}
	}
	wanted, err := a.canonicalUsersOnServer(srv)
	if err != nil {
		return nil, nil, err
	}
	changes := wanted.changes
	changes.EnableServer, changes.Accepted = srv.ID, a.acceptingServer
	for _, u := range wanted.outside {
		outside = append(outside, u.Username)
	}
	for _, u := range changes.Delete {
		if !slices.Contains(outside, u.Username) {
			removed = append(removed, u.Username)
		}
	}
	if a.dryRun {
		return removed, outside, nil
	}
	return removed, outside, a.store.SaveUserChanges(a.ctx, changes)
}

// partialUserChange explains a user change that did not reach every server. It returns nil when
// the servers are not the reason that the job failed.
func (a *App) partialUserChange(plan operations.Plan, job operations.Job, cause func(job, target string) error) error {
	store, err := local.OpenReadOnly(a.ctx, a.dataDir)
	if err != nil {
		return nil
	}
	defer store.Close()
	reader := &App{ctx: a.ctx, store: store}
	username := waitingUser(plan)
	saved := savedUserChange(plan.Action)
	var done, failed, waiting []string
	subscriptions := ""
	for _, step := range job.Steps {
		raw, node := strings.CutPrefix(step.Target.ID, "node-")
		if !node {
			if err := cause(job.ID, step.Target.ID); err != nil && plan.Action == newLinkAction {
				subscriptions = shortCause(errorDetail(err))
			}
			continue
		}
		if step.State == "queued" {
			// The job stopped before it saved the change or reached this server.
			return nil
		}
		if step.State == "succeeded" {
			done = append(done, step.Target.Name)
			continue
		}
		id, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			return nil
		}
		srv, err := store.GetServerByID(a.ctx, id)
		if err != nil {
			return nil
		}
		waits, err := reader.serversWaitingFor(username, []model.Server{*srv})
		if err != nil {
			return nil
		}
		label, text := "still waits", step.Code
		if saved && len(waits) == 0 {
			label = "has the change, but was not checked"
		}
		if err := cause(job.ID, step.Target.ID); err != nil {
			text = shortCause(errorDetail(err))
		}
		if srv.LastDeployAt == nil {
			text = fmt.Sprintf("XrayKeeper is not installed there yet; `xraykeeper server init %s` applies the change", srv.Name)
		} else {
			waiting = append(waiting, waits...)
		}
		failed = append(failed, fmt.Sprintf("  %s: %s (%s)", label, srv.Name, text))
	}
	if len(failed) == 0 {
		return nil
	}
	lines := []string{fmt.Sprintf("the change of %s is saved, but not every server confirmed it", changedThing(plan))}
	if !saved {
		lines[0] = fmt.Sprintf("the traffic block of user %s was not removed on every server", username)
	}
	if len(done) > 0 {
		lines = append(lines, "  done: "+strings.Join(done, ", "))
	}
	lines = append(lines, failed...)
	switch {
	case !saved:
		lines = append(lines, "Run the same command again when the server answers.")
	case len(waiting) == 0:
	case subscriptionUserAction(plan.Action) == "user.add", plannedMutation(plan.Action) && plan.Action != newLinkAction:
		lines = append(lines, "When the server answers, run "+deployCommands(waiting)+".")
	default:
		lines = append(lines, "When the server answers, run the same command again or "+deployCommands(waiting)+".")
	}
	if subscriptions != "" {
		lines = append(lines, "  subscription: "+subscriptions)
	}
	if plan.Action == newLinkAction && len(waiting) > 0 {
		lines = append(lines, "Until then the old link still works on "+strings.Join(waiting, ", ")+".")
	}
	if plan.Action == createSubscription {
		lines = append(lines, fmt.Sprintf("Then issue the subscription with `xraykeeper user subscription issue --username %s`.", username))
	}
	return errors.New(strings.Join(lines, "\n"))
}

// shortCause keeps the message of an error on one line of a sensible length.
func shortCause(err error) string {
	text := strings.Join(strings.Fields(err.Error()), " ")
	if runes := []rune(text); len(runes) > 300 {
		text = string(runes[:300]) + "..."
	}
	return text
}

// fetchUserStatus reads the users that the agent knows.
func (a *App) fetchUserStatus(srv model.Server) (model.UserStatusResponse, error) {
	var status model.UserStatusResponse
	raw, err := a.fetchRemoteAgent(srv, "GET", a.agentURL("/users/status"), nil)
	if err != nil {
		return status, err
	}
	if json.Unmarshal(raw, &status) != nil {
		return status, errors.New("APPLY_UNVERIFIED")
	}
	return status, nil
}

// userApplied reports whether the server runs the user as the local state wants; see (*App).asServed.
func userApplied(want model.User, live model.UserAccessStatus) bool {
	effective := effectiveUserEnabled(want)
	limit := limitOf(want)
	if limit == 0 {
		limit = stats.DefaultWindow30DQuotaBytes
	}
	if effective && (live.QuotaEnabled != want.QuotaEnabled || want.QuotaEnabled && (live.Window30DQuotaByte != limit || live.QuotaDay != want.QuotaDay)) {
		return false
	}
	if live.UUID != want.UUID || live.Email != want.Email || live.Enabled != want.Enabled || live.EffectiveEnabled != effective ||
		live.ExpiryDate != model.ExpiryDateString(want.ServerExpiry()) {
		return false
	}
	if !effective {
		return !live.HasRuntimeIdentity
	}
	return live.HasRuntimeIdentity || live.BlockedByQuota
}

// verifyUsers checks on the server the user of the operation and every other user that this
// step applied.
func (a *App) verifyUsers(srv model.Server, action, username string) error {
	status, err := a.fetchUserStatus(srv)
	if err != nil {
		return err
	}
	var names []string
	if username != "" {
		names = append(names, username)
	}
	for _, p := range a.appliedUsers {
		if !slices.Contains(names, p.Username) {
			names = append(names, p.Username)
		}
	}
	for _, p := range a.appliedUsers {
		// The status has one row for an email, so this is the ID that the server has now.
		if u, err := a.store.GetUser(a.ctx, srv.ID, p.Username); err == nil && u.UUID == p.UUID {
			continue
		}
		if slices.ContainsFunc(status.Users, func(s model.UserAccessStatus) bool {
			return s.UUID == p.UUID && s.Email == p.Email && (s.HasRuntimeIdentity || s.EffectiveEnabled)
		}) {
			return errors.New("APPLY_UNVERIFIED")
		}
	}
	for _, name := range names {
		i := slices.IndexFunc(status.Users, func(s model.UserAccessStatus) bool { return s.Username == name })
		want, err := a.store.GetUser(a.ctx, srv.ID, name)
		if isNotFoundErr(err) && (action == "user.rm" || name != username) {
			if i >= 0 && (status.Users[i].HasRuntimeIdentity || status.Users[i].EffectiveEnabled) {
				return errors.New("APPLY_UNVERIFIED")
			}
			continue
		}
		if err != nil {
			return err
		}
		if i < 0 || !userApplied(a.asServed(*want, status.Users[i]), status.Users[i]) {
			return errors.New("APPLY_UNVERIFIED")
		}
	}
	return nil
}

// pendResumedChange lets a resumed step apply its user again when nothing waits for it: a job
// of an older version did not record that, and a stopped step may have changed only a part.
func (a *App) pendResumedChange(p operations.Plan) error {
	username := p.Request.Values["username"]
	pending, err := a.store.ListPendingUserChanges(a.ctx, a.operationTarget)
	if err != nil || slices.ContainsFunc(pending, func(c local.PendingUserChange) bool { return c.Username == username }) {
		return err
	}
	user, err := a.store.GetUser(a.ctx, a.operationTarget, username)
	if isNotFoundErr(err) {
		var before controlSnapshot
		if json.Unmarshal(p.Snapshot, &before) != nil {
			return operations.ErrUnavailable
		}
		i := slices.IndexFunc(before.Users, func(u model.User) bool { return u.ServerID == a.operationTarget && u.Username == username })
		if i < 0 {
			return nil
		}
		user = &before.Users[i]
	} else if err != nil {
		return err
	}
	return a.store.SaveUserChanges(a.ctx, local.UserChanges{Pending: []local.PendingUserChange{{
		ServerID: a.operationTarget, Username: username, UUID: user.UUID, Email: user.Email, Access: true, Quota: p.Action == "user.quota-set",
	}}})
}

// compareRestoredUsers reports which users a restored backup has in an older state.
func (a *App) compareRestoredUsers() string {
	srv, err := a.store.GetServerByID(a.ctx, a.operationTarget)
	if err != nil {
		return ""
	}
	names, err := a.alignRestoredUsers(*srv)
	var lines []string
	if err != nil {
		lines = append(lines, accessWarning(*srv, err))
	}
	if len(names) > 0 {
		lines = append(lines, fmt.Sprintf("users that changed since this backup: %s; run `xraykeeper deploy %s` to apply their current state", strings.Join(names, ", "), srv.Name))
	}
	return strings.Join(lines, "\n")
}

// accessWarning is for a restored server that did not confirm that removed people are out.
func accessWarning(srv model.Server, err error) string {
	return fmt.Sprintf("WARNING: people whom you removed or disabled after this backup can have access to %s again, because the server did not take it away: %v. Run `xraykeeper deploy %s`; until it succeeds, their access is open", srv.Name, err, srv.Name)
}
