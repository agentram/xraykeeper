package cli

import (
	"cmp"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"maps"
	"reflect"
	"slices"
	"strings"

	"xraykeeper/internal/model"
	"xraykeeper/internal/operations"
	"xraykeeper/internal/roster"
	"xraykeeper/internal/store/local"
)

// The record of a person on a server exists only where the person has access. A change of the groups or
// of the HA pools therefore adds and removes records, and the servers get it as any other user change:
// it is saved first, and a server that is down catches up later.

func (a *App) accessState() (roster.State, error) {
	var state roster.State
	var err error
	if state.Groups, err = a.store.ListGroups(a.ctx); err != nil {
		return state, err
	}
	if state.Links, err = a.store.PoolLinks(a.ctx); err != nil {
		return state, err
	}
	state.Servers, err = a.store.ListServers(a.ctx)
	slices.SortFunc(state.Servers, func(a, b model.Server) int { return cmp.Compare(a.Name, b.Name) })
	return state, err
}

func groupError(code, format string, args ...any) error {
	return &detailedError{code: code, detail: fmt.Errorf(format, args...)}
}

// maxNamedPeople keeps an error far below the limit of a message to Desk.
const maxNamedPeople = 1000

// withoutServerError has the names as its details, one each.
func withoutServerError(people []string) error {
	return roster.NewError("PERSON_WITHOUT_SERVER", fmt.Errorf("%s would have no server in use after this change. Choose other servers or groups, or allow it with --allow-no-server; the person keeps the ID, the end date and the limit", nameList(people, len(people))), people[:min(len(people), maxNamedPeople)])
}

// planAccess compares who may use which server before and after a change of the groups, the HA pools or
// the servers in use. People get and lose their records; nothing is saved.
func (a *App) planAccess(before, after roster.State) (changePlan, error) {
	var plan changePlan
	people, err := a.canonicalGlobalUsers()
	if err != nil {
		return plan, err
	}
	if !reflect.DeepEqual(before.Groups, after.Groups) {
		plan.changes.Groups, plan.changes.SetGroups = after.Groups, true
	}
	if len(before.Groups) == 0 && len(after.Groups) == 0 {
		return plan, nil
	}
	without, err := a.store.ListPeopleWithoutServer(a.ctx)
	if err != nil {
		return plan, err
	}
	kept := map[string]bool{}
	for _, u := range without {
		kept[u.Username] = true
	}
	old, access := before.Access(), after.Access()
	names := slices.Sorted(maps.Keys(people))
	had, has := map[string]bool{}, map[string]bool{}
	pending := func(server int64, u model.User) {
		plan.changes.Pending = append(plan.changes.Pending, local.PendingUserChange{ServerID: server, Username: u.Username, UUID: u.UUID, Email: u.Email, Access: true})
	}
	for _, srv := range after.Servers {
		rows, err := a.usersByName(srv.ID)
		if err != nil {
			return plan, err
		}
		inUse := slices.ContainsFunc(before.Servers, func(s model.Server) bool { return s.ID == srv.ID && s.Enabled })
		gains, losses := serverPeople{server: srv}, serverPeople{server: srv}
		for _, name := range names {
			row, allowed := rows[name], access.Allows(name, srv.ID)
			if row != nil && inUse {
				had[name] = true
			}
			switch {
			case row != nil && !allowed:
				plan.changes.Delete = append(plan.changes.Delete, *row)
				pending(srv.ID, *row)
				losses.people = append(losses.people, name)
			case row != nil && srv.Enabled:
				has[name] = true
			case row == nil && allowed && srv.Enabled && (!old.Allows(name, srv.ID) || kept[name]):
				// A record that was missing before waits for a deploy, as without groups.
				add := newServerUser(srv, people[name])
				if err := add.Validate(); err != nil {
					return plan, err
				}
				plan.changes.Add = append(plan.changes.Add, add)
				pending(srv.ID, *add)
				gains.people = append(gains.people, name)
				has[name] = true
			}
		}
		if len(gains.people) > 0 {
			plan.gains = append(plan.gains, gains)
		}
		if len(losses.people) > 0 {
			plan.losses = append(plan.losses, losses)
		}
	}
	// A server that is about to be removed is not in the list any more.
	for _, srv := range before.Servers {
		if !srv.Enabled || slices.ContainsFunc(after.Servers, func(s model.Server) bool { return s.ID == srv.ID }) {
			continue
		}
		rows, err := a.usersByName(srv.ID)
		if err != nil {
			return plan, err
		}
		for name := range rows {
			had[name] = true
		}
	}
	for _, name := range names {
		if has[name] || !had[name] {
			continue
		}
		u := people[name]
		u.QuotaBlocked, u.QuotaBlockedAt = false, nil
		plan.changes.WithoutServer = append(plan.changes.WithoutServer, u)
		plan.withoutServer = append(plan.withoutServer, name)
	}
	for _, srv := range after.Servers {
		if srv.Enabled && slices.ContainsFunc(plan.changes.Pending, func(p local.PendingUserChange) bool { return p.ServerID == srv.ID }) {
			plan.targets = append(plan.targets, srv)
		}
	}
	return plan, nil
}

// newServerUser is the record of a person on another server.
func newServerUser(srv model.Server, u model.User) *model.User {
	return &model.User{
		ServerID:         srv.ID,
		Username:         u.Username,
		UUID:             u.UUID,
		Email:            u.Email,
		Enabled:          u.Enabled,
		ExpiryDate:       cloneTimePtr(u.ExpiryDate),
		Renewal:          u.Renewal,
		QuotaDay:         u.QuotaDay,
		TrafficLimitByte: cloneInt64Ptr(u.TrafficLimitByte),
		QuotaEnabled:     u.QuotaEnabled,
		Notes:            u.Notes,
		TagsCSV:          u.TagsCSV,
	}
}

// accessPreviewNames bounds the names of one line; the number of all people is always there.
const accessPreviewNames = 100

// preview is the plan as the terminal and Desk show it, or nil when nobody gets or loses a server.
func (p changePlan) preview() *operations.AccessPreview {
	preview := &operations.AccessPreview{Gains: accessLines(p.gains), Losses: accessLines(p.losses), WithoutServer: p.withoutServer, WithoutServerTotal: len(p.withoutServer), NoteDetails: p.notes}
	for _, note := range p.notes {
		preview.Notes = append(preview.Notes, note.Text)
	}
	if len(preview.WithoutServer) > accessPreviewNames {
		preview.WithoutServer = preview.WithoutServer[:accessPreviewNames]
	}
	if len(preview.Gains)+len(preview.Losses)+len(preview.WithoutServer)+len(preview.Notes) == 0 {
		return nil
	}
	return preview
}

// withNotes adds notes to a preview and keeps who gets and who loses a server.
func withNotes(preview *operations.AccessPreview, notes []operations.AccessNote) *operations.AccessPreview {
	if preview == nil {
		return changePlan{notes: notes}.preview()
	}
	for _, note := range notes {
		preview.NoteDetails, preview.Notes = append(preview.NoteDetails, note), append(preview.Notes, note.Text)
	}
	return preview
}

func accessLines(lines []serverPeople) []operations.AccessChange {
	var out []operations.AccessChange
	for _, line := range lines {
		change := operations.AccessChange{ServerID: fmt.Sprintf("node-%d", line.server.ID), Server: line.server.Name, InUse: line.server.Enabled, People: line.people, Total: len(line.people)}
		if len(change.People) > accessPreviewNames {
			change.People = change.People[:accessPreviewNames]
		}
		out = append(out, change)
	}
	return out
}

func printAccess(out io.Writer, preview *operations.AccessPreview) {
	if preview == nil {
		return
	}
	for _, note := range preview.Notes {
		fmt.Fprintln(out, note)
	}
	lines := func(title string, changes []operations.AccessChange) {
		if len(changes) == 0 {
			return
		}
		fmt.Fprintln(out, title)
		for _, change := range changes {
			state := ""
			if !change.InUse {
				state = " (out of use)"
			}
			fmt.Fprintf(out, "  %s%s: %s\n", change.Server, state, nameList(change.People, change.Total))
		}
	}
	lines("get access:", preview.Gains)
	lines("lose access:", preview.Losses)
	if preview.WithoutServerTotal > 0 {
		fmt.Fprintf(out, "have no server in use after this: %s\n", nameList(preview.WithoutServer, preview.WithoutServerTotal))
	}
}

// nameList joins names; total counts also those that are left out.
func nameList(names []string, total int) string {
	text := strings.Join(names[:min(len(names), accessPreviewNames)], ", ")
	if more := total - min(len(names), accessPreviewNames); more > 0 {
		text += fmt.Sprintf(" and %d more", more)
	}
	return text
}

// parseNames reads names that are separated by commas or lines. A name with a comma needs quotes.
func parseNames(raw string) ([]string, error) {
	reader := csv.NewReader(strings.NewReader(raw))
	reader.FieldsPerRecord, reader.TrimLeadingSpace = -1, true
	records, err := reader.ReadAll()
	if err != nil {
		return nil, errors.New("the list of names is not readable; separate the names with commas")
	}
	var names []string
	for _, record := range records {
		for _, name := range record {
			if name = strings.TrimSpace(name); name != "" && !slices.Contains(names, name) {
				names = append(names, name)
			}
		}
	}
	return names, nil
}

func withoutServerNow(username string) error {
	return groupError("PERSON_WITHOUT_SERVER", "user %s has no server in use; `xraykeeper group list` shows the servers of the groups", username)
}
