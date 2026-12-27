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
	"xraykeeper/internal/store/local"
)

// The record of a person on a server exists only where the person has access. A change of the groups or
// of the HA pools therefore adds and removes records, and the servers get it as any other user change:
// it is saved first, and a server that is down catches up later.

// accessState is what decides who may use which server.
type accessState struct {
	groups  []model.Group
	links   []model.PoolLink
	servers []model.Server
}

func (a *App) accessState() (accessState, error) {
	var state accessState
	var err error
	if state.groups, err = a.store.ListGroups(a.ctx); err != nil {
		return state, err
	}
	if state.links, err = a.store.PoolLinks(a.ctx); err != nil {
		return state, err
	}
	state.servers, err = a.store.ListServers(a.ctx)
	slices.SortFunc(state.servers, func(a, b model.Server) int { return cmp.Compare(a.Name, b.Name) })
	return state, err
}

func (s accessState) access() *model.Access { return model.NewAccess(s.groups, s.links) }

// copy lets a change of the lists leave the original alone.
func (s accessState) copy() accessState {
	groups := make([]model.Group, len(s.groups))
	for i, g := range s.groups {
		g.Servers, g.People = slices.Clone(g.Servers), slices.Clone(g.People)
		groups[i] = g
	}
	return accessState{groups: groups, links: slices.Clone(s.links), servers: slices.Clone(s.servers)}
}

func groupError(code, format string, args ...any) error {
	return &detailedError{code: code, detail: fmt.Errorf(format, args...)}
}

func (s accessState) group(name string) (*model.Group, error) {
	for i := range s.groups {
		if model.SameGroupName(s.groups[i].Name, name) {
			return &s.groups[i], nil
		}
	}
	return nil, groupError("GROUP_NOT_FOUND", "there is no group %q; `xraykeeper group list` shows them", name)
}

// server finds a server that a group can have. An HA pool is named by its entry.
func (s accessState) server(name string) (model.Server, error) {
	i := slices.IndexFunc(s.servers, func(srv model.Server) bool { return srv.Name == name })
	if i < 0 {
		return model.Server{}, &local.NotFoundError{Kind: "server", Name: name}
	}
	srv := s.servers[i]
	var entries []string
	for _, link := range s.links {
		if link.Backend == srv.ID {
			entries = append(entries, s.name(link.Entry))
		}
	}
	if len(entries) > 0 {
		return srv, groupError("GROUP_SERVER_IS_BACKEND", "%s is a backend of the HA entry %s; name the entry, and its backends follow", srv.Name, strings.Join(entries, ", "))
	}
	return srv, nil
}

func (s accessState) name(id int64) string {
	for _, srv := range s.servers {
		if srv.ID == id {
			return srv.Name
		}
	}
	return fmt.Sprintf("node-%d", id)
}

// join puts people into groups.
func (s *accessState) join(groups, people []string) error {
	*s = s.copy()
	for _, name := range groups {
		group, err := s.group(name)
		if err != nil {
			return err
		}
		group.People = addNames(group.People, people)
	}
	return nil
}

func addNames(list, names []string) []string {
	known := map[string]bool{}
	for _, name := range list {
		known[name] = true
	}
	for _, name := range names {
		if !known[name] {
			known[name] = true
			list = append(list, name)
		}
	}
	slices.Sort(list)
	return list
}

func dropNames(list, names []string) []string {
	drop := map[string]bool{}
	for _, name := range names {
		drop[name] = true
	}
	return slices.DeleteFunc(list, func(name string) bool { return drop[name] })
}

// maxNamedPeople keeps an error far below the limit of a message to Desk.
const maxNamedPeople = 1000

// withoutServerError has the names as its details, one each.
func withoutServerError(people []string) error {
	return &listError{detailedError{code: "PERSON_WITHOUT_SERVER", detail: fmt.Errorf("%s would have no server in use after this change. Choose other servers or groups, or allow it with --allow-no-server; the person keeps the ID, the end date and the limit", nameList(people, len(people)))}, people[:min(len(people), maxNamedPeople)]}
}

// planAccess compares who may use which server before and after a change of the groups, the HA pools or
// the servers in use. People get and lose their records; nothing is saved.
func (a *App) planAccess(before, after accessState) (changePlan, error) {
	var plan changePlan
	people, err := a.canonicalGlobalUsers()
	if err != nil {
		return plan, err
	}
	if !reflect.DeepEqual(before.groups, after.groups) {
		plan.changes.Groups, plan.changes.SetGroups = after.groups, true
	}
	if len(before.groups) == 0 && len(after.groups) == 0 {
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
	old, access := before.access(), after.access()
	names := slices.Sorted(maps.Keys(people))
	had, has := map[string]bool{}, map[string]bool{}
	pending := func(server int64, u model.User) {
		plan.changes.Pending = append(plan.changes.Pending, local.PendingUserChange{ServerID: server, Username: u.Username, UUID: u.UUID, Email: u.Email, Access: true})
	}
	for _, srv := range after.servers {
		rows, err := a.usersByName(srv.ID)
		if err != nil {
			return plan, err
		}
		inUse := slices.ContainsFunc(before.servers, func(s model.Server) bool { return s.ID == srv.ID && s.Enabled })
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
	for _, srv := range before.servers {
		if !srv.Enabled || slices.ContainsFunc(after.servers, func(s model.Server) bool { return s.ID == srv.ID }) {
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
	for _, srv := range after.servers {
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
