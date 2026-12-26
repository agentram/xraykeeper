package model

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// GroupsRelease is the first release that knows groups of people.
const GroupsRelease = "2.4.0"

// Group says which servers its people may use.
type Group struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
	// Servers are the chosen servers. An HA pool follows each of them; see Access.
	Servers []int64  `json:"servers"`
	People  []string `json:"people"`
}

// CheckGroupName refuses names that a list of names or a terminal could not show.
func CheckGroupName(name string) error {
	switch {
	case name == "":
		return errors.New("the group needs a name")
	case strings.TrimSpace(name) != name, !utf8.ValidString(name), strings.IndexFunc(name, unicode.IsControl) >= 0, strings.ContainsAny(name, `,"`):
		return errors.New("a group name cannot have commas, quotes, line breaks or spaces at its ends")
	case utf8.RuneCountInString(name) > 64:
		return fmt.Errorf("a group name can have up to 64 characters")
	}
	return nil
}

// SameGroupName compares group names as the workspace does: without letter case.
func SameGroupName(a, b string) bool { return strings.EqualFold(a, b) }

// PoolLink ties an HA entry to one of its backends.
type PoolLink struct{ Entry, Backend int64 }

// Access answers which servers a person may use. A person without a group may use every server. A
// person in groups may use the servers of all these groups. An HA entry and its backends always have
// the same people, so one of them in a group brings the others.
type Access struct {
	Groups []Group
	pool   map[int64]int64
	groups map[string][]int
	allows []map[int64]bool // by group: the pools it opens
}

// NewAccess prepares the answers for these groups and HA pools.
func NewAccess(groups []Group, links []PoolLink) *Access {
	a := &Access{Groups: groups, pool: map[int64]int64{}, groups: map[string][]int{}}
	for _, link := range links {
		from, to := a.Pool(link.Backend), a.Pool(link.Entry)
		a.pool[link.Backend], a.pool[link.Entry] = to, to
		for id, pool := range a.pool {
			if pool == from {
				a.pool[id] = to
			}
		}
	}
	for i, group := range groups {
		open := map[int64]bool{}
		for _, id := range group.Servers {
			open[a.Pool(id)] = true
		}
		a.allows = append(a.allows, open)
		for _, name := range group.People {
			a.groups[name] = append(a.groups[name], i)
		}
	}
	return a
}

// Pool returns the same number for all servers of one HA pool, and the server itself outside of a pool.
func (a *Access) Pool(server int64) int64 {
	if pool, ok := a.pool[server]; ok {
		return pool
	}
	return server
}

// Allows reports whether the person may use the server. Without groups everybody may use every server.
func (a *Access) Allows(username string, server int64) bool {
	groups := a.groups[username]
	return len(groups) == 0 || slices.ContainsFunc(groups, func(i int) bool { return a.allows[i][a.Pool(server)] })
}

// GroupsOf names the groups of a person.
func (a *Access) GroupsOf(username string) []string {
	var names []string
	for _, i := range a.groups[username] {
		names = append(names, a.Groups[i].Name)
	}
	return names
}

// Group finds a group by its name.
func (a *Access) Group(name string) *Group {
	if i := slices.IndexFunc(a.Groups, func(g Group) bool { return SameGroupName(g.Name, name) }); i >= 0 {
		return &a.Groups[i]
	}
	return nil
}
