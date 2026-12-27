package roster

import (
	"fmt"
	"slices"
	"strings"

	"xraykeeper/internal/model"
	"xraykeeper/internal/store/local"
)

func refuse(code, format string, args ...any) error {
	return NewError(code, fmt.Errorf(format, args...), nil)
}

// State is what decides who may use which server.
type State struct {
	Groups  []model.Group
	Links   []model.PoolLink
	Servers []model.Server
}

func (s State) Access() *model.Access { return model.NewAccess(s.Groups, s.Links) }

// Copy lets a change of the lists leave the original alone.
func (s State) Copy() State {
	groups := make([]model.Group, len(s.Groups))
	for i, g := range s.Groups {
		g.Servers, g.People = slices.Clone(g.Servers), slices.Clone(g.People)
		groups[i] = g
	}
	return State{Groups: groups, Links: slices.Clone(s.Links), Servers: slices.Clone(s.Servers)}
}

func (s State) Group(name string) (*model.Group, error) {
	for i := range s.Groups {
		if model.SameGroupName(s.Groups[i].Name, name) {
			return &s.Groups[i], nil
		}
	}
	return nil, refuse("GROUP_NOT_FOUND", "there is no group %q; `xraykeeper group list` shows them", name)
}

// Server finds a server that a group can have. An HA pool is named by its entry.
func (s State) Server(name string) (model.Server, error) {
	i := slices.IndexFunc(s.Servers, func(srv model.Server) bool { return srv.Name == name })
	if i < 0 {
		return model.Server{}, &local.NotFoundError{Kind: "server", Name: name}
	}
	srv := s.Servers[i]
	var entries []string
	for _, link := range s.Links {
		if link.Backend == srv.ID {
			entries = append(entries, s.Name(link.Entry))
		}
	}
	if len(entries) > 0 {
		return srv, refuse("GROUP_SERVER_IS_BACKEND", "%s is a backend of the HA entry %s; name the entry, and its backends follow", srv.Name, strings.Join(entries, ", "))
	}
	return srv, nil
}

func (s State) Name(id int64) string {
	for _, srv := range s.Servers {
		if srv.ID == id {
			return srv.Name
		}
	}
	return fmt.Sprintf("node-%d", id)
}

// Join puts people into groups.
func (s *State) Join(groups, people []string) error {
	*s = s.Copy()
	for _, name := range groups {
		group, err := s.Group(name)
		if err != nil {
			return err
		}
		group.People = AddNames(group.People, people)
	}
	return nil
}

func AddNames(list, names []string) []string {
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

func DropNames(list, names []string) []string {
	drop := map[string]bool{}
	for _, name := range names {
		drop[name] = true
	}
	return slices.DeleteFunc(list, func(name string) bool { return drop[name] })
}

// A change of the servers can change who may use which of them when there are groups: a group can lose
// its only server, and an HA pool can get another server or lose one.

func (s *State) ServerOut(id int64) {
	for i := range s.Servers {
		if s.Servers[i].ID == id {
			s.Servers[i].Enabled = false
		}
	}
}

func (s *State) ServerGone(id int64) {
	s.Servers = slices.DeleteFunc(s.Servers, func(srv model.Server) bool { return srv.ID == id })
	s.Links = slices.DeleteFunc(s.Links, func(link model.PoolLink) bool { return link.Entry == id || link.Backend == id })
	for i := range s.Groups {
		s.Groups[i].Servers = slices.DeleteFunc(s.Groups[i].Servers, func(server int64) bool { return server == id })
	}
}

func (s *State) Attach(link model.PoolLink) {
	if !slices.Contains(s.Links, link) {
		s.Links = append(s.Links, link)
	}
}

func (s *State) Detach(link model.PoolLink) {
	s.Links = slices.DeleteFunc(s.Links, func(l model.PoolLink) bool { return l == link })
}
