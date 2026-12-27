package cli

import (
	"errors"
	"slices"
	"strconv"

	"xraykeeper/internal/model"
	"xraykeeper/internal/operations"
)

// A change of the servers can change who may use which of them when there are groups: a group can lose
// its only server, and an HA pool can get another server or lose one.

func (s *accessState) serverOut(id int64) {
	for i := range s.servers {
		if s.servers[i].ID == id {
			s.servers[i].Enabled = false
		}
	}
}

func (s *accessState) serverGone(id int64) {
	s.servers = slices.DeleteFunc(s.servers, func(srv model.Server) bool { return srv.ID == id })
	s.links = slices.DeleteFunc(s.links, func(link model.PoolLink) bool { return link.Entry == id || link.Backend == id })
	for i := range s.groups {
		s.groups[i].Servers = slices.DeleteFunc(s.groups[i].Servers, func(server int64) bool { return server == id })
	}
}

func (s *accessState) attach(link model.PoolLink) {
	if !slices.Contains(s.links, link) {
		s.links = append(s.links, link)
	}
}

func (s *accessState) detach(link model.PoolLink) {
	s.links = slices.DeleteFunc(s.links, func(l model.PoolLink) bool { return l == link })
}

// planServerAccess says who gets and who loses a server by a change of the servers. The plan is empty
// without groups.
func (a *App) planServerAccess(change func(*accessState)) (changePlan, error) {
	before, err := a.accessState()
	if err != nil {
		return changePlan{}, err
	}
	if len(before.groups) == 0 {
		return changePlan{}, nil
	}
	after := before.copy()
	change(&after)
	plan, err := a.planAccess(before, after)
	for _, srv := range before.servers {
		// Its records do not count any more, also when the server is removed right after this.
		if srv.Enabled && !slices.ContainsFunc(after.servers, func(s model.Server) bool { return s.ID == srv.ID && s.Enabled }) {
			plan.changes.DisableServer = srv.ID
		}
	}
	return plan, err
}

// serverActionAccess is planServerAccess for a planned operation.
func (a *App) serverActionAccess(request operations.Request) (changePlan, error) {
	name := func(i int) string {
		if i < len(request.Arguments) {
			return request.Arguments[i]
		}
		return ""
	}
	var change func(*accessState)
	switch request.Action {
	case "server.disable", "server.remove", "server.cleanup":
		srv, err := a.store.GetServerByName(a.ctx, name(0))
		if err != nil {
			return changePlan{}, err
		}
		gone, _ := strconv.ParseBool(request.Values["remove-local"])
		change = func(s *accessState) { s.serverOut(srv.ID) }
		if gone || request.Action == "server.remove" {
			change = func(s *accessState) { s.serverGone(srv.ID) }
		}
	case "server.backend.attach", "server.backend.detach":
		entry, err := a.store.GetServerByName(a.ctx, request.Values["proxy"])
		if err != nil {
			return changePlan{}, err
		}
		backend, err := a.store.GetServerByName(a.ctx, request.Values["backend"])
		if err != nil {
			return changePlan{}, err
		}
		link := model.PoolLink{Entry: entry.ID, Backend: backend.ID}
		change = func(s *accessState) { s.attach(link) }
		if request.Action == "server.backend.detach" {
			change = func(s *accessState) { s.detach(link) }
		}
	default:
		return changePlan{}, nil
	}
	plan, err := a.planServerAccess(change)
	if err != nil {
		return changePlan{}, errors.Join(errors.New("find out who gets and who loses a server"), err)
	}
	return plan, nil
}
