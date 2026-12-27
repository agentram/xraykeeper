package cli

import (
	"errors"
	"slices"
	"strconv"

	"xraykeeper/internal/model"
	"xraykeeper/internal/operations"
	"xraykeeper/internal/roster"
)

// planServerAccess says who gets and who loses a server by a change of the servers. The plan is empty
// without groups.
func (a *App) planServerAccess(change func(*roster.State)) (changePlan, error) {
	before, err := a.accessState()
	if err != nil {
		return changePlan{}, err
	}
	if len(before.Groups) == 0 {
		return changePlan{}, nil
	}
	after := before.Copy()
	change(&after)
	plan, err := a.planAccess(before, after)
	for _, srv := range before.Servers {
		// Its records do not count any more, also when the server is removed right after this.
		if srv.Enabled && !slices.ContainsFunc(after.Servers, func(s model.Server) bool { return s.ID == srv.ID && s.Enabled }) {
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
	var change func(*roster.State)
	switch request.Action {
	case "server.disable", "server.remove", "server.cleanup":
		srv, err := a.store.GetServerByName(a.ctx, name(0))
		if err != nil {
			return changePlan{}, err
		}
		gone, _ := strconv.ParseBool(request.Values["remove-local"])
		change = func(s *roster.State) { s.ServerOut(srv.ID) }
		if gone || request.Action == "server.remove" {
			change = func(s *roster.State) { s.ServerGone(srv.ID) }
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
		change = func(s *roster.State) { s.Attach(link) }
		if request.Action == "server.backend.detach" {
			change = func(s *roster.State) { s.Detach(link) }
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
