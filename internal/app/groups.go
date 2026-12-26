package app

import (
	"context"
	"errors"
	"os"
	"slices"
	"strconv"
	"unicode/utf8"

	"xraykeeper/internal/app/dto"
	"xraykeeper/internal/model"
)

// GroupViews describes groups with all the servers that they open.
func GroupViews(groups []model.Group, links []model.PoolLink, servers []model.Server) []dto.Group {
	views := []dto.Group{}
	for _, group := range groups {
		view := dto.Group{Name: group.Name, Servers: []dto.GroupServer{}, People: group.People, PeopleTotal: len(group.People)}
		access := model.NewAccess([]model.Group{{Servers: group.Servers, People: []string{"member"}}}, links)
		for _, srv := range servers {
			if access.Allows("member", srv.ID) {
				view.Servers = append(view.Servers, dto.GroupServer{ServerID: "node-" + strconv.FormatInt(srv.ID, 10), Name: srv.Name, InUse: srv.Enabled, Follows: !slices.Contains(group.Servers, srv.ID)})
			}
		}
		views = append(views, view)
	}
	return views
}

// Groups lists the groups with their servers and the number of their people.
func (s ReadService) Groups(ctx context.Context) (dto.GroupPage, error) {
	page := dto.GroupPage{Items: []dto.Group{}}
	st, err := s.open(ctx)
	if errors.Is(err, os.ErrNotExist) {
		return page, nil
	}
	if err != nil {
		return page, openError(err)
	}
	defer st.Close()
	groups, err := st.ListGroups(ctx)
	if err != nil {
		return page, &Error{Code: "WORKSPACE_UNAVAILABLE"}
	}
	links, err := st.PoolLinks(ctx)
	if err != nil {
		return page, &Error{Code: "WORKSPACE_UNAVAILABLE"}
	}
	servers, err := st.ListServers(ctx)
	if err != nil {
		return page, &Error{Code: "WORKSPACE_UNAVAILABLE"}
	}
	page.Items = GroupViews(groups, links, servers)
	for i := range page.Items {
		page.Items[i].People = nil
	}
	return page, nil
}

// GroupPeople lists the people of a group by name, up to 1000 at a time.
func (s ReadService) GroupPeople(ctx context.Context, name, cursor string, limit int) (dto.GroupPeoplePage, error) {
	page := dto.GroupPeoplePage{Items: []string{}}
	if limit == 0 {
		limit = 100
	}
	if limit < 1 || limit > 1000 || len(cursor) > 4096 || !utf8.ValidString(cursor) {
		return page, &Error{Code: "INVALID_PARAMS"}
	}
	st, err := s.open(ctx)
	if errors.Is(err, os.ErrNotExist) {
		return page, &Error{Code: "GROUP_NOT_FOUND"}
	}
	if err != nil {
		return page, openError(err)
	}
	defer st.Close()
	access, err := st.Access(ctx)
	if err != nil {
		return page, &Error{Code: "WORKSPACE_UNAVAILABLE"}
	}
	group := access.Group(name)
	if group == nil {
		return page, &Error{Code: "GROUP_NOT_FOUND"}
	}
	for _, person := range group.People {
		if person <= cursor {
			continue
		}
		if len(page.Items) == limit {
			page.NextCursor = page.Items[limit-1]
			break
		}
		page.Items = append(page.Items, person)
	}
	return page, nil
}
