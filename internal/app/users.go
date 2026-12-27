package app

import (
	"context"
	"errors"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"xraykeeper/internal/app/dto"
	"xraykeeper/internal/store/local"
)

func (s ReadService) CheckUsers(ctx context.Context, server, cursor string, limit int) (dto.CheckUserPage, error) {
	result := dto.CheckUserPage{Items: []string{}}
	id, err := serverID(server)
	if limit == 0 {
		limit = 50
	}
	if err != nil || limit < 1 || limit > 100 || len(cursor) > 4096 || !utf8.ValidString(cursor) {
		return result, &Error{Code: "INVALID_PARAMS"}
	}
	st, err := s.open(ctx)
	if errors.Is(err, os.ErrNotExist) {
		return result, nil
	}
	if err != nil {
		return result, openError(err)
	}
	defer st.Close()
	result.Items, err = st.ListCheckUsernames(ctx, id, cursor, limit+1, time.Now())
	if err != nil {
		return result, &Error{Code: "WORKSPACE_UNAVAILABLE"}
	}
	if len(result.Items) > limit {
		result.Items = result.Items[:limit]
		result.NextCursor = result.Items[limit-1]
	}
	return result, nil
}

func (s ReadService) Users(ctx context.Context, cursor string, limit int) (dto.UserPage, error) {
	result := dto.UserPage{Items: make([]dto.User, 0)}
	if limit == 0 {
		limit = 50
	}
	if limit < 1 || limit > 100 || len(cursor) > 4096 || !utf8.ValidString(cursor) {
		return result, &Error{Code: "INVALID_PARAMS"}
	}
	st, err := s.open(ctx)
	if errors.Is(err, os.ErrNotExist) {
		return result, nil
	}
	if err != nil {
		return result, openError(err)
	}
	defer st.Close()
	users, err := st.ListUserInventory(ctx, cursor, limit+1, time.Now().UTC())
	if err != nil {
		return result, &Error{Code: "WORKSPACE_UNAVAILABLE"}
	}
	access, err := st.Access(ctx)
	if err != nil {
		return result, &Error{Code: "WORKSPACE_UNAVAILABLE"}
	}
	without, err := st.ListPeopleWithoutServer(ctx)
	if err != nil {
		return result, &Error{Code: "WORKSPACE_UNAVAILABLE"}
	}
	noServer := map[string]bool{}
	for _, u := range without {
		noServer[u.Username] = true
		if u.Username > cursor && !slices.ContainsFunc(users, func(v local.UserInventory) bool { return v.Username == u.Username }) {
			users = append(users, local.InventoryWithoutServer(u))
		}
	}
	if len(noServer) > 0 {
		slices.SortFunc(users, func(a, b local.UserInventory) int { return strings.Compare(a.Username, b.Username) })
	}
	more := len(users) > limit
	if more {
		users = users[:limit]
	}
	assignments, err := st.UserAssignmentIDs(ctx)
	if err != nil {
		return result, &Error{Code: "WORKSPACE_UNAVAILABLE"}
	}
	servers, err := st.ListServers(ctx)
	if err != nil {
		return result, &Error{Code: "WORKSPACE_UNAVAILABLE"}
	}
	enabled := map[int64]bool{}
	for _, server := range servers {
		if server.Enabled {
			enabled[server.ID] = true
		}
	}
	for _, u := range users {
		missing := 0
		for id := range enabled {
			if access.Allows(u.Username, id) && !slices.Contains(assignments[u.Username], id) {
				missing++
			}
		}
		nodes := []string{}
		for _, id := range assignments[u.Username] {
			nodes = append(nodes, "node-"+strconv.FormatInt(id, 10))
		}
		result.Items = append(result.Items, dto.User{Groups: access.GroupsOf(u.Username), WithoutServer: noServer[u.Username], NodeIDs: nodes, MissingNodes: missing, Username: u.Username, ConfiguredNodes: u.ConfiguredNodes, EnabledNodes: u.EnabledNodes,
			EligibleNodes: u.EligibleNodes, DisabledNodes: u.DisabledNodes, ExpiredNodes: u.ExpiredNodes, BlockedNodes: u.BlockedNodes,
			EarliestExpiry: u.EarliestExpiry, QuotaMinBytes: u.QuotaMinBytes, QuotaMaxBytes: u.QuotaMaxBytes, DefaultQuotaNodes: u.DefaultQuotaNodes, UnmeteredNodes: u.UnmeteredNodes, PolicyDiff: u.PolicyDiff, IdentityConflict: u.IdentityConflict})
	}
	if more {
		result.NextCursor = result.Items[len(result.Items)-1].Username
	}
	return result, nil
}
