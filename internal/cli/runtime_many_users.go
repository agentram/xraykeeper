package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"xraykeeper/internal/model"
	"xraykeeper/internal/progress"
)

// fewUsers are changed one by one, as a change of a single user is. For more, the calls to the agent go
// in one session, on its input.
const fewUsers = 3

// agentInputCalls is the most calls of one session.
const agentInputCalls = 1000

// agentCallsCommand makes the agent calls that come on the input: a path and an escaped JSON body in each
// line. One curl process makes them all over one connection, and a call that fails does not stop the
// next ones. The token stays on the server and out of every command line.
func agentCallsCommand(base string) string {
	return agentTokenPrelude() + fmt.Sprintf(`token=$(printf '%%s' "$XRAYKEEPER_AGENT_TOKEN" | sed 's/[\\"]/\\&/g'); tab=$(printf '\t'); next=''; `+
		`while IFS="$tab" read -r path body; do printf '%%surl = "http://127.0.0.1:%%s%%s"\nheader = "Authorization: Bearer %%s"\nheader = "Content-Type: application/json"\nmax-time = 10\nwrite-out = "\\nXRAYKEEPER_HTTP_STATUS:%%%%{http_code}\\n"\ndata-binary = "%%s"\n' "$next" "${XRAYKEEPER_AGENT_PORT:-%s}" "$path" "$token" "$body"; next='next
'; done | curl -sS -K - || true`, strings.TrimPrefix(base, "http://127.0.0.1:"))
}

// postAgentCalls makes many small calls and returns the error of each.
func (a *App) postAgentCalls(srv model.Server, calls []agentPost) []error {
	failed := make([]error, len(calls))
	if a.remoteHTTPHook != nil {
		for i, call := range calls {
			_, failed[i] = a.fetchRemoteAgent(srv, http.MethodPost, a.agentURL(call.path), call.payload)
		}
		return failed
	}
	escape := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	for start := 0; start < len(calls); start += agentInputCalls {
		chunk := calls[start:min(start+agentInputCalls, len(calls))]
		var input strings.Builder
		for _, call := range chunk {
			raw, err := json.Marshal(call.payload)
			if err != nil {
				failed[start] = err
				return failed
			}
			fmt.Fprintf(&input, "%s\t%s\n", call.path, escape.Replace(string(raw)))
		}
		res, execErr := a.newRunner("agent_http").ExecInput(a.ctx, sshFromServer(srv), agentCallsCommand(a.agentBaseURL()), strings.NewReader(input.String()))
		for i, part := range splitRemoteHTTPResponses(res.Stdout, len(chunk)) {
			body, status, err := parseRemoteHTTPResponse(part)
			switch {
			case err != nil:
				failed[start+i] = fmt.Errorf("remote http call POST %s on %s failed: %w", chunk[i].path, srv.Host, errors.Join(execErr, err))
			case status < 200 || status >= 300:
				failed[start+i] = agentStatusError(srv, http.MethodPost, chunk[i].path, status, body)
			}
		}
	}
	return failed
}

// applyRuntimeUsers adds many users to the running Xray or takes them out of it, and returns those for
// whom it did not work. Users over their limit stay out, which is no failure.
func (a *App) applyRuntimeUsers(srv model.Server, users []model.User, enable bool, others ...string) ([]model.User, error) {
	if len(users) <= fewUsers {
		var failed []model.User
		var first error
		for _, u := range users {
			if err := a.applyRuntimeUser(srv, u, enable, others...); errors.Is(err, errRuntimeQuotaBlocked) {
				a.log().Info("runtime add skipped because user is blocked by quota", "server", srv.Name, "username", u.Username)
			} else if err != nil {
				failed = append(failed, u)
				if first == nil {
					first = err
				}
				if a.ctx.Err() != nil {
					break
				}
			}
		}
		return failed, first
	}
	step := "runtime.user.remove"
	if enable {
		step = "runtime.user.add"
	}
	var failed []model.User
	err := progress.Step(a.ctx, srv.Name, step, func() error {
		blocked, err := a.blockedByQuota(srv)
		if err != nil {
			failed = users
			return err
		}
		own := runtimeInboundTagsForServer(srv)
		tags := slices.Clone(own)
		path := "/runtime/user/add"
		pairs := map[string]model.User{}
		if !enable {
			path = "/runtime/user/remove"
			for _, tag := range others {
				if !slices.Contains(tags, tag) {
					tags = append(tags, tag)
				}
			}
			// Xray ignores letter case, so removing one user takes a similar one with it.
			present, err := a.store.ListUsers(a.ctx, srv.ID)
			if err != nil {
				return err
			}
			for _, u := range activeUsers(present) {
				if !blocked[u.Email] {
					pairs[model.XrayKey(u.Email)] = u
				}
			}
		}
		var calls []agentPost
		var owner []int
		call := func(i int, path, tag string, u model.User) {
			calls = append(calls, agentPost{path, map[string]string{"email": u.Email, "uuid": u.UUID, "inbound_tag": tag}})
			owner = append(owner, i)
		}
		for i, u := range users {
			if enable && blocked[u.Email] {
				a.log().Info("runtime add skipped because user is blocked by quota", "server", srv.Name, "username", u.Username)
				continue
			}
			for _, tag := range tags {
				call(i, path, tag, u)
				if pair, ok := pairs[model.XrayKey(u.Email)]; ok && (pair.UUID != u.UUID || pair.Email != u.Email) && slices.Contains(own, tag) {
					call(i, "/runtime/user/add", tag, pair)
				}
			}
		}
		var first error
		for i, err := range a.postAgentCalls(srv, calls) {
			if err == nil {
				continue
			}
			if first == nil {
				first = err
			}
			if u := users[owner[i]]; len(failed) == 0 || failed[len(failed)-1].Email != u.Email {
				failed = append(failed, u)
			}
		}
		return first
	})
	return failed, err
}

// blockedByQuota returns the emails of the users who are over their limit.
func (a *App) blockedByQuota(srv model.Server) (map[string]bool, error) {
	status, err := a.fetchQuotaStatus(srv, "")
	if err != nil {
		return nil, fmt.Errorf("fetch quota status on %s: %w", srv.Host, err)
	}
	blocked := map[string]bool{}
	for _, u := range status.Users {
		blocked[u.Email] = u.BlockedByQuota
	}
	return blocked, nil
}
