package cli

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"xraykeeper/internal/app"
	"xraykeeper/internal/app/dto"
	"xraykeeper/internal/deploy"
	"xraykeeper/internal/model"
	"xraykeeper/internal/ssh"
	"xraykeeper/internal/store/local"
	"xraykeeper/internal/subscription"
	"xraykeeper/internal/xraycfg"
)

// The fixture in testdata/before-groups-2.3.0 is a workspace that 2.3.0 made, and what 2.3.0 gave its
// servers and people. A workspace without groups must keep giving this.
const beforeGroupsDir = "testdata/before-groups-2.3.0"

// beforeGroupsWorkspace puts the state of 2.3.0 into a new folder.
func beforeGroupsWorkspace(t *testing.T) string {
	t.Helper()
	dump, err := os.ReadFile(filepath.Join(beforeGroupsDir, "state.sql"))
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "data")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", filepath.Join(dir, "xraykeeper.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(string(dump)); err != nil {
		t.Fatalf("restore the state of 2.3.0: %v", err)
	}
	return dir
}

// tablesOf lists the tables of a workspace and its schema number.
func tablesOf(t *testing.T, dir string) (tables []string, number int) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(dir, "xraykeeper.db")+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&number); err != nil {
		t.Fatal(err)
	}
	rows, err := db.Query(`SELECT name FROM sqlite_master WHERE type='table' ORDER BY name`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		tables = append(tables, name)
	}
	return tables, number
}

// workspaceOutputs is everything that the servers and the people of the fixture get.
func workspaceOutputs(t *testing.T, dir string) map[string]any {
	t.Helper()
	ctx := context.Background()
	st, err := local.Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	a := &App{ctx: ctx, store: st, dataDir: dir, dryRun: true, lockHook: freeServers}
	a.remoteHTTPHook = func(model.Server, string, string, any) ([]byte, error) {
		return nil, errors.New("remote access is not allowed in this test")
	}
	a.remoteExecHook = func(_ ssh.Config, _ time.Duration, command string) (ssh.Result, error) {
		if strings.Contains(command, "CERT_END") {
			return ssh.Result{Stdout: "CERT_END=1\n"}, nil
		}
		return ssh.Result{}, errors.New("remote access is not allowed in this test")
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	text := func(v any) string {
		raw, err := json.Marshal(v)
		must(err)
		return string(raw)
	}
	out := map[string]any{}
	servers, err := st.ListServers(ctx)
	must(err)
	var nodes []subscriptionNode
	for _, srv := range servers {
		a.extraUsers = extraUsersKeep
		wanted, err := a.canonicalUsersOnServer(srv)
		must(err)
		var names, pending []string
		for _, u := range wanted.users {
			names = append(names, u.Username)
		}
		for _, p := range wanted.changes.Pending {
			pending = append(pending, fmt.Sprintf("%s access=%t quota=%t", p.Username, p.Access, p.Quota))
		}
		out["users of "+srv.Name] = text(names)
		out["waits after a deploy of "+srv.Name] = text(pending)
		bundle, _, err := a.renderDeployBundle(srv, "", "")
		must(err)
		var config any
		// The fixture has no key in clear: it names the server that the key belongs to.
		raw := strings.ReplaceAll(string(bundle.ConfigRaw), srv.RealityPrivateKey, "the key of "+srv.Name)
		must(json.Unmarshal([]byte(raw), &config))
		out["config of "+srv.Name] = config
		deploy.CleanupBundle(bundle)
		users, err := a.userPolicies(srv)
		must(err)
		quotas, err := a.quotaPolicies(srv)
		must(err)
		// 2.4.0 also sends the traffic allowance of the server, which an older agent ignores.
		if allowance, ok := quotas["allowance"].(model.TrafficAllowance); !ok || allowance.GB != 0 {
			t.Fatalf("%s has no allowance, but gets %+v", srv.Name, quotas["allowance"])
		}
		delete(quotas, "allowance")
		out["policies of "+srv.Name] = []string{text(users), text(quotas)}
		node := subscriptionNode{server: srv, known: true, users: map[string]bool{}, access: map[string]model.UserAccessStatus{}}
		rows, err := st.ListUsers(ctx, srv.ID)
		must(err)
		for _, u := range rows {
			node.users[u.Username+"\x00"+subscriptionIdentity(u.UUID)] = effectiveUserEnabled(u)
			link, err := buildUserProfileLink(srv, u, srv.NormalizedPrimaryProfile())
			must(err)
			out["link of "+u.Username+" on "+srv.Name] = link
		}
		if srv.Enabled {
			nodes = append(nodes, node)
		}
	}
	for name, id := range map[string]string{"alice": "11111111-1111-4111-8111-111111111111", "bob": "22222222-2222-4222-8222-222222222222", "carol": "33333333-3333-4333-8333-333333333333", "dave": "44444444-4444-4444-8444-444444444444"} {
		entries, err := a.managedEntries(subscription.Bundle{Owner: name, ManagedKey: subscriptionIdentity(id)}, nodes, subscriptionLabels{})
		must(err)
		out["subscription of "+name] = text(entries)
	}

	reader := app.ReadService{DataDir: dir}
	page, err := reader.Users(ctx, "", 100)
	must(err)
	out["people in Desk"] = text(page)
	for _, request := range []dto.UserPlanRequest{{Action: "create", Username: "erin"}, {Action: "create", Username: "Alice"}, {Action: "disable", Username: "bob"}} {
		plan, err := reader.PlanUser(ctx, request)
		must(err)
		plan.GeneratedAt, plan.Digest = "", ""
		out["plan to "+request.Action+" "+request.Username] = text(plan)
	}
	for _, line := range []string{
		"user add --username erin --uuid 55555555-5555-4555-8555-555555555555 --expiry 2099-05-01 --quota-bytes 4096",
		"user add --username alice", "user add --username ALICE", "user rm --username alice", "user rm --username nobody", "user disable --username bob", "user enable --username carol",
		"user expiry-set --username dave --date 2099-01-02", "user expiry-clear --username bob", "user quota-set --username bob --monthly-gb 7",
		"user quota-reset --username bob", "server enable old", "server disable main", "server remove main", "user reconcile --from-server main --all",
	} {
		stdout, _, err := captureStdoutStderr(t, func() error {
			root := newRootCmd(&App{ctx: ctx, lockHook: freeServers})
			root.SetArgs(append([]string{"--data-dir", dir, "--dry-run"}, strings.Fields(line)...))
			root.SilenceUsage, root.SilenceErrors = true, true
			return root.Execute()
		})
		if err != nil {
			stdout += "error: " + err.Error()
		}
		out["dry run: "+line] = strings.Split(strings.TrimSpace(stdout), "\n")
	}
	return out
}

func TestWorkspaceWithoutGroupsGivesTheSameAsBefore(t *testing.T) {
	clearRenderEnv(t)
	dir := beforeGroupsWorkspace(t)
	tables, number := tablesOf(t, dir)
	var got bytes.Buffer
	encoder := json.NewEncoder(&got)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", " ")
	if err := encoder.Encode(workspaceOutputs(t, dir)); err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile(filepath.Join(beforeGroupsDir, "outputs.json"))
	if err != nil {
		t.Fatal(err)
	}
	var before, after map[string]any
	if err := errors.Join(json.Unmarshal(want, &before), json.Unmarshal(got.Bytes(), &after)); err != nil {
		t.Fatal(err)
	}
	// 2.4.0 changes three things on purpose: only the agent reaches the API of Xray, and the outbound and
	// the rules close private addresses.
	configs := 0
	for name, value := range after {
		if !strings.HasPrefix(name, "config of ") {
			continue
		}
		configs++
		config := value.(map[string]any)
		api := config["inbounds"].([]any)[0].(map[string]any)
		if !xraycfg.DropPrivate(config) || api["tag"] != "api" || api["listen"] != deploy.APIAddress {
			t.Fatalf("%s misses what 2.4.0 changes: %v", name, api)
		}
		api["listen"] = "0.0.0.0"
		hideTorrentOutbound(before[name], config) // new in 2.7.0
	}
	if configs != 5 {
		t.Fatalf("%d servers have a configuration", configs)
	}
	if diff := jsonDiffPaths("", any(before), any(after)); len(diff) > 0 {
		t.Fatalf("a workspace without groups gives something else than with 2.3.0:\n%s", strings.Join(diff, "\n"))
	}
	// 2.6.0 adds three tables that earlier versions do not read.
	tables = append(tables, "monitor_channels", "subscription_addresses", "subscription_moves")
	slices.Sort(tables)
	nowTables, nowNumber := tablesOf(t, dir)
	if !slices.Equal(tables, nowTables) || number != nowNumber {
		t.Fatalf("the workspace changed: schema %d -> %d, tables %v -> %v", number, nowNumber, tables, nowTables)
	}
}
