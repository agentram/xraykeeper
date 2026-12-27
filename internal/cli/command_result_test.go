package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"xraykeeper/internal/errtext"
	"xraykeeper/internal/operations"
	"xraykeeper/internal/version"
)

// script runs a command as a script does: it gets the standard output and the exit status.
func (f *fleet) script(args ...string) (commandResult, string, int) {
	f.t.Helper()
	var status int
	var stderr bytes.Buffer
	out, _, _ := captureStdoutStderr(f.t, func() error {
		app := f.app(nil)
		app.writer = nil
		root := newRootCmd(app)
		root.SetArgs(append([]string{"--data-dir", f.dir}, args...))
		root.SetIn(strings.NewReader(""))
		status = execute(root, &stderr)
		return nil
	})
	var result commandResult
	decoder := json.NewDecoder(strings.NewReader(out))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&result); err != nil {
		f.t.Fatalf("xraykeeper %s: %v\n%s\n%s", strings.Join(args, " "), err, out, stderr.String())
	}
	if decoder.More() {
		f.t.Fatalf("xraykeeper %s prints more than one document:\n%s", strings.Join(args, " "), out)
	}
	if result.Format != 1 || result.Exit != status || result.OK != (status == 0) || result.OK == (result.Error != nil) || strings.Contains(stderr.String(), "Error: ") {
		f.t.Fatalf("xraykeeper %s: exit %d, %s\n%s", strings.Join(args, " "), status, out, stderr.String())
	}
	return result, stderr.String(), status
}

func keysOf(object map[string]json.RawMessage) []string { return slices.Sorted(maps.Keys(object)) }

func TestEveryCommandHasJSON(t *testing.T) {
	var walk func(*cobra.Command)
	walk = func(cmd *cobra.Command) {
		if cmd.RunE != nil && !withoutResult[actionID(cmd)] && cmd.Flags().Lookup(jsonFlag) == nil {
			t.Errorf("%s has no --json", cmd.CommandPath())
		}
		for _, child := range cmd.Commands() {
			walk(child)
		}
	}
	walk(NewRootCmd())
	for _, action := range commandCatalog(NewRootCmd()) {
		if slices.ContainsFunc(action.Fields, func(field operations.Field) bool { return field.Name == jsonFlag }) && strings.HasPrefix(action.ID, "group.") {
			t.Errorf("%s offers --json in Desk", action.ID)
		}
	}
}

// The names in the documents are an interface: this test and docs/scripts.md change together.
func TestListsAsJSON(t *testing.T) {
	f := newFleet(t)
	f.mustRun("group", "create", "family", "--servers", "main", "--users", "alice")
	guide, err := os.ReadFile(filepath.Join("..", "..", "docs", "scripts.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		args []string
		keys string
		rows string
		row  string
	}{
		{[]string{"server", "list"}, "servers", "servers", "country domain host in_use last_deploy_at name primary_profile profiles role ssh_port ssh_user xray_version"},
		{[]string{"server", "settings", "main"}, "server settings", "settings", "default name value"},
		{[]string{"server", "profile", "list", "main"}, "options profiles", "", ""},
		{[]string{"user", "list", "--server", "main"}, "allowance server users", "users", "email enabled quota_day state username"},
		{[]string{"user", "show", "--server", "main", "--username", "alice"}, "effective_enabled email enabled expired expiry_date notes quota_day renewal server tags username uuid", "", ""},
		{[]string{"group", "list"}, "groups", "groups", "name people peopleTotal servers"},
		{[]string{"subscription", "list"}, "subscriptions", "", ""},
		{[]string{"version"}, "version", "", ""},
	} {
		name := strings.Join(tt.args, " ")
		result, _, status := f.script(append(tt.args, "--json")...)
		if status != 0 || result.Output != "" || result.Command != strings.Join(tt.args[:len(strings.Fields(result.Command))], " ") {
			t.Errorf("%s: %+v", name, result)
			continue
		}
		if !strings.Contains(string(guide), "`"+result.Command+"`") {
			t.Errorf("docs/scripts.md does not have `%s`", result.Command)
		}
		var data map[string]json.RawMessage
		if err := json.Unmarshal(result.Data, &data); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := strings.Join(keysOf(data), " "); got != tt.keys {
			t.Errorf("%s has %s, want %s", name, got, tt.keys)
		}
		if tt.rows == "" {
			continue
		}
		var rows []map[string]json.RawMessage
		if err := json.Unmarshal(data[tt.rows], &rows); err != nil || len(rows) == 0 {
			t.Fatalf("%s: no %s: %v", name, tt.rows, err)
		}
		if got := strings.Join(keysOf(rows[0]), " "); got != tt.row {
			t.Errorf("%s has rows with %s, want %s", name, got, tt.row)
		}
		for _, key := range keysOf(rows[0]) {
			if !strings.Contains(string(guide), "`"+key+"`") {
				t.Errorf("docs/scripts.md does not explain `%s` of %s", key, name)
			}
		}
	}
	if result, _, _ := f.script("version", "--json"); string(result.Data) != `{"version":"`+version.Current()+`"}` && !strings.Contains(string(result.Data), version.Current()) {
		t.Errorf("version: %s", result.Data)
	}
	// Keys of a server never get into a list.
	if result, _, _ := f.script("server", "list", "--json"); strings.Contains(string(result.Data), "private") || strings.Contains(string(result.Data), "decryption") {
		t.Errorf("the list has keys: %s", result.Data)
	}
	if out := f.mustRun("server", "list"); strings.HasPrefix(out, "{") {
		t.Errorf("the table is gone: %s", out)
	}
}

func TestChangesAsJSON(t *testing.T) {
	f := newFleet(t)
	result, _, _ := f.script("user", "disable", "alice", "--json")
	if len(result.Steps) < 2 || result.Error != nil {
		t.Fatalf("%+v", result)
	}
	for _, step := range result.Steps {
		if step.State != "succeeded" || step.Server == "" && step.Name == "" {
			t.Errorf("step %+v", step)
		}
	}
	if u := f.user("main", "alice"); u.Enabled {
		t.Fatal("alice is still enabled")
	}
	// A preview changes nothing and says so.
	result, _, _ = f.script("--dry-run", "user", "enable", "alice", "--json")
	if !result.DryRun || result.Output == "" || f.user("main", "alice").Enabled {
		t.Fatalf("%+v", result)
	}
	// Several people: one document for the whole command.
	result, _, _ = f.script("user", "add", "carl", "dora", "--json")
	if result.Command != "user add" || f.user("main", "dora") == nil {
		t.Fatalf("%+v", result)
	}
	folder := filepath.Join(t.TempDir(), "links")
	result, _, _ = f.script("user", "add", "emma", "--links", folder, "--json")
	if !strings.Contains(string(result.Data), `"file": "emma.txt"`) {
		t.Fatalf("%s", result.Data)
	}
	result, _, _ = f.script("user", "link", "--server", "main", "--username", "carl", "--json")
	if !strings.HasPrefix(result.Content, "vless://") || result.Output != "" {
		t.Fatalf("%+v", result)
	}
}

func TestTextsOfTheDocumentHaveNoSecrets(t *testing.T) {
	const secrets = "vless://11111111-1111-4111-8111-111111111111@192.0.2.1:443 alice@example.net 192.0.2.7 token=abcdef"
	const link = "vless://22222222-2222-4222-8222-222222222222@192.0.2.1:443"
	a := &App{}
	cmd := &cobra.Command{Use: "xraykeeper", RunE: func(*cobra.Command, []string) error {
		a.sharedContent, a.sharedData = link, json.RawMessage(`{"host":"192.0.2.1"}`)
		fmt.Fprintln(a.output(), link, secrets)
		a.note("%s", secrets)
		a.result.Steps = append(a.result.Steps, resultStep{State: "failed", Message: secrets})
		return errors.New(secrets)
	}}
	var out bytes.Buffer
	cmd.Annotations = map[string]string{startedAnnotation: "yes"}
	cmd.SetOut(&out)
	attachResults(cmd, a)
	cmd.SetArgs([]string{"--json"})
	cmd.SilenceErrors, cmd.SilenceUsage = true, true
	if err := cmd.Execute(); err == nil {
		t.Fatal("no error")
	}
	var got commandResult
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("%v: %s", err, out.String())
	}
	if got.Content != link || !strings.Contains(string(got.Data), "192.0.2.1") {
		t.Errorf("the answer itself is changed: %+v", got)
	}
	for name, text := range map[string]string{"output": got.Output, "warning": got.Warnings[0], "step": got.Steps[0].Message, "error": got.Error.Message} {
		for _, secret := range []string{"1111", "alice@", "192.0.2", "abcdef"} {
			if strings.Contains(text, secret) || !strings.Contains(text, "[address]") {
				t.Errorf("%s: %s", name, text)
			}
		}
	}
}

func TestExitStatusOfACommand(t *testing.T) {
	f := newFleet(t)
	f.mode("second", "down")
	for name, tt := range map[string]struct {
		args   []string
		status int
		code   string
	}{
		"wrong command":       {[]string{"deploy", "main", "extra", "--json"}, exitUsage, "INVALID_PARAMS"},
		"missing flag":        {[]string{"user", "list", "--json"}, exitUsage, "INVALID_PARAMS"},
		"wrong value":         {[]string{"user", "quota-set", "alice", "--monthly-gb", "-1", "--json"}, exitUsage, "INVALID_PARAMS"},
		"wrong date":          {[]string{"user", "expiry-set", "alice", "--date", "soon", "--json"}, exitUsage, "INVALID_PARAMS"},
		"no such server":      {[]string{"server", "settings", "nowhere", "--json"}, exitConflict, "SERVER_NOT_FOUND"},
		"no such person":      {[]string{"user", "enable", "nobody", "carl", "--json"}, exitConflict, "USER_ASSIGNMENT_CONFLICT"},
		"server is down":      {[]string{"restart", "second", "--json"}, exitConnection, "SSH_HOST_UNREACHABLE"},
		"name is taken":       {[]string{"user", "add", "alice", "--json"}, exitConflict, "USER_ASSIGNMENT_CONFLICT"},
		"one server is down":  {[]string{"user", "disable", "alice", "--json"}, exitPartial, "PARTIAL"},
		"no local state here": {[]string{"--dry-run", "--data-dir", filepath.Join(t.TempDir(), "none"), "server", "list", "--json"}, exitFailed, "FAILED"},
	} {
		result, _, status := f.script(tt.args...)
		if status != tt.status || result.Error == nil || result.Error.Code != tt.code || result.Error.Message == "" {
			t.Errorf("%s: exit %d, %+v", name, status, result.Error)
		}
	}
	if u := f.user("main", "alice"); u.Enabled {
		t.Fatal("status 5 says that the change is saved")
	}
	for _, code := range []string{"WORKSPACE_BUSY", "STALE_PLAN", "SERVER_BUSY", "STATE_OUTDATED"} {
		if got := exitStatus(errors.New(code)); got != exitConflict {
			t.Errorf("%s: %d", code, got)
		}
	}
	for _, code := range []string{"SSH_HOST_KEY_CHANGED", "SSH_ACCESS_FAILED"} {
		if _, ok := errtext.Lookup(code); !ok || exitStatus(errors.New(code)) != exitConnection {
			t.Errorf("%s: %d", code, exitStatus(errors.New(code)))
		}
	}
}
