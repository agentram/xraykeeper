package cli

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The command runs in a real shell with the real curl, so quoting is tested as a server sees it.
func TestAgentCallsOfManyUsersGoThroughOneCurl(t *testing.T) {
	for _, name := range []string{"sh", "curl", "sed"} {
		if _, err := exec.LookPath(name); err != nil {
			t.Skipf("%s is not installed", name)
		}
	}
	const token = `to"ken\1`
	names := []string{"anna", `quote" back\slash`, "Zoë $HOME `id` %s %{http_code}", "tab\tline\nend", "'single'"}
	var got []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token || r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("headers %v", r.Header)
		}
		var body struct{ Email string }
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		got = append(got, r.URL.Path+" "+body.Email)
		if len(got) == 2 {
			w.WriteHeader(http.StatusConflict)
		}
		fmt.Fprint(w, `{"ok":true}`)
	}))
	defer server.Close()
	// The .env of a server is read with sudo sed.
	bin := t.TempDir()
	port := server.URL[strings.LastIndex(server.URL, ":")+1:]
	sudo := "#!/bin/sh\ncase \"$*\" in *AGENT_TOKEN*) cat <<'T'\n" + token + "\nT\n;; *) echo " + port + ";; esac\n"
	if err := os.WriteFile(filepath.Join(bin, "sudo"), []byte(sudo), 0o755); err != nil {
		t.Fatal(err)
	}
	ssh := "#!/bin/sh\nfor last in \"$@\"; do :; done\nexec sh -c \"$last\"\n"
	if err := os.WriteFile(filepath.Join(bin, "ssh"), []byte(ssh), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	a := newGlobalUsersTestApp(t)
	a.dryRun = false
	srv := addGlobalUsersTestServer(t, a.store, "main")
	calls := make([]agentPost, len(names))
	for i, name := range names {
		calls[i] = agentPost{"/runtime/user/add", map[string]string{"email": name}}
	}
	for i, err := range a.postAgentCalls(*srv, calls) {
		if failed := err != nil; failed != (i == 1) {
			t.Errorf("call %d: %v", i, err)
		} else if failed && !strings.Contains(err.Error(), "409") {
			t.Errorf("the answer is lost: %v", err)
		}
	}
	for i, name := range names {
		if i >= len(got) || got[i] != "/runtime/user/add "+name {
			t.Fatalf("call %d: got %q", i, got)
		}
	}

	// A large payload does not fit into a command.
	got = nil
	if _, err := a.fetchRemoteAgent(*srv, "POST", a.agentURL("/users/sync"), map[string]string{"email": strings.Repeat("x", 2*maxBatchCommand)}); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || len(got[0]) != len("/users/sync ")+2*maxBatchCommand {
		t.Fatalf("the large payload is cut: %d calls", len(got))
	}
}
