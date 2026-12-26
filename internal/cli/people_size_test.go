package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"xraykeeper/internal/model"
	"xraykeeper/internal/ssh/sshtest"
)

// overSSH lets the agent calls of the fleet go the real way: a fake ssh runs the command in a shell, and
// curl talks to an agent on this computer. It returns the log of the ssh sessions.
func (f *fleet) overSSH() string {
	f.t.Helper()
	for _, name := range []string{"curl", "sed"} {
		if _, err := exec.LookPath(name); err != nil || runtime.GOOS == "windows" {
			f.t.Skipf("%s is not here", name)
		}
	}
	log := sshtest.Install(f.t)
	bin := strings.Split(os.Getenv("PATH"), string(os.PathListSeparator))[0]
	ports := ""
	for name, host := range map[string]string{"main": "192.0.2.1", "second": "192.0.2.2"} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw, _ := io.ReadAll(r.Body)
			answer, err := f.agent(model.Server{Name: name}, r.Method, "http://agent"+r.URL.RequestURI(), json.RawMessage(orNull(raw)))
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			_, _ = w.Write(answer)
		}))
		f.t.Cleanup(server.Close)
		ports += "*" + host + ") port=" + server.URL[strings.LastIndex(server.URL, ":")+1:] + ";; "
	}
	files := map[string]string{
		"sudo": "#!/bin/sh\ncase \"$*\" in *AGENT_TOKEN*) echo token;; *) echo \"$FAKE_AGENT_PORT\";; esac\n",
		"ssh": `#!/bin/sh
last=""
for a in "$@"; do last="$a"; case "$a" in ` + ports + `esac; done
case "$last" in
  *XRAYKEEPER_AGENT_TOKEN*)
    "` + bin + `/ssh" "$@" < /dev/null > /dev/null
    FAKE_AGENT_PORT="$port" exec sh -c "$last";;
esac
exec "` + bin + `/ssh" "$@"
`}
	dir := f.t.TempDir()
	for name, text := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o755); err != nil {
			f.t.Fatal(err)
		}
	}
	f.t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	f.direct = true
	return log
}

func orNull(raw []byte) []byte {
	if len(raw) == 0 {
		return []byte("null")
	}
	return raw
}

// A long list must not need more SSH sessions than a short one, but for one on each server: the policies of
// many people do not fit into the session of other calls. XRAYKEEPER_MEASURE_PEOPLE=200,1000
// measures larger lists and prints the numbers of the command guide.
func TestALongListNeedsAsManySessionsAsAShortOne(t *testing.T) {
	sizes := []int{10, 400}
	measure := os.Getenv("XRAYKEEPER_MEASURE_PEOPLE")
	if measure != "" {
		sizes = nil
		for _, raw := range strings.Split(measure, ",") {
			n, err := strconv.Atoi(raw)
			if err != nil {
				t.Fatal(err)
			}
			sizes = append(sizes, n)
		}
	}
	sessions := map[string]int{}
	for _, size := range sizes {
		f := newFleet(t)
		log := f.overSSH()
		if measure != "" {
			t.Setenv("FAKE_SSH_HANDSHAKE", "0.15")
			t.Setenv("FAKE_SSH_RTT", "0.05")
		}
		var list strings.Builder
		for i := range size {
			fmt.Fprintf(&list, "person%04d\n", i)
		}
		file := filepath.Join(t.TempDir(), "people.csv")
		if err := os.WriteFile(file, []byte(list.String()), 0o600); err != nil {
			t.Fatal(err)
		}
		if measure != "" {
			started := time.Now()
			f.mustRun("user", "add", "single")
			t.Logf("one user: add takes %.1f s", time.Since(started).Seconds())
		}
		for _, step := range []struct {
			name string
			args []string
			want int
		}{
			{"add", []string{"user", "add", "--file", file}, size},
			{"limit", []string{"user", "quota-set", "--monthly-gb", "50", "--file", file}, size},
			{"extend", []string{"user", "expiry-set", "--date", "2035-01-01", "--file", file}, size},
			{"disable", []string{"user", "disable", "--file", file}, 0},
			{"enable", []string{"user", "enable", "--file", file}, size},
			{"remove", []string{"user", "rm", "--file", file}, 0},
		} {
			before, started := sshtest.Count(t, log, "session"), time.Now()
			f.mustRun(step.args...)
			took, used := time.Since(started), sshtest.Count(t, log, "session")-before
			t.Logf("%d users: %s takes %.1f s and %d SSH sessions on 2 servers", size, step.name, took.Seconds(), used)
			served := 0
			for _, name := range f.serves("second") {
				if strings.HasPrefix(name, "person") {
					served++
				}
			}
			if served != step.want {
				t.Fatalf("%s: the server has %d of %d users", step.name, served, step.want)
			}
			if first, ok := sessions[step.name]; ok && used > first+2 && measure == "" {
				t.Errorf("%s: %d sessions for %d users, %d for %d", step.name, used, size, first, sizes[0])
			} else if !ok {
				sessions[step.name] = used
			}
		}
	}
}
