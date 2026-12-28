//go:build !windows

package protect

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	tableFile  = "proc/sys/net/netfilter/nf_conntrack_max"
	silentFile = "proc/sys/net/netfilter/nf_conntrack_tcp_timeout_established"
)

func newSystemServer(t *testing.T, files map[string]string) stubServer {
	t.Helper()
	all := map[string]string{
		tableFile: "7680\n", "proc/sys/net/netfilter/nf_conntrack_count": "1\n", silentFile: "432000\n", "proc/sys/kernel/panic": "0\n", "proc/sys/vm/swappiness": "60\n", "proc/sys/net/ipv4/tcp_congestion_control": "cubic\n", "proc/sys/net/ipv4/tcp_available_congestion_control": "reno cubic bbr\n", "etc/update-motd.d/10-uname": "x", "zone": "Antarctica/Troll\n",
		"var/log/journal/x": "", "proc/77/cmdline": "/usr/bin/dockerd\x00-H\x00fd://\x00", "live": "false\n", "timesyncd": "", "no-fail2ban": fail2ban,
	}
	for name, content := range files {
		all[name] = content
	}
	s := newStubServer(t, all)
	for name, content := range files {
		if content == "" && name != "etc/docker/daemon.json" {
			os.Remove(filepath.Join(s.root, name))
		}
	}
	for _, name := range []string{"no-fail2ban", "bin/fail2ban-client"} {
		if err := os.Chmod(filepath.Join(s.root, name), 0o755); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}
	return s
}

// state is every file that a setting can change, with its rights.
func (s stubServer) state() string {
	s.t.Helper()
	var b strings.Builder
	for _, dir := range []string{"etc", "run", "proc", "live", "zone", "ntp", "clock", "bin/fail2ban-client"} {
		filepath.WalkDir(filepath.Join(s.root, dir), func(path string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() {
				return nil
			}
			info, _ := entry.Info()
			raw, _ := os.ReadFile(path)
			b.WriteString(strings.TrimPrefix(path, s.root) + " " + info.Mode().String() + "\n" + string(raw) + "\n")
			return nil
		})
	}
	return b.String()
}

func (s stubServer) setting(name string) Setting {
	s.t.Helper()
	facts := s.facts()
	facts.Systemd = true
	parsed, _ := Parse("SSHD_READ=1\nSSHD=listenaddress 0.0.0.0:22\nSSHD=passwordauthentication yes\nSSH_CONNECTION=192.0.2.7 50000 192.0.2.1 22\nEND=1\n")
	facts.SSH, facts.Operator = parsed.SSH, parsed.Operator
	facts.Updates.Known = true
	facts.Memory = Memory{Known: true, Total: 980000, Swap: 1000000}
	return NewPlan(facts, Options{Skip: []string{PartSSH}}).Step(PartSystem).Setting(name)
}

// Each setting changes, is in force after it, and has nothing to do in a second run. When a step fails,
// everything is as before.
func TestSettingScripts(t *testing.T) {
	theirs := map[string]string{"etc/sysctl.d/99-own.conf": "net/netfilter/nf_conntrack_max=40000"}
	for name, test := range map[string]struct {
		files   map[string]string
		setting string
		fails   map[string]string // stand-ins that fail
		want    map[string]string
	}{
		"table": {nil, SettingConntrack, nil, map[string]string{
			tableFile: "65536\n", silentFile: "86400\n",
			conntrackFile: "# Written by xraykeeper server protect. Delete this file to go back.\nnet.netfilter.nf_conntrack_max = 65536\nnet.netfilter.nf_conntrack_tcp_timeout_established = 86400\n",
			modulesFile:   "# Written by xraykeeper server protect. Delete this file to go back.\nnf_conntrack\n"}},
		"table that is larger": {map[string]string{tableFile: "262144\n"}, SettingConntrack, nil, map[string]string{
			tableFile: "262144\n", silentFile: "86400\n",
			conntrackFile: "# Written by xraykeeper server protect. Delete this file to go back.\nnet.netfilter.nf_conntrack_tcp_timeout_established = 86400\n"}},
		"table of somebody, too late": {theirs, SettingConntrack, nil, map[string]string{
			tableFile:     "40000\n",
			conntrackFile: "# Written by xraykeeper server protect. Delete this file to go back.\nnet.netfilter.nf_conntrack_tcp_timeout_established = 86400\n"}},
		"table before its module":           {map[string]string{tableFile: "", silentFile: "", "module": "7680\n"}, SettingConntrack, nil, map[string]string{tableFile: "65536\n", silentFile: "86400\n"}},
		"a larger table before its module":  {map[string]string{tableFile: "", silentFile: "", "module": "262144\n"}, SettingConntrack, nil, map[string]string{tableFile: "262144\n", silentFile: "86400\n"}},
		"one of our lines is not in force":  {map[string]string{conntrackFile: "net.netfilter.nf_conntrack_max = 65536\n" + timeKey + " = 86400\n", silentFile: "86400\n"}, SettingConntrack, nil, map[string]string{conntrackFile: "# Written by xraykeeper server protect. Delete this file to go back.\nnet.netfilter.nf_conntrack_max = 65536\nnet.netfilter.nf_conntrack_tcp_timeout_established = 86400\n"}},
		"journal":                           {nil, SettingJournal, map[string]string{"journald": "1\n"}, map[string]string{"journald": "# Written by xraykeeper server protect. Delete this file to go back.\n[Journal]\nSystemMaxUse=200M\n"}},
		"crash":                             {nil, SettingPanic, nil, map[string]string{"proc/sys/kernel/panic": "10\n", panicFile: "# Written by xraykeeper server protect. Delete this file to go back.\nkernel.panic = 10\n"}},
		"zone":                              {nil, SettingZone, map[string]string{"zone": "1\n"}, map[string]string{"zone": "UTC\n"}},
		"swap":                              {nil, SettingSwappiness, nil, map[string]string{"proc/sys/vm/swappiness": "10\n", swapFileKey: "# Written by xraykeeper server protect. Delete this file to go back.\nvm.swappiness = 10\n"}},
		"speed":                             {nil, SettingCongestion, nil, map[string]string{"proc/sys/net/ipv4/tcp_congestion_control": "bbr\n", paceFile: "# Written by xraykeeper server protect. Delete this file to go back.\nnet.ipv4.tcp_congestion_control = bbr\n"}},
		"greeting":                          {map[string]string{greetingFile: "#!/bin/sh\necho old\n", newsFile: "ENABLED=1\nWAIT=5\n"}, SettingGreeting, nil, map[string]string{greetingFile: greeting, newsFile: "ENABLED=0\nWAIT=5\n"}},
		"Docker":                            {nil, SettingLiveRestore, map[string]string{"docker": "1\n"}, map[string]string{dockerFile: "{\n  \"live-restore\": true\n}\n"}},
		"Docker refuses the file":           {map[string]string{dockerFile: "{\"debug\": true}"}, SettingLiveRestore, map[string]string{"validate": "1\n"}, map[string]string{dockerFile: "{\n  \"live-restore\": true,\"debug\": true}"}},
		"Docker does not take it":           {map[string]string{dockerFile: "{}\n"}, SettingLiveRestore, map[string]string{"deaf": ""}, map[string]string{dockerFile: "{\n  \"live-restore\": true\n}\n"}},
		"Docker with settings of others":    {map[string]string{dockerFile: "\n {\t\"proxies\": {\"live-restore\": false, \"x\": \"{é\\\"}\"},\r\n  \"log-driver\": \"json-file\"}"}, SettingLiveRestore, map[string]string{"docker": "1\n"}, map[string]string{dockerFile: "\n {\n  \"live-restore\": true,\t\"proxies\": {\"live-restore\": false, \"x\": \"{é\\\"}\"},\r\n  \"log-driver\": \"json-file\"}"}},
		"clock":                             {nil, SettingTime, map[string]string{"clock": "1\n"}, map[string]string{"apt": "(none)"}},
		"clock without a program":           {map[string]string{"timesyncd": ""}, SettingTime, map[string]string{"install": "1\n"}, map[string]string{"apt": "update\ninstall -y --no-remove systemd-timesyncd\n"}},
		"fail2ban":                          {nil, SettingFail2ban, map[string]string{"jail": "1\n"}, map[string]string{jailFile: "# Written by xraykeeper server protect. Delete this file to go back.\n# The addresses in ignoreip are never blocked.\n[sshd]\nenabled = true\nport = 22\nbackend = systemd\nbanaction = iptables-multiport\nignoreip = 127.0.0.1/8 ::1 192.0.2.7\n"}},
		"fail2ban, another address to keep": {map[string]string{"bin/fail2ban-client": fail2ban, jailFile: "[sshd]\nignoreip = ::1 192.0.2.70\nbantime = 1d\n"}, SettingFail2ban, nil, map[string]string{jailFile: "[sshd]\nignoreip = ::1 192.0.2.70 192.0.2.7\nbantime = 1d\n"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newSystemServer(t, test.files)
			planned := s.setting(test.setting)
			if planned.State != Planned {
				t.Fatalf("not planned: %+v", planned)
			}
			before := s.state()
			for step, times := range test.fails {
				s.write("fail-"+step, times)
				if _, ok := s.run(planned.Script()); ok {
					t.Errorf("%s fails, but the script does not", step)
				}
				if after := s.state(); after != before {
					t.Errorf("%s fails, and it is not as before:\n%s\nwant\n%s", step, after, before)
				}
				os.Remove(filepath.Join(s.root, "fail-"+step))
				os.Remove(filepath.Join(s.root, "apt"))
			}
			if _, ok := s.run(planned.Script()); !ok {
				t.Fatal("the change failed")
			}
			for file, want := range test.want {
				if got := s.read(file); got != want {
					t.Errorf("%s: %q, want %q", file, got, want)
				}
			}
			if after := s.setting(test.setting); after.State != Ready {
				t.Errorf("not in force: %+v", after)
			}
			if left, _ := filepath.Glob(s.root + "/run/*"); len(left) != 0 {
				t.Errorf("copies stay: %v", left)
			}
		})
	}
}

// A kernel that refuses a value in the middle of the change gets the old ones back.
func TestTableGoesBack(t *testing.T) {
	t.Parallel()
	s := newSystemServer(t, map[string]string{conntrackFile: "# before\n"})
	script := s.setting(SettingConntrack).Script()
	before := s.state()
	// The second value is written, but reads differently.
	broken := strings.Replace(script, `if [ "$(cat "$silent")" != "$new" ]`, "if true", 1)
	if _, ok := s.run(broken); ok || broken == script {
		t.Fatal("the change did not fail")
	}
	if after := s.state(); after != before {
		t.Errorf("not as before:\n%s\nwant\n%s", after, before)
	}
}

// A lost connection or the end of the time ends the script in the middle, also while it goes back.
func TestSettingGoesBackWhenItIsStopped(t *testing.T) {
	t.Parallel()
	s := newSystemServer(t, nil)
	script := s.setting(SettingJournal).Script()
	before := s.state()
	s.write("cut", "")
	if _, ok := s.run(script); ok || s.read("journald") == "(none)" {
		t.Fatal("the script went on")
	}
	if after := s.state(); after != before {
		t.Errorf("not as before:\n%s\nwant\n%s", after, before)
	}
}

func TestDockerSettingsAreJudgedWithoutTheirValues(t *testing.T) {
	t.Parallel()
	s := newStubServer(t, nil)
	for text, want := range map[string]string{
		"{}": "empty", " \n{ }\n": "empty", `{"a": 1}`: "unset", `{"live-restore": true}`: "true", "{\"a\": [1, {\"b\": 2}],\n \"live-restore\"\n:\nfalse }": "false",
		`{"a": "\"live-restore\": true"}`: "unset", `{"a": {"live-restore": true}}`: "unset", `{"live-restore": "true"}`: "broken", `{"live-restore": [true]}`: "broken",
		"": "broken", "# x\n{}": "broken", `{"a": 1`: "broken", `{"a": "1}`: "broken", `{} {}`: "broken", `[]`: "broken", `{"a": "live-restore", "b": true}`: "unset",
	} {
		s.write("etc/docker/daemon.json", text)
		if got, ok := s.run("awk " + quote(dockerSettings) + " " + dockerFile); !ok || got != want {
			t.Errorf("%s: %q, want %q", text, got, want)
		}
	}
	s.write("etc/docker/daemon.json", `{"proxies": {"http-proxy": "http://user:password@192.0.2.9"}}`)
	s.write("proc/77/cmdline", "dockerd\x00--config-file=/etc/x.json\x00--registry-mirror=https://user:password@192.0.2.9\x00")
	if out, _ := s.run(Script); strings.Contains(out, "password@") || !strings.Contains(out, "DOCKER_JSON=unset") || !strings.Contains(out, "DOCKER_ARG=config-file") {
		t.Errorf("%s", out)
	}
}

func TestFactsOfSystemSettings(t *testing.T) {
	t.Parallel()
	s := newSystemServer(t, map[string]string{
		"etc/sysctl.conf":                    "# net.netfilter.nf_conntrack_max = 1\n; kernel.panic=1\nkernel.panic = 5",
		"etc/sysctl.d/50-a.conf":             "# /etc/x is no file of settings\n-net/nf_conntrack_max =  100000 \nkernel.panic=7\n",
		"etc/ufw/sysctl.conf":                "net/netfilter/nf_conntrack_max=90000\n",
		"etc/modules":                        "loop\n nf_conntrack \n",
		"etc/systemd/journald.conf":          "[Journal]\n#SystemMaxUse=\nStorage=persistent\n",
		"etc/docker/daemon.json":             "{}",
		"etc/systemd/journald.conf.d/x.conf": "SystemMaxUse = 1G\r\n",
	})
	system := s.facts().System
	if got := chosen(system.sysctl[sizeKey], conntrackFile); got != (assignment{"/etc/ufw/sysctl.conf", "90000"}) && !strings.HasSuffix(got.file, "/etc/ufw/sysctl.conf") {
		t.Errorf("table: %+v", system.sysctl)
	}
	if got := chosen(system.sysctl[panicKey], panicFile); got != (assignment{"/etc/sysctl.d/50-a.conf", "7"}) {
		t.Errorf("crash: %+v", system.sysctl)
	}
	if !system.atStart || chosen(system.journal["SystemMaxUse"], journalFile).value != "1G" || chosen(system.journal["Storage"], journalFile).value != "persistent" {
		t.Errorf("%+v", system)
	}
	s.write("newer", s.root+dockerFile)
	if s.facts().System.dockerJSON != "empty" || !s.facts().System.dockerNewer {
		t.Error("a file that Docker did not read")
	}
}
