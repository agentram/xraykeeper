package deploy

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"xraykeeper/internal/model"
	"xraykeeper/internal/ssh"
)

const dockerSocket = "/var/run/docker.sock"

func renderMonitoring(t *testing.T, adminToken string) map[string]string {
	t.Helper()
	bundle, err := RenderBundle(Input{Server: model.Server{Name: "edge", Host: "203.0.113.10", RealityPrivateKey: "priv", RealityServerName: "www.example.com", RealityTarget: "www.example.com:443", RealityShortIDs: "abcd1234"},
		TelegramBotToken: "bot", TelegramAdminToken: adminToken, WorkDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer CleanupBundle(bundle)
	files := map[string]string{}
	for _, name := range []string{"docker-compose.yml", "docker-compose.monitoring.yml", telegramAdminCompose, "monitoring/secrets/telegram_admin_token"} {
		raw, err := os.ReadFile(filepath.Join(bundle.Dir, name))
		if err != nil {
			t.Fatal(err)
		}
		files[name] = string(raw)
	}
	return files
}

func TestOnlyOneFileGivesTheDockerSocket(t *testing.T) {
	for _, token := range []string{"", "admin"} {
		files := renderMonitoring(t, token)
		for name, want := range map[string]int{"docker-compose.yml": 0, "docker-compose.monitoring.yml": 0, telegramAdminCompose: 1} {
			if got := strings.Count(files[name], "- "+dockerSocket+":"+dockerSocket); got != want {
				t.Errorf("token %q: %s mounts the socket %d times, want %d", token, name, got, want)
			}
		}
		if strings.TrimSpace(files["monitoring/secrets/telegram_admin_token"]) != token {
			t.Errorf("token %q is not in its file", token)
		}
		if !strings.Contains(files["docker-compose.monitoring.yml"], "- /var/run:/var/run:ro\n") {
			t.Error("cAdvisor can write to /var/run")
		}
	}
}

// The commands run in a shell with a Docker that only notes how it was called.
func TestBotGetsDockerOnlyWithAnAdminToken(t *testing.T) {
	commands := map[string]string{"deploy": buildDeployUpCommand(), "monitor up": buildMonitoringUpCommand()}
	r := &fakeRunner{}
	if err := RestartTelegramBotRemote(context.Background(), r, ssh.Config{}); err != nil {
		t.Fatal(err)
	}
	commands["bot restart"] = r.execCmds[0]
	tools := t.TempDir()
	for name, script := range map[string]string{
		"sudo":   `exec "$@"`,
		"docker": `if [ "$1" = ps ]; then echo xraykeeper-grafana; echo xraykeeper-telegram-bot; else echo "$@" >> calls; fi`,
	} {
		if err := os.WriteFile(filepath.Join(tools, name), []byte("#!/bin/sh\n"+script+"\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for name, command := range commands {
		dir := t.TempDir()
		secrets := filepath.Join(dir, "monitoring", "secrets")
		if err := os.MkdirAll(secrets, 0o700); err != nil {
			t.Fatal(err)
		}
		write := func(name, content string) {
			t.Helper()
			if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		write("docker-compose.monitoring.yml", "")
		write(telegramAdminCompose, "")
		write("monitoring/secrets/telegram_bot_token", "bot")
		admin := filepath.Join(secrets, "telegram_admin_token")
		run := func(step string, want bool) {
			t.Helper()
			_ = os.Remove(filepath.Join(dir, "calls"))
			// The writer of the conntrack metric belongs to the host, not to the folder of this test.
			script := strings.ReplaceAll(strings.ReplaceAll(command, installConntrackWriter(), ":"), RemoteDir, dir)
			cmd := exec.Command("sh", "-c", script)
			cmd.Env = append(os.Environ(), "PATH="+tools+":"+os.Getenv("PATH"))
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%s, %s: %v: %s", name, step, err, out)
			}
			calls, err := os.ReadFile(filepath.Join(dir, "calls"))
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(calls), "-f docker-compose.monitoring.yml") || strings.Contains(string(calls), "-f "+telegramAdminCompose) != want {
				t.Errorf("%s, %s: access to Docker should be %v: %s", name, step, want, calls)
			}
			if info, err := os.Stat(admin); err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
				t.Errorf("%s, %s: the token file is %v, %v", name, step, info, err)
			}
		}
		write("monitoring/secrets/telegram_admin_token", "")
		run("no token", false)
		write("monitoring/secrets/telegram_admin_token", "admin\n")
		run("token set", true)
		write("monitoring/secrets/telegram_admin_token", " \n")
		run("blank token", false)
		if err := os.Remove(admin); err != nil {
			t.Fatal(err)
		}
		run("token file deleted", false)
	}
}
