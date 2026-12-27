package deploy

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"xraykeeper/internal/defaults"
	"xraykeeper/internal/model"
	"xraykeeper/internal/subscription"
)

// A stranger compares the addresses of the delivery service with an unknown page of the site. The real
// nginx answers with the configuration of a server, and the real service is behind it.
func TestDeliveryIsHiddenBehindTheSite(t *testing.T) {
	if os.Getenv("XRAYKEEPER_TEST_DOCKER") != "1" {
		t.Skip("set XRAYKEEPER_TEST_DOCKER=1 to run the Docker regression")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	docker := func(args ...string) string {
		t.Helper()
		out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("docker %s: %v: %s", args[0], err, out)
		}
		return strings.TrimSpace(string(out))
	}
	dir := t.TempDir()
	build := exec.CommandContext(ctx, "go", "build", "-o", filepath.Join(dir, "agent"), "xraykeeper/cmd/xraykeeper-agent")
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+runtime.GOARCH)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build the agent: %v: %s", err, out)
	}
	_, nginx, _ := renderDeliveryBundle(t, model.TransportProfileTLSSelfSNIWeb, true)
	const firstPage = "<!doctype html><title>Garden notes</title>\n"
	for name, text := range map[string]string{"nginx.conf": nginx, "site/index.html": firstPage} {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { // #nosec G301 -- nginx reads it
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil { // #nosec G306 -- nginx reads it
			t.Fatal(err)
		}
	}
	for _, sub := range []string{"bundles", "invites"} {
		if err := os.Mkdir(filepath.Join(dir, sub), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	bundles, err := subscription.Open(filepath.Join(dir, "bundles"))
	if err != nil {
		t.Fatal(err)
	}
	defer bundles.Close()
	link := "vless://11111111-1111-1111-1111-111111111111@vpn.example.net:443?encryption=none&security=reality&type=tcp&sni=target.example.net&pbk=public-key&sid=aabb&fp=firefox&flow=xtls-rprx-vision#fixture"
	id, token, err := bundles.Publish("", "alice", "", []subscription.Entry{{Link: link}}, false)
	if err != nil {
		t.Fatal(err)
	}
	disabled, disabledToken, err := bundles.PublishManaged("", "bob", strings.Repeat("ab", 32), []subscription.Entry{{Link: link}}, nil, true, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := bundles.PublishManaged(disabled, "bob", strings.Repeat("ab", 32), nil, nil, false, true); err != nil {
		t.Fatal(err)
	}
	bundle, err := bundles.Read(id)
	if err != nil {
		t.Fatal(err)
	}
	invites, err := subscription.OpenInvites(filepath.Join(dir, "invites"))
	if err != nil {
		t.Fatal(err)
	}
	defer invites.Close()
	code, err := invites.Issue(bundle, "https://vpn.example.test", time.Now(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	_, secret, _ := strings.Cut(code, "#")

	web := fmt.Sprintf("xk-delivery-%d", time.Now().UnixNano())
	docker("run", "-d", "--name", web, "-p", "127.0.0.1::8080", "-v", dir+"/nginx.conf:/etc/nginx/conf.d/default.conf:ro", "-v", dir+"/site:/usr/share/nginx/html:ro", defaults.DefaultWebImage)
	t.Cleanup(func() {
		_ = exec.Command("docker", "rm", "-f", web+"-service", web).Run()
	})
	docker("run", "-d", "--name", web+"-service", "--network", "container:"+web, "-v", dir+"/agent:/agent:ro", "-v", dir+"/bundles:/bundles:ro", "-v", dir+"/invites:/invites",
		defaults.DefaultAgentImage, "/agent", "delivery", "--listen", DeliveryListen, "--bundle-dir", "/bundles", "--invite-dir", "/invites")
	address := docker("port", web, "8080")

	date := regexp.MustCompile(`Date: [^\r]*`)
	ask := func(request string) string {
		t.Helper()
		conn, err := net.DialTimeout("tcp", address, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(25 * time.Second))
		request = strings.Replace(request, "\r\n", "\r\nHost: vpn.example.test\r\nConnection: close\r\n", 1)
		if _, err := io.WriteString(conn, request); err != nil {
			t.Fatal(err)
		}
		answer, err := io.ReadAll(conn)
		if err != nil && len(answer) == 0 {
			t.Fatal(err)
		}
		return date.ReplaceAllString(string(answer), "Date: now")
	}
	get := func(path string) string { return ask("GET " + path + " HTTP/1.1\r\n\r\n") }
	for range 40 {
		if strings.Contains(get("/some-page"), " 404 ") {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}

	requests := []string{
		"GET PATH HTTP/1.1\r\n\r\n",
		"GET PATH?format=page HTTP/1.1\r\nAccept: text/html\r\nUser-Agent: Mozilla/5.0\r\n\r\n",
		"GET PATH HTTP/1.1\r\nCookie: " + strings.Repeat("x", 7000) + "\r\nReferer: " + strings.Repeat("x", 7000) + "\r\n\r\n",
		"HEAD PATH HTTP/1.1\r\n\r\n",
		"OPTIONS PATH HTTP/1.1\r\n\r\n",
		"TRACE PATH HTTP/1.1\r\n\r\n",
		"DELETE PATH HTTP/1.1\r\n\r\n",
		"PROPFIND PATH HTTP/1.1\r\n\r\n",
		"POST PATH HTTP/1.1\r\nContent-Length: 0\r\n\r\n",
		"POST PATH HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 24\r\n\r\n{\"code\":\"\",\"session\":\"\"}",
		"POST PATH HTTP/1.1\r\nExpect: 100-continue\r\nContent-Length: 8\r\n\r\nnot json",
		"POST PATH HTTP/1.1\r\nContent-Length: 3000\r\n\r\n" + strings.Repeat("x", 3000),
		"POST PATH HTTP/1.1\r\nContent-Length: 900000\r\n\r\n" + strings.Repeat("x", 900000),
		"POST PATH HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n" + strings.Repeat("ffff\r\n"+strings.Repeat("x", 0xffff)+"\r\n", 32) + "0\r\n\r\n",
	}
	paths := []string{"/health", "/activate", "/sub/", "/sub/x", "/sub/" + id + "/" + strings.Repeat("A", 43), "/sub/" + strings.Repeat("0", 32) + "/" + token, "/device/x/y"}
	same := func(name, status string) {
		t.Helper()
		for i, request := range requests {
			want := ask(strings.Replace(request, "PATH", "/some-page", 1))
			if i == 0 && !strings.HasPrefix(want, status) {
				t.Fatalf("%s: an unknown page: %q", name, want)
			}
			if strings.Contains(want, "OVPN") || strings.Contains(want, "no-store") {
				t.Errorf("%s: an unknown page names the service: %q", name, want)
			}
			for _, path := range paths {
				if got := ask(strings.Replace(request, "PATH", path, 1)); got != want {
					t.Errorf("%s: %.40q %s:\n%q\nan unknown page:\n%q", name, request, path, got, want)
				}
			}
		}
	}
	same("the usual 404 page", "HTTP/1.1 404 Not Found\r\nServer: nginx")
	// A page of a site does not wait for the body of a request, so its size and its end change nothing.
	unknown := get("/some-page")
	for _, request := range append(requests[len(requests)-2:], "POST PATH HTTP/1.1\r\nContent-Length: 60\r\n\r\nnever ends") {
		for _, path := range []string{"/some-page", "/activate"} {
			if got := ask(strings.Replace(request, "PATH", path, 1)); got != unknown {
				t.Errorf("%.60q %s: %q", request, path, got)
			}
		}
	}
	if got := get("/"); !strings.HasSuffix(got, firstPage) {
		t.Errorf("the first page: %q", got)
	}

	// What the apps in use look at.
	list := base64.StdEncoding.EncodeToString([]byte(link + "\n"))
	if got := get("/sub/" + id + "/" + token); !strings.HasPrefix(got, "HTTP/1.1 200 ") || !strings.HasSuffix(got, list) {
		t.Errorf("the link: %q", got)
	}
	if got := get("/sub/" + disabled + "/" + disabledToken); !strings.HasPrefix(got, "HTTP/1.1 410 ") || !strings.Contains(got, "-Subscription-State: disabled") {
		t.Errorf("a disabled subscription: %q", got)
	}
	session := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	activate := func(code string) string {
		body := fmt.Sprintf(`{"code":%q,"session":%q}`, code, session)
		return ask(fmt.Sprintf("POST /activate HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(body), body))
	}
	if got := activate(secret); !strings.HasPrefix(got, "HTTP/1.1 204 ") {
		t.Errorf("a code: %q", got)
	}
	if got := activate(session); !strings.HasPrefix(got, "HTTP/1.1 404 ") {
		t.Errorf("a wrong code: %q", got)
	}
	if err := bundles.Revoke(id); err != nil {
		t.Fatal(err)
	}
	if got := get("/sub/" + id + "/" + token); got != get("/some-page") {
		t.Errorf("a removed subscription: %q", got)
	}
	if got := docker("exec", web, "wget", "-q", "-O-", "http://"+DeliveryListen+"/health"); got != "ok" {
		t.Errorf("inside the server: %q", got)
	}

	if err := os.WriteFile(filepath.Join(dir, "site", "404.html"), []byte("<title>Nothing grows here</title>\n"), 0o644); err != nil { // #nosec G306 -- nginx reads it
		t.Fatal(err)
	}
	same("a 404 page of the site", "HTTP/1.1 404 Not Found\r\nServer: nginx")
	if got := get("/activate"); !strings.Contains(got, "Nothing grows here") {
		t.Errorf("the 404 page of the site: %q", got)
	}
	docker("stop", "-t", "1", web+"-service")
	same("the service is down", "HTTP/1.1 502 ")
	if out := docker("logs", web); strings.Contains(out, token) || strings.Contains(out, secret) || strings.Contains(out, "/sub/") {
		t.Errorf("a secret address is logged: %s", out)
	}
}
