package deploy

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"xraykeeper/internal/monitor"
	"xraykeeper/internal/ssh"
)

// falseTelegramProgram plays api.telegram.org inside the server. A press is a line in the file press; it stays in the
// queue for 150 seconds, also over a restart of the server. The chat is in the file chat.
const falseTelegramProgram = `import email.parser, http.server, json, os, ssl, time
os.chdir("/root/bot")
def load(name, empty):
    try: return json.load(open(name))
    except (OSError, ValueError): return empty
def store(name, value):
    json.dump(value, open(name + ".new", "w")); os.replace(name + ".new", name)
class Bot(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *args): pass
    def answer(self, value):
        raw = json.dumps(value).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(raw))); self.end_headers(); self.wfile.write(raw)
    def do_GET(self): self.answer({})
    def do_POST(self):
        raw = self.rfile.read(int(self.headers["Content-Length"])); method = self.path.rsplit("/", 1)[1]
        chat, result = load("chat", []), True
        if method in ("sendPhoto", "editMessageMedia"):
            form = email.parser.BytesParser().parsebytes(b"Content-Type: " + self.headers["Content-Type"].encode() + b"\n\n" + raw)
            ask = {p.get_param("name", header="content-disposition"): p.get_payload(decode=True) for p in form.get_payload()}
            text = json.loads(ask["media"])["caption"] if "media" in ask else ask["caption"].decode()
            ask = {"text": text, "picture": len(ask["photo"]), "message_id": int(ask.get("message_id", 0))}
        else: ask = json.loads(raw)
        find = [m for m in chat if m["message_id"] == ask.get("message_id")]
        if method == "getUpdates":
            queue = load("queue", [])
            if os.path.exists("press"):
                os.rename("press", "taken"); data = open("taken").read().strip()
                queue.append({"at": time.time(), "callback_query": {"id": str(time.time()), "from": {"id": 42}, "data": data, "message": {"message_id": [m for m in chat if (m.get("reply_markup") or {}).get("inline_keyboard")][-1]["message_id"], "chat": {"id": 42, "type": "private"}}}})
                store("queue", queue)
            result = [q for q in queue if time.time() - q["at"] < 150]
        elif method.startswith("send"):
            ask["message_id"] = result = int(time.time() * 1000); chat.append(ask); result = {"message_id": result}
        elif method.startswith("edit"):
            if not find: return self.answer({"ok": False, "error_code": 400, "description": "Bad Request: message to edit not found"})
            find[0].update(ask)
        elif method == "deleteMessage": chat = [m for m in chat if m not in find]
        store("chat", chat); self.answer({"ok": True, "result": result})
server = http.server.ThreadingHTTPServer(("127.0.0.1", 443), Bot)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); context.load_cert_chain("cert.pem", "key.pem")
server.socket = context.wrap_socket(server.socket, server_side=True); server.serve_forever()
`

type falseMessage struct {
	Text    string `json:"text"`
	Picture int    `json:"picture"`
	Markup  struct {
		Keys [][]struct {
			Text string `json:"text"`
			Data string `json:"callback_data"`
		} `json:"inline_keyboard"`
	} `json:"reply_markup"`
}

func (s *systemdServer) chat() []falseMessage {
	s.t.Helper()
	var chat []falseMessage
	if err := json.Unmarshal([]byte(s.sh("cat /root/bot/chat 2>/dev/null || echo []")), &chat); err != nil {
		s.t.Fatal(err)
	}
	return chat
}

// buttons is the message with the buttons, which stands below a link.
func (s *systemdServer) buttons() (found falseMessage) {
	for _, one := range s.chat() {
		if len(one.Markup.Keys) > 0 {
			found = one
		}
	}
	return found
}

// said waits until the message with the buttons has a text.
func (s *systemdServer) said(text string) {
	s.t.Helper()
	for deadline := time.Now().Add(90 * time.Second); time.Now().Before(deadline); time.Sleep(time.Second) {
		if strings.Contains(s.buttons().Text, text) {
			return
		}
	}
	s.t.Fatalf("nobody said %q: %+v\n%s", text, s.chat(), s.sh("systemctl --no-pager status '"+strings.TrimSuffix(orderService, ".service")+"*' "+monitorService+" || true; journalctl -u bot -u xraykeeper-monitor -n 40 --no-pager -o short-precise"))
}

func (s *systemdServer) press(text string) {
	s.t.Helper()
	for _, row := range s.buttons().Markup.Keys {
		for _, one := range row {
			if one.Text == text {
				s.sh("echo '" + one.Data + "' > /root/bot/press.new && mv /root/bot/press.new /root/bot/press")
				return
			}
		}
	}
	s.t.Fatalf("no button %q: %+v", text, s.chat())
}

func TestButtonsOnServersWithSystemd(t *testing.T) {
	eachSystemd(t, func(t *testing.T, s *systemdServer) {
		s.startStack()
		s.sh(`mkdir -p /root/bot /srv/agent/users && cd /root/bot
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=` + monitor.TelegramHost + ` -addext subjectAltName=DNS:` + monitor.TelegramHost + ` -days 2 -keyout key.pem -out cert.pem 2>/dev/null
cp cert.pem /usr/local/share/ca-certificates/bot.crt && update-ca-certificates >/dev/null 2>&1
echo '{"inbounds":[{"tag":"vless-reality","listen":"0.0.0.0","port":443,"streamSettings":{"realitySettings":{"serverNames":["example.com"],"shortIds":["01"],"privateKey":"` + monitorTestKeys()[0] + `"}}}]}' > /opt/xraykeeper/xray/config.json
echo '{"users":[{"username":"anna","uuid":"00000000-0000-4000-8000-000000000001","enabled":true,"effective_enabled":true}]}' > /srv/agent/users/status
docker stop -t 1 xraykeeper-xray >/dev/null; docker rm xraykeeper-xray >/dev/null
docker run -d --name xraykeeper-xray --restart unless-stopped --label com.docker.compose.project=xraykeeper --label com.docker.compose.service=xray --label com.docker.compose.oneoff=False -p 8443:80 xraykeeper-test-nginx nginx -g 'daemon off; master_process off;' >/dev/null
sed -i 's/^hosts:.*/hosts: files dns/' /etc/nsswitch.conf
cat > /etc/systemd/system/bot.service <<'END'
[Unit]
Before=` + monitorService + `
[Service]
ExecStartPre=/bin/sh -c 'grep -q ` + monitor.TelegramHost + ` /etc/hosts || echo 127.0.0.1 ` + monitor.TelegramHost + ` >> /etc/hosts'
ExecStartPre=/bin/sh -c 'cat /proc/sys/kernel/random/uuid > /run/boot_id'
ExecStart=/usr/bin/python3 /root/bot/bot.py
[Install]
WantedBy=multi-user.target
END
# A container has the boot ID of its host, which does not change with a restart of the container.
mkdir ` + unitDir + `/` + monitorService + `.d
printf '[Service]\nBindReadOnlyPaths=/run/boot_id:/proc/sys/kernel/random/boot_id\n' > ` + unitDir + `/` + monitorService + `.d/boot.conf`)
		if _, err := s.try([]byte(falseTelegramProgram), "cat > /root/bot/bot.py && systemctl daemon-reload && systemctl enable --quiet --now bot.service"); err != nil {
			t.Fatal(err)
		}
		token := "12345678:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
		install := func(config monitor.Config) {
			t.Helper()
			config.Label, config.ChatID = "main", "42"
			if left, err := InstallMonitor(t.Context(), s, ssh.Config{}, s.monitorPackageWith(config, token)); err != nil || left {
				t.Fatalf("a link stays: %t, %v", left, err)
			}
		}
		install(monitor.Config{Remote: true, Links: true})
		if look := s.look(); !look.Remote || !look.Links || !look.Repairs {
			t.Fatalf("%+v", look)
		}
		addresses := filepath.Join(t.TempDir(), "addresses.json")
		if err := os.WriteFile(addresses, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := SendAddresses(t.Context(), s, ssh.Config{}, addresses); err != nil {
			t.Fatal(err)
		}
		if out := s.sh("stat -c '%a %U %G' " + monitor.KeyFile + " " + monitor.OrdersDir + " " + monitor.RootDir + " " + monitor.ServerFile + " " + monitor.AddressesFile); out !=
			"640 root "+monitorUser+"\n700 "+monitorUser+" "+monitorUser+"\n700 root root\n600 root root\n600 root root\n" {
			t.Fatalf("%s", out)
		}
		s.said("main: ")

		xray := s.started("xraykeeper-xray")
		s.press("Restart VPN")
		s.said("restart the VPN?")
		if s.started("xraykeeper-xray") != xray {
			t.Fatal("restarted without the second press")
		}
		s.press("Yes, restart")
		s.said("The VPN was restarted")
		if s.started("xraykeeper-xray") == xray {
			t.Fatal("Xray was not restarted")
		}

		s.press("People and links")
		s.said(": people")
		if out := s.sh("stat -c '%a %U %G' " + monitor.AnswersDir + " " + monitor.AnswersDir + "/*.json"); out != "750 root "+monitorUser+"\n640 root "+monitorUser+"\n" {
			t.Fatalf("%s", out)
		}
		s.press("anna")
		s.said("Access: on")
		s.press("Send the link and QR code")
		s.said("The link was sent.")
		if chat := s.chat(); len(chat) != 2 || chat[0].Picture == 0 || !strings.Contains(chat[0].Text, "vless://00000000-0000-4000-8000-000000000001@192.0.2.10:443?") {
			t.Fatalf("%+v", chat)
		}
		s.sh("touch -d '-2 minutes' " + monitor.AnswersDir + "/*.json")
		s.rounds(1)
		s.sh("test -z \"$(ls " + monitor.AnswersDir + ")\"")
		if out := s.sh("journalctl --no-pager; cat " + monitor.StateFile + " " + monitor.DoneFile); strings.Contains(out, "vless://") || strings.Contains(out, "anna") || strings.Contains(out, "AAAAAAAA") {
			t.Fatal("a name, a link or the token is in a log or a file")
		}
		// What the service can do itself.
		as := "runuser -u " + monitorUser + " -- "
		s.sh("! " + as + "cat " + monitor.DoneFile + " && ! " + as + "cat " + monitor.ServerFile + " && ! " + as + "touch " + monitor.AnswersDir + "/x")
		s.sh(as + "ln -s /etc/shadow " + monitor.OrdersDir + "/00000000000000000000.json")
		s.wait("a strange file is gone", 20*time.Second, "test ! -L "+monitor.OrdersDir+"/00000000000000000000.json && test -s /etc/shadow")

		// Docker that a person stopped stays stopped, although its socket would start it.
		s.sh("systemctl stop docker.service; systemctl is-active docker.socket")
		s.press("Restart VPN")
		s.said("restart the VPN?")
		s.press("Yes, restart")
		s.said("Docker does not run")
		s.sh("! systemctl is-active --quiet docker.service")

		s.press("Restart server")
		s.said("restart the whole server?")
		s.press("Yes, restart")
		for deadline := time.Now().Add(90 * time.Second); ; time.Sleep(time.Second) {
			out, err := exec.CommandContext(t.Context(), "docker", "inspect", "-f", "{{.State.Running}}", s.name).CombinedOutput()
			if err == nil && strings.TrimSpace(string(out)) == "false" {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("the server did not restart: %s\n%s", out, s.sh("journalctl -n 40 --no-pager -o cat"))
			}
		}
		if out, err := exec.CommandContext(t.Context(), "docker", "start", s.name).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		s.wait("systemd", 60*time.Second, "systemctl is-system-running | grep -Eq 'running|degraded'")
		s.said("The server was restarted at")
		t.Log(s.buttons().Text)
		// The press is still in the queue. Without its memory the service orders again, and root refuses.
		// Only that press: an older one would come first and keep the service busy.
		s.sh("cd /root/bot && python3 -c 'import json; q = json.load(open(\"queue\"))[-1:]; json.dump(q, open(\"queue\", \"w\"))'")
		s.sh("grep -q callback_query /root/bot/queue && systemctl stop " + monitorService + " && rm -f " + monitor.StateFile + " " + monitor.StateCopy + " && systemctl start " + monitorService)
		time.Sleep(40 * time.Second)
		if n := strings.Count(s.sh("cat "+monitor.DoneFile), monitor.OrderRestartServer); n != 1 {
			t.Fatalf("%d restarts are noted", n)
		}
		s.sh("journalctl -b -u " + orderService + " -o cat --no-pager | grep -q 'do=restart-server result=again'")
		t.Log(s.sh("systemctl show -p MemoryPeak,MemoryCurrent " + monitorService + "; systemctl show -p MemoryPeak " + orderService + "; systemd-analyze security --no-pager " + orderService + " | tail -1"))

		install(monitor.Config{})
		if look := s.look(); look.Remote || look.Links || !look.Runs {
			t.Fatalf("%+v", look)
		}
		s.sh("test ! -e " + unitDir + "/" + orderPath + " && test ! -e " + unitDir + "/" + orderService + " && test ! -e " + monitor.KeyFile + " && test ! -e " + monitor.ServerFile + " && test ! -e " + monitor.AddressesFile)
		s.wait("the buttons are gone", 90*time.Second, "grep -q 'turned off' /root/bot/chat")

		// Another bot cannot delete the link that this one sent a moment ago, so this one does it first.
		s.sh("rm /root/bot/chat")
		install(monitor.Config{Remote: true, Links: true})
		s.said("main: ")
		s.press("People and links")
		s.said(": people")
		s.press("anna")
		s.said("Access: on")
		s.press("Send the link and QR code")
		s.said("The link was sent.")
		token = "87654321:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
		install(monitor.Config{Remote: true, Links: true})
		s.sh("! grep -q vless /root/bot/chat")

		// A version before the buttons is there: its program does not know what to clean.
		s.sh("printf '#!/bin/sh\nexit 2\n' > " + monitorProgram + ".old && chmod 755 " + monitorProgram + ".old && mv " + monitorProgram + ".old " + monitorProgram +
			" && systemctl disable --now --quiet " + orderPath + " && rm -r " + unitDir + "/" + orderPath + " " + unitDir + "/" + orderService + " " + monitor.RootDir + " " + monitor.KeyFile)
		token = "12345678:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
		install(monitor.Config{Remote: true})
		if look := s.look(); !look.Remote || look.Links {
			t.Fatalf("%+v", look)
		}
		s.sh("rm -r " + unitDir + "/" + monitorService + ".d")
		if _, err := RemoveMonitor(t.Context(), s, ssh.Config{}); err != nil {
			t.Fatal(err)
		}
		if left := s.sh("find / -xdev -name '*xraykeeper-monitor*' 2>/dev/null; ls -d /run/xraykeeper-monitor* 2>/dev/null || true"); left != "" {
			t.Fatalf("left: %s", left)
		}
	})
}
