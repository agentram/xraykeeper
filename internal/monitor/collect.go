package monitor

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"xraykeeper/internal/certificate"
)

// recentRestart is how long after its last restart a running container still counts as one that keeps
// restarting: Docker waits up to a minute between the attempts. `doctor` has the same value.
const recentRestart = 90 * time.Second

// realityTargetTag is the inbound that stands in front of the target when the server shows its own site
// next to REALITY. See internal/xraycfg.
const realityTargetTag = "reality-target"

// oldMonitoring are the services of `server monitor up`. The VPN works without them.
var oldMonitoring = []string{"prometheus", "alertmanager", "grafana", "node-exporter", "cadvisor", "xraykeeper-telegram-bot"}

// Collector reads the facts. It asks only this computer.
type Collector struct {
	Dir          string // the runtime directory of XrayKeeper
	DockerSocket string
	Proc         string
	Answer       time.Duration // for one answer
	Systemctl    func(ctx context.Context, args ...string) (string, error)
	Now          func() time.Time
}

// collectTime ends a round before systemd does (TimeoutStartSec of the unit), so the facts are written
// also when nothing answers. What was not asked in time is not known.
const collectTime = 25 * time.Second

// Collect reads the facts. What cannot be read is missing in them. previous are the facts of the round before.
func (c Collector) Collect(ctx context.Context, previous Facts) Facts {
	ctx, cancel := context.WithTimeout(ctx, collectTime)
	defer cancel()
	facts := c.collect(ctx)
	facts.Hangs = hangs(previous, facts)
	return facts
}

func (c Collector) collect(ctx context.Context) Facts {
	facts := Facts{At: c.Now().UTC(), Answers: map[string]bool{}}
	facts.Connections = c.connections()
	if _, err := os.Stat(c.Dir); err != nil {
		facts.Installed = !errors.Is(err, os.ErrNotExist)
		return facts
	}
	facts.Installed = true
	env := c.env()
	facts.Target = c.target()
	facts.Certificate = c.certificate(env)
	if c.dockerIsDown(ctx) {
		// Any connection to the socket would start it, also one that somebody stopped on purpose.
	} else if containers, err := c.containers(ctx); err == nil {
		facts.DockerWorks, facts.Containers = true, containers
	}
	facts.Answers[serviceDocker] = facts.DockerWorks
	if stopped := slices.ContainsFunc(facts.Containers, func(one Container) bool { return one.Service == "xraykeeper-agent" && one.Problem != "" }); stopped {
		// Another program could listen on its port meanwhile, and it must not get the token.
		facts.Agent = &Agent{}
		return facts
	}
	c.agent(ctx, env, &facts)
	if ctx.Err() == nil {
		c.services443(ctx, &facts)
	}
	return facts
}

// dockerIsDown reports whether systemd knows that Docker does not run.
func (c Collector) dockerIsDown(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, c.Answer)
	defer cancel()
	out, err := c.Systemctl(ctx, "show", "docker.service", "--property=LoadState,ActiveState")
	return err == nil && strings.Contains(out, "LoadState=loaded") && (strings.Contains(out, "ActiveState=inactive") || strings.Contains(out, "ActiveState=failed"))
}

func (c Collector) read(name string) []byte {
	file, err := os.Open(filepath.Join(c.Dir, name)) // #nosec G304 -- fixed names in the runtime directory.
	if err != nil {
		return nil
	}
	defer file.Close()
	// A server with many users has a configuration of a few megabytes.
	raw, err := io.ReadAll(io.LimitReader(file, 32<<20))
	if err != nil {
		return nil
	}
	return raw
}

func (c Collector) env() map[string]string {
	env := map[string]string{}
	for line := range strings.Lines(string(c.read(".env"))) {
		if name, value, found := strings.Cut(strings.TrimSpace(line), "="); found {
			env[name] = strings.Trim(value, `"'`)
		}
	}
	return env
}

func (c Collector) connections() *Connections {
	number := func(name string) (uint64, error) {
		raw, err := os.ReadFile(filepath.Join(c.Proc, "sys/net/netfilter", name)) // #nosec G304 -- fixed names.
		if err != nil {
			return 0, err
		}
		return strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64)
	}
	count, err := number("nf_conntrack_count")
	limit, limitErr := number("nf_conntrack_max")
	if err != nil || limitErr != nil || limit == 0 {
		return nil
	}
	return &Connections{Count: count, Limit: limit}
}

// target returns the REALITY target when it is a plain host and port.
func (c Collector) target() string {
	var config struct {
		Inbounds []struct {
			Tag      string `json:"tag"`
			Settings struct {
				Address string `json:"address"`
				Port    uint16 `json:"port"`
			} `json:"settings"`
			Stream struct {
				Reality struct {
					Target string `json:"target"`
					Dest   string `json:"dest"`
				} `json:"realitySettings"`
			} `json:"streamSettings"`
		} `json:"inbounds"`
	}
	file, err := os.Open(filepath.Join(c.Dir, "xray/config.json")) // #nosec G304 -- a fixed name.
	if err != nil {
		return ""
	}
	defer file.Close()
	// Decoding as a stream still keeps the whole document, but not a second copy of it.
	if err := json.NewDecoder(bufio.NewReader(file)).Decode(&config); err != nil {
		return ""
	}
	for _, inbound := range config.Inbounds {
		if inbound.Tag == realityTargetTag {
			return plainTarget(net.JoinHostPort(inbound.Settings.Address, strconv.Itoa(int(inbound.Settings.Port))))
		}
	}
	for _, inbound := range config.Inbounds {
		target := inbound.Stream.Reality.Target
		if target == "" {
			target = inbound.Stream.Reality.Dest
		}
		if _, err := strconv.ParseUint(target, 10, 16); err == nil || target == "" {
			continue // only a port: a service of this server
		}
		return plainTarget(target)
	}
	return ""
}

func plainTarget(target string) string {
	host, _, err := net.SplitHostPort(target)
	if err != nil || len(target) > 260 || strings.ContainsFunc(target, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return ""
	}
	if ip := net.ParseIP(host); host == "localhost" || ip != nil && ip.IsLoopback() {
		return "" // inside the container, out of reach from here
	}
	return target
}

// certificate reads the certificate that a service of this server uses, if one does.
func (c Collector) certificate(env map[string]string) *Certificate {
	const variable = "XRAYKEEPER_TLS_SELFSNI_CERT_DIR"
	path := env["XRAYKEEPER_CERT_FULLCHAIN_PATH"]
	if strings.Contains(string(c.read("docker-compose.yml")), variable) {
		dir := env[variable]
		if dir == "" {
			dir = filepath.Join(c.Dir, "certs")
		}
		path = filepath.Join(dir, "fullchain.pem")
	}
	if path == "" || path == os.DevNull {
		return nil
	}
	file, err := os.Open(path) // #nosec G304 -- the path is a setting of the operator.
	if err != nil {
		return nil
	}
	defer file.Close()
	chain, err := io.ReadAll(io.LimitReader(file, maxFile))
	if err != nil {
		return nil
	}
	leaf, err := certificate.ParseLeaf(chain)
	if err != nil {
		return nil
	}
	out := &Certificate{NotBefore: leaf.NotBefore.UTC(), NotAfter: leaf.NotAfter.UTC()}
	if len(leaf.DNSNames) > 0 {
		out.domain = leaf.DNSNames[0]
	}
	return out
}

// services names what the compose file starts. The file is made from our own template.
func (c Collector) services() []string {
	var names []string
	inside := false
	for line := range strings.Lines(string(c.read("docker-compose.yml"))) {
		line = strings.TrimRight(line, " \r\n")
		if line == "" || strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		if line[0] != ' ' {
			inside = line == "services:"
			continue
		}
		if name, found := strings.CutSuffix(line, ":"); inside && found && strings.HasPrefix(name, "  ") && !strings.HasPrefix(name, "   ") {
			names = append(names, strings.TrimSpace(name))
		}
	}
	return names
}

func (c Collector) containers(ctx context.Context) ([]Container, error) {
	client := &http.Client{Timeout: c.Answer, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", c.DockerSocket)
		},
	}}
	defer client.CloseIdleConnections()
	filters := `{"label":["com.docker.compose.project=xraykeeper","com.docker.compose.oneoff=False"]}`
	var list []struct {
		ID     string            `json:"Id"`
		Labels map[string]string `json:"Labels"`
	}
	if err := getJSON(ctx, client, "http://docker/containers/json?all=1&filters="+url.QueryEscape(filters), "", &list); err != nil {
		return nil, err
	}
	found := map[string]Container{}
	for _, entry := range list {
		service := entry.Labels["com.docker.compose.service"]
		if service == "" || slices.Contains(oldMonitoring, service) {
			continue
		}
		var details struct {
			RestartCount int
			State        struct {
				Status    string
				StartedAt time.Time
			}
		}
		if err := getJSON(ctx, client, "http://docker/containers/"+url.PathEscape(entry.ID)+"/json", "", &details); err != nil {
			var answer statusError
			if errors.As(err, &answer) && answer == http.StatusNotFound {
				continue // removed since the list was made
			}
			return nil, err
		}
		found[service] = Container{Service: service, Started: details.State.StartedAt,
			Problem: containerProblem(details.State.Status, details.RestartCount, c.Now().Sub(details.State.StartedAt))}
	}
	for _, service := range c.services() {
		if _, there := found[service]; !there && !slices.Contains(oldMonitoring, service) {
			found[service] = Container{Service: service, Problem: "is missing"}
		}
	}
	return slices.SortedFunc(maps.Values(found), func(a, b Container) int { return strings.Compare(a.Service, b.Service) }), nil
}

func containerProblem(status string, restarts int, runs time.Duration) string {
	switch {
	case status == "restarting", status == "running" && restarts > 0 && runs < recentRestart:
		return "keeps restarting"
	case status == "running":
		return ""
	}
	return "is not running (" + status + ")"
}

// agent asks xraykeeper-agent. One that does not answer the first question gets no other.
func (c Collector) agent(ctx context.Context, env map[string]string, facts *Facts) {
	port := env["XRAYKEEPER_AGENT_HOST_PORT"]
	if port == "" {
		port = "19000"
	}
	base := "http://" + net.JoinHostPort("127.0.0.1", port)
	client := &http.Client{Timeout: c.Answer, Transport: &http.Transport{Proxy: nil},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()

	var health struct {
		OK   bool `json:"ok"`
		Xray bool `json:"xray_api_reachable"`
	}
	facts.Agent = &Agent{}
	if err := getJSON(ctx, client, base+"/health", "", &health); err != nil || !health.OK {
		if ctx.Err() == nil { // without time left it is not known
			facts.Answers[serviceAgent] = false
		}
		return
	}
	facts.Agent.Answers, facts.Agent.XrayAnswers = true, health.Xray
	facts.Answers[serviceAgent] = true
	metrics(ctx, client, base, facts)

	var status struct {
		Supported bool   `json:"supported"`
		Code      string `json:"code"`
		Backends  []struct {
			Available *bool `json:"available"`
		} `json:"backends"`
	}
	if !slices.Contains(c.services(), serviceHAProxy) {
		return
	}
	if err := getJSON(ctx, client, base+"/ha/status", env["XRAYKEEPER_AGENT_TOKEN"], &status); err != nil || !status.Supported {
		return
	}
	// The agent reads the page of HAProxy, so this is the answer of HAProxy.
	facts.Answers[serviceHAProxy] = status.Code != "HA_METRICS_UNAVAILABLE"
	if status.Code != "" {
		return
	}
	facts.Backends = &Backends{All: len(status.Backends)}
	for _, backend := range status.Backends {
		if backend.Available != nil && *backend.Available {
			facts.Backends.Usable++
		}
	}
}

// metrics reads a few numbers. Others name people: of them only the sums are kept, line by line.
func metrics(ctx context.Context, client *http.Client, base string, facts *Facts) {
	response, err := get(ctx, client, base+"/metrics", "")
	if err != nil {
		return
	}
	defer response.Body.Close()
	const failed = "xraykeeper_agent_runtime_operations_total{"
	values, people, errorsSeen, numbers := map[string]float64{}, map[string]access{}, 0.0, Numbers{}
	scanner := bufio.NewScanner(io.LimitReader(response.Body, 64<<20))
	for scanner.Scan() {
		name, value, _ := strings.Cut(scanner.Text(), " ")
		ours := strings.HasPrefix(name, "xraykeeper_agent_") && !strings.Contains(name, "{")
		if strings.HasPrefix(name, "xraykeeper_agent_user_") && !ours {
			if number, err := strconv.ParseFloat(strings.TrimSpace(value), 64); err == nil {
				numbers.add(strings.TrimPrefix(name, "xraykeeper_agent_user_"), number, people)
			}
			continue
		}
		if !ours && (!strings.HasPrefix(name, failed) || !strings.Contains(name, `result="error"`)) {
			continue
		}
		number, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
		switch {
		case err != nil:
		case ours:
			values[strings.TrimPrefix(name, "xraykeeper_agent_")] = number
		default:
			errorsSeen += number
		}
	}
	if scanner.Err() != nil {
		return
	}
	facts.Agent.ChangeErrors = &errorsSeen
	all := func(names ...string) bool {
		return !slices.ContainsFunc(names, func(name string) bool { _, there := values[name]; return !there })
	}
	if all("traffic_allowance_bytes", "traffic_allowance_used_bytes") {
		facts.Traffic = &Traffic{AllowanceBytes: values["traffic_allowance_bytes"], UsedBytes: values["traffic_allowance_used_bytes"]}
	}
	if all("quota_blocked_users", "users_expiring_2d") {
		facts.People = &People{Blocked: int(values["quota_blocked_users"]), Ending: int(values["users_expiring_2d"])}
	}
	if facts.People != nil && all("users_active") {
		numbers.count(people)
		numbers.Ending, numbers.Active = facts.People.Ending, int(values["users_active"])
		numbers.Torrents, numbers.TorrentPeople = int(values["torrents_blocked_7d"]), int(values["torrent_users_7d"])
		facts.Numbers = &numbers
	}
}

// add counts one line of a person.
func (n *Numbers) add(name string, value float64, people map[string]access) {
	metric, labels, _ := strings.Cut(name, "{")
	_, email, _ := strings.Cut(labels, `email="`)
	email, _, _ = strings.Cut(email, `"`)
	one := people[email]
	switch metric {
	case "effective_enabled":
		n.All++
		one.on = value > 0
	case "quota_blocked":
		one.blocked = value > 0
	case "quota_percent":
		one.near = value >= 100*nearLimit
	case "total_traffic_bytes":
		if strings.Contains(labels, `direction="uplink"`) {
			n.Up += value
		} else if strings.Contains(labels, `direction="downlink"`) {
			n.Down += value
		}
		return
	default:
		return
	}
	people[email] = one
}

// access is what counts of one person. The agent says "on" also for somebody whom the limit blocks, and "blocked" also
// for somebody whose access ended or was turned off.
type access struct{ on, blocked, near bool }

func (n *Numbers) count(people map[string]access) {
	for _, one := range people {
		switch {
		case !one.on:
		case one.blocked:
			n.Blocked++
		default:
			n.Access++
			if one.near {
				n.Near++
			}
		}
	}
}

type statusError int

func (e statusError) Error() string { return fmt.Sprintf("the answer has the status %d", int(e)) }

func get(ctx context.Context, client *http.Client, address, token string) (*http.Response, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusOK {
		_ = response.Body.Close()
		return nil, statusError(response.StatusCode)
	}
	return response, nil
}

func getJSON(ctx context.Context, client *http.Client, address, token string, value any) error {
	response, err := get(ctx, client, address, token)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	return json.NewDecoder(io.LimitReader(response.Body, 4*maxFile)).Decode(value)
}
