package monitor

import (
	"bufio"
	"cmp"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"time"
)

// The services that a repair knows. All but Docker are containers of the compose file.
const (
	serviceDocker   = "docker"
	serviceXray     = "xray"
	serviceAgent    = "xraykeeper-agent"
	serviceHAProxy  = "haproxy"
	serviceWeb      = "xraykeeper-web"
	serviceDelivery = "xraykeeper-delivery"
)

// hangRounds is how many rounds in a row a service has to be silent: four rounds are three minutes. Rounds
// and not the clock, because the clock can jump.
const hangRounds = 4

// Hang is a service that runs and does not answer.
type Hang struct {
	Service string    `json:"service"`
	Since   time.Time `json:"since"`
	Rounds  int       `json:"rounds"`
}

// hangs goes on counting from the round before. A container that started since then counts from the
// beginning, and so does everything after a pause of the timer.
func hangs(previous, facts Facts) []Hang {
	if age := facts.At.Sub(previous.At); age < 0 || age > 3*Every {
		previous = Facts{}
	}
	var out []Hang
	for service, answers := range facts.Answers {
		var started time.Time
		if service != serviceDocker {
			at := slices.IndexFunc(facts.Containers, func(c Container) bool { return c.Service == service })
			if at < 0 || facts.Containers[at].Problem != "" {
				continue // it does not run, so it does not hang
			}
			started = facts.Containers[at].Started
		}
		if answers {
			continue
		}
		hang := Hang{Service: service, Since: facts.At}
		if at := slices.IndexFunc(previous.Hangs, func(h Hang) bool { return h.Service == service }); at >= 0 && !started.After(previous.Hangs[at].Since) {
			hang = previous.Hangs[at]
		}
		hang.Rounds++
		out = append(out, hang)
	}
	return out
}

// services443 asks the services behind the public port, from this computer. The port of Xray is asked only
// when its API is silent, because REALITY passes a visitor on to its target.
func (c Collector) services443(ctx context.Context, facts *Facts) {
	if facts.Agent == nil || !facts.Agent.Answers {
		return
	}
	if !facts.Agent.XrayAnswers {
		if port := c.port(); port != "" {
			reacts := c.reacts(ctx, port)
			if ctx.Err() == nil {
				facts.Answers[serviceXray] = reacts
			}
		}
		return
	}
	facts.Answers[serviceXray] = true
	services := c.services()
	if facts.Certificate == nil || facts.Certificate.domain == "" || !slices.Contains(services, serviceWeb) {
		return
	}
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		dialer := tls.Dialer{Config: &tls.Config{ServerName: facts.Certificate.domain, InsecureSkipVerify: true}} // #nosec G402 -- this computer; only an answer counts.
		return dialer.DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", cmp.Or(c.port(), "443")))
	}
	// Without TLS the web service cannot be the reason.
	try, cancel := context.WithTimeout(ctx, c.Answer)
	defer cancel()
	conn, err := dial(try, "", "")
	if err != nil {
		return
	}
	_ = conn.Close()
	client := &http.Client{Timeout: c.Answer, Transport: &http.Transport{DialTLSContext: dial, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	// ask returns the status of an answer, 0 without one.
	ask := func(path string) int {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+facts.Certificate.domain+path, nil)
		if err != nil {
			return 0
		}
		response, err := client.Do(request)
		if err != nil {
			return 0
		}
		_ = response.Body.Close()
		return response.StatusCode
	}
	page := ask("/")
	if ctx.Err() != nil {
		return
	}
	facts.Answers[serviceWeb] = page != 0
	if page == 0 || page >= http.StatusInternalServerError || !slices.Contains(services, serviceDelivery) {
		return
	}
	// The same address as in `doctor`: it never matches a subscription.
	unknown := ask("/sub/probe/invalid")
	if ctx.Err() == nil {
		facts.Answers[serviceDelivery] = unknown != 0 && unknown < http.StatusInternalServerError
	}
}

// port returns a TCP port of Xray that is open to the world, 443 if it is one of them.
func (c Collector) port() string {
	var config struct {
		Inbounds []struct {
			Port   any    `json:"port"`
			Listen string `json:"listen"`
			Stream struct {
				Network string `json:"network"`
			} `json:"streamSettings"`
		} `json:"inbounds"`
	}
	file, err := os.Open(filepath.Join(c.Dir, "xray/config.json")) // #nosec G304 -- a fixed name.
	if err != nil {
		return ""
	}
	defer file.Close()
	if json.NewDecoder(bufio.NewReader(file)).Decode(&config) != nil {
		return ""
	}
	first := ""
	for _, inbound := range config.Inbounds {
		number, isNumber := inbound.Port.(float64)
		public := inbound.Listen == "" || inbound.Listen == "0.0.0.0" || inbound.Listen == "::"
		if !isNumber || !public || slices.Contains([]string{"hysteria", "kcp", "mkcp"}, inbound.Stream.Network) {
			continue
		}
		port := strconv.Itoa(int(number))
		if port == "443" {
			return port
		}
		if first == "" {
			first = port
		}
	}
	return first
}

// reacts says whether Xray does anything with a visitor. To hang up is a reaction too: REALITY does that
// when its target is away, and that is no reason for a restart.
func (c Collector) reacts(ctx context.Context, port string) bool {
	ctx, cancel := context.WithTimeout(ctx, c.Answer)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", port))
	if err != nil {
		return false
	}
	defer conn.Close()
	err = tls.Client(conn, &tls.Config{ServerName: "localhost", InsecureSkipVerify: true}).HandshakeContext(ctx) // #nosec G402 -- only a reaction counts.
	var late net.Error
	return !errors.Is(err, context.DeadlineExceeded) && (!errors.As(err, &late) || !late.Timeout())
}
