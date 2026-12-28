package monitor

import (
	"cmp"
	"context"
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"xraykeeper/internal/clientprofile"
	"xraykeeper/internal/model"
	"xraykeeper/internal/util"
	"xraykeeper/internal/xraycfg"
)

// peoplePerPage is a guess: a page of buttons that fits on a phone.
const peoplePerPage = 8

// peopleAtMost is as much as is read of a file with many users; see Collector.read.
const peopleAtMost = 32 << 20

// Person is a name on a button.
type Person struct {
	Name   string `json:"name"`
	Number uint32 `json:"number"`
	// Used counts for 30 days, or since the last day LimitDay of a month. Without a limit Limit is 0.
	Used     int64 `json:"used,omitempty"`
	Limit    int64 `json:"limit,omitempty"`
	LimitDay int   `json:"limit_day,omitempty"`
	// Access is one of the Access constants, and Ends the last day of the access.
	Access string `json:"access,omitempty"`
	Ends   string `json:"ends,omitempty"`
	// Change is set when the access ends within two days or ended in the last seven, a guess.
	Change bool `json:"change,omitempty"`
	// Torrents are the BitTorrent connections that the server blocked in 7 days.
	Torrents int64 `json:"torrents,omitempty"`
}

// Why a person has no access. Empty means that there is access.
const (
	AccessOff     = "off"
	AccessEnded   = "ended"
	AccessBlocked = "blocked"
)

// personNow is what the agent says about a person.
func personNow(u model.UserAccessStatus, now time.Time) Person {
	p := Person{Name: u.Username, Number: personNumber(u.UUID), Used: u.Window30DUsageByte, Ends: u.ExpiryDate, Torrents: u.TorrentsBlocked}
	if p.Ends == "" && u.ExpiryAt != nil {
		p.Ends = u.ExpiryAt.UTC().Format(time.DateOnly)
	}
	if u.QuotaEnabled {
		p.Limit, p.LimitDay = u.Window30DQuotaByte, u.QuotaDay
	}
	switch {
	case u.Expired:
		p.Access = AccessEnded
	case !u.Enabled: // by hand; the limit can say blocked, too
		p.Access = AccessOff
	case u.BlockedByQuota:
		p.Access = AccessBlocked
	case !u.EffectiveEnabled:
		p.Access = AccessOff
	}
	if left := u.ExpiryAt; left != nil && u.Enabled {
		p.Change = left.Sub(now) <= 48*time.Hour && now.Sub(*left) <= 7*24*time.Hour
	}
	return p
}

// nearLimit is the share of the limit from which a person needs attention, as in the old bot.
const nearLimit = 0.8

func (p Person) near() bool { return p.Limit > 0 && float64(p.Used) >= nearLimit*float64(p.Limit) }

// attention reports whether somebody should look. An access that was turned off by hand is no surprise.
func (p Person) attention() bool {
	return p.Access == AccessBlocked || p.Access != AccessOff && p.Change || p.Access == "" && p.near()
}

// Use is traffic, with the people who had the most of it.
type Use struct {
	Up   int64    `json:"up"`
	Down int64    `json:"down"`
	Top  []Person `json:"top,omitempty"`
}

// What is known about the subscription of a person.
const (
	SubscriptionSent    = "sent"    // Link is its address
	SubscriptionUnknown = "unknown" // there is one, and its present address is not known here
	SubscriptionMaybe   = "maybe"   // nobody told this server about one
)

// PersonLink is the present link of one person.
type PersonLink struct {
	Name         string `json:"name"`
	Link         string `json:"link"`
	Subscription string `json:"subscription,omitempty"`
	// Off says that the access is off, ended or blocked at the moment.
	Off bool `json:"off,omitempty"`
}

// Peoples makes links. Only root can: it asks the agent for the people of the server.
type Peoples struct {
	Collector            // how it asks this computer
	ServerPath    string // see LinkServer
	AddressesPath string // see PersonKey
	Undeployed    bool   // see Config
}

// LinkServer returns what a link needs to know about a server, without its private keys and the way in by SSH.
func LinkServer(srv model.Server) model.Server {
	return model.Server{Name: srv.Name, Role: srv.Role, Host: srv.Host, Domain: srv.Domain, Country: srv.Country,
		RealityPublicKey: srv.RealityPublicKey, RealityShortIDs: srv.RealityShortIDs, RealityServerName: srv.RealityServerName,
		VLESSClientEncryption: srv.VLESSClientEncryption, PrimaryProfile: srv.PrimaryProfile, EnabledProfiles: srv.EnabledProfiles, ProfilePorts: srv.ProfilePorts,
		Hysteria2Obfs: srv.Hysteria2Obfs}
}

// PersonKey names a person in the file with the addresses of subscriptions: the fingerprint of the ID, as in the
// subscription itself. An empty address stands for a subscription whose address nobody knows.
func PersonKey(uuid string) string {
	sum := sha256.Sum256([]byte(uuid))
	return hex.EncodeToString(sum[:])
}

// personNumber is a person in a button, which has no room for more. A new ID is another number, so an old
// button never gives a link that the person did not have when the button was made.
func personNumber(uuid string) uint32 {
	sum := sha256.Sum256([]byte(uuid))
	return binary.BigEndian.Uint32(sum[:4])
}

func (p Peoples) all(ctx context.Context) ([]model.UserAccessStatus, error) {
	containers, err := p.containers(ctx)
	if err != nil {
		return nil, err
	}
	if !agentRuns(containers) {
		return nil, errors.New("the agent does not run")
	}
	return p.users(ctx)
}

// agentRuns has to be true before the agent is asked: another program could listen on the port of a stopped one, and
// it must not get the token.
func agentRuns(containers []Container) bool {
	return slices.ContainsFunc(containers, func(c Container) bool { return c.Service == serviceAgent && c.Problem == "" })
}

// ask reads an answer of the agent.
func (p Peoples) ask(ctx context.Context, path string, into any) error {
	env := p.env()
	client := &http.Client{Timeout: p.Answer, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := get(ctx, client, "http://"+net.JoinHostPort("127.0.0.1", cmp.Or(env["XRAYKEEPER_AGENT_HOST_PORT"], "19000"))+path, env["XRAYKEEPER_AGENT_TOKEN"])
	if err != nil {
		return err
	}
	defer response.Body.Close()
	return json.NewDecoder(io.LimitReader(response.Body, peopleAtMost)).Decode(into)
}

func (p Peoples) users(ctx context.Context) ([]model.UserAccessStatus, error) {
	var status model.UserStatusResponse
	if err := p.ask(ctx, "/users/status", &status); err != nil {
		return nil, err
	}
	people := slices.DeleteFunc(status.Users, func(u model.UserAccessStatus) bool { return u.Username == "" || u.UUID == "" })
	slices.SortFunc(people, func(a, b model.UserAccessStatus) int { return strings.Compare(a.Username, b.Username) })
	return people, nil
}

// traffic returns the traffic of today and in all.
func (p Peoples) traffic(ctx context.Context) Answer {
	users, err := p.all(ctx)
	if err != nil {
		return Answer{Result: OrderFailed}
	}
	names := map[string]string{}
	for _, u := range users {
		names[u.Email] = u.Username
	}
	use := func(path string, top int) (*Use, error) {
		var rows []model.UserTraffic
		if err := p.ask(ctx, path, &rows); err != nil {
			return nil, err
		}
		sum, all := &Use{}, map[string]int64{}
		for _, row := range rows {
			sum.Up, sum.Down = sum.Up+row.UplinkBytes, sum.Down+row.DownlinkBytes
			if name := names[row.Email]; name != "" { // somebody who was removed has no name here
				all[name] += row.UplinkBytes + row.DownlinkBytes
			}
		}
		for name, used := range all {
			if used > 0 {
				sum.Top = append(sum.Top, Person{Name: name, Used: used})
			}
		}
		slices.SortFunc(sum.Top, func(a, b Person) int {
			return cmp.Or(cmp.Compare(b.Used, a.Used), strings.Compare(a.Name, b.Name))
		})
		sum.Top = sum.Top[:min(top, len(sum.Top))]
		return sum, nil
	}
	// As many names as in the old bot.
	today, err := use("/stats/daily", 5)
	total, totalErr := use("/stats/total", 10)
	if err != nil || totalErr != nil {
		return Answer{Result: OrderFailed}
	}
	return Answer{Result: OrderDone, Today: today, Total: total}
}

// page returns a few people. The service never gets all of them at once.
func (p Peoples) page(ctx context.Context, page uint32, attention bool) Answer {
	users, err := p.all(ctx)
	if err != nil {
		return Answer{Result: OrderFailed}
	}
	people, need := make([]Person, 0, len(users)), 0
	for _, u := range users {
		one := personNow(u, p.Now())
		if one.attention() {
			need++
		} else if attention {
			continue
		}
		people = append(people, one)
	}
	pages := max(1, (len(people)+peoplePerPage-1)/peoplePerPage)
	at := min(int(page), pages-1)
	return Answer{Result: OrderDone, Page: uint32(at), Pages: uint32(pages), Attention: need, // #nosec G115 -- a small number.
		People: people[at*peoplePerPage : min(len(people), (at+1)*peoplePerPage)]}
}

// link makes the link that `user link` shows, or gives the address of the subscription.
func (p Peoples) link(ctx context.Context, number uint32) Answer {
	people, err := p.all(ctx)
	if err != nil {
		return Answer{Result: OrderFailed}
	}
	people = slices.DeleteFunc(people, func(u model.UserAccessStatus) bool { return personNumber(u.UUID) != number })
	if len(people) == 0 {
		return Answer{Result: OrderNobody}
	}
	if len(people) > 1 {
		return Answer{Result: OrderFailed} // two people with one number: none of them is a safe choice
	}
	one := people[0]
	var srv model.Server
	if err := readJSON(p.ServerPath, &srv); err != nil {
		return Answer{Result: OrderFailed}
	}
	out := &PersonLink{Name: one.Username, Off: !one.EffectiveEnabled || one.BlockedByQuota}
	if out.Link, out.Subscription = p.address(one); out.Link == "" {
		if p.Undeployed || !p.deployed(srv) {
			return Answer{Result: OrderDeploy}
		}
		if out.Link, err = clientprofile.Link(srv, model.User{Username: one.Username, UUID: one.UUID}, ""); err != nil {
			return Answer{Result: OrderFailed}
		}
	}
	return Answer{Result: OrderDone, Link: out}
}

// deployed reports whether Xray here accepts the links of srv. The settings come from the computer of the operator,
// where they can be newer than the last deploy, or older after a return to a backup.
func (p Peoples) deployed(srv model.Server) bool {
	var config struct {
		Inbounds []struct {
			Tag      string `json:"tag"`
			Port     int    `json:"port"`
			Settings struct {
				Decryption string `json:"decryption"`
			} `json:"settings"`
			Stream struct {
				Mask *struct {
					UDP []struct {
						Settings struct {
							Key string `json:"password"`
						} `json:"settings"`
					} `json:"udp"`
				} `json:"finalmask"`
				Reality *struct {
					Names []string `json:"serverNames"`
					IDs   []string `json:"shortIds"`
					Key   string   `json:"privateKey"`
				} `json:"realitySettings"`
				XHTTP *struct {
					Path string `json:"path"`
				} `json:"xhttpSettings"`
			} `json:"streamSettings"`
		} `json:"inbounds"`
	}
	profile := srv.NormalizedPrimaryProfile()
	meta, known := model.LookupTransportProfile(profile)
	if !known || json.Unmarshal(p.read("xray/config.json"), &config) != nil {
		return false
	}
	path := "/"
	if profile == model.TransportProfileXHTTPTLS || profile == model.TransportProfileXHTTPReality {
		path = xraycfg.XHTTPPath(profile, srv.RealityPublicKey)
	}
	ids := util.ParseCSV(srv.RealityShortIDs)
	found, accepts := false, meta.Kind != "reality"
	// XHTTP next to TLS or REALITY has no public port of its own: the other profile opens the connection.
	publicPort := func(own int) int {
		front := ""
		switch {
		case profile == model.TransportProfileXHTTPTLS:
			front = model.TransportProfileTLSSelfSNIWeb
		case profile == model.TransportProfileXHTTPReality && own == 0:
			front = model.TransportProfileRealityTCPVision
		default:
			return own
		}
		meta, _ := model.LookupTransportProfile(front)
		for _, inbound := range config.Inbounds {
			if inbound.Tag == meta.InboundTag {
				return inbound.Port
			}
		}
		return 0
	}
	for _, inbound := range config.Inbounds {
		if inbound.Tag == meta.InboundTag {
			found = inbound.Stream.XHTTP == nil || inbound.Stream.XHTTP.Path == path
			if port := publicPort(inbound.Port); port != srv.TransportProfilePort(profile) {
				found = false
			}
			mask := ""
			if inbound.Stream.Mask != nil && len(inbound.Stream.Mask.UDP) > 0 {
				mask = inbound.Stream.Mask.UDP[0].Settings.Key
			}
			if profile == model.TransportProfileHysteria2 && mask != srv.Hysteria2Obfs {
				found = false
			}
			if profile == model.TransportProfileVLESSEncXHTTP {
				client, err := model.ClientEncryption(inbound.Settings.Decryption)
				found = found && err == nil && client == strings.TrimSpace(srv.VLESSClientEncryption)
			}
		}
		if reality := inbound.Stream.Reality; reality != nil && meta.Kind == "reality" {
			accepts = slices.Contains(reality.Names, srv.RealityServerName) && len(ids) > 0 && slices.Contains(reality.IDs, ids[0]) &&
				publicKey(reality.Key) == xraycfg.NormalizeRealityKey(srv.RealityPublicKey)
		}
	}
	return found && accepts
}

// publicKey returns the public key that belongs to a private one of REALITY.
func publicKey(private string) string {
	raw, err := base64.RawURLEncoding.DecodeString(xraycfg.NormalizeRealityKey(private))
	if err != nil {
		return ""
	}
	key, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())
}

var subscriptionAddress = regexp.MustCompile(`^https://[^/]+/sub/([0-9a-f]{32})/([A-Za-z0-9_-]{43})$`)

// address returns the address of the subscription of a person when it is the present one here.
func (p Peoples) address(one model.UserAccessStatus) (address, known string) {
	var addresses map[string]string
	if err := readJSON(p.AddressesPath, &addresses); err != nil {
		return "", SubscriptionMaybe
	}
	address, found := addresses[PersonKey(one.UUID)]
	if !found {
		return "", SubscriptionMaybe
	}
	parts := subscriptionAddress.FindStringSubmatch(address)
	if parts == nil {
		return "", SubscriptionUnknown
	}
	// Another computer could have made a new address since the file came.
	var published struct {
		Owner    string `json:"owner"`
		Token    string `json:"token_hash"`
		Disabled bool   `json:"disabled"`
	}
	if err := json.Unmarshal(p.read(filepath.Join("delivery/bundles", parts[1]+".json")), &published); err != nil ||
		published.Disabled || published.Owner != one.Username || published.Token != PersonKey(parts[2]) {
		return "", SubscriptionUnknown
	}
	return address, SubscriptionSent
}
