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
		VLESSClientEncryption: srv.VLESSClientEncryption, PrimaryProfile: srv.PrimaryProfile, EnabledProfiles: srv.EnabledProfiles}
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
	// Another program could listen on the port of a stopped agent, and it must not get the token.
	if !slices.ContainsFunc(containers, func(c Container) bool { return c.Service == serviceAgent && c.Problem == "" }) {
		return nil, errors.New("the agent does not run")
	}
	env := p.env()
	client := &http.Client{Timeout: p.Answer, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := get(ctx, client, "http://"+net.JoinHostPort("127.0.0.1", cmp.Or(env["XRAYKEEPER_AGENT_HOST_PORT"], "19000"))+"/users/status", env["XRAYKEEPER_AGENT_TOKEN"])
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	var status model.UserStatusResponse
	if err := json.NewDecoder(io.LimitReader(response.Body, peopleAtMost)).Decode(&status); err != nil {
		return nil, err
	}
	people := slices.DeleteFunc(status.Users, func(u model.UserAccessStatus) bool { return u.Username == "" || u.UUID == "" })
	slices.SortFunc(people, func(a, b model.UserAccessStatus) int { return strings.Compare(a.Username, b.Username) })
	return people, nil
}

// page returns a few names. The service never gets all of them at once.
func (p Peoples) page(ctx context.Context, page uint32) Answer {
	people, err := p.all(ctx)
	if err != nil {
		return Answer{Result: OrderFailed}
	}
	pages := max(1, (len(people)+peoplePerPage-1)/peoplePerPage)
	at := min(int(page), pages-1)
	answer := Answer{Result: OrderDone, Page: uint32(at), Pages: uint32(pages)} // #nosec G115 -- a small number.
	for _, one := range people[at*peoplePerPage : min(len(people), (at+1)*peoplePerPage)] {
		answer.People = append(answer.People, Person{Name: one.Username, Number: personNumber(one.UUID)})
	}
	return answer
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
			Tag    string `json:"tag"`
			Stream struct {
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
	for _, inbound := range config.Inbounds {
		if inbound.Tag == meta.InboundTag {
			found = inbound.Stream.XHTTP == nil || inbound.Stream.XHTTP.Path == path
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
