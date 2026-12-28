package cli

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"xraykeeper/internal/doctor"
	"xraykeeper/internal/errtext"
	"xraykeeper/internal/model"
	"xraykeeper/internal/operations"
	"xraykeeper/internal/operations/api"
	"xraykeeper/internal/subscription"
)

// onlyID fails unless a server has exactly this ID for alice, in Xray and in the agent.
func (f *fleet) onlyID(server, uuid string) {
	f.t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if xray, agent := f.xray[server]["alice@global"], f.live[server]["alice@global"].UUID; xray != uuid || agent != uuid {
		f.t.Fatalf("%s has %q in Xray and %q in the agent, want %q", server, xray, agent, uuid)
	}
}

func newLinkData(t *testing.T, raw json.RawMessage) newLinkResult {
	t.Helper()
	var data newLinkResult
	if err := json.Unmarshal(raw, &data); err != nil {
		t.Fatalf("%v: %s", err, raw)
	}
	return data
}

func TestNewLinkChangesOnlyTheID(t *testing.T) {
	f := newFleet(t)
	f.mustRun("user", "expiry-set", "--username", "alice", "--date", "2099-01-31")
	f.mustRun("user", "quota-set", "--username", "alice", "--monthly-gb", "50")
	st := f.open()
	for _, id := range f.servers {
		u, err := st.GetUser(context.Background(), id, "alice")
		if err != nil {
			t.Fatal(err)
		}
		u.Notes, u.TagsCSV = "phone and laptop", "family"
		if err := st.UpdateUser(context.Background(), u); err != nil {
			t.Fatal(err)
		}
	}
	st.Close()
	before := *f.user("main", "alice")

	preview := f.mustRun("--dry-run", "user", "new-link", "alice")
	if !strings.Contains(preview, "would give user alice a new ID on main") || f.user("main", "alice").UUID != aliceUUID {
		t.Fatalf("preview:\n%s", preview)
	}
	// Nobody can be asked here, so nothing changes without --yes.
	if _, _, status := f.script("user", "new-link", "alice", "--json"); status != exitUsage || f.user("main", "alice").UUID != aliceUUID {
		t.Fatalf("exit %d", status)
	}
	result, _, _ := f.script("user", "new-link", "alice", "--yes", "--lang", "ru", "--json")
	after := *f.user("main", "alice")
	if after.UUID == aliceUUID || f.user("second", "alice").UUID != after.UUID {
		t.Fatal("the servers do not have one new ID")
	}
	f.onlyID("main", after.UUID)
	f.onlyID("second", after.UUID)
	uuid := after.UUID
	after.UUID, after.UpdatedAt = before.UUID, before.UpdatedAt
	left, _ := json.Marshal(before)
	right, _ := json.Marshal(after)
	if string(left) != string(right) {
		t.Fatalf("more than the ID changed:\n%s\n%s", left, right)
	}
	data := newLinkData(t, result.Data)
	if !data.SendLink || data.Address != "none" || len(data.Waiting) != 0 || !strings.Contains(data.Message, "новая VPN-ссылка") {
		t.Fatalf("%+v", data)
	}
	if links := strings.Split(result.Content, "\n"); len(links) != 2 || !strings.Contains(links[0], uuid) || !strings.Contains(links[1], uuid) || strings.Contains(result.Output, uuid) {
		t.Fatalf("content %q, output %q", result.Content, result.Output)
	}
	if out, err := f.run("user", "new-link", "nobody", "--yes"); errtext.Code(err) != "USER_ASSIGNMENT_CONFLICT" {
		t.Fatalf("%v\n%s", err, out)
	}
}

func TestNewLinkWithAServerDown(t *testing.T) {
	f := newFleet(t)
	f.mode("second", "down")
	out, err := f.run("user", "new-link", "alice", "--yes")
	if exitStatus(err) != exitPartial || !strings.Contains(err.Error(), "the old link still works on second") {
		t.Fatalf("%v\n%s", err, out)
	}
	uuid := f.user("main", "alice").UUID
	f.onlyID("main", uuid)
	f.onlyID("second", aliceUUID)
	if strings.Count(out, "vless://") != 1 || !strings.Contains(out, "Text for alice") {
		t.Fatalf("the new link is missing or is for the server that is down:\n%s", out)
	}

	st := f.open()
	app := f.app(st)
	srv, _ := st.GetServerByName(app.ctx, "second")
	// An update or a deploy must not go back because of this; the doctor command fails.
	if check, _ := app.checkWaitingUsers(*srv, false); check.Status != doctor.StatusWarn {
		t.Errorf("%+v", check)
	}
	if check, _ := app.checkWaitingUsers(*srv, true); check.Status != doctor.StatusFail || !strings.Contains(strings.Join(check.Details, " "), "alice") {
		t.Errorf("%+v", check)
	}
	st.Close()

	// The repeated command finishes the change: whoever has the new link already keeps it.
	f.mode("second", "")
	note := f.mustRun("--dry-run", "user", "new-link", "alice")
	if !strings.Contains(note, "makes no other ID") {
		t.Fatal(note)
	}
	f.mustRun("user", "new-link", "alice")
	f.onlyID("main", uuid)
	f.onlyID("second", uuid)
	wantNames(t, "waiting on second", f.waiting("second"))

	// Another leak while a server is down.
	f.mode("second", "down")
	_, _ = f.run("user", "new-link", "alice", "--yes")
	third := f.user("main", "alice").UUID
	if _, err := f.run("user", "new-link", "alice", "--again", "--yes"); exitStatus(err) != exitPartial {
		t.Fatal(err)
	}
	if last := f.user("main", "alice").UUID; last == third || third == uuid {
		t.Fatal("--again made no other ID")
	}
	f.mode("second", "")
	// Any later change of the server ends the old IDs too.
	f.mustRun("user", "disable", "--username", "bob")
	f.onlyID("second", f.user("main", "alice").UUID)
	wantNames(t, "waiting on second", f.waiting("second"))
}

func TestDeskEndsOldIDsWhenTheServerAnswers(t *testing.T) {
	f := newFleet(t)
	f.mode("second", "down")
	_, _ = f.run("user", "new-link", "alice", "--yes")
	d := &deskControl{dataDir: f.dir, template: f.app(nil), interactive: true}
	later := map[int64]time.Time{}
	d.finishRemovals(context.Background(), later)
	f.onlyID("second", aliceUUID)
	f.mode("second", "")
	later[f.servers["second"]] = time.Now().Add(time.Minute)
	d.finishRemovals(context.Background(), later)
	f.onlyID("second", aliceUUID) // it refused a moment ago
	d.finishRemovals(context.Background(), map[int64]time.Time{})
	f.onlyID("second", f.user("main", "alice").UUID)
	wantNames(t, "waiting on second", f.waiting("second"))
}

// A deploy disconnects everybody, so Desk does not start one by itself when a server refuses the change.
func TestDeskEndsOldIDsWithoutADeploy(t *testing.T) {
	f := newFleet(t)
	f.mode("second", "down")
	_, _ = f.run("user", "new-link", "alice", "--yes")
	f.mode("second", "")
	f.broken["second"] = true
	var log strings.Builder
	template := f.app(nil)
	template.logger = slog.New(slog.NewTextHandler(&log, nil))
	d := &deskControl{dataDir: f.dir, template: template, interactive: true}
	later := map[int64]time.Time{}
	d.finishRemovals(context.Background(), later)
	if len(later) != 1 || !strings.Contains(log.String(), "xraykeeper deploy second") || strings.Contains(log.String(), "rolled back") {
		t.Errorf("%v\n%s", later, log.String())
	}
	wantNames(t, "waiting on second", slices.Compact(f.waiting("second")), "alice")
	f.mode("second", "")
	d.finishRemovals(context.Background(), map[int64]time.Time{})
	wantNames(t, "waiting on second", f.waiting("second"))
}

func TestNewLinkOnAServerOutOfUse(t *testing.T) {
	f := newFleet(t)
	f.mustRun("server", "disable", "second")
	f.mustRun("user", "new-link", "alice", "--yes")
	uuid := f.user("main", "alice").UUID
	if f.user("second", "alice").UUID != uuid {
		t.Fatal("the record of the server out of use has the old ID")
	}
	f.mustRun("server", "enable", "second")
	f.onlyID("second", aliceUUID)
	f.mustRun("user", "disable", "--username", "bob")
	f.onlyID("second", uuid)
}

func TestNewLinkGoesOnAfterACrash(t *testing.T) {
	f := newFleet(t)
	ctx := context.Background()
	d := &deskControl{dataDir: f.dir, template: f.app(nil)}
	plan, err := d.Prepare(ctx, operations.Request{Action: newLinkAction, Values: map[string]string{"username": "alice"}})
	if err != nil {
		t.Fatal(err)
	}
	if !plan.Destructive || len(plan.Targets) != 3 {
		t.Fatalf("%+v", plan)
	}
	plan.ID = "plan-1"
	if err := d.BeforeApply(ctx, plan); err != nil {
		t.Fatal(err)
	}
	uuid := f.user("main", "alice").UUID
	f.onlyID("main", aliceUUID)

	// The same job goes on in a new process.
	d = &deskControl{dataDir: f.dir, template: f.app(nil)}
	if err := errors.Join(d.CanResume(ctx, plan), d.BeforeApply(ctx, plan)); err != nil {
		t.Fatal(err)
	}
	apply := func(target operations.Target) {
		t.Helper()
		if err := d.Backup(ctx, plan, target); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Apply(ctx, plan, target, true); err != nil {
			t.Fatalf("%s: %v", target.Name, err)
		}
	}
	apply(plan.Targets[0])
	f.onlyID("main", uuid)
	f.onlyID("second", aliceUUID)
	// Or the operator repeats the command after the first server.
	f.mustRun("user", "new-link", "alice")
	f.onlyID("main", uuid)
	f.onlyID("second", uuid)

	// The old job must not undo a later new link.
	f.mustRun("user", "new-link", "alice", "--yes")
	d = &deskControl{dataDir: f.dir, template: f.app(nil)}
	if err := d.CanResume(ctx, plan); err != nil {
		t.Fatal(err)
	}
	if err := d.BeforeApply(ctx, plan); !errors.Is(err, operations.ErrStale) {
		t.Fatalf("err = %v", err)
	}
}

func TestRestoredBackupLosesTheOldIDOfTheSameEmail(t *testing.T) {
	f := newFleet(t)
	f.mustRun("user", "new-link", "alice", "--yes")
	old := newFleet(t)
	f.mu.Lock()
	f.live["second"], f.xray["second"] = old.live["second"], old.xray["second"]
	f.mu.Unlock()
	app := f.app(f.open())
	defer app.store.Close()
	srv, err := app.store.GetServerByName(app.ctx, "second")
	if err != nil {
		t.Fatal(err)
	}
	// A disk image comes back without a command, and doctor finds it.
	if check := app.checkServerIDs(*srv); check.Status != doctor.StatusFail || !strings.Contains(check.Details[0], "alice") {
		t.Fatalf("%+v", check)
	}
	app.operationTarget = srv.ID
	if text := app.compareRestoredUsers(); !strings.Contains(text, "alice") || strings.Contains(text, "WARNING") {
		t.Fatal(text)
	}
	f.mu.Lock()
	present := f.xray["second"]["alice@global"]
	f.mu.Unlock()
	if present != f.user("second", "alice").UUID {
		t.Fatalf("Xray has %q", present)
	}
	if status := f.status("second", "alice"); status.UUID == aliceUUID {
		t.Fatal("the agent still has the old ID and can add it again")
	}
	if check := app.checkServerIDs(*srv); check.Status != doctor.StatusPass {
		t.Fatalf("%+v", check)
	}
}

func TestTakeOverTakesTheIDOfTheServer(t *testing.T) {
	f := newFleet(t)
	// Another computer gave alice a new link on both servers; bob got one here, and main waits for it.
	const newer, ended = "44444444-4444-4444-4444-444444444444", bobUUID
	f.mode("main", "down")
	_, _ = f.run("user", "new-link", "bob", "--yes")
	f.mode("main", "")
	bob := f.user("main", "bob").UUID
	f.mu.Lock()
	for _, name := range []string{"main", "second"} {
		row := f.live[name]["alice@global"]
		row.UUID = newer
		f.live[name]["alice@global"], f.xray[name]["alice@global"] = row, newer
	}
	f.mu.Unlock()

	app := f.app(f.open())
	defer app.store.Close()
	srv, err := app.store.GetServerByName(app.ctx, "main")
	if err != nil {
		t.Fatal(err)
	}
	app.operationTarget = srv.ID
	names, err := app.takeServerIDs(*srv)
	if err != nil {
		t.Fatal(err)
	}
	wantNames(t, "taken", names, "alice")
	if f.user("main", "alice").UUID != newer || f.user("second", "alice").UUID != newer || f.user("main", "bob").UUID != bob || bob == ended {
		t.Fatal("wrong IDs in the workspace")
	}
	f.mustRun("user", "enable", "--username", "bob")
	f.onlyID("main", newer)
	f.onlyID("second", newer)
	if f.status("main", "bob").UUID != bob {
		t.Fatal("the ID that ended here came back")
	}
}

// phone is XrayKeeper Tunnel as far as subscriptions go: it activates a code once and then asks for updates.
type phone struct {
	t       *testing.T
	origin  string
	id      string
	session string
}

func setUpPhone(t *testing.T, origin, code string) phone {
	t.Helper()
	_, secret, _ := strings.Cut(code, "#")
	sum := sha256.Sum256([]byte(secret))
	session := sha256.Sum256([]byte("session of " + code))
	p := phone{t, origin, hex.EncodeToString(sum[:]), base64.RawURLEncoding.EncodeToString(session[:])}
	body, _ := json.Marshal(map[string]string{"code": secret, "session": p.session})
	res, err := http.Post(origin+"/activate", "application/json", strings.NewReader(string(body)))
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusNoContent {
		t.Fatalf("activation: %d", res.StatusCode)
	}
	return p
}

func fetchLinks(t *testing.T, address string) (string, int) {
	t.Helper()
	res, err := http.Get(address)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	links, _ := base64.StdEncoding.DecodeString(string(raw))
	return string(links), res.StatusCode
}

func (p phone) update() (string, int) {
	p.t.Helper()
	return fetchLinks(p.t, p.origin+"/device/"+p.id+"/"+p.session)
}

// withDelivery serves the subscriptions of the workspace over HTTP. Links and codes name an HTTPS origin.
func (f *fleet) withDelivery() string {
	f.t.Helper()
	f.delivery = func(string, string) error { return nil }
	app := &App{dataDir: f.dir}
	for _, dir := range []string{app.managedBundleDir(), app.managedInviteDir()} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			f.t.Fatal(err)
		}
	}
	st := f.open()
	defer st.Close()
	for _, id := range f.servers {
		srv, err := st.GetServerByID(context.Background(), id)
		if err == nil {
			err = errors.Join(st.SetSubscriptionNode(context.Background(), id, true), st.SaveAppliedSubscriptionNode(context.Background(), *srv))
		}
		if err != nil {
			f.t.Fatal(err)
		}
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		f.t.Fatal(err)
	}
	address := listener.Addr().String()
	listener.Close()
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = subscription.Serve(ctx, subscription.ServeOptions{Dir: app.managedBundleDir(), InviteDir: app.managedInviteDir(), Listen: address})
	}()
	f.t.Cleanup(func() { stop(); <-done })
	for range 100 {
		if conn, err := net.Dial("tcp", address); err == nil {
			conn.Close()
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	return "http://" + address
}

const subOrigin = "https://sub.example.test"

// deliverFrom makes a server deliver the subscriptions at subOrigin.
func (f *fleet) deliverFrom(name string) {
	f.t.Helper()
	st := f.open()
	defer st.Close()
	srv, err := st.GetServerByName(context.Background(), name)
	if err != nil {
		f.t.Fatal(err)
	}
	srv.Domain = strings.TrimPrefix(subOrigin, "https://")
	if err := errors.Join(st.UpdateServer(context.Background(), srv), st.SetSubscriptionDelivery(context.Background(), srv.ID, true)); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fleet) issue(args ...string) (commandResult, int) {
	f.t.Helper()
	result, _, status := f.script(append([]string{"user", "subscription", "issue", "--username", "alice", "--base-url", subOrigin, "--json"}, args...)...)
	return result, status
}

func TestIssueKeepsTheAddress(t *testing.T) {
	f := newFleet(t) // there is no secret key, as in most workspaces
	origin := f.withDelivery()
	code, _ := f.issue("--format", "code")
	set := setUpPhone(t, origin, code.Content)
	first, _ := f.issue("--format", "link")
	if first.Content == "" {
		t.Fatalf("%+v", first)
	}
	again, _ := f.issue("--format", "link")
	other, _ := f.issue("--format", "code")
	if again.Content != first.Content || other.Content == code.Content {
		t.Fatal("showing the link again changed it")
	}
	if links, status := set.update(); status != http.StatusOK || !strings.Contains(links, aliceUUID) {
		t.Fatalf("the phone lost its updates: %d", status)
	}

	// A new address asks, and says what ends.
	refused, status := f.issue("--format", "link", "--new-address")
	if status != exitUsage || refused.Error.Code != confirmRequired {
		t.Fatalf("%d %+v", status, refused.Error)
	}
	plan := f.mustPlan(issueSubscription, map[string]string{"username": "alice", "format": "link", "new-address": "true", "base-url": subOrigin})
	if note := plan.Access.NoteDetails[0]; note.Code != api.NoteAddressEnds || *note.Phones != 1 || *note.Codes != 1 || !*note.AddressSaved {
		t.Fatalf("%+v", note)
	}
	fresh, _ := f.issue("--format", "link", "--new-address", "--yes")
	if fresh.Content == first.Content || fresh.Content == "" {
		t.Fatal("no new address")
	}
	if _, status := set.update(); status != http.StatusNotFound {
		t.Fatalf("the phone still gets updates: %d", status)
	}
	if last, _ := f.issue("--format", "link"); last.Content != fresh.Content {
		t.Fatal("the new address was not saved")
	}
}

func TestAnUnsavedAddressIsNotReplacedSilently(t *testing.T) {
	f := newFleet(t)
	origin := f.withDelivery()
	first, _ := f.issue("--format", "link")
	path := strings.TrimPrefix(first.Content, subOrigin)
	// Another computer made this address, so what is saved here does not fit.
	st := f.open()
	id, _, _ := strings.Cut(strings.TrimPrefix(path, "/sub/"), "/")
	if err := st.SaveSubscriptionToken(t.Context(), id, strings.Repeat("A", 43)); err != nil {
		t.Fatal(err)
	}
	st.Close()
	refused, status := f.issue("--format", "link")
	if status != exitConflict || refused.Error.Code != linkNotSaved || !strings.Contains(refused.Error.Message, "--present-address") {
		t.Fatalf("%d %+v", status, refused.Error)
	}
	// Desk gets the code with the plan, before a job.
	if _, err := f.plan(issueSubscription, map[string]string{"username": "alice", "format": "link", "base-url": subOrigin}); errtext.Code(err) != linkNotSaved {
		t.Fatal(err)
	}
	if _, status := f.issue("--format", "link", "--present-address", first.Content+"x"); status == 0 {
		t.Fatal("a wrong address was taken")
	}
	shown, _ := f.issue("--format", "link", "--present-address", first.Content)
	if shown.Content != first.Content {
		t.Fatalf("%+v", shown)
	}
	if _, status := fetchLinks(t, origin+path); status != http.StatusOK {
		t.Fatalf("the address ended: %d", status)
	}
	if again, _ := f.issue("--format", "link"); again.Content != first.Content {
		t.Fatalf("the address that the person has was not saved: %+v", again)
	}
}

func TestNewLinkOfASubscription(t *testing.T) {
	f := newFleet(t)
	origin := f.withDelivery()
	code, _ := f.issue("--format", "code")
	set := setUpPhone(t, origin, code.Content)
	link, _ := f.issue("--format", "link")
	path := strings.TrimPrefix(link.Content, subOrigin)

	// A single prepared subscription of `user invite` in the workspace has the old ID too.
	app := &App{dataDir: f.dir}
	store, err := subscription.Open(app.managedBundleDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	managed, _ := store.Managed()
	prepared, preparedToken, err := store.Publish("", "alice", "", managed[0].Entries, false)
	if err != nil {
		t.Fatal(err)
	}
	reads := func(address string, uuid string, count int) {
		t.Helper()
		links, status := fetchLinks(t, origin+address)
		if status != http.StatusOK || strings.Count(links, uuid) != count || strings.Contains(links, aliceUUID) && uuid != aliceUUID {
			t.Fatalf("%d, %d links with the ID\n%s", status, strings.Count(links, uuid), links)
		}
	}
	reads(path, aliceUUID, 2)

	if _, err := f.plan(newLinkAction, map[string]string{"username": "alice"}); errtext.Code(err) != addressChoiceRequired || f.user("main", "alice").UUID != aliceUUID {
		t.Fatal(err)
	}
	// The address stays: phones and links go on with the new ID. The server that is down is left out.
	f.mode("second", "down")
	result, _, status := f.script("user", "new-link", "alice", "--keep-address", "--yes", "--json")
	uuid := f.user("main", "alice").UUID
	if data := newLinkData(t, result.Data); status != exitPartial || data.SendLink || data.Address != addressKeep || !slices.Equal(data.Waiting, []string{"second"}) || result.Content != "" {
		t.Fatalf("%d %+v", status, data)
	}
	reads(path, uuid, 1)
	if links, status := set.update(); status != http.StatusOK || !strings.Contains(links, uuid) || strings.Contains(links, aliceUUID) {
		t.Fatalf("phone: %d\n%s", status, links)
	}
	reads("/sub/"+prepared+"/"+preparedToken, uuid, 2)
	f.mode("second", "")
	f.mustRun("user", "new-link", "alice")
	reads(path, uuid, 2)

	// The address changes: the old one and the phone end, and nobody reads the new ID there.
	f.deliverFrom("main")
	result, _, _ = f.script("user", "new-link", "alice", "--new-address", "--yes", "--json")
	last := f.user("main", "alice").UUID
	data := newLinkData(t, result.Data)
	if !data.SendLink || data.Address != addressNew || !strings.HasPrefix(result.Content, subOrigin+"/sub/") || last == uuid {
		t.Fatalf("%+v", result)
	}
	for _, address := range []string{path, "/sub/" + prepared + "/" + preparedToken, "/device/" + set.id + "/" + set.session} {
		if _, status := fetchLinks(t, origin+address); status != http.StatusNotFound {
			t.Fatalf("%s: %d", address, status)
		}
	}
	reads(strings.TrimPrefix(result.Content, subOrigin), last, 2)
}

// The command must not say that all is done while the delivery still gives the old ID.
func TestNewLinkSaysThatTheDeliveryWaits(t *testing.T) {
	f := newFleet(t)
	f.withDelivery()
	first, _ := f.issue("--format", "link")
	f.deliverFrom("second")
	f.mustRun("subscription", "sync")
	f.mode("second", "down")
	result, _, status := f.script("user", "new-link", "alice", "--keep-address", "--yes", "--json")
	if data := newLinkData(t, result.Data); status != exitPartial || !data.DeliveryWaits || !strings.Contains(result.Output, "subscription sync") {
		t.Fatalf("%d %+v", status, result)
	}
	// A later wish for a new address is answered, not forgotten.
	plan := f.mustPlan(newLinkAction, map[string]string{"username": "alice", "address": "new"})
	if note := plan.Access.NoteDetails[0]; note.Code != api.NoteNewLinkWaits || !strings.Contains(note.Text, "--new-address") {
		t.Fatalf("%+v", note)
	}
	// An address that could not be delivered is not the one that is shown later.
	if _, status := f.issue("--format", "link", "--new-address", "--yes"); status == 0 {
		t.Fatal("the new address was not delivered, and nobody said so")
	}
	f.mode("second", "")
	result, _, status = f.script("user", "new-link", "alice", "--yes", "--json")
	if data := newLinkData(t, result.Data); status != 0 || data.DeliveryWaits {
		t.Fatalf("%d %+v", status, result)
	}
	if shown, _ := f.issue("--format", "link"); shown.Content != first.Content {
		t.Fatal("the address changed")
	}
}

func TestSubscriptionFollowsAfterACrash(t *testing.T) {
	f := newFleet(t)
	origin := f.withDelivery()
	link, _ := f.issue("--format", "link")
	path := strings.TrimPrefix(link.Content, subOrigin)
	// The workspace has the new ID, and the process stopped before the subscription and the servers.
	st := f.open()
	app := f.app(st)
	uuid := "55555555-5555-5555-5555-555555555555"
	plan, err := app.planUserChange(userChange{action: "new-link", people: []changedPerson{{username: "alice", uuid: uuid}}, newAddress: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SaveUserChanges(app.ctx, plan.changes); err != nil {
		t.Fatal(err)
	}
	st.Close()
	if out := f.mustRun("user", "new-link", "alice", "--yes"); !strings.Contains(out, "--base-url <address>") {
		t.Fatal(out)
	}
	if f.user("main", "alice").UUID != uuid {
		t.Fatal("the repeated command made another ID")
	}
	if _, status := fetchLinks(t, origin+path); status != http.StatusNotFound {
		t.Fatalf("the address that had to end answers %d", status)
	}
	fresh, status := f.issue("--format", "link")
	if status != 0 {
		t.Fatalf("%+v", fresh.Error)
	}
	if links, _ := fetchLinks(t, origin+strings.TrimPrefix(fresh.Content, subOrigin)); strings.Count(links, uuid) != 2 {
		t.Fatal(links)
	}
}

func TestUserListMarksManyNetworks(t *testing.T) {
	counts := []int{unusualNetworks, unusualNetworks + 1}
	live := []model.UserAccessStatus{{Email: "a@global", SourceNetworks: &counts[0]}, {Email: "b@global", SourceNetworks: &counts[1]}, {Email: "c@global"}}
	networks := sourceNetworks(live)
	for email, want := range map[string]string{"a@global": "10", "b@global": "11 (many)", "c@global": "unknown"} {
		if got := networksText(networks, email); got != want {
			t.Errorf("%s: %q, want %q", email, got, want)
		}
	}
	rows := userList([]model.User{{Email: "b@global"}, {Email: "c@global"}}, nil, networks, time.Now())
	if !rows[0].ManyNetworks || *rows[0].SourceNetworks != 11 || rows[1].SourceNetworks != nil {
		t.Errorf("%+v", rows)
	}
}
