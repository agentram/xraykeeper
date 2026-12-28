package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/skip2/go-qrcode"

	"xraykeeper/internal/backup"
	"xraykeeper/internal/defaults"
	"xraykeeper/internal/deploy"
	"xraykeeper/internal/doctor"
	"xraykeeper/internal/ha"
	"xraykeeper/internal/haproxy"
	"xraykeeper/internal/logx"
	"xraykeeper/internal/model"
	"xraykeeper/internal/operations"
	"xraykeeper/internal/progress"
	"xraykeeper/internal/roster"
	"xraykeeper/internal/ssh"
	"xraykeeper/internal/store/local"
	"xraykeeper/internal/util"

	"github.com/google/uuid"
	"github.com/spf13/cobra"
)

type deskControl struct {
	dataDir     string
	interactive bool
	template    *App
	// restoreArchives holds the archive that this job made for a server, by target ID. A failed
	// update or deploy returns to it and never to an older one.
	restoreArchives map[string]string
	// resumedPlan is the plan that the running job continues; empty for a new job.
	resumedPlan string
	// userArchive is the workspace archive of the running user change.
	userArchive *workspaceArchive
}
type controlSnapshot struct {
	Servers  []model.Server       `json:"servers"`
	Users    []model.User         `json:"users"`
	Backends []model.ProxyBackend `json:"backends"`
	// Groups and WithoutServer are left out while there are no groups.
	Groups        []model.Group `json:"groups,omitempty"`
	WithoutServer []model.User  `json:"withoutServer,omitempty"`
}

func (d *deskControl) Catalog() []operations.Action { return commandCatalog(newRootCmd(&App{})) }

// snapshotSecretPrefix marks a server secret replaced by its fingerprint.
const snapshotSecretPrefix = "sha256:"

// RedactSnapshot replaces server private keys in a plan snapshot with fingerprints
// before the journal stores it. Recovery compares fingerprints, so a changed key is
// still detected. User records stay whole: recovery restores them.
func (d *deskControl) RedactSnapshot(raw json.RawMessage) (json.RawMessage, bool) {
	var snap controlSnapshot
	if json.Unmarshal(raw, &snap) != nil || !redactSnapshotSecrets(&snap) {
		return raw, false
	}
	out, err := json.Marshal(snap)
	if err != nil {
		return raw, false
	}
	return out, true
}

// redactSnapshotSecrets fingerprints server private keys in place and reports a change.
// Values that are already fingerprints stay as they are. An unsalted SHA-256 is safe
// only for high-entropy keys like these; never add a guessable value here.
func redactSnapshotSecrets(snap *controlSnapshot) bool {
	changed := false
	seal := func(server *model.Server) {
		for _, value := range []*string{&server.RealityPrivateKey, &server.VLESSServerDecryption, &server.Hysteria2Obfs} {
			if *value == "" || strings.HasPrefix(*value, snapshotSecretPrefix) {
				continue
			}
			sum := sha256.Sum256([]byte(*value))
			*value = snapshotSecretPrefix + hex.EncodeToString(sum[:])
			changed = true
		}
	}
	for i := range snap.Servers {
		seal(&snap.Servers[i])
	}
	for i := range snap.Backends {
		if snap.Backends[i].BackendServer != nil {
			server := *snap.Backends[i].BackendServer
			seal(&server)
			snap.Backends[i].BackendServer = &server
		}
	}
	return changed
}

// TransientValues names the credentials that never reach the operations journal,
// such as the Telegram bot token. User UUIDs and emails stay: recovery of a user
// change replays them, and the workspace store keeps them anyway.
func (d *deskControl) TransientValues() map[string][]string {
	out := map[string][]string{}
	for _, action := range d.Catalog() {
		for _, field := range action.Fields {
			if field.Secret && field.Type != "bool" && field.Name != "uuid" && field.Name != "email" {
				out[action.ID] = append(out[action.ID], field.Name)
			}
		}
	}
	return out
}

// workspaceError keeps the reason of a workspace that needs a newer program and hides the rest.
func workspaceError(err error) error {
	var newer *local.NewerWorkspaceError
	if errors.As(err, &newer) {
		return newer
	}
	return operations.ErrUnavailable
}

func (d *deskControl) snapshot(ctx context.Context) (controlSnapshot, string, error) {
	snap := controlSnapshot{Servers: []model.Server{}, Users: []model.User{}, Backends: []model.ProxyBackend{}}
	st, err := local.OpenReadOnly(ctx, d.dataDir)
	if errors.Is(err, os.ErrNotExist) {
		sum := sha256.Sum256([]byte("empty"))
		return snap, hex.EncodeToString(sum[:]), nil
	}
	if err != nil {
		return snap, "", workspaceError(err)
	}
	defer st.Close()
	snap.Servers, err = st.ListServers(ctx)
	if err != nil {
		return snap, "", err
	}
	for _, server := range snap.Servers {
		rows, err := st.ListUsers(ctx, server.ID)
		if err != nil {
			return snap, "", err
		}
		snap.Users = append(snap.Users, stillEnds(rows)...)
		backends, err := st.ListProxyBackends(ctx, server.ID)
		if err != nil {
			return snap, "", err
		}
		snap.Backends = append(snap.Backends, backends...)
	}
	if snap.Groups, err = st.ListGroups(ctx); err != nil {
		return snap, "", err
	}
	if snap.WithoutServer, err = st.ListPeopleWithoutServer(ctx); err != nil {
		return snap, "", err
	}
	stillEnds(snap.WithoutServer)
	raw, err := json.Marshal(snap)
	if err != nil {
		return snap, "", err
	}
	sum := sha256.Sum256(raw)
	return snap, hex.EncodeToString(sum[:]), nil
}
func (d *deskControl) Revision(ctx context.Context) (string, error) {
	_, revision, err := d.snapshot(ctx)
	return revision, err
}

// namesServer returns the saved server that a request is for, if its command takes one.
func namesServer(action *operations.Action, request operations.Request) string {
	if request.Action == "update.apply" || request.Action == "server.ha-apply" {
		return "" // They check their servers themselves.
	}
	if len(request.Arguments) > 0 && len(action.Arguments) > 0 && action.Arguments[0].Name == "server" {
		return request.Arguments[0]
	}
	return request.Values["server"]
}

// prepareCommand lets the command itself plan the change, on a workspace that it cannot write.
func (d *deskControl) prepareCommand(ctx context.Context, definition *operations.Action, request operations.Request, snap controlSnapshot, revision string) (operations.Plan, error) {
	change, err := d.planCommand(ctx, &request)
	if err != nil {
		return operations.Plan{}, err
	}
	targets := []operations.Target{}
	for _, srv := range change.targets {
		targets = append(targets, operations.Target{ID: fmt.Sprintf("node-%d", srv.ID), Name: srv.Name})
	}
	targets = append(targets, operations.Target{ID: "workspace", Name: "Refresh subscriptions"})
	raw, err := json.Marshal(snap)
	if err != nil {
		return operations.Plan{}, err
	}
	return operations.Plan{Action: definition.ID, Title: definition.Title, Mutation: true, Targets: targets, Destructive: definition.Destructive || len(change.changes.Delete) > 0,
		Request: request, Revision: revision, Snapshot: raw, Access: change.preview()}, nil
}

// planCommand runs a command only to learn what it would do. It completes the request; see fixPeople.
func (d *deskControl) planCommand(ctx context.Context, request *operations.Request) (changePlan, error) {
	var change changePlan
	store, err := local.OpenReadOnly(ctx, d.dataDir)
	if err != nil {
		return change, workspaceError(err)
	}
	defer store.Close()
	a := &App{internal: true, dryRun: true, ctx: ctx, dataDir: d.dataDir, store: store, writer: io.Discard, planning: &change}
	if err := d.fixPeople(a, request); err != nil {
		return change, err
	}
	cmd, err := prepareInvocation(a, *request)
	if err != nil {
		return change, err
	}
	return change, cmd.RunE(cmd, request.Arguments)
}

func (d *deskControl) Prepare(ctx context.Context, request operations.Request) (operations.Plan, error) {
	var definition *operations.Action
	for _, a := range d.Catalog() {
		if a.ID == request.Action {
			copy := a
			definition = &copy
			break
		}
	}
	if definition == nil {
		return operations.Plan{}, operations.ErrInvalid
	}
	request.Values = maps.Clone(request.Values)
	if request.Values == nil {
		request.Values = map[string]string{}
	}
	if d.interactive && request.Action == "subscription.invite" {
		request.Values["check-service"] = "true"
	}
	// Desk shows issued access as a PNG QR code next to the text, so the terminal QR code
	// and its scanning hint stay out of the result.
	if d.interactive && (request.Action == "user.link" || request.Action == createSubscription || request.Action == issueSubscription) {
		request.Values["qr"] = "false"
	}
	action := subscriptionUserAction(request.Action)
	if request.Action == createSubscription || action == "user.add" && request.Values["uuid"] == "" {
		request.Values["uuid"] = uuid.NewString()
	}
	instance := &App{internal: true, ctx: ctx, dataDir: d.dataDir, writer: io.Discard}
	if _, err := prepareInvocation(instance, request); err != nil {
		return operations.Plan{}, operations.ErrInvalid
	}
	snap, revision, err := d.snapshot(ctx)
	if err != nil {
		return operations.Plan{}, workspaceError(err)
	}
	waiting, err := d.waitingServers(ctx, snap.Servers)
	if err != nil {
		return operations.Plan{}, err
	}
	if err := refuseWaiting(waiting, definition, request); err != nil {
		return operations.Plan{}, err
	}
	if plannedMutation(action) {
		return d.prepareCommand(ctx, definition, request, snap, revision)
	}
	targets := []operations.Target{}
	global := userGlobalMutation(action)
	name := request.Values["server"]
	if name == "" && len(request.Arguments) > 0 {
		name = request.Arguments[0]
	}
	if request.Values["proxy"] != "" {
		name = request.Values["proxy"]
	}
	stopOnFailure := false
	mutation := definition.Mutation
	if request.Action == "user.reconcile" {
		source := strings.TrimSpace(request.Values["from-server"])
		destination := strings.TrimSpace(request.Values["to-server"])
		all, _ := strconv.ParseBool(request.Values["all"])
		mutation, _ = strconv.ParseBool(request.Values["apply"])
		found := false
		for _, server := range snap.Servers {
			if server.Name == source {
				found = true
			}
		}
		if !found || source == destination || (destination != "" && all) {
			return operations.Plan{}, operations.ErrInvalid
		}
		for _, server := range snap.Servers {
			if server.Name != source && ((destination != "" && server.Name == destination) || (destination == "" && (all || server.Enabled))) {
				targets = append(targets, operations.Target{ID: fmt.Sprintf("node-%d", server.ID), Name: server.Name})
			}
		}
		if len(targets) == 0 {
			return operations.Plan{}, operations.ErrInvalid
		}
	}
	for _, server := range snap.Servers {
		if request.Action != "user.reconcile" && ((global && (server.Enabled || request.Action == disableSubscription && waiting[server.Name] == nil && hasSubscriptionUser(snap.Users, server.ID, request.Values["username"]))) || (!global && name == server.Name)) {
			target := operations.Target{ID: fmt.Sprintf("node-%d", server.ID), Name: server.Name}
			if request.Action == "deploy" && !server.IsProxy() {
				target.XrayImage = logx.Sanitize(defaults.WithoutDigest(defaults.DefaultXrayImage(normalizeXrayVersionTag(server.XrayVersion))))
			}
			targets = append(targets, target)
		}
	}

	if named := namesServer(definition, request); named != "" && !slices.ContainsFunc(snap.Servers, func(s model.Server) bool { return s.Name == named }) {
		return operations.Plan{}, &local.NotFoundError{Kind: "server", Name: named}
	}

	if request.Action == "server.remove" || request.Action == "server.cleanup" || request.Action == "server.disable" {
		// Refuse before the plan takes a backup; the command explains the disable step.
		st, e := local.OpenReadOnly(ctx, d.dataDir)
		if e != nil {
			return operations.Plan{}, operations.ErrUnavailable
		}
		defer st.Close()
		if srv, e := st.GetServerByName(ctx, name); e == nil {
			if on, e := st.SubscriptionDelivery(ctx, srv.ID); e != nil {
				return operations.Plan{}, operations.ErrUnavailable
			} else if on {
				return operations.Plan{}, errDeliveryHostActive
			}
		}
	}
	if request.Action == "server.ha-apply" {
		st, e := local.OpenReadOnly(ctx, d.dataDir)
		if e != nil {
			return operations.Plan{}, operations.ErrUnavailable
		}
		defer st.Close()
		proxy, e := st.GetServerByName(ctx, name)
		if e != nil || !proxy.IsProxy() || !proxy.Enabled {
			return operations.Plan{}, operations.ErrInvalid
		}

		backends, e := st.ListAttachedBackendServers(ctx, proxy.ID)
		if e != nil {
			return operations.Plan{}, operations.ErrUnavailable
		}
		draining, e := st.ListDrainingBackendServers(ctx, proxy.ID)
		if e != nil {
			return operations.Plan{}, operations.ErrUnavailable
		}
		nodes, e := ha.Plan(*proxy, backends, draining)
		if e != nil {
			return operations.Plan{}, e
		}
		targets = nil
		for _, node := range nodes {
			targets = append(targets, operations.Target{ID: fmt.Sprintf("node-%d", node.ID), Name: node.Name})
		}
		stopOnFailure = true
	}
	if request.Action == "update.apply" {
		st, e := local.OpenReadOnly(ctx, d.dataDir)
		if e != nil {
			return operations.Plan{}, operations.ErrUnavailable
		}
		defer st.Close()
		all, _ := strconv.ParseBool(request.Values["all"])
		dropOldClients, _ := strconv.ParseBool(request.Values["drop-old-clients"])
		servers, e := (&App{ctx: ctx, store: st}).updateTargets(request.Arguments, all, dropOldClients)
		if e != nil {
			return operations.Plan{}, e
		}
		targets = nil
		for _, server := range servers {
			targets = append(targets, operations.Target{ID: fmt.Sprintf("node-%d", server.ID), Name: server.Name, XrayImage: logx.Sanitize(defaults.WithoutDigest(deployImages(targetXrayVersion(server.XrayVersion), deploySettings{})["xraykeeper-xray"]))})
		}
		stopOnFailure = true
	}
	if global && len(targets) == 0 {
		if len(waiting) > 0 {
			return operations.Plan{}, waiting[firstName(waiting)]
		}
		return operations.Plan{}, errors.New("NO_ENABLED_SERVERS")
	}
	if global {
		validationStore, e := local.OpenReadOnly(ctx, d.dataDir)
		if e != nil {
			return operations.Plan{}, operations.ErrUnavailable
		}
		validationApp := &App{ctx: ctx, store: validationStore}
		defer validationStore.Close()
		change := userChange{action: strings.TrimPrefix(action, "user."), people: onePerson(strings.TrimSpace(request.Values["username"]))}
		if value := request.Values["date"]; value != "" {
			if change.expiry, e = model.ParseExpiryDate(value); e != nil {
				return operations.Plan{}, operations.ErrInvalid
			}
		}
		enabled, e := validationApp.resolveChangeServers(change.names(), change.repairs)
		if e != nil {
			return operations.Plan{}, &codedError{code: "IDENTITY_CONFLICT", detail: e}
		}
		username := strings.TrimSpace(request.Values["username"])
		if username == "" {
			return operations.Plan{}, operations.ErrInvalid
		}
		state, e := validationApp.accessState()
		if e != nil {
			return operations.Plan{}, operations.ErrUnavailable
		}
		if action == "user.add" {
			groups, e := parseNames(request.Values["group"])
			if e != nil {
				return operations.Plan{}, operations.ErrInvalid
			}
			if e := state.Join(groups, []string{username}); e != nil {
				return operations.Plan{}, e
			}
		}
		access := state.Access()
		if request.Action == createSubscription {
			nodes, err := validationStore.SubscriptionNodes(ctx)
			if err != nil {
				return operations.Plan{}, operations.ErrUnavailable
			}
			ready := false
			for _, node := range nodes {
				if access.Allows(username, node.ID) && len(deployableEnabledProfiles(node)) > 0 {
					ready = true
					break
				}
			}
			if !ready {
				return operations.Plan{}, errors.New("SUBSCRIPTION_NO_READY_PROFILES")
			}
		}
		noServer := slices.ContainsFunc(snap.WithoutServer, func(u model.User) bool { return u.Username == username })
		if request.Action != disableSubscription {
			targets = slices.DeleteFunc(targets, func(target operations.Target) bool {
				id, _ := strconv.ParseInt(strings.TrimPrefix(target.ID, "node-"), 10, 64)
				if access.Allows(username, id) {
					return false
				}
				// A removal also goes where the person had access before a change of the groups.
				waits, e := validationApp.serversWaitingFor(username, []model.Server{{ID: id, Name: target.Name}})
				return change.action != "rm" || !hasSubscriptionUser(snap.Users, id, username) && e == nil && len(waits) == 0
			})
			var on, missing []string
			for _, target := range targets {
				if slices.ContainsFunc(snap.Users, func(u model.User) bool {
					return target.ID == fmt.Sprintf("node-%d", u.ServerID) && u.Username == username
				}) {
					on = append(on, target.Name)
				} else {
					missing = append(missing, target.Name)
				}
			}
			waiting, e := validationApp.serversWaitingFor(username, enabled)
			if e != nil {
				return operations.Plan{}, operations.ErrUnavailable
			}
			if e := assignmentConflict(change.action, username, on, missing, waiting, noServer); e != nil {
				return operations.Plan{}, e
			}
			if allow, _ := strconv.ParseBool(request.Values["allow-no-server"]); action == "user.add" && len(targets) == 0 && !allow {
				return operations.Plan{}, withoutServerError([]string{username})
			}
		}
		if action == "user.quota-reset" && len(targets) == 0 {
			return operations.Plan{}, withoutServerNow(username)
		}
		if action == "user.add" {
			if e := validationApp.refuseUserLike(username, request.Values["email"]); e != nil {
				return operations.Plan{}, &codedError{code: "USER_ASSIGNMENT_CONFLICT", detail: e}
			}
		}
		if value := request.Values["uuid"]; value != "" {
			if _, e := uuid.Parse(value); e != nil {
				return operations.Plan{}, operations.ErrInvalid
			}
		}
		for _, field := range []string{"expiry", "date"} {
			if _, e := model.ParseExpiryDate(request.Values[field]); e != nil {
				return operations.Plan{}, operations.ErrInvalid
			}
		}
		for _, field := range []string{"quota-bytes", "monthly-bytes", "monthly-gb"} {
			if value := request.Values[field]; value != "" {
				n, e := strconv.ParseInt(value, 10, 64)
				if e != nil || n < 0 {
					return operations.Plan{}, operations.ErrInvalid
				}
			}
		}
		seenUUID := ""
		for _, user := range snap.Users {
			// A disabled server keeps the users it had; it gets the current ones when it is enabled.
			if user.Username == request.Values["username"] && action != "user.rm" && slices.ContainsFunc(enabled, func(s model.Server) bool { return s.ID == user.ServerID }) {
				if seenUUID != "" && seenUUID != user.UUID {
					return operations.Plan{}, &codedError{code: "IDENTITY_CONFLICT", detail: fmt.Errorf("user %s has different IDs on the servers; copy the users of one server with `xraykeeper user reconcile --from-server <server> --all`", username)}
				}
				seenUUID = user.UUID
			}
		}
	}
	switch request.Action {
	case createSubscription:
		targets = append(targets, operations.Target{ID: "workspace", Name: "Publish subscription"})
	case disableSubscription:
		targets = append([]operations.Target{{ID: "workspace", Name: "Stop subscription delivery"}}, targets...)
		stopOnFailure = false
	}
	if len(targets) == 0 {
		targets = append(targets, operations.Target{ID: "workspace", Name: "Local workspace"})
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		return operations.Plan{}, err
	}
	var access *operations.AccessPreview
	if len(snap.Groups) > 0 {
		st, err := local.OpenReadOnly(ctx, d.dataDir)
		if err != nil {
			return operations.Plan{}, operations.ErrUnavailable
		}
		defer st.Close()
		change, err := (&App{ctx: ctx, store: st}).serverActionAccess(request)
		if err != nil {
			return operations.Plan{}, err
		}
		switch request.Action {
		case "server.disable", "server.backend.attach", "server.backend.detach":
			if allow, _ := strconv.ParseBool(request.Values["allow-no-server"]); !allow && len(change.withoutServer) > 0 {
				return operations.Plan{}, withoutServerError(change.withoutServer)
			}
		}
		access = change.preview()
	}
	if request.Action == issueSubscription {
		st, err := local.OpenReadOnly(ctx, d.dataDir)
		if err != nil {
			return operations.Plan{}, operations.ErrUnavailable
		}
		defer st.Close()
		change, err := (&App{ctx: ctx, store: st, dataDir: d.dataDir}).planAddress(request)
		if err != nil {
			return operations.Plan{}, err
		}
		access = change.preview()
	}
	switch request.Action {
	case "user.add", "user.enable", "user.disable", "user.expiry-set", "user.expiry-clear", "user.quota-set", "user.rm":
		planned := request
		if change, err := d.planCommand(ctx, &planned); err != nil {
			slog.Debug("the notes of a user change are missing", "error", err) // the operation says what is wrong
		} else if len(change.notes) > 0 {
			access = changePlan{notes: change.notes}.preview()
		}
	}
	switch request.Action {
	case "deploy", "server.rotate-keys", "server.profile.port", "server.profile.obfuscation":
		if d.interactive {
			break // the command itself says it
		}
		st, err := local.OpenReadOnly(ctx, d.dataDir)
		if err != nil {
			return operations.Plan{}, operations.ErrUnavailable
		}
		defer st.Close()
		notes, err := (&App{ctx: ctx, store: st, dataDir: d.dataDir}).linkNotes(request)
		if err != nil {
			return operations.Plan{}, err
		}
		if len(notes) > 0 {
			access = changePlan{notes: notes}.preview()
		}
	}
	if request.Action == protectAction && d.interactive {
		// Only the server knows the exact plan: the command line shows it before its question, and a
		// job without the value "yes" returns it.
		access = protectionNote()
	}
	destructive := definition.Destructive
	if request.Action == "server.delivery" {
		// Only --disable removes the subscription files; enabling delivery keeps them.
		destructive, _ = strconv.ParseBool(request.Values["disable"])
	}
	return operations.Plan{Action: definition.ID, Title: definition.Title, StopOnFailure: stopOnFailure, Mutation: mutation, Targets: targets, Destructive: destructive && mutation, Request: request, Revision: revision, Snapshot: raw, Access: access}, nil
}
func userGlobalMutation(action string) bool {
	switch action {
	case "user.add", "user.rm", "user.enable", "user.disable", "user.expiry-set", "user.expiry-clear", "user.quota-set", "user.quota-reset":
		return true
	}
	return false
}

// savedUserChange reports whether the action is saved for all servers before the first of them
// changes. A quota reset only acts on the running agents.
func savedUserChange(action string) bool {
	action = subscriptionUserAction(action)
	return plannedMutation(action) || userGlobalMutation(action) && action != "user.quota-reset"
}

func prepareInvocation(a *App, request operations.Request) (*cobra.Command, error) {
	root := newRootCmd(a)
	path := strings.Split(request.Action, ".")
	command, remaining, err := root.Find(path)
	if err != nil || len(remaining) != 0 || command.RunE == nil || actionID(command) != request.Action || command.Name() == "machine" {
		return nil, operations.ErrInvalid
	}
	for name, value := range request.Values {
		flag := command.Flags().Lookup(name)
		if flag == nil || name == "help" || flag.Annotations[terminalFlag] != nil {
			return nil, operations.ErrInvalid
		}
		if err := flag.Value.Set(value); err != nil {
			return nil, operations.ErrInvalid
		}
		flag.Changed = true
	}
	if flag := command.Flags().Lookup("username"); flag != nil && flag.Annotations[neededFlag] != nil && !flag.Changed {
		return nil, operations.ErrInvalid
	}
	command.SetContext(a.ctx)
	command.SetOut(a.output())
	command.SetErr(a.output())
	if err := command.ValidateRequiredFlags(); err != nil {
		return nil, operations.ErrInvalid
	}
	if command.Args != nil {
		if err := command.Args(command, request.Arguments); err != nil {
			return nil, operations.ErrInvalid
		}
	}
	return command, nil
}

func (d *deskControl) instance(ctx context.Context, target operations.Target, action string) (*App, error) {
	a := &App{internal: true, ctx: ctx, dataDir: d.dataDir, writer: io.Discard, logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	var err error
	root := newRootCmd(a)
	selected, _, findErr := root.Find(strings.Split(action, "."))
	if findErr != nil {
		return nil, operations.ErrInvalid
	}
	if selected.Annotations["xraykeeper.local-state"] != "none" {
		a.store, err = local.Open(ctx, d.dataDir)
		if err != nil {
			return nil, err
		}
		cwd, _ := os.Getwd()
		a.repoRoot, err = resolveRepoRoot(cwd)
		if err != nil {
			a.store.Close()
			return nil, err
		}
	}
	if d.template != nil {
		a.remoteHTTPHook = d.template.remoteHTTPHook
		a.remoteExecHook = d.template.remoteExecHook
		a.remoteFileHook = d.template.remoteFileHook
		a.sleepHook = d.template.sleepHook
		a.lockHook = d.template.lockHook
		a.deliveryCheckHook = d.template.deliveryCheckHook
		a.offlineSSH = d.template.offlineSSH
		// The worker of Desk speaks its protocol on the output, so it gets no progress text.
		if (returnsToBackup(action) || strings.HasPrefix(action, "server.profile.")) && !d.interactive {
			a.live = d.template.output()
		}
	}
	if strings.HasPrefix(target.ID, "node-") {
		a.operationTarget, _ = strconv.ParseInt(strings.TrimPrefix(target.ID, "node-"), 10, 64)
	}
	return a, nil
}

func (d *deskControl) Backup(ctx context.Context, p operations.Plan, target operations.Target) error {
	d.restoreArchives = nil
	if target.ID == "workspace" && (p.Action == createSubscription || p.Action == disableSubscription || accessMutation(p.Action)) {
		// A saved change of users has its workspace archive already; see BeforeApply.
		return nil
	}
	if !p.Mutation || p.Action == "server.backup" || p.Action == "server.free-space" || p.Action == protectAction || strings.HasPrefix(p.Action, "subscription.") || strings.HasPrefix(p.Action, "observe.") {
		return nil
	}
	if p.Action == "server.restore" {
		// The remote restore validates and stages its source before any remote backup.
		_, _, err := backup.LocalBackup(d.dataDir, filepath.Join(d.dataDir, "backups"), backupReason(p.Action))
		return err
	}
	if !remoteMutation(p.Action) {
		if p.Action == "user.reconcile" || p.Action == "server.add" || p.Action == "server.rotate-keys" || strings.HasPrefix(p.Action, "server.profile.") || strings.HasPrefix(p.Action, "server.backend.") || strings.HasPrefix(p.Action, "server.set-") || p.Action == "server.enable" || p.Action == "server.disable" {
			_, _, err := backup.LocalBackup(d.dataDir, filepath.Join(d.dataDir, "backups"), backupReason(p.Action))
			return err
		}
		return nil
	}
	a, err := d.instance(ctx, target, p.Action)
	if err != nil {
		return err
	}
	defer func() {
		if a.store != nil {
			_ = a.store.Close()
		}
	}()
	server, err := a.store.GetServerByID(ctx, a.operationTarget)
	if err != nil {
		return err
	}
	if savedUserChange(p.Action) && d.resumedPlan != p.ID {
		// The server has the change already, for example when a repeated command finishes others.
		if pending, err := a.store.ListPendingUserChanges(ctx, server.ID); err == nil && len(pending) == 0 {
			return nil
		}
	}
	// A registered, uninitialised node has no remote runtime to back up. After `server set-host`
	// or a reinstall the record looks deployed while the host is empty, so init always checks.
	// The certificate may come before the installation too.
	installs := p.Action == "server.init" || p.Action == "server.certificate" || server.LastDeployAt == nil && p.Action == "server.ha-apply"
	if installs || p.Action == "deploy" || p.Action == "server.ha-apply" {
		presence, e := a.serverPresence(*server)
		if e != nil {
			return e
		}
		if presence == deploy.PresenceAbsent && !installs {
			return refuseEmptyServer(*server)
		}
		if presence == deploy.PresenceUnknown && server.LastDeployAt != nil && installs {
			return fmt.Errorf("could not check whether XrayKeeper is installed on %s (%s): sudo or Docker does not answer there", server.Name, server.Host)
		}
		if presence != deploy.PresencePresent && installs {
			_, _, e := backup.LocalBackup(d.dataDir, filepath.Join(d.dataDir, "backups"), backupReason(p.Action))
			return e
		}
	}
	if p.Action == "update.apply" {
		// Nothing changes on a server that is up to date; Apply reports it.
		if state, err := a.updateState(*server); err == nil && state.State == updateCurrent {
			return nil
		}
		a.say(server.Name, "creating a backup")
	}

	if savedUserChange(p.Action) {
		a.workspaceArchive = d.userArchive
	}
	record, err := a.backupServer(server.Name, backupReason(p.Action))
	if err != nil {
		return err
	}
	sum, err := util.SHA256File(record.Path)
	if err != nil || sum != record.SHA256 {
		return errors.New("BACKUP_FAILED")
	}
	d.restoreArchives = map[string]string{target.ID: record.RemotePath}
	return nil
}

type boundedOutput struct{ bytes.Buffer }

func (b *boundedOutput) Write(p []byte) (int, error) {
	n := len(p)
	remaining := 64*1024 - b.Len()
	if remaining > 0 {
		if len(p) > remaining {
			p = p[:remaining]
		}
		_, _ = b.Buffer.Write(p)
	}
	return n, nil
}

// Redact values before encoding so a secret at the end of a JSON
// string cannot consume the closing quote or otherwise damage the report.
func sanitizeDeskDoctorJSON(text string) string {
	var report doctor.Report
	if err := json.Unmarshal([]byte(text), &report); err != nil {
		return logx.Sanitize(text)
	}
	report.Server = logx.Sanitize(report.Server)
	for i := range report.Checks {
		check := &report.Checks[i]
		check.Name = logx.Sanitize(check.Name)
		check.Message = logx.Sanitize(check.Message)
		check.Hint = logx.Sanitize(check.Hint)
		for j := range check.Details {
			check.Details[j] = logx.Sanitize(check.Details[j])
		}
	}
	for service, lines := range report.Logs {
		report.Logs[service] = logx.Sanitize(lines)
	}
	raw, err := report.JSON()
	if err != nil {
		return logx.Sanitize(text)
	}
	return string(raw)
}

// nodeStepRequest turns a subscription request into the user command a node step runs. It keeps
// only the values that command defines: delivery and display values belong to the workspace step.
func nodeStepRequest(request operations.Request) operations.Request {
	request.Action = subscriptionUserAction(request.Action)
	values := map[string]string{}
	command, remaining, err := newRootCmd(&App{}).Find(strings.Split(request.Action, "."))
	if err == nil && len(remaining) == 0 {
		for name, value := range request.Values {
			if flag := command.Flags().Lookup(name); name != "help" && flag != nil && flag.Annotations[terminalFlag] == nil {
				values[name] = value
			}
		}
	}
	request.Values = values
	return request
}

func (d *deskControl) Apply(ctx context.Context, p operations.Plan, target operations.Target, recovering bool) (operations.Result, error) {
	a, err := d.instance(ctx, target, p.Action)
	if err != nil {
		return operations.Result{}, err
	}
	defer func() {
		if a.store != nil {
			_ = a.store.Close()
		}
	}()
	output := &boundedOutput{}
	a.writer = output
	a.restoreArchive = d.restoreArchives[target.ID]
	d.restoreArchives = nil
	request := p.Request
	managedAction := request.Action
	if target.ID != "workspace" && subscriptionUserAction(request.Action) != request.Action {
		request = nodeStepRequest(request)
		p.Action, p.Request = request.Action, request
		if managedAction == disableSubscription {
			if _, err := a.store.GetUser(ctx, a.operationTarget, request.Values["username"]); isNotFoundErr(err) {
				return operations.Result{}, nil
			} else if err != nil {
				return operations.Result{}, err
			}
		}
	}
	if target.ID == "workspace" && managedAction == createSubscription {
		for _, node := range p.Targets {
			if node.ID == "workspace" {
				continue
			}
			a.operationTarget, _ = strconv.ParseInt(strings.TrimPrefix(node.ID, "node-"), 10, 64)
			if err := a.verifyUserOperation(p); err != nil {
				return operations.Result{}, err
			}
		}
		a.operationTarget = 0
	}
	if target.ID == "workspace" && accessMutation(managedAction) && managedAction != createSubscription && managedAction != disableSubscription {
		// The change is saved, and the servers have it or will get it. Only the subscriptions are left.
		if managedAction == newLinkAction {
			result, err := a.finishNewLink(request)
			result.Text = logx.Sanitize(result.Text)
			if result.Content != "" {
				result.MediaType = "text/plain"
				result.QRData = qrData(result.Content)
			}
			return result, err
		}
		return operations.Result{Text: a.accessResult(request)}, a.refreshSubscriptions()
	}
	if request.Action == "user.reconcile" {
		request.Values = maps.Clone(request.Values)
		request.Values["to-server"] = target.Name
		request.Values["all"] = "false"
	}
	cmd, err := prepareInvocation(a, request)
	if err != nil {
		return operations.Result{}, err
	}
	if recovering && p.Mutation && !accessMutation(request.Action) && managedAction != createSubscription && managedAction != disableSubscription {
		return operations.Result{}, operations.ErrStale
	}
	if recovering && userGlobalMutation(request.Action) {
		if e := d.validateUserRecovery(ctx, p); e != nil {
			return operations.Result{}, e
		}
		if savedUserChange(request.Action) {
			if e := a.pendResumedChange(p); e != nil {
				return operations.Result{}, e
			}
		}
	}
	err = cmd.RunE(cmd, request.Arguments)
	text := strings.TrimSpace(output.String())
	if a.live != nil && text != "" {
		// A job keeps one result, the last one, so each server prints its own.
		fmt.Fprintln(a.live, logx.Sanitize(text))
		text = ""
	}
	result := operations.Result{Text: logx.Sanitize(text), Data: a.sharedData}
	if (request.Action == "doctor" || request.Action == "server.test") && request.Values["json"] == "true" {
		result.Text = sanitizeDeskDoctorJSON(text)
	}
	if request.Action == "user.invite" || request.Action == "user.link" || request.Action == "subscription.invite" || request.Action == "user.subscription.publish" || request.Action == createSubscription || request.Action == "user.subscription.issue" {
		metadata := strings.TrimSpace(strings.ReplaceAll(text, a.sharedContent, ""))
		result = operations.Result{Text: logx.Sanitize(metadata), Content: a.sharedContent, Data: a.sharedData, MediaType: "text/plain"}
		result.QRData = qrData(a.sharedContent)
	}
	if d.interactive {
		// A job shows the result of the last step that ran, so each step has the note.
		if note := a.leftOut(p); note != "" {
			a.warnings = append(a.warnings, note)
			result.Text = strings.TrimSpace(result.Text + "\n" + logx.Sanitize(note))
		}
	}
	// The steps of a failed operation are dropped, except for these.
	result.Warnings = logx.Sanitize(strings.Join(a.warnings, "\n"))
	if err != nil {
		return result, err
	}
	switch request.Action {
	case "server.ha-apply", "server.init", "deploy", "restart", "server.restore":
		if err := a.verifyServerOperation(); err != nil {
			if request.Action != "restart" {
				// The deploy recorded itself, but nobody knows whether the server runs it.
				err = errors.Join(err, a.store.ClearDeploySettings(a.ctx, a.operationTarget))
			}
			if request.Action == "server.restore" {
				if srv, readErr := a.store.GetServerByID(a.ctx, a.operationTarget); readErr == nil {
					warning := accessWarning(*srv, errors.New("its users were not compared with the saved ones"))
					err = errors.Join(err, errors.New(warning))
					if a.live == nil {
						// Desk shows the warnings of a failed operation, but not its error.
						result.Warnings = strings.TrimSpace(result.Warnings + "\n" + logx.Sanitize(warning))
					}
				}
			}
			return result, err
		}
	}
	if request.Action == "server.restore" {
		result.Text = strings.TrimSpace(result.Text + "\n" + logx.Sanitize(a.compareRestoredUsers()))
	}
	if request.Action == "server.ha-apply" {
		if err := a.verifyHAOperation(); err != nil {
			return result, err
		}
		if a.verifiedProxyRoutes != nil {
			if err := a.store.SetProxyRoutes(a.ctx, a.operationTarget, a.verifiedProxyRoutes); err != nil {
				return result, err
			}
		}
	}
	if target.ID != "workspace" && accessMutation(request.Action) {
		if err := progress.Step(ctx, target.Name, "verify", func() error { return a.verifyUserOperation(p) }); err != nil {
			return result, err
		}
	}
	if err := a.clearAppliedUsers(); err != nil {
		return result, err
	}
	return result, a.updateSubscriptionsAfter(request.Action)
}

// qrData is the picture of one link or code. Several links have no picture.
func qrData(content string) string {
	if content == "" || strings.Contains(content, "\n") {
		return ""
	}
	png, err := qrcode.Encode(content, qrcode.Medium, 384)
	if err != nil {
		return ""
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(png)
}

// updateSubscriptionsAfter records what a verified operation changed for managed subscriptions
// and refreshes them.
func (a *App) updateSubscriptionsAfter(action string) error {
	if action == "update.apply" && !a.runtimeChanged {
		return nil
	}
	switch action {
	case "server.ha-apply", "server.init", "deploy", "update.apply":
		srv, err := a.store.GetServerByID(a.ctx, a.operationTarget)
		if err != nil {
			return err
		}
		if err := a.store.SaveAppliedSubscriptionNode(a.ctx, *srv); err != nil {
			return err
		}
	case "server.cleanup":
		// The runtime is gone; publish the node again only after a new verified deploy.
		if err := a.store.ClearAppliedSubscriptionNode(a.ctx, a.operationTarget); err != nil {
			return err
		}
	case "server.restore":
		// A restore is a rollback of a running node. Keep the last verified profiles published:
		// withdrawing them would empty subscriptions that rely on this node until the next deploy.
		// The refresh still requires each user's identity in the restored runtime.
	case "server.set-country":
		// Only the published profile names change.
	case "server.disable", "server.enable":
		// Subscriptions list only servers in use.
	case "server.remove":
		// The node is gone from local state; managed subscriptions drop it on refresh.
	case "user.disable", "user.enable", "user.rm", "user.expiry-set", "user.expiry-clear", "user.quota-set", "user.quota-reset":
	default:
		return nil
	}
	return a.refreshSubscriptions()
}

func (a *App) refreshSubscriptions() error {
	_ = progress.Step(a.ctx, "", "subscriptions.refresh", func() error {
		a.refreshManagedAfterOperation()
		return nil
	})
	return nil
}

// verifyUserOperation checks on the server the user that the operation changed.
func (a *App) verifyUserOperation(p operations.Plan) error {
	server, err := a.store.GetServerByID(a.ctx, a.operationTarget)
	if err != nil {
		return err
	}
	return a.verifyUsers(*server, p.Action, p.Request.Values["username"])
}

// BeginJob shares one SSH connection per server across the lock, backup and apply
// steps of a job, unless the caller already shares them.
func (d *deskControl) BeginJob(ctx context.Context) (context.Context, func()) {
	if ssh.MuxFrom(ctx) != nil {
		return ctx, func() {}
	}
	mux := ssh.NewMux()
	return ssh.WithMux(ctx, mux), mux.Close
}

func (d *deskControl) Lock(ctx context.Context, p operations.Plan, target operations.Target) (context.Context, func(), error) {
	if target.ID == "workspace" || !remoteMutation(p.Action) {
		return ctx, func() {}, nil
	}
	a, err := d.instance(ctx, target, p.Action)
	if err != nil {
		return nil, nil, err
	}
	defer a.store.Close()
	server, err := a.store.GetServerByID(ctx, a.operationTarget)
	if err != nil {
		return nil, nil, err
	}
	var lease context.Context
	var release func()
	err = progress.Step(ctx, server.Name, "lock", func() error {
		lease, release, err = a.newRunner("operation.lock").Lock(ctx, sshFromServer(*server))
		return err
	})
	if err != nil {
		return lease, release, explainHostKey(*server, err)
	}
	if sendsState(p.Action) {
		a.ctx = lease
		a.allowOlder = d.allowsOlder(p)
		check := a.refuseOutdated
		if needsRelease(p.Action) {
			check = a.refuseChange
		}
		if err := check(*server); err != nil {
			release()
			return nil, nil, err
		}
	}
	return lease, release, nil
}

// allowsOlder reports whether the operator lets this version change a server of a newer one.
func (d *deskControl) allowsOlder(p operations.Plan) bool {
	allow, _ := strconv.ParseBool(p.Request.Values[olderVersionFlag])
	return allow
}

// SavedState identifies what a user change wrote to the local state, so a job that continues
// later can tell its own result from a newer change of the same user.
func (d *deskControl) SavedState(ctx context.Context, p operations.Plan) (string, error) {
	// A change of groups is planned again when it goes on; see runGroupChange.
	if !savedUserChange(p.Action) || plannedMutation(p.Action) {
		return "", nil
	}
	current, _, err := d.snapshot(ctx)
	if err != nil {
		return "", err
	}
	var rows []string
	for _, u := range current.Users {
		if u.Username == p.Request.Values["username"] {
			rows = append(rows, fmt.Sprintf("%d/%s/%s/%t/%s/%t/%d", u.ServerID, u.UUID, u.Email, u.Enabled, normalizeTimePtr(u.ExpiryDate), u.QuotaEnabled, limitOf(u))+periodState(u))
		}
	}
	for _, u := range current.WithoutServer {
		if u.Username == p.Request.Values["username"] {
			rows = append(rows, fmt.Sprintf("none/%s/%s/%t/%s/%t/%d", u.UUID, u.Email, u.Enabled, normalizeTimePtr(u.ExpiryDate), u.QuotaEnabled, limitOf(u))+periodState(u))
		}
	}
	for _, name := range model.NewAccess(current.Groups, nil).GroupsOf(p.Request.Values["username"]) {
		rows = append(rows, "group/"+name)
	}
	slices.Sort(rows)
	return util.SHA256Bytes([]byte(strings.Join(rows, "\n"))), nil
}

// Recovery can finish the reviewed user's intent, but cannot overwrite unrelated
// local changes made after the interrupted write.
func (d *deskControl) validateUserRecovery(ctx context.Context, p operations.Plan) error {
	var before controlSnapshot
	if json.Unmarshal(p.Snapshot, &before) != nil {
		return operations.ErrStale
	}
	current, _, err := d.snapshot(ctx)
	if err != nil {
		return err
	}
	// The journal keeps only fingerprints of server secrets; compare like with like.
	redactSnapshotSecrets(&before)
	redactSnapshotSecrets(&current)
	// A successful fallback deploy records execution timestamps on a reviewed node.
	// Desired server configuration must still match the captured intent.
	for i := range current.Servers {
		for _, original := range before.Servers {
			if original.ID != current.Servers[i].ID {
				continue
			}
			for _, target := range p.Targets {
				if target.ID == fmt.Sprintf("node-%d", original.ID) {
					current.Servers[i].UpdatedAt = original.UpdatedAt
					current.Servers[i].LastDeployAt = original.LastDeployAt
				}
			}
			// The country only names profiles; a fallback deploy may have detected it.
			current.Servers[i].Country = original.Country
			current.Servers[i].CountryManual = original.CountryManual
		}
	}
	left, _ := json.Marshal(before.Servers)
	right, _ := json.Marshal(current.Servers)
	if !bytes.Equal(left, right) {
		return operations.ErrStale
	}
	left, _ = json.Marshal(before.Backends)
	right, _ = json.Marshal(current.Backends)
	if !bytes.Equal(left, right) {
		return operations.ErrStale
	}
	username := p.Request.Values["username"]
	for _, snap := range []*controlSnapshot{&before, &current} {
		for i := range snap.Groups {
			snap.Groups[i].People = roster.DropNames(snap.Groups[i].People, []string{username})
		}
		snap.WithoutServer = slices.DeleteFunc(snap.WithoutServer, func(u model.User) bool { return u.Username == username })
	}
	left, _ = json.Marshal([]any{before.Groups, before.WithoutServer})
	right, _ = json.Marshal([]any{current.Groups, current.WithoutServer})
	if !bytes.Equal(left, right) {
		return operations.ErrStale
	}
	key := func(u model.User) string { return fmt.Sprintf("%d/%s", u.ServerID, u.Username) }
	old := map[string]model.User{}
	for _, u := range before.Users {
		old[key(u)] = u
	}
	touched := func(u model.User) bool {
		if u.Username != p.Request.Values["username"] {
			return false
		}
		for _, t := range p.Targets {
			if t.ID == fmt.Sprintf("node-%d", u.ServerID) {
				return true
			}
		}
		return false
	}
	for _, u := range current.Users {
		previous, exists := old[key(u)]
		delete(old, key(u))
		if !exists {
			if p.Action != "user.add" || !touched(u) || u.UUID != p.Request.Values["uuid"] {
				return operations.ErrStale
			}
			continue
		}
		if touched(u) {
			u.UpdatedAt = previous.UpdatedAt
			switch p.Action {
			case "user.enable", "user.disable":
				u.Enabled = previous.Enabled
			case "user.expiry-set", "user.expiry-clear":
				u.Enabled = previous.Enabled
				u.ExpiryDate, u.Renewal = previous.ExpiryDate, previous.Renewal
			case "user.quota-set", "user.quota-reset":
				u.TrafficLimitByte = previous.TrafficLimitByte
				u.QuotaEnabled = previous.QuotaEnabled
				u.QuotaBlocked = previous.QuotaBlocked
				u.QuotaBlockedAt = previous.QuotaBlockedAt
			}
		}
		left, _ := json.Marshal(previous)
		right, _ := json.Marshal(u)
		if !bytes.Equal(left, right) {
			return operations.ErrStale
		}
	}
	for _, u := range old {
		// A removal also covers the records of disabled servers, which are not targets.
		if p.Action != "user.rm" || u.Username != p.Request.Values["username"] {
			return operations.ErrStale
		}
	}
	return nil
}

func (d *deskControl) CanResume(ctx context.Context, p operations.Plan) error {
	if !p.Mutation {
		return nil
	}
	p.Action = subscriptionUserAction(p.Action)
	if plannedMutation(p.Action) {
		d.resumedPlan = p.ID
		return nil
	}
	if !userGlobalMutation(p.Action) {
		return operations.ErrStale
	}
	d.resumedPlan = p.ID
	return d.validateUserRecovery(ctx, p)
}

func remoteMutation(action string) bool {
	if accessMutation(action) {
		return true
	}
	switch action {
	case "server.ha-apply", "deploy", "update.apply", "restart", "server.init", "server.restore", "server.cleanup", "server.backup", "server.free-space", protectAction, "server.monitor.up", "server.monitor.down", "server.monitor.telegram-setup", "server.certificate", "user.debug.start", "user.debug.stop":
		return true
	}
	return false
}

// serverReadyTimeout is how long Xray and the agent have to answer after a change. Tests shorten it.
var serverReadyTimeout = 45 * time.Second

func (a *App) verifyServerOperation() error {
	ctx, cancel := context.WithTimeout(a.ctx, serverReadyTimeout)
	defer cancel()
	previous := a.ctx
	a.ctx = ctx
	defer func() { a.ctx = previous }()
	server, err := a.store.GetServerByID(ctx, a.operationTarget)
	if err != nil {
		return err
	}
	for {
		raw, e := a.fetchRemoteAgent(*server, "GET", a.agentURL("/health"), nil)
		if e == nil {
			var health agentHealth
			if json.Unmarshal(raw, &health) == nil && health.XrayAPIReachable != nil && *health.XrayAPIReachable {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return errors.New("APPLY_UNVERIFIED")
		case <-time.After(time.Second):
		}
	}
}

func (a *App) verifyHAOperation() error {
	server, err := a.store.GetServerByID(a.ctx, a.operationTarget)
	if err != nil {
		return err
	}
	if !server.IsProxy() {
		return nil
	}
	backends, err := a.attachedBackendServers(*server)
	if err != nil {
		return errors.New("APPLY_UNVERIFIED")
	}
	return a.verifyHAEntry(*server, backends)
}

// haVerifyTimeout bounds the wait for an entry to report its backends.
var haVerifyTimeout = 30 * time.Second

// verifyHAEntry waits until the entry reports exactly the given backends, all available.
func (a *App) verifyHAEntry(server model.Server, backends []model.Server) error {
	ctx, cancel := context.WithTimeout(a.ctx, haVerifyTimeout)
	defer cancel()
	previous := a.ctx
	a.ctx = ctx
	defer func() { a.ctx = previous }()
	for {
		body, e := a.fetchRemoteAgent(server, "GET", a.agentURL("/ha/status"), nil)
		var status haproxy.Status
		// An entry without backends reads its HAProxy metrics, which list no pool server.
		if e == nil && json.Unmarshal(body, &status) == nil && len(backends) == 0 && status.Supported &&
			status.Code == "HA_CONFIG_UPDATE_REQUIRED" && len(status.Backends) == 0 {
			return nil
		}
		if e == nil && json.Unmarshal(body, &status) == nil && status.Supported && status.Code == "" && len(status.Backends) == len(backends) {
			ready := true
			for _, backend := range backends {
				up := false
				for _, live := range status.Backends {
					if live.ServerID == fmt.Sprintf("node-%d", backend.ID) && live.Available != nil && *live.Available {
						up = true
					}
				}
				ready = ready && up
			}
			sampled, e := time.Parse(time.RFC3339, status.CheckedAt)
			if ready && e == nil && time.Since(sampled) >= 0 && time.Since(sampled) < time.Minute {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return errors.New("APPLY_UNVERIFIED")
		case <-time.After(time.Second):
		}
	}
}
