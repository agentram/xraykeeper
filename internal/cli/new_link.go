package cli

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/spf13/cobra"
	"golang.org/x/term"

	"xraykeeper/internal/defaults"
	"xraykeeper/internal/model"
	"xraykeeper/internal/operations"
	"xraykeeper/internal/operations/api"
	"xraykeeper/internal/progress"
	"xraykeeper/internal/store/local"
	"xraykeeper/internal/subscription"
)

// A new link is a new ID for a person who keeps the name, the email, the limit, the end date and the
// history. It is a user change like the others: saved for all servers first, together with the old ID that
// each server still has to lose; see user_changes.go.

const newLinkAction = "user.new-link"

// Stable codes of `user new-link` and `user subscription issue`.
const (
	addressChoiceRequired = "ADDRESS_CHOICE_REQUIRED"
	confirmRequired       = "CONFIRM_REQUIRED"
	linkNotSaved          = "LINK_NOT_SAVED"
)

// Values of --address.
const (
	addressKeep = "keep"
	addressNew  = "new"
)

// closesOldConnections is the first Xray that was seen to end the open connections of a removed ID.
// Xray 26.7.28 left one open; nobody tried the versions between them.
const closesOldConnections = "26.12.22"

// canAsk and ask talk to the operator. Tests replace them.
var (
	canAsk = func() bool { return term.IsTerminal(int(os.Stdin.Fd())) }
	ask    = func(out io.Writer, question string) string {
		fmt.Fprint(out, question)
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		return strings.TrimSpace(line)
	}
)

func askYes(out io.Writer, question string) bool {
	return slices.Contains([]string{"y", "yes"}, strings.ToLower(ask(out, question+" [yes/no]: ")))
}

// unconfirmedFlag tells the operation that nobody could be asked, so that it stops with a code.
const unconfirmedFlag = "unconfirmed"

func hiddenUnconfirmed(cmd *cobra.Command, value *bool) {
	cmd.Flags().BoolVar(value, unconfirmedFlag, false, "Nobody confirmed the change")
	_ = cmd.Flags().MarkHidden(unconfirmedFlag)
}

func notConfirmed() error {
	return &detailedError{code: confirmRequired, detail: errors.New("nothing was changed, because the change was not confirmed")}
}

// questionsOf is where a command asks before it runs: --json keeps the standard output for the document.
func (a *App) questionsOf(cmd *cobra.Command) io.Writer {
	if asJSON, _ := cmd.Flags().GetBool(jsonFlag); asJSON {
		return os.Stderr
	}
	return a.output()
}

type newLinkOptions struct {
	username, uuid, address, lang string
	keep, fresh                   bool
	again, yes, unconfirmed       bool
}

func (a *App) newUserNewLinkCmd() *cobra.Command {
	var opts newLinkOptions
	cmd := &cobra.Command{
		Use:   "new-link [name]",
		Short: "Give a user a new ID, so that the old link stops working",
		Long: `Give a user a new ID, so that the old link stops working on every server.

The name, the limit, the end date, the notes, the groups and the traffic stay. A subscription gets the new ID by
itself. Its address stays when a connection link got into other hands, and changes when the address did or when a
phone is lost.

A server that does not answer loses the old ID later: with the same command, with the next change or with a deploy.
Until then the old link works there. The same command finishes such a change and makes no other ID.`,
		Example: "  xraykeeper user new-link alice\n  xraykeeper --dry-run user new-link alice\n  xraykeeper user new-link alice --new-address --yes",
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) > 1 {
				return usagef("a new link is for one user")
			}
			if len(args) == 1 && opts.username != "" && opts.username != args[0] {
				return usagef("unexpected argument %q; give the name as an argument or with --username", args[0])
			}
			if len(args) == 0 && opts.username == "" {
				return usagef("name the user: `xraykeeper user new-link <name>`")
			}
			return nil
		},
	}
	cmd.PreRunE = func(cmd *cobra.Command, args []string) error {
		if a.internal {
			return nil
		}
		set := cmd.Flags().Set
		if len(args) == 1 {
			if err := set("username", args[0]); err != nil {
				return err
			}
		}
		switch {
		case opts.keep && opts.fresh || opts.address != "" && (opts.keep || opts.fresh):
			return usagef("choose one of --keep-address and --new-address")
		case opts.keep:
			return set("address", addressKeep)
		case opts.fresh:
			return set("address", addressNew)
		}
		return nil
	}
	mapFlags := cmd.PreRunE
	cmd.PreRunE = func(cmd *cobra.Command, args []string) error {
		if err := mapFlags(cmd, args); err != nil || a.internal || a.dryRun {
			return err
		}
		return a.askNewLink(cmd, opts)
	}
	cmd.RunE = func(*cobra.Command, []string) error { return a.userNewLink(opts) }
	cmd.Flags().StringVar(&opts.username, "username", "", "Username")
	markFlag(cmd, "username", neededFlag)
	cmd.Flags().StringVar(&opts.address, "address", "", "Address of the subscription: keep or new")
	markFlag(cmd, "address", deskFlag)
	_ = cmd.Flags().MarkHidden("address")
	cmd.Flags().BoolVar(&opts.keep, "keep-address", false, "The subscription keeps its address; its links and phones get the new ID with their next update")
	cmd.Flags().BoolVar(&opts.fresh, "new-address", false, "The subscription gets a new address; the old one, its setup codes and the updates of its phones end")
	markFlag(cmd, "keep-address", terminalFlag)
	markFlag(cmd, "new-address", terminalFlag)
	cmd.Flags().BoolVar(&opts.again, "again", false, "Make another ID although the last one still waits for a server")
	cmd.Flags().StringVar(&opts.lang, "lang", "en", "Language of the text for the user: "+strings.Join(subscription.Languages(), ", "))
	cmd.Flags().BoolVar(&opts.yes, "yes", false, "Make the change without a question")
	markFlag(cmd, "yes", terminalFlag)
	cmd.Flags().StringVar(&opts.uuid, "uuid", "", "Operation identity")
	_ = cmd.Flags().MarkHidden("uuid")
	hiddenUnconfirmed(cmd, &opts.unconfirmed)
	return cmd
}

// personLink is what a new link or a new address changes for one person.
type personLink struct {
	user *model.User // the present record, or nil
	// unfinished are the servers in use that still have to lose an older ID.
	unfinished []string
	// bundles are the subscriptions with the present ID. managed is the one that `issue` shows.
	bundles []subscription.Bundle
	managed *subscription.Bundle
	// phones and codes lose their updates with a new address.
	phones, codes int
	// saved is set when the workspace can show the present address again.
	saved bool
}

func (a *App) personLink(username string) (personLink, error) {
	var state personLink
	servers, err := a.listEnabledServers()
	if err != nil {
		return state, err
	}
	for _, srv := range servers {
		u, err := a.store.GetUser(a.ctx, srv.ID, username)
		if err == nil && state.user == nil {
			state.user = u
		} else if err != nil && !isNotFoundErr(err) {
			return state, err
		}
	}
	if state.user == nil {
		without, err := a.store.ListPeopleWithoutServer(a.ctx)
		if err != nil {
			return state, err
		}
		if i := slices.IndexFunc(without, func(u model.User) bool { return u.Username == username }); i >= 0 {
			state.user = &without[i]
		}
	}
	if state.user == nil {
		return state, nil
	}
	pending, err := a.store.ListPendingUserChanges(a.ctx, 0)
	if err != nil {
		return state, err
	}
	for _, srv := range servers {
		if slices.ContainsFunc(pending, func(p local.PendingUserChange) bool {
			return p.ServerID == srv.ID && p.Username == username && p.Access && p.UUID != state.user.UUID
		}) {
			state.unfinished = append(state.unfinished, srv.Name)
		}
	}
	return state, a.readBundles(username, &state)
}

func (a *App) readBundles(username string, state *personLink) error {
	store, err := subscription.Open(a.managedBundleDir())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer store.Close()
	all, err := store.All()
	if err != nil {
		return err
	}
	invites, err := subscription.OpenInvites(a.managedInviteDir())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err == nil {
		defer invites.Close()
	}
	for _, b := range all {
		if !b.BelongsTo(username, state.user.UUID) {
			continue
		}
		state.bundles = append(state.bundles, b)
		if invites != nil {
			phones, codes, err := invites.Devices(b, time.Now())
			if err != nil {
				return err
			}
			state.phones, state.codes = state.phones+phones, state.codes+codes
		}
		if b.ManagedKey != "" && state.managed == nil {
			state.managed = &b
			token, err := a.store.SubscriptionToken(a.ctx, b.ID)
			if err != nil {
				return err
			}
			state.saved = b.TokenFits(token)
		}
	}
	return nil
}

// losses says what ends with the present address.
func (s personLink) losses() string {
	return fmt.Sprintf("%s set up with a code and %s stop getting updates; the names of the phones are not known", counted(s.phones, "phone"), counted(s.codes, "unused setup code"))
}

func (s personLink) addressEnds() operations.AccessNote {
	return operations.AccessNote{Code: api.NoteAddressEnds, Phones: &s.phones, Codes: &s.codes, AddressSaved: &s.saved,
		Text: "The present address of the subscription ends: " + s.losses() + "."}
}

// askNewLink asks the operator what the flags did not say.
func (a *App) askNewLink(cmd *cobra.Command, opts newLinkOptions) error {
	state, err := a.personLink(strings.TrimSpace(opts.username))
	if err != nil || state.user == nil || len(state.unfinished) > 0 && !opts.again {
		return nil // the command itself reports it, or only finishes an earlier change
	}
	if !canAsk() {
		if !opts.yes {
			return cmd.Flags().Set(unconfirmedFlag, "true")
		}
		return nil
	}
	out := a.questionsOf(cmd)
	address := opts.address
	if len(state.bundles) > 0 && address == "" {
		a.pullActivations()
		if state, err = a.personLink(strings.TrimSpace(opts.username)); err != nil {
			return err
		}
		fmt.Fprintf(out, "%s has a subscription. It gets the new ID by itself, and whoever has its address gets it too.\nWith a new address the present one ends: %s.\n", opts.username, state.losses())
		address = addressKeep
		if askYes(out, "Did somebody else get the link, or is a phone lost?") {
			address = addressNew
		}
		if err := cmd.Flags().Set("address", address); err != nil {
			return err
		}
	}
	if opts.yes {
		return nil
	}
	text := "The present link of " + opts.username + " stops on every server."
	switch {
	case len(state.bundles) == 0:
	case address == addressNew:
		text += " The subscription gets a new address."
	default:
		text += " The subscription keeps its address."
	}
	fmt.Fprintln(out, text)
	if !askYes(out, "Make the new link?") {
		return notConfirmed()
	}
	return nil
}

// pullActivations learns which codes were used, as far as the delivery servers answer.
func (a *App) pullActivations() {
	hosts, err := a.store.SubscriptionDeliveryServers(a.ctx)
	if err != nil {
		return
	}
	for _, srv := range hosts {
		if err := a.pullDeliveryClaims(srv); err != nil {
			a.log().Debug("the activations could not be read", "server", srv.Name, "error", err)
		}
	}
}

// idForNewLink returns the ID that the command gives: the present one when an earlier change waits.
func (a *App) idForNewLink(username string, again bool) (string, error) {
	state, err := a.personLink(username)
	if err != nil {
		return "", err
	}
	if state.user != nil && len(state.unfinished) > 0 && !again {
		return state.user.UUID, nil
	}
	return uuid.NewString(), nil
}

func (a *App) userNewLink(opts newLinkOptions) error {
	username, err := requiredFlagValue("--username", opts.username)
	if err != nil {
		return err
	}
	if opts.address != "" && opts.address != addressKeep && opts.address != addressNew {
		return usagef("--address must be keep or new")
	}
	if !slices.Contains(subscription.Languages(), opts.lang) {
		return usagef("--lang must be one of %s", strings.Join(subscription.Languages(), ", "))
	}
	if opts.uuid == "" { // a preview without a plan
		if opts.uuid, err = a.idForNewLink(username, opts.again); err != nil {
			return err
		}
	}
	if _, err := uuid.Parse(opts.uuid); err != nil {
		return usagef("--uuid is not an ID")
	}
	change := userChange{action: "new-link", people: []changedPerson{{username: username, uuid: opts.uuid}}, newAddress: opts.address == addressNew}
	if a.operationTarget != 0 || a.savingUserChange {
		return a.runUserChange(change)
	}
	state, err := a.personLink(username)
	if err != nil {
		return err
	}
	if state.user != nil {
		if change.notes, err = a.newLinkNotes(state, opts); err != nil {
			return err
		}
	}
	return a.runUserChange(change)
}

// newLinkNotes says before the change what the operator does not expect, or what is still to be decided.
func (a *App) newLinkNotes(state personLink, opts newLinkOptions) ([]operations.AccessNote, error) {
	name := state.user.Username
	if state.user.UUID == opts.uuid {
		text := fmt.Sprintf("%s got a new ID before, and it still waits for %s. This finishes that change and makes no other ID; --again makes one.", name, strings.Join(state.unfinished, ", "))
		if opts.address == addressNew && state.managed != nil && state.managed.HasAddress() {
			text += fmt.Sprintf(" The address of the subscription stays as it is now. If it has to end too: `xraykeeper user subscription issue --username %s --format link --new-address`.", name)
		}
		return []operations.AccessNote{{Code: api.NoteNewLinkWaits, Servers: state.unfinished, Text: text}}, nil
	}
	if opts.unconfirmed {
		return nil, notConfirmed()
	}
	var notes []operations.AccessNote
	if len(state.bundles) > 0 {
		switch opts.address {
		case addressNew:
			notes = append(notes, state.addressEnds())
		case addressKeep:
			notes = append(notes, operations.AccessNote{Code: api.NoteAddressStays, Phones: &state.phones, Codes: &state.codes, AddressSaved: &state.saved,
				Text: "The subscription keeps its address, and whoever has it gets the new ID."})
		default:
			err := &detailedError{code: addressChoiceRequired, detail: fmt.Errorf("%s has a subscription. Nothing was changed: say whether somebody else got its address or a phone is lost (--new-address) or not (--keep-address)", name)}
			if a.planning != nil || !a.dryRun {
				return nil, err
			}
			fmt.Fprintf(a.output(), "%s has a subscription: the command asks for --keep-address or --new-address; with a new one %s\n", name, state.losses())
		}
	}
	servers, err := a.listEnabledServers()
	if err != nil {
		return nil, err
	}
	var old []string
	for _, srv := range servers {
		if order, ok := defaults.CompareVersions(normalizeXrayVersionTag(srv.XrayVersion), closesOldConnections); ok && order < 0 && srv.LastDeployAt != nil {
			old = append(old, srv.Name)
		}
	}
	if len(old) > 0 {
		notes = append(notes, operations.AccessNote{Code: api.NoteOpenConnections, Servers: old,
			Text: fmt.Sprintf("Xray on %s is older than %s and can leave a connection that is open now until it ends by itself. `xraykeeper update apply` brings the newer one.", strings.Join(old, ", "), closesOldConnections)})
	}
	return notes, nil
}

// planNewIDs adds what no server in use has: the records of servers out of use, and the subscriptions.
func (a *App) planNewIDs(change userChange, without []model.User, plan *changePlan) error {
	servers, err := a.store.ListServers(a.ctx)
	if err != nil {
		return err
	}
	for _, person := range change.people {
		var old []string
		seen := func(id string) {
			if id != person.uuid && !slices.Contains(old, id) {
				old = append(old, id)
			}
		}
		for _, srv := range servers {
			users, err := a.usersByName(srv.ID)
			if err != nil {
				return err
			}
			u := users[person.username]
			if u == nil {
				continue
			}
			seen(u.UUID)
			if srv.Enabled || u.UUID == person.uuid {
				continue
			}
			after := *u
			after.UUID = person.uuid
			plan.changes.Update = append(plan.changes.Update, &after)
			for _, id := range []string{u.UUID, after.UUID} {
				plan.changes.Pending = append(plan.changes.Pending, local.PendingUserChange{ServerID: srv.ID, Username: u.Username, UUID: id, Email: u.Email, Access: true})
			}
		}
		for _, u := range without {
			if u.Username == person.username {
				seen(u.UUID)
			}
		}
		for _, id := range old {
			plan.changes.Moves = append(plan.changes.Moves, local.SubscriptionMove{Username: person.username, OldUUID: id, NewUUID: person.uuid, NewAddress: change.newAddress})
		}
	}
	return nil
}

// moveSubscriptions gives the subscriptions the IDs that were saved for them. Every refresh does it
// first, so it does not matter where a command stopped.
func (a *App) moveSubscriptions() error {
	moves, err := a.store.ListSubscriptionMoves(a.ctx)
	if err != nil || len(moves) == 0 {
		return err
	}
	store, err := subscription.Open(a.managedBundleDir())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if store != nil {
		defer store.Close()
		// The mark comes first: after a stop the delivery server still gets the files.
		if err := markDeliveryPending(a.deliveryPendingPath()); err != nil {
			return err
		}
	}
	for _, move := range moves {
		if store != nil {
			if _, err := store.Move(move.Username, move.OldUUID, move.NewUUID, move.NewAddress); err != nil {
				return err
			}
		}
		if err := a.store.DeleteSubscriptionMove(a.ctx, move.ID); err != nil {
			return err
		}
	}
	return nil
}

// newLinkResult is the data of a finished new link.
type newLinkResult struct {
	Username string `json:"username"`
	// Address is keep, new, or none without a subscription.
	Address string `json:"address"`
	// SendLink is set when the person has to get the content of the result.
	SendLink bool `json:"sendLink"`
	// Waiting are the servers where the old link still works.
	Waiting []string `json:"waiting"`
	// DeliveryWaits is set when the servers that deliver subscriptions do not have the change yet.
	DeliveryWaits bool `json:"deliveryWaits,omitempty"`
	// Message is the text for the person, in the chosen language.
	Message string `json:"message"`
}

// finishNewLink refreshes the subscriptions and says who has to get which link.
func (a *App) finishNewLink(request operations.Request) (operations.Result, error) {
	var late error // why the servers that deliver subscriptions do not have the change yet
	_ = progress.Step(a.ctx, "", "subscriptions.refresh", func() error {
		late = a.syncManagedSubscriptions()
		return nil
	})
	username, language := strings.TrimSpace(request.Values["username"]), request.Values["lang"]
	state, err := a.personLink(username)
	if err != nil {
		return operations.Result{}, err
	}
	if state.user == nil {
		return operations.Result{}, nil // somebody removed the person meanwhile
	}
	out := newLinkResult{Username: username, Address: "none", Waiting: append([]string{}, state.unfinished...)}
	content, text := "", ""
	manual := fmt.Sprintf("`xraykeeper user subscription issue --username %s --format link`", username)
	switch {
	case !effectiveUserEnabled(*state.user):
		if len(state.bundles) > 0 {
			out.Address = addressKeep
		}
		if state.managed != nil && !state.managed.HasAddress() {
			out.Address = addressNew
			text = fmt.Sprintf("%s has no access now, so there is no new address yet. When the access is on again, %s makes it.", username, manual)
			break
		}
		text = fmt.Sprintf("%s has no access now. The new ID is saved; the links have it when the access is on again.", username)
	case state.managed != nil && !state.managed.HasAddress():
		out.Address = addressNew
		if _, err := a.deliveryOrigin(""); err != nil {
			// The operator serves the subscriptions in another way, and only they know the address.
			text = fmt.Sprintf("%s has the new ID, and the old address of the subscription does not work any more. Make the new one with %s and `--base-url <address>`.", username, manual)
			break
		}
		if content, err = a.makeAddress(username); err != nil {
			if code := err.Error(); code != "SUBSCRIPTION_NO_READY_PROFILES" && code != "SUBSCRIPTION_USER_NOT_FOUND" {
				return operations.Result{}, fmt.Errorf("%s has the new ID, but the subscription has no new address yet: %w. Make it with %s", username, errorDetail(err), manual)
			}
			text = fmt.Sprintf("%s has the new ID, but no server can give a profile now, so there is no new address yet. Make it later with %s.", username, manual)
			break
		}
		late = nil // the new address was delivered and checked
		out.SendLink = true
		text = fmt.Sprintf("%s has to get the new address of the subscription. Phones that were set up with a code need a new code or this address.", username)
	case len(state.bundles) > 0:
		out.Address = addressKeep
		text = fmt.Sprintf("The subscription of %s has the new ID, and nobody has to get a new address. A phone or an app gets the ID with its next update, within 6 hours or at once when the user updates the subscription. Whoever uses a single connection link, a saved QR code or an exported file needs a new one: `xraykeeper user links --dir <folder> %s`.", username, username)
	default:
		links, err := a.linksOf(username, state.unfinished)
		if err != nil {
			return operations.Result{}, err
		}
		content, out.SendLink = strings.Join(links, "\n"), len(links) > 0
		text = fmt.Sprintf("%s has to get the new link. Links, QR codes and files that were made before do not work any more.", username)
		if len(links) == 0 {
			text = fmt.Sprintf("%s has to get the new link, but no server has it yet. Then: `xraykeeper user links --dir <folder> %s`.", username, username)
		}
	}
	if late != nil && len(state.bundles) > 0 {
		out.DeliveryWaits = true
		a.log().Warn("the subscriptions were not delivered", "error", late)
		text += "\nThe server that delivers the subscriptions does not have this change yet: until it does, it gives the old ID, also at an address that ended here. Run `xraykeeper subscription sync` when it answers again; XrayKeeper Desk tries it by itself while it is open."
	}
	if len(state.unfinished) > 0 {
		text += fmt.Sprintf("\nThe old link still works on %s until that server gets the change. XrayKeeper Desk tries it again by itself while it is open.", strings.Join(state.unfinished, ", "))
	}
	if out.SendLink || out.Address == addressKeep && effectiveUserEnabled(*state.user) {
		out.Message = subscription.NewLinkText(language, out.Address == addressKeep, out.Address == addressNew)
		text += fmt.Sprintf("\n\nText for %s:\n%s", username, out.Message)
	}
	raw, err := json.Marshal(out)
	if err != nil {
		return operations.Result{}, err
	}
	return operations.Result{Text: text, Content: content, Data: raw}, nil
}

// makeAddress gives a subscription without an address a new one and returns the link.
func (a *App) makeAddress(username string) (string, error) {
	previous := a.writer
	a.writer = io.Discard
	defer func() { a.writer, a.sharedContent, a.sharedData = previous, "", nil }()
	if err := a.issueManagedSubscription(username, "", "", "link", false, nil, addressOptions{}); err != nil {
		return "", err
	}
	return a.sharedContent, nil
}

// linksOf returns one link for each server that has the present ID of a person.
func (a *App) linksOf(username string, waiting []string) ([]string, error) {
	servers, err := a.linkServers()
	if err != nil {
		return nil, err
	}
	var links []string
	for _, srv := range servers {
		u, err := a.store.GetUser(a.ctx, srv.ID, username)
		if isNotFoundErr(err) || err == nil && (!effectiveUserEnabled(*u) || slices.Contains(waiting, srv.Name)) {
			continue
		}
		if err != nil {
			return nil, err
		}
		link, err := buildUserProfileLink(srv, *u, "")
		if err != nil {
			return nil, fmt.Errorf("user %s on %s: %w", username, srv.Name, err)
		}
		links = append(links, link)
	}
	return links, nil
}

// addressOptions say what `user subscription issue` does with the address of a subscription.
type addressOptions struct {
	fresh       bool   // --new-address
	present     string // the address that the person has
	yes         bool
	unconfirmed bool
}

func (o *addressOptions) register(cmd *cobra.Command) {
	cmd.Flags().BoolVar(&o.fresh, "new-address", false, "End the present address, its setup codes and the updates of its phones, and make a new one")
	cmd.Flags().StringVar(&o.present, "present-address", "", "The address that the user has; it is checked and saved, and nothing else changes")
	cmd.Flags().BoolVar(&o.yes, "yes", false, "Make a new address without a question")
	markFlag(cmd, "yes", terminalFlag)
	hiddenUnconfirmed(cmd, &o.unconfirmed)
}

// notSaved explains why the present address cannot be shown, and what can be done.
func (s personLink) notSaved(username string) error {
	return &codedError{code: linkNotSaved, detail: fmt.Errorf(`the present address of %[1]s's subscription is not saved, or the secret key does not open it, so it cannot be shown; nothing was changed. Choose one:
  a setup code for one more device, which changes nothing: xraykeeper user subscription issue --username %[1]s --format code
  the address that the user has, which is then saved: add --present-address <address>
  a new address: add --new-address; %[2]s`, username, s.losses())}
}

// askAddress asks the operator of `user subscription issue` before an address ends.
func (a *App) askAddress(cmd *cobra.Command, username, format string, opts addressOptions) error {
	if format != "link" && !opts.fresh {
		return nil
	}
	username = strings.TrimSpace(username)
	state, err := a.personLink(username)
	if err != nil || state.managed == nil || !state.managed.HasAddress() {
		return nil // the first address needs no question
	}
	out := a.questionsOf(cmd)
	if !opts.fresh {
		if state.saved || opts.present != "" || !canAsk() {
			return nil
		}
		a.pullActivations()
		if state, err = a.personLink(username); err != nil {
			return err
		}
		fmt.Fprintln(out, errorDetail(state.notSaved(username)))
		if address := ask(out, "Paste the address that the user has, or press Enter to stop: "); address != "" {
			return cmd.Flags().Set("present-address", address)
		}
		return nil
	}
	switch {
	case opts.yes:
		return nil
	case !canAsk():
		return cmd.Flags().Set(unconfirmedFlag, "true")
	}
	a.pullActivations()
	if state, err = a.personLink(username); err != nil {
		return err
	}
	fmt.Fprintln(out, state.addressEnds().Text)
	if !askYes(out, "Make a new address?") {
		return notConfirmed()
	}
	return nil
}

// planAddress refuses an issue that could not show the address, before anything runs.
func (a *App) planAddress(request operations.Request) (changePlan, error) {
	var plan changePlan
	username, format := strings.TrimSpace(request.Values["username"]), request.Values["format"]
	fresh := request.Values["new-address"] == "true"
	if format != "link" && !fresh {
		return plan, nil
	}
	state, err := a.personLink(username)
	if err != nil || state.managed == nil || !state.managed.HasAddress() {
		return plan, err
	}
	switch {
	case fresh && request.Values[unconfirmedFlag] == "true":
		return plan, notConfirmed()
	case fresh:
		plan.notes = append(plan.notes, state.addressEnds())
	case !state.saved && request.Values["present-address"] == "":
		return plan, state.notSaved(username)
	}
	return plan, nil
}

// presentToken returns the secret part of the address that a subscription has now.
func (a *App) presentToken(bundle subscription.Bundle, address string) (string, error) {
	if address != "" {
		token := bundle.TokenOf(address)
		if token == "" {
			return "", usagef("--present-address is not the present address of this subscription")
		}
		return token, nil
	}
	token, err := a.store.SubscriptionToken(a.ctx, bundle.ID)
	if err != nil {
		return "", err
	}
	if !bundle.TokenFits(token) {
		state, err := a.personLink(bundle.Owner)
		if err != nil {
			return "", err
		}
		return "", state.notSaved(bundle.Owner)
	}
	return token, nil
}
