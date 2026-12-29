package cli

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"

	"xraykeeper/internal/model"
	"xraykeeper/internal/operations"
	"xraykeeper/internal/operations/api"
	"xraykeeper/internal/subscription"

	"github.com/spf13/cobra"
)

func (a *App) newServerRotateKeysCmd() *cobra.Command {
	var sameAs string
	var cancel bool
	cmd := &cobra.Command{
		Use:   "rotate-keys <server>",
		Short: "Prepare new keys for a server; the next deploy brings them",
		Long: `Make new keys for one server: the REALITY key and short ID, the VLESS Encryption key if the server has one,
and the token of its agent. Nothing changes on the server until its next deploy, and --cancel takes the new
keys back until then.

After the deploy the links that people have for this server stop working. A subscription gets the new ones with
its next update; whoever uses a single link needs a new one.`,
		Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			srv, err := a.store.GetServerByName(a.ctx, args[0])
			if err != nil {
				return err
			}
			if cancel {
				if sameAs != "" {
					return usagef("--cancel takes no other option")
				}
				return a.cancelNewKeys(srv)
			}
			if err := a.refusePoolKeys(*srv); err != nil {
				return err
			}
			var keys model.WaitingSettings
			if sameAs != "" {
				other, err := a.store.GetServerByName(a.ctx, sameAs)
				if err != nil {
					return err
				}
				if other.ID == srv.ID {
					return usagef("--same-as needs another server")
				}
				next := other.AfterDeploy()
				keys.RealityPrivateKey, keys.RealityPublicKey, keys.RealityShortIDs = next.RealityPrivateKey, next.RealityPublicKey, next.RealityShortIDs
				if have := srv.AfterDeploy(); have.RealityPrivateKey == keys.RealityPrivateKey && have.RealityShortIDs == keys.RealityShortIDs {
					fmt.Fprintf(a.output(), "%s already has the REALITY key of %s\n", srv.Name, other.Name)
					return nil
				}
			} else {
				if srv.LastDeployAt == nil {
					return fmt.Errorf("%s was not deployed yet, so nobody has its keys: there is nothing to replace", srv.Name)
				}
				if keys, err = a.newServerKeys(*srv); err != nil {
					return err
				}
			}
			if err := a.sayWhoNeedsNewLinks(*srv); err != nil {
				return err
			}
			if a.dryRun {
				a.dryRunSummary()
				return nil
			}
			*srv = srv.WaitForKeys(keys)
			if err := a.warnOlderPrograms(*srv); err != nil {
				return err
			}
			if err := a.store.UpdateServer(a.ctx, srv); err != nil {
				return err
			}
			if srv.Waiting == nil {
				fmt.Fprintf(a.output(), "%s has the REALITY key of %s\n", srv.Name, sameAs)
				return nil
			}
			fmt.Fprintf(a.output(), "new keys of %s wait for its next deploy; until then everything works as before\nnext: xraykeeper deploy %s\nto take them back: xraykeeper server rotate-keys %s --cancel\n", srv.Name, srv.Name, srv.Name)
			return nil
		},
	}
	cmd.Flags().StringVar(&sameAs, "same-as", "", "Take the REALITY key of this server, for a pool behind one entry server")
	cmd.Flags().BoolVar(&cancel, "cancel", false, "Take back new keys that were not deployed yet")
	return cmd
}

func (a *App) cancelNewKeys(srv *model.Server) error {
	// An interrupted deploy can have brought them already, and then only another deploy makes all agree.
	state, err := a.store.ServerDeployState(a.ctx, srv.ID)
	if err != nil {
		return err
	}
	switch waits := srv.Waiting.Keys(); {
	case waits && state.Deploy == model.DeployUnknown:
		return fmt.Errorf("the last deploy of %s was interrupted, so the server can have the new keys already: run `xraykeeper deploy %s`", srv.Name, srv.Name)
	case !waits && state.Deploy == model.DeployUnknown:
		return fmt.Errorf("no new keys wait for %s, and it is not known what it runs since its last deploy: keys that this deploy brought cannot be taken back. Run `xraykeeper deploy %s`", srv.Name, srv.Name)
	case !waits:
		fmt.Fprintf(a.output(), "no new keys wait for %s\n", srv.Name)
		return nil
	}
	if a.dryRun {
		a.dryRunSummary()
		return nil
	}
	*srv = srv.WithoutWaitingKeys()
	if err := a.store.UpdateServer(a.ctx, srv); err != nil {
		return err
	}
	fmt.Fprintf(a.output(), "%s keeps its present keys\n", srv.Name)
	return nil
}

// refusePoolKeys stops new keys for a server that an entry server uses: they must be the same in the whole
// pool, and the entry has to know them at the same moment.
func (a *App) refusePoolKeys(srv model.Server) error {
	entries, err := a.store.BackendEntryServers(a.ctx, srv.ID)
	if err != nil || len(entries) == 0 {
		return err
	}
	return fmt.Errorf("%s is behind an entry server, and all servers there have the same key. Take it out first; docs/ha.md has the order that keeps the links of the pool", srv.Name)
}

func (a *App) newServerKeys(srv model.Server) (model.WaitingSettings, error) {
	var keys model.WaitingSettings
	var err error
	if keys.RealityPrivateKey, keys.RealityPublicKey, err = generateX25519Pair(); err != nil {
		return keys, err
	}
	keys.RealityShortIDs = randomShortID()
	if keys.AgentToken, err = newRandomToken(32); err != nil {
		return keys, err
	}
	if srv.VLESSServerDecryption != "" && !a.dryRun {
		keys.VLESSClientEncryption, keys.VLESSServerDecryption, err = a.generateVLESSEncryptionPair(srv)
	}
	return keys, err
}

// sayWhoNeedsNewLinks names the people of a server by the way they get its new keys.
func (a *App) sayWhoNeedsNewLinks(srv model.Server) error {
	update, links, err := a.whoNeedsNewLinks(srv)
	if err != nil {
		return err
	}
	if len(update) > 0 {
		a.warn(srv.Name, "after the deploy these people cannot use this server until their app updates the subscription: %s", strings.Join(update, ", "))
	}
	if len(links) > 0 {
		a.warn(srv.Name, "after the deploy these people need a new link: %s", strings.Join(links, ", "))
	}
	return nil
}

// whoNeedsNewLinks splits the people with access to a deployed server: the subscription of the first ones
// brings the change, and the others need a new link.
func (a *App) whoNeedsNewLinks(srv model.Server) (update, links []string, err error) {
	if srv.LastDeployAt == nil {
		return nil, nil, nil
	}
	users, err := a.store.ListUsers(a.ctx, srv.ID)
	if err != nil {
		return nil, nil, err
	}
	var bundles []subscription.Bundle
	store, err := subscription.Open(a.managedBundleDir())
	switch {
	case err == nil:
		defer store.Close()
		if bundles, err = store.All(); err != nil {
			return nil, nil, err
		}
	case !errors.Is(err, os.ErrNotExist):
		return nil, nil, err
	}
	for _, u := range users {
		if !effectiveUserEnabled(u) {
			continue
		}
		if slices.ContainsFunc(bundles, func(b subscription.Bundle) bool { return b.BelongsTo(u.Username, u.UUID) }) {
			update = append(update, u.Username)
		} else {
			links = append(links, u.Username)
		}
	}
	return update, links, nil
}

// linkNotes says for a program what new keys, another port or the obfuscation do to the links of people.
// Nothing comes for a change that no present link has.
func (a *App) linkNotes(request operations.Request) ([]operations.AccessNote, error) {
	cancel, _ := strconv.ParseBool(request.Values["cancel"])
	if len(request.Arguments) == 0 || cancel {
		return nil, nil
	}
	srv, err := a.store.GetServerByName(a.ctx, request.Arguments[0])
	if err != nil {
		return nil, err
	}
	var notes []operations.AccessNote
	if request.Action == "deploy" {
		if srv.Waiting == nil {
			return nil, nil
		}
		return a.waitingNotes(*srv)
	}
	next := *srv
	next.Waiting = &model.WaitingSettings{}
	release, err := a.store.ClosesToOlder(a.ctx, next)
	if err != nil {
		return nil, err
	}
	if release != "" {
		notes = append(notes, operations.AccessNote{Code: api.NoteWorkspaceRelease, Release: release,
			Text: fmt.Sprintf("After this the workspace opens only in XrayKeeper %s or later, on every computer.", release)})
	}
	profile := model.TransportProfileHysteria2
	if request.Action == "server.profile.port" && len(request.Arguments) > 1 {
		profile = model.NormalizeTransportProfile(request.Arguments[1])
	}
	// Keys that wait already come with the same deploy, and every link has them.
	if request.Action != "server.rotate-keys" && !srv.Waiting.Keys() {
		state, err := a.store.ServerDeployState(a.ctx, srv.ID)
		if err != nil {
			return nil, err
		}
		// Profiles on the main port move together, also when the named one is off.
		if state.Deployed.Known && !slices.ContainsFunc(state.Deployed.Enabled, func(name string) bool {
			return name == profile || (request.Action == "server.profile.port" && srv.SharesMainPort(name) && srv.SharesMainPort(profile))
		}) {
			if srv.Waiting == nil {
				return notes, nil
			}
			people, err := a.waitingNotes(*srv)
			return append(notes, people...), err
		}
	}
	people, err := a.peopleNotes(*srv)
	return append(notes, people...), err
}

// waitingNotes says what a deploy does to the links of people because of the settings that wait for it.
func (a *App) waitingNotes(srv model.Server) ([]operations.AccessNote, error) {
	if !srv.Waiting.Keys() {
		state, err := a.store.ServerDeployState(a.ctx, srv.ID)
		if err != nil {
			return nil, err
		}
		next := srv.AfterDeploy()
		if state.Deployed.Known && !slices.ContainsFunc(state.Deployed.Enabled, func(profile string) bool {
			return next.TransportProfilePort(profile) != srv.TransportProfilePort(profile) ||
				(profile == model.TransportProfileHysteria2 && srv.Waiting.Hysteria2Obfs != nil)
		}) {
			return nil, nil
		}
	}
	return a.peopleNotes(srv)
}

// peopleNotes names the people of a server whose links stop, by the way they get the new ones.
func (a *App) peopleNotes(srv model.Server) ([]operations.AccessNote, error) {
	var notes []operations.AccessNote
	update, links, err := a.whoNeedsNewLinks(srv)
	if err != nil {
		return nil, err
	}
	for _, group := range []struct {
		code, text string
		people     []string
	}{
		{api.NoteLinksUpdate, "Until their app updates the subscription, these people cannot connect this way: ", update},
		{api.NoteLinksEnd, "These people need a new link for this: ", links},
	} {
		if len(group.people) > 0 {
			names := group.people[:min(len(group.people), 100)]
			notes = append(notes, operations.AccessNote{Code: group.code, People: names, PeopleTotal: len(group.people), Text: group.text + strings.Join(names, ", ")})
		}
	}
	return notes, nil
}
