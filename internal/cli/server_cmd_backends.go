package cli

import (
	"fmt"
	"slices"

	"github.com/spf13/cobra"

	"xraykeeper/internal/model"
	"xraykeeper/internal/roster"
)

// newServerBackendCmd builds the `server backend` command group for managing proxy backend attachments.
func (a *App) newServerBackendCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "backend",
		Short: "Manage proxy backend attachments",
	}
	cmd.AddCommand(
		a.newServerBackendAttachCmd(),
		a.newServerBackendDetachCmd(),
		a.newServerBackendListCmd(),
	)
	return cmd
}

func (a *App) newServerBackendAttachCmd() *cobra.Command {
	var opts struct {
		proxy    string
		backend  string
		priority int
		allow    bool
	}
	cmd := &cobra.Command{
		Use:   "attach",
		Short: "Attach a vpn backend to a proxy server",
		RunE: func(cmd *cobra.Command, args []string) error {
			proxy, err := a.store.GetServerByName(a.ctx, opts.proxy)
			if err != nil {
				return err
			}
			if !proxy.IsProxy() {
				return fmt.Errorf("server %s is role %s, expected proxy", proxy.Name, proxy.NormalizedRole())
			}
			backend, err := a.store.GetServerByName(a.ctx, opts.backend)
			if err != nil {
				return err
			}
			if err := a.ensureVPNBackendsCompatible([]model.Server{*backend}); err != nil {
				return err
			}
			existingBackends, err := a.attachedBackendServers(*proxy)
			if err != nil {
				return err
			}
			if err := a.takePoolKeys(backend, existingBackends); err != nil {
				return err
			}
			// Validate the pool with the service UUIDs the attachment would assign,
			// and save nothing unless it is compatible.
			assigned := planBackendProxyServiceUUID(*backend, existingBackends)
			if !slices.ContainsFunc(assigned, func(s model.Server) bool { return s.ID == backend.ID }) {
				assigned = append(assigned, *backend) // it can have taken the keys of the pool
			}
			withUUID := func(server model.Server) model.Server {
				for _, changed := range assigned {
					if changed.ID == server.ID {
						return changed
					}
				}
				return server
			}
			candidatePool := make([]model.Server, 0, len(existingBackends)+1)
			for _, existing := range existingBackends {
				if existing.ID == backend.ID {
					continue
				}
				candidatePool = append(candidatePool, withUUID(existing))
			}
			candidatePool = append(candidatePool, withUUID(*backend))
			if err := a.ensureVPNBackendsCompatible(candidatePool); err != nil {
				return err
			}
			priority := opts.priority
			if !cmd.Flags().Changed("priority") {
				// A repeated attach keeps the priority the link already has.
				links, err := a.store.ListProxyBackends(a.ctx, proxy.ID)
				if err != nil {
					return err
				}
				for _, link := range links {
					if link.BackendServerID == backend.ID {
						priority = link.Priority
					}
				}
			}
			plan, err := a.planServerAccess(func(s *roster.State) { s.Attach(model.PoolLink{Entry: proxy.ID, Backend: backend.ID}) })
			if err != nil {
				return err
			}
			a.sayAccess(plan.preview())
			if len(plan.withoutServer) > 0 && !opts.allow {
				return withoutServerError(plan.withoutServer)
			}
			if a.dryRun {
				fmt.Fprintf(a.output(), "dry-run: would attach backend %s to %s\n", backend.Name, proxy.Name)
				a.dryRunSummary()
				return nil
			}
			for _, server := range assigned {
				if err := a.store.UpdateServer(a.ctx, &server); err != nil {
					return fmt.Errorf("assign proxy_service_uuid to backend %s: %w", server.Name, err)
				}
			}
			// The link and the people go together: after a half of it, a repeat would find nothing to do.
			plan.changes.Attach = &model.ProxyBackend{ProxyServerID: proxy.ID, BackendServerID: backend.ID, Enabled: true, Priority: priority}
			if err := a.store.SaveUserChanges(a.ctx, plan.changes); err != nil {
				return err
			}
			fmt.Fprintf(a.output(), "backend attached: proxy=%s backend=%s priority=%d\n", proxy.Name, backend.Name, priority)
			a.printWaiting(plan)
			return nil
		},
	}
	cmd.Flags().StringVar(&opts.proxy, "proxy", "", "Proxy server name")
	cmd.Flags().StringVar(&opts.backend, "backend", "", "Backend vpn server name")
	allowNoServerFlag(cmd, &opts.allow)
	cmd.Flags().IntVar(&opts.priority, "priority", 100, "Backend priority (lower is preferred in list output)")
	_ = cmd.MarkFlagRequired("proxy")
	_ = cmd.MarkFlagRequired("backend")
	return cmd
}

// takePoolKeys gives a new server the REALITY key of the pool, which must be the same on all servers behind
// one entry server. It is saved together with the service user of the pool.
func (a *App) takePoolKeys(backend *model.Server, pool []model.Server) error {
	for _, peer := range pool {
		if peer.ID == backend.ID {
			return nil
		}
	}
	if len(pool) == 0 {
		return nil
	}
	peer := pool[0]
	if backend.RealityPrivateKey == peer.RealityPrivateKey && backend.RealityShortIDs == peer.RealityShortIDs {
		return nil
	}
	if backend.LastDeployAt != nil {
		return fmt.Errorf("%s has its own REALITY key, and all servers behind one entry server need the same: run `xraykeeper server rotate-keys %s --same-as %s`, then `xraykeeper deploy %s`, and repeat", backend.Name, backend.Name, peer.Name, backend.Name)
	}
	*backend = backend.WaitForKeys(model.WaitingSettings{RealityPrivateKey: peer.RealityPrivateKey, RealityPublicKey: peer.RealityPublicKey, RealityShortIDs: peer.RealityShortIDs})
	return nil
}

func (a *App) newServerBackendDetachCmd() *cobra.Command {
	var opts struct {
		proxy   string
		backend string
		allow   bool
	}
	cmd := &cobra.Command{
		Use:   "detach",
		Short: "Detach a vpn backend from a proxy server",
		RunE: func(cmd *cobra.Command, args []string) error {
			proxy, err := a.store.GetServerByName(a.ctx, opts.proxy)
			if err != nil {
				return err
			}
			backend, err := a.store.GetServerByName(a.ctx, opts.backend)
			if err != nil {
				return err
			}
			plan, err := a.planServerAccess(func(s *roster.State) { s.Detach(model.PoolLink{Entry: proxy.ID, Backend: backend.ID}) })
			if err != nil {
				return err
			}
			a.sayAccess(plan.preview())
			if len(plan.withoutServer) > 0 && !opts.allow {
				return withoutServerError(plan.withoutServer)
			}
			if a.dryRun {
				fmt.Fprintf(a.output(), "dry-run: would detach backend %s from %s\n", backend.Name, proxy.Name)
				a.dryRunSummary()
				return nil
			}
			plan.changes.Detach = &model.ProxyBackend{ProxyServerID: proxy.ID, BackendServerID: backend.ID}
			if err := a.store.SaveUserChanges(a.ctx, plan.changes); err != nil {
				return err
			}
			fmt.Fprintf(a.output(), "backend detached: proxy=%s backend=%s\nnext: xraykeeper server ha-apply %s\n", proxy.Name, backend.Name, proxy.Name)
			a.printWaiting(plan)
			return nil
		},
	}
	cmd.Flags().StringVar(&opts.proxy, "proxy", "", "Proxy server name")
	cmd.Flags().StringVar(&opts.backend, "backend", "", "Backend vpn server name")
	allowNoServerFlag(cmd, &opts.allow)
	_ = cmd.MarkFlagRequired("proxy")
	_ = cmd.MarkFlagRequired("backend")
	return cmd
}

// printWaiting tells which servers have to get a changed list of people.
func (a *App) printWaiting(plan changePlan) {
	if len(plan.targets) > 0 {
		names := make([]string, len(plan.targets))
		for i, srv := range plan.targets {
			names[i] = srv.Name
		}
		fmt.Fprintf(a.output(), "- the people of these servers changed; %s gives it to them\n", deployCommands(names))
	}
}

func (a *App) newServerBackendListCmd() *cobra.Command {
	var proxyName string
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List vpn backends attached to a proxy server",
		RunE: func(cmd *cobra.Command, args []string) error {
			proxy, err := a.store.GetServerByName(a.ctx, proxyName)
			if err != nil {
				return err
			}
			mappings, err := a.store.ListProxyBackends(a.ctx, proxy.ID)
			if err != nil {
				return err
			}
			if a.show(backendList(proxy.Name, mappings)) {
				return nil
			}
			if len(mappings) == 0 {
				fmt.Fprintln(a.output(), "no backends")
				return nil
			}
			fmt.Fprintln(a.output(), renderProxyBackendTable(mappings))
			return nil
		},
	}
	cmd.Flags().StringVar(&proxyName, "proxy", "", "Proxy server name")
	_ = cmd.MarkFlagRequired("proxy")
	return cmd
}
