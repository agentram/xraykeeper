package cli

import (
	cryptorand "crypto/rand"
	"fmt"

	"github.com/spf13/cobra"

	"xraykeeper/internal/model"
)

func (a *App) newServerProfileObfuscationCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "obfuscation <server> <on|off>",
		Short: "Hide Hysteria2 behind a password (Salamander)",
		Long: `Turn the obfuscation of the profile hysteria2 on or off for a server.

It helps on a network that lets UDP through but blocks QUIC by its look. Every packet is mixed with a
password that XrayKeeper makes and puts into the links. Visitors without the password do not see an
ordinary page on 443/udp any more: the server does not answer them.

Links that people have for hysteria2 stop working with the next deploy, in both directions.`,
		Args: cobra.ExactArgs(2),
		RunE: func(_ *cobra.Command, args []string) error {
			on := args[1] == "on"
			if !on && args[1] != "off" {
				return fmt.Errorf("say on or off, not %q", args[1])
			}
			srv, err := a.store.GetServerByName(a.ctx, args[0])
			if err != nil {
				return err
			}
			if on == (srv.AfterDeploy().Hysteria2Obfs != "") {
				fmt.Fprintf(a.output(), "obfuscation of %s on %s is already %s\n", model.TransportProfileHysteria2, srv.Name, args[1])
				return nil
			}
			if on && !srv.IsTransportProfileEnabled(model.TransportProfileHysteria2) {
				return fmt.Errorf("%s does not use %[2]s; turn it on first with `xraykeeper server profile enable %[1]s %[2]s`", srv.Name, model.TransportProfileHysteria2)
			}
			next := ""
			if on {
				// Turned off and on again before a deploy, the server keeps the password that people have.
				if next = srv.Hysteria2Obfs; next == "" {
					next = cryptorand.Text()
				}
			}
			*srv = srv.WaitForObfuscation(next)
			if err := a.warnOlderPrograms(*srv); err != nil {
				return err
			}
			if err := a.store.UpdateServer(a.ctx, srv); err != nil {
				return err
			}
			fmt.Fprintf(a.output(), "obfuscation of %s on %s: %s\n", model.TransportProfileHysteria2, srv.Name, args[1])
			if srv.Waiting != nil && srv.Waiting.Hysteria2Obfs != nil {
				fmt.Fprintf(a.output(), "Run `xraykeeper deploy %s` to apply it; until then everything works as before. Links that people have for %s stop working then: subscriptions update themselves, send the others a new link\n", srv.Name, model.TransportProfileHysteria2)
			} else if state, err := a.store.ServerDeployState(a.ctx, srv.ID); err == nil && srv.LastDeployAt != nil && state.Deploy == model.DeployUnknown {
				fmt.Fprintf(a.output(), "It is not known what %[1]s runs since its last deploy: run `xraykeeper deploy %[1]s`, so that it has this setting\n", srv.Name)
			}
			if srv.Waiting.Keys() {
				fmt.Fprintln(a.output(), "note: new keys wait too, so the next deploy stops every link of this server")
			}
			if on {
				fmt.Fprintln(a.output(), "note: XrayKeeper Tunnel reads the obfuscation since 0.9.0. Keep another profile for people with an older one")
			}
			return nil
		},
	}
}
