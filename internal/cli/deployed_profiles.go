package cli

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"xraykeeper/internal/model"
	"xraykeeper/internal/util"
	"xraykeeper/internal/xraycfg"
)

// deployedServer returns the server with the profiles, the obfuscation and the own site that it runs. After
// `profile enable`, `disable`, `switch` or `obfuscation`, or `server delivery`, they differ from the saved ones until the next deploy. When the record of the
// last deploy does not name them, the server itself is asked.
func (a *App) deployedServer(srv model.Server) (model.Server, error) {
	if srv.LastDeployAt == nil || a.offlineSSH {
		return srv, nil
	}
	state, err := a.store.ServerDeployState(a.ctx, srv.ID)
	if err != nil || state.Deploy == model.DeployCurrent {
		return srv, err
	}
	// The record does not hold the password of the obfuscation. When it was changed since, only the server
	// has the one that people use.
	if obfs := state.Deployed.Obfuscation; state.Deployed.Known && (obfs == "" || obfs == srv.ObfuscationMark()) {
		if obfs == "" {
			srv.Hysteria2Obfs = ""
		}
		srv.PrimaryProfile, srv.EnabledProfiles = state.Deployed.Primary, strings.Join(state.Deployed.Enabled, ",")
		srv.Delivers, srv.ProfilePorts = state.Deployed.OwnSite, state.Deployed.Ports
		return srv, nil
	}
	config, err := a.readServerConfig(srv)
	if err != nil {
		return srv, err
	}
	profiles := config.profiles()
	if len(profiles) == 0 {
		return srv, errors.New("the Xray configuration of the server has no known profile")
	}
	if !config.hasKeys(srv) {
		return srv, errors.New("the server has other keys than this workspace, because a deploy was interrupted or an older backup was restored")
	}
	return config.withItsProfiles(srv), nil
}

// hasKeys reports whether the server works with the saved keys, as far as its configuration has any.
func (c serverConfig) hasKeys(srv model.Server) bool {
	inbounds, _ := c.root["inbounds"].([]any)
	for _, item := range inbounds {
		inbound, _ := item.(map[string]any)
		stream, _ := inbound["streamSettings"].(map[string]any)
		reality, _ := stream["realitySettings"].(map[string]any)
		if key, ok := reality["privateKey"].(string); ok && xraycfg.NormalizeRealityKey(key) != xraycfg.NormalizeRealityKey(srv.RealityPrivateKey) {
			return false
		}
		if ids, ok := reality["shortIds"].([]any); ok && !sameShortIDs(ids, srv.RealityShortIDs) {
			return false
		}
		// This path is made from the key, also on a server without REALITY.
		if inbound["tag"] == "vless-xhttp-tls" {
			xhttp, _ := stream["xhttpSettings"].(map[string]any)
			if path, ok := xhttp["path"].(string); ok && path != xraycfg.XHTTPPath(model.TransportProfileXHTTPTLS, srv.RealityPublicKey) {
				return false
			}
		}
		settings, _ := inbound["settings"].(map[string]any)
		if key, ok := settings["decryption"].(string); ok && key != "" && key != "none" && key != srv.VLESSServerDecryption {
			return false
		}
	}
	return true
}

func sameShortIDs(running []any, saved string) bool {
	var got []string
	for _, id := range running {
		got = append(got, fmt.Sprint(id))
	}
	want := util.ParseCSV(saved)
	slices.Sort(got)
	slices.Sort(want)
	return slices.Equal(got, want)
}

// noteInterrupted says beside a link that the server can run other keys or ports than the link has: after a deploy that
// did not end well, and after the workspace came back from a copy.
func (a *App) noteInterrupted(srv model.Server) {
	if srv.LastDeployAt == nil {
		return
	}
	if state, err := a.store.ServerDeployState(a.ctx, srv.ID); err == nil && state.Deploy == model.DeployUnknown {
		a.note("warning: it is not known what %[1]s runs since its last deploy or a restore, so this link may not work: run `xraykeeper deploy %[1]s`, then make the link again", srv.Name)
	}
}

// withProfiles returns the server with other profiles, or as it is without any.
func withProfiles(srv model.Server, profiles []string) model.Server {
	if len(profiles) > 0 {
		srv.PrimaryProfile, srv.EnabledProfiles = profiles[0], strings.Join(profiles, ",")
	}
	return srv
}

func allProfiles() []string {
	var names []string
	for _, profile := range model.SupportedTransportProfiles() {
		names = append(names, profile.Name)
	}
	return names
}
