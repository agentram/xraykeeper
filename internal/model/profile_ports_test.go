package model

import (
	"strings"
	"testing"
	"time"
)

func portServer(profiles string, ports ProfilePorts) Server {
	return Server{Name: "main", Role: ServerRoleVPN, SSHPort: 22, PrimaryProfile: strings.Split(profiles, ",")[0], EnabledProfiles: profiles, ProfilePorts: ports}
}

func TestProfilePorts(t *testing.T) {
	t.Parallel()
	const plain, enc, vision, tls, xreality, xtls, hy2 = TransportProfilePlainXHTTP, TransportProfileVLESSEncXHTTP, TransportProfileRealityTCPVision,
		TransportProfileTLSSelfSNIWeb, TransportProfileXHTTPReality, TransportProfileXHTTPTLS, TransportProfileHysteria2
	for name, tc := range map[string]struct {
		profiles string
		profile  string
		port     int
		ports    ProfilePorts // "" with refused: the change is refused
		refused  string
		same     []string // profiles that move with it
	}{
		"a fallback":                      {profiles: vision + "," + plain, profile: plain, port: 23517, ports: "vless-xhttp-plain=23517"},
		"back to the usual port":          {profiles: vision + "," + plain, profile: plain, port: 13179},
		"REALITY takes XHTTP with it":     {profiles: vision + "," + xreality, profile: vision, port: 8443, ports: "main=8443", same: []string{xreality}},
		"TLS stays, and XHTTP with it":    {profiles: tls + "," + xtls, profile: xtls, port: 2053, refused: "only on 443/tcp"},
		"XHTTP and REALITY next to TLS":   {profiles: tls + "," + xreality, profile: xreality, port: 9443, ports: "vless-xhttp-reality=9443"},
		"UDP may use the number of TCP":   {profiles: vision + "," + hy2 + "," + enc, profile: hy2, port: 13180, ports: "hysteria2=13180"},
		"a port of another profile":       {profiles: vision + "," + plain + "," + enc, profile: plain, port: 13180, refused: "same port 13180/tcp"},
		"REALITY on a port of a fallback": {profiles: vision + "," + plain, profile: vision, port: 13179, refused: "same port 13179/tcp"},
		"the port of SSH":                 {profiles: vision, profile: plain, port: 22, refused: "another use"},
		"the port of the certificate":     {profiles: vision, profile: vision, port: 80, refused: "another use"},
		"a port inside the container":     {profiles: vision, profile: vision, port: 8444, refused: "another use"},
		"not a port":                      {profiles: vision, profile: plain, port: 70000, refused: "from 1 to 65535"},
	} {
		srv := portServer(tc.profiles, "")
		got, err := srv.WithProfilePort(tc.profile, tc.port)
		if tc.refused != "" {
			if err == nil || !strings.Contains(err.Error(), tc.refused) || got.ProfilePorts == "" && got.Name == "" {
				t.Errorf("%s: %v, want %q", name, err, tc.refused)
			}
			continue
		}
		if err != nil || got.ProfilePorts != tc.ports || got.TransportProfilePort(tc.profile) != tc.port || got.ProfilePorts.Validate() != nil {
			t.Errorf("%s: %q port %d, %v", name, got.ProfilePorts, got.TransportProfilePort(tc.profile), err)
		}
		for _, other := range tc.same {
			if got.TransportProfilePort(other) != tc.port {
				t.Errorf("%s: %s stays on %d", name, other, got.TransportProfilePort(other))
			}
		}
	}

	delivers := portServer(vision, "")
	delivers.Delivers = true
	if _, err := delivers.WithProfilePort(vision, 8443); err == nil {
		t.Error("a server that delivers subscriptions leaves 443/tcp")
	}
	entry := portServer(vision, "")
	entry.Role = ServerRoleProxy
	if _, err := entry.WithProfilePort(vision, 8443); err == nil {
		t.Error("an entry server leaves 443/tcp")
	}
	// The server that the next deploy makes has to work too.
	now := time.Now()
	moves := portServer(vision, "")
	moves.LastDeployAt = &now
	moves = moves.WaitForPorts("main=8443").WithProfileChange(ProfileEnable, tls)
	if err := moves.Validate(); err == nil || !strings.Contains(err.Error(), "after the next deploy: "+tls+" works only on 443/tcp") {
		t.Errorf("TLS while REALITY leaves 443: %v", err)
	}
	for _, bad := range []ProfilePorts{"x", "main", "main=0", "main=70000", "main=1,main=2", "unknown=5", "main=1,"} {
		if bad.Validate() == nil {
			t.Errorf("%q passes", bad)
		}
	}
}

func TestRandomPorts(t *testing.T) {
	t.Parallel()
	seen := map[ProfilePorts]bool{}
	for range 200 {
		srv, err := portServer(TransportProfileRealityTCPVision, "").WithRandomPorts(20000)
		if err != nil {
			t.Fatal(err)
		}
		plain, enc := srv.TransportProfilePort(TransportProfilePlainXHTTP), srv.TransportProfilePort(TransportProfileVLESSEncXHTTP)
		for _, port := range []int{plain, enc} {
			if port < firstRandomPort || port > lastRandomPort || port == 20000 || port == 13179 || port == 13180 {
				t.Fatalf("port %d", port)
			}
		}
		if plain == enc || srv.TransportProfilePort(TransportProfileRealityTCPVision) != 443 {
			t.Fatalf("%s", srv.ProfilePorts)
		}
		seen[srv.ProfilePorts] = true
	}
	if len(seen) < 190 {
		t.Errorf("only %d of 200 servers have ports of their own", len(seen))
	}
}

func TestPortsOfAConfiguration(t *testing.T) {
	t.Parallel()
	srv := portServer("tls,xhttp-tls,xhttp-reality,hy2", "main=1")
	got := srv.WithDeployedPorts(map[string]int{TransportProfileTLSSelfSNIWeb: 443, TransportProfileXHTTPTLS: 10444, TransportProfileXHTTPReality: 9443, TransportProfileHysteria2: 5000})
	if got.ProfilePorts != "hysteria2=5000,vless-xhttp-reality=9443" {
		t.Errorf("%q", got.ProfilePorts)
	}
}

func TestPortsWaitForADeploy(t *testing.T) {
	t.Parallel()
	srv := portServer(TransportProfileRealityTCPVision+","+TransportProfilePlainXHTTP, "")
	before := srv.DeploySettingsHash(DeployRelations{})
	srv.ProfilePorts = "vless-xhttp-plain=23517"
	if srv.DeploySettingsHash(DeployRelations{}) == before {
		t.Error("another port does not wait for a deploy")
	}
}
