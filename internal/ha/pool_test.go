package ha

import (
	"strings"
	"testing"
	"time"

	"xraykeeper/internal/model"
)

// TestPoolWithSettingsThatWait: the deploy of the pool would bring them and break it.
func TestPoolWithSettingsThatWait(t *testing.T) {
	now := time.Now()
	server := func(name string) model.Server {
		return model.Server{Name: name, Role: model.ServerRoleVPN, Enabled: true, PrimaryProfile: model.TransportProfileRealityTCPVision,
			RealityPrivateKey: "private", RealityPublicKey: "public", RealityShortIDs: "ab", ProxyServiceUUID: "one", LastDeployAt: &now}
	}
	for name, tc := range map[string]struct {
		second  model.Server
		refused bool
	}{
		"nothing waits":           {second: server("two")},
		"new keys":                {second: server("two").WaitForKeys(model.WaitingSettings{RealityPrivateKey: "other", RealityPublicKey: "other", RealityShortIDs: "cd"}), refused: true},
		"REALITY moves":           {second: server("two").WaitForPorts("main=8443"), refused: true},
		"another profile moves":   {second: server("two").WaitForPorts("vless-xhttp-plain=20001")},
		"obfuscation of Hysteria": {second: server("two").WaitForObfuscation("synthetic")},
	} {
		err := ValidatePool([]model.Server{server("one"), tc.second})
		if (err != nil) != tc.refused || err != nil && !strings.Contains(err.Error(), "wait for the next deploy of vpn backend two") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
