package model

import "encoding/json"

// WaitingSettings are the keys, ports and the obfuscation of a server that its next deploy brings. Links and subscriptions
// use the ones that the server has now, so that nobody gets a link that does not work yet. An empty field
// stays as it is.
type WaitingSettings struct {
	Ports                 *ProfilePorts `json:"ports,omitempty"`
	RealityPrivateKey     string        `json:"reality_private_key,omitempty"`
	RealityPublicKey      string        `json:"reality_public_key,omitempty"`
	RealityShortIDs       string        `json:"reality_short_ids,omitempty"`
	VLESSClientEncryption string        `json:"vless_client_encryption,omitempty"`
	VLESSServerDecryption string        `json:"vless_server_decryption,omitempty"`
	AgentToken            string        `json:"agent_token,omitempty"`
	// Hysteria2Obfs is the password of the obfuscation, empty to turn it off.
	Hysteria2Obfs *string `json:"hysteria2_obfs,omitempty"`
}

// Keys reports whether other keys wait, and not only ports.
func (w *WaitingSettings) Keys() bool {
	return w != nil && (w.RealityPrivateKey != "" || w.VLESSServerDecryption != "" || w.AgentToken != "")
}

// Names lists for a program what waits, without the values.
func (w *WaitingSettings) Names() []string {
	var names []string
	if w != nil && w.Ports != nil {
		names = append(names, "ports")
	}
	if w.Keys() {
		names = append(names, "keys")
	}
	if w != nil && w.Hysteria2Obfs != nil {
		names = append(names, "obfuscation")
	}
	return names
}

// Encode returns the stored form, empty when nothing waits.
func (w *WaitingSettings) Encode() string {
	if w == nil || *w == (WaitingSettings{}) {
		return ""
	}
	raw, _ := json.Marshal(w)
	return string(raw)
}

// DecodeWaitingSettings reads the stored form.
func DecodeWaitingSettings(raw string) (*WaitingSettings, error) {
	if raw == "" {
		return nil, nil
	}
	var w WaitingSettings
	if err := json.Unmarshal([]byte(raw), &w); err != nil {
		return nil, err
	}
	return &w, nil
}

// AfterDeploy returns the server as the next deploy makes it.
func (s Server) AfterDeploy() Server {
	w := s.Waiting
	if w == nil {
		return s
	}
	s.Waiting = nil
	if w.Ports != nil {
		s.ProfilePorts = *w.Ports
	}
	if w.RealityPrivateKey != "" {
		s.RealityPrivateKey, s.RealityPublicKey, s.RealityShortIDs = w.RealityPrivateKey, w.RealityPublicKey, w.RealityShortIDs
	}
	if w.VLESSServerDecryption != "" {
		s.VLESSClientEncryption, s.VLESSServerDecryption = w.VLESSClientEncryption, w.VLESSServerDecryption
	}
	if w.AgentToken != "" {
		s.AgentToken = w.AgentToken
	}
	if w.Hysteria2Obfs != nil {
		s.Hysteria2Obfs = *w.Hysteria2Obfs
	}
	return s
}

// WaitForPorts saves ports for the next deploy, or at once on a server that is not deployed.
func (s Server) WaitForPorts(ports ProfilePorts) Server {
	if s.LastDeployAt == nil {
		s.ProfilePorts = ports
		return s.waitFor(func(w *WaitingSettings) { w.Ports = nil })
	}
	return s.waitFor(func(w *WaitingSettings) {
		w.Ports = &ports
		if ports == s.ProfilePorts {
			w.Ports = nil
		}
	})
}

// WaitForObfuscation saves the password, or none, for the next deploy, or at once on a server that is not deployed.
func (s Server) WaitForObfuscation(next string) Server {
	if s.LastDeployAt == nil {
		s.Hysteria2Obfs = next
		return s.waitFor(func(w *WaitingSettings) { w.Hysteria2Obfs = nil })
	}
	return s.waitFor(func(w *WaitingSettings) {
		w.Hysteria2Obfs = &next
		if s.Hysteria2Obfs == next {
			w.Hysteria2Obfs = nil
		}
	})
}

// WaitForKeys saves keys for the next deploy, or at once on a server that is not deployed.
func (s Server) WaitForKeys(keys WaitingSettings) Server {
	if s.LastDeployAt == nil {
		s = s.WithoutWaitingKeys()
		waiting := s.Waiting
		s.Waiting = &keys
		s = s.AfterDeploy()
		s.Waiting = waiting
		return s
	}
	return s.waitFor(func(w *WaitingSettings) {
		ports, obfs := w.Ports, w.Hysteria2Obfs
		*w = keys
		w.Ports, w.Hysteria2Obfs = ports, obfs
	})
}

// WithoutWaitingKeys drops the keys that wait, and keeps the rest.
func (s Server) WithoutWaitingKeys() Server {
	return s.waitFor(func(w *WaitingSettings) { *w = WaitingSettings{Ports: w.Ports, Hysteria2Obfs: w.Hysteria2Obfs} })
}

func (s Server) waitFor(change func(*WaitingSettings)) Server {
	var w WaitingSettings
	if s.Waiting != nil {
		w = *s.Waiting
	}
	change(&w)
	s.Waiting = &w
	if w == (WaitingSettings{}) {
		s.Waiting = nil
	}
	return s
}
