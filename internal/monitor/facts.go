// Package monitor finds problems of a server on the server itself. A timer that runs as root writes
// facts (see Collect); a service without rights judges them (see Evaluate and Engine).
package monitor

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

// The places of the monitor on a server. All of them are outside deploy.RemoteDir, so a return to a
// backup does not touch the monitor.
const (
	ConfigDir  = "/etc/xraykeeper-monitor"
	ConfigFile = ConfigDir + "/config.json"
	// FactsFile is in memory, and only root writes there.
	FactsDir  = "/run/xraykeeper-monitor"
	FactsFile = FactsDir + "/facts.json"
	// StateFile survives a restart of the server; StateCopy is in memory and works with a full disk.
	StateDir     = "/var/lib/xraykeeper-monitor"
	StateFile    = StateDir + "/state.json"
	StateCopyDir = "/run/xraykeeper-monitor-state"
	StateCopy    = StateCopyDir + "/state.json"
)

// Every is the time between two rounds of the timer and of the service. It is a guess: the shortest
// duration of a check is two minutes, and a round costs little.
const Every = time.Minute

// maxFile is far above what the files of the monitor have.
const maxFile = 1 << 20

// Facts are what only root can read. They hold numbers, names of services and the REALITY target:
// no users, no keys and no addresses of people. A nil part is not known.
type Facts struct {
	At time.Time `json:"at"`
	// Installed is false when XrayKeeper was removed from the server.
	Installed   bool         `json:"installed"`
	DockerWorks bool         `json:"docker_works"`
	Containers  []Container  `json:"containers,omitempty"`
	Agent       *Agent       `json:"agent,omitempty"`
	Traffic     *Traffic     `json:"traffic,omitempty"`
	Backends    *Backends    `json:"backends,omitempty"`
	Connections *Connections `json:"connections,omitempty"`
	Certificate *Certificate `json:"certificate,omitempty"`
	// Target is the site that REALITY shows to strangers, as host:port.
	Target string `json:"target,omitempty"`
}

// Container is one service of XrayKeeper. An empty problem is a container that runs.
type Container struct {
	Service string `json:"service"`
	Problem string `json:"problem,omitempty"`
}

// Agent is what xraykeeper-agent says about itself and about Xray.
type Agent struct {
	Answers     bool `json:"answers"`
	XrayAnswers bool `json:"xray_answers"`
}

// Traffic is the traffic of all users in the month of the allowance.
type Traffic struct {
	AllowanceBytes float64 `json:"allowance_bytes"`
	UsedBytes      float64 `json:"used_bytes"`
}

// Backends are the servers behind an entry server.
type Backends struct {
	Usable int `json:"usable"`
	All    int `json:"all"`
}

// Connections is the table of tracked connections of the kernel.
type Connections struct {
	Count uint64 `json:"count"`
	Limit uint64 `json:"limit"`
}

// Certificate is the lifetime of the certificate that the server uses.
type Certificate struct {
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
}

// Config is what `xraykeeper monitor on` tells the server.
type Config struct {
	// Label names the server in messages; see `server <number>` in the command line tool.
	Label string `json:"label"`
	// Set are the limits that differ from the defaults.
	Set map[string]string `json:"set,omitempty"`
}

// ReadConfig reads the configuration. A missing file gives the defaults.
func ReadConfig(path string) (Config, Limits, error) {
	var config Config
	err := readJSON(path, &config)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return config, nil, err
	}
	limits, err := NewLimits(config.Set)
	return config, limits, err
}

func readJSON(path string, value any) error {
	file, err := os.Open(path) // #nosec G304 -- the paths are the constants above.
	if err != nil {
		return err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, maxFile))
	if err != nil {
		return err
	}
	if err := json.Unmarshal(raw, value); err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	return nil
}

// writeJSON replaces the file at once, so a reader never sees a half of it, and a full disk leaves the
// file as it was.
func writeJSON(path string, value any, mode os.FileMode) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	_, err = tmp.Write(raw)
	err = errors.Join(err, tmp.Chmod(mode), tmp.Sync(), tmp.Close())
	if err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		_ = os.Remove(tmp.Name())
	}
	return err
}

// WriteFacts publishes the facts for the service.
func WriteFacts(path string, facts Facts) error { return writeJSON(path, facts, 0o640) }
