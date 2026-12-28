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
	"strings"
	"time"
)

// The places of the monitor on a server. All of them are outside deploy.RemoteDir, so a return to a
// backup does not touch the monitor.
const (
	ConfigDir  = "/etc/xraykeeper-monitor"
	ConfigFile = ConfigDir + "/config.json"
	// TokenFile is the token of the bot, and MuteFile the end of a silence in seconds since 1970.
	TokenFile = ConfigDir + "/token"
	MuteFile  = ConfigDir + "/mute"
	// FactsFile is in memory, and only root writes there.
	FactsDir  = "/run/xraykeeper-monitor"
	FactsFile = FactsDir + "/facts.json"
	// StateFile survives a restart of the server; StateCopy is in memory and works with a full disk.
	StateDir     = "/var/lib/xraykeeper-monitor"
	StateFile    = StateDir + "/state.json"
	StateCopyDir = "/run/xraykeeper-monitor-state"
	StateCopy    = StateCopyDir + "/state.json"
	// RequestFile asks the unit that repairs for its work, and RepairsFile says what it did. Only root
	// writes both.
	RequestFile = FactsDir + "/repair.json"
	RepairsFile = FactsDir + "/repairs.json"
	// RepairsKept is a copy of it on the disk, so that a restart of the server does not reset the limits.
	RepairsKept = ConfigDir + "/repairs.json"
	// KeyFile is the key of the buttons in the chat. The service writes orders into OrdersDir; a unit with root
	// reads them and answers in AnswersDir. Only root reads RootDir: what it did, how a link of this server
	// looks, and the addresses of subscriptions.
	KeyFile       = ConfigDir + "/buttons.key"
	OrdersDir     = "/run/xraykeeper-monitor-orders"
	AnswersDir    = "/run/xraykeeper-monitor-answers"
	RootDir       = "/var/lib/xraykeeper-monitor-root"
	DoneFile      = RootDir + "/orders.json"
	ServerFile    = RootDir + "/server.json"
	AddressesFile = RootDir + "/addresses.json"
	// LogsDir keeps the last log lines of containers from before they were restarted or replaced.
	LogsDir = "/var/lib/xraykeeper-logs"
	// LockFile is the lock that every command which changes the server holds; the same as ssh.LockFile.
	LockFile = "/var/lock/xraykeeper-control.lock"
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
	People      *People      `json:"people,omitempty"`
	Numbers     *Numbers     `json:"numbers,omitempty"`
	// Target is the site that REALITY shows to strangers, as host:port.
	Target string `json:"target,omitempty"`
	// Answers says which services answer; one that is missing is not known.
	Answers map[string]bool `json:"answers,omitempty"`
	// Hangs are the services that run and do not answer. The next round of the timer goes on from them.
	Hangs []Hang `json:"hangs,omitempty"`
}

// Container is one service of XrayKeeper. An empty problem is a container that runs.
type Container struct {
	Service string `json:"service"`
	Problem string `json:"problem,omitempty"`
	// Started is when it was started last.
	Started time.Time `json:"started,omitzero"`
}

// Agent is what xraykeeper-agent says about itself and about Xray.
type Agent struct {
	Answers     bool `json:"answers"`
	XrayAnswers bool `json:"xray_answers"`
	// ChangeErrors counts what failed when the agent changed users in Xray, since the agent started.
	ChangeErrors *float64 `json:"change_errors,omitempty"`
}

// Numbers are what the chat shows about the people. They name nobody.
type Numbers struct {
	All     int `json:"all"`
	Access  int `json:"access"`
	Active  int `json:"active"` // had traffic when the agent counted last
	Blocked int `json:"blocked"`
	Near    int `json:"near"` // from 80 % of their limit on, without the blocked ones
	Ending  int `json:"ending"`
	// Torrents are the BitTorrent connections that the server blocked in 7 days, and TorrentPeople whose they were.
	Torrents      int     `json:"torrents,omitempty"`
	TorrentPeople int     `json:"torrent_people,omitempty"`
	Up            float64 `json:"up"`
	Down          float64 `json:"down"`
}

// People are numbers for a message, never names.
type People struct {
	Blocked int `json:"blocked"` // by their traffic limit
	Ending  int `json:"ending"`  // their access ends within two days
}

// String writes the numbers that are not zero.
func (p *People) String() string {
	if p == nil {
		return ""
	}
	count := func(n int) string {
		if n == 1 {
			return "1 person"
		}
		return fmt.Sprintf("%d people", n)
	}
	var parts []string
	if p.Blocked > 0 {
		parts = append(parts, count(p.Blocked)+" blocked by the traffic limit")
	}
	if p.Ending > 0 {
		parts = append(parts, count(p.Ending)+" with an access that ends within 2 days")
	}
	return strings.Join(parts, ", ")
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

	domain string
}

// Config is what `xraykeeper monitor on` tells the server.
type Config struct {
	// Label names the server in messages; see `server <number>` in the command line tool.
	Label string `json:"label"`
	// Set are the limits that differ from the defaults.
	Set map[string]string `json:"set,omitempty"`
	// NoRepair leaves a service that hangs as it is.
	NoRepair bool `json:"no_repair,omitempty"`
	// ChatID is the chat for the messages; the token of the bot is in TokenFile.
	ChatID string `json:"chat_id,omitempty"`
	// Heartbeat is the address that gets a sign of life while Xray answers.
	Heartbeat string `json:"heartbeat,omitempty"`
	// Remote allows orders from the chat, and Links also the links of people.
	Remote bool `json:"remote,omitempty"`
	Links  bool `json:"links,omitempty"`
	// Undeployed says that LinkServer has settings that were saved and not deployed yet.
	Undeployed bool `json:"undeployed,omitempty"`
}

// ReadSender reads who gets the messages. No token means that nobody does.
func ReadSender(config Config, tokenPath, mutePath string) (Sender, error) {
	client := OutsideClient()
	sender := Sender{ChatID: config.ChatID, Label: config.Label, Heartbeat: config.Heartbeat, HTTP: client, MutePath: mutePath}
	raw, err := os.ReadFile(tokenPath) // #nosec G304 -- a fixed path.
	if errors.Is(err, os.ErrNotExist) {
		return sender, nil
	}
	if err != nil {
		return sender, err
	}
	token := strings.TrimSpace(string(raw))
	if err := CheckToken(token); err != nil {
		return sender, err
	}
	sender.Telegram = &Telegram{Token: token, Base: "https://" + TelegramHost, HTTP: client}
	return sender, nil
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

// ReadFacts reads the facts of the round before.
func ReadFacts(path string) (Facts, error) {
	var facts Facts
	err := readJSON(path, &facts)
	return facts, err
}

// WriteFacts publishes the facts for the service.
func WriteFacts(path string, facts Facts) error { return writeJSON(path, facts, 0o640) }
