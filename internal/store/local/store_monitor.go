package local

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"xraykeeper/internal/util"
)

// MonitorSettings are what the workspace knows about the monitoring of a server.
type MonitorSettings struct {
	On bool `json:"on,omitempty"`
	// Limits are the thresholds and times that differ from the defaults.
	Limits map[string]string `json:"limits,omitempty"`
	// NoRepair leaves a service that hangs as it is.
	NoRepair bool `json:"no_repair,omitempty"`
	// Bot sends the messages. In a row of a server it is the bot of only this server.
	Bot *MonitorBot `json:"bot,omitempty"`
	// Heartbeat is the address that gets the signs of life of the server.
	Heartbeat string `json:"heartbeat,omitempty"`
	// Remote lets buttons in the chat restart the VPN and the server, and Links also send the link of a person.
	Remote bool `json:"remote,omitempty"`
	Links  bool `json:"links,omitempty"`
}

// AllServers is the row with the bot for all servers.
const AllServers int64 = 0

// MonitorBot is a Telegram bot and the chat that it writes to.
type MonitorBot struct {
	Token  string `json:"token"`
	ChatID string `json:"chat_id"`
	Name   string `json:"name"`
}

// MonitorSettings reads the row of a server. A server without one has no monitoring.
func (s *Store) MonitorSettings(ctx context.Context, serverID int64) (MonitorSettings, error) {
	var out MonitorSettings
	exists, err := s.tableExists(ctx, "monitor_channels")
	if err != nil || !exists {
		return out, err
	}
	var raw string
	err = s.db.QueryRowContext(ctx, `SELECT settings FROM monitor_channels WHERE server_id=?`, serverID).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	if raw, err = decryptSensitiveField(raw); err != nil {
		return out, fmt.Errorf("read the settings of the monitoring: %w", err)
	}
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return out, errors.New("the saved settings of the monitoring are damaged")
	}
	return out, nil
}

// SaveMonitorSettings replaces the row of a server. All of it is encrypted, like the deploy settings.
func (s *Store) SaveMonitorSettings(ctx context.Context, serverID int64, settings MonitorSettings) error {
	raw, err := json.Marshal(settings)
	if err != nil {
		return err
	}
	sealed, err := encryptSensitiveField(string(raw))
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO monitor_channels (server_id, settings, updated_at) VALUES (?, ?, ?)
		ON CONFLICT(server_id) DO UPDATE SET settings=excluded.settings, updated_at=excluded.updated_at`,
		serverID, sealed, util.NowUTC().Format(time.RFC3339))
	return err
}

// ClearMonitorSettings forgets the monitoring of a server.
func (s *Store) ClearMonitorSettings(ctx context.Context, serverID int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM monitor_channels WHERE server_id=?`, serverID)
	return err
}

// encryptMonitorSettings encrypts a row that was saved before the workspace had a secret key.
func (s *Store) encryptMonitorSettings(ctx context.Context, serverID int64) error {
	var raw string
	err := s.db.QueryRowContext(ctx, `SELECT settings FROM monitor_channels WHERE server_id=?`, serverID).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) || err == nil && strings.HasPrefix(raw, encryptedFieldPrefix) {
		return nil
	}
	if err != nil {
		return err
	}
	sealed, err := encryptSensitiveField(raw)
	if err != nil || sealed == raw {
		return err
	}
	_, err = s.db.ExecContext(ctx, `UPDATE monitor_channels SET settings=? WHERE server_id=? AND settings=?`, sealed, serverID, raw)
	return err
}
