package local

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"xraykeeper/internal/util"
)

// SubscriptionMove says that a person got another ID and the subscriptions still have the old one. It is
// saved together with the ID, so a command that stops between the two loses nothing.
type SubscriptionMove struct {
	ID       int64
	Username string
	OldUUID  string
	NewUUID  string
	// NewAddress ends the present address too.
	NewAddress bool
}

func addSubscriptionMoves(ctx context.Context, tx *sql.Tx, moves []SubscriptionMove, now string) error {
	for _, m := range moves {
		if _, err := tx.ExecContext(ctx, `INSERT INTO subscription_moves (username, old_uuid, new_uuid, new_address, created_at) VALUES (?, ?, ?, ?, ?)`,
			m.Username, m.OldUUID, m.NewUUID, boolToInt(m.NewAddress), now); err != nil {
			return err
		}
	}
	return nil
}

// ListSubscriptionMoves returns the moves that wait, oldest first.
func (s *Store) ListSubscriptionMoves(ctx context.Context) ([]SubscriptionMove, error) {
	if exists, err := s.tableExists(ctx, "subscription_moves"); err != nil || !exists {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, username, old_uuid, new_uuid, new_address FROM subscription_moves ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var moves []SubscriptionMove
	for rows.Next() {
		var m SubscriptionMove
		if err := rows.Scan(&m.ID, &m.Username, &m.OldUUID, &m.NewUUID, &m.NewAddress); err != nil {
			return nil, err
		}
		moves = append(moves, m)
	}
	return moves, rows.Err()
}

func (s *Store) DeleteSubscriptionMove(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM subscription_moves WHERE id=?`, id)
	return err
}

// SaveSubscriptionToken keeps the secret part of the address of a subscription. A secret key encrypts it,
// as the keys of the servers.
func (s *Store) SaveSubscriptionToken(ctx context.Context, id, token string) error {
	sealed, err := encryptSensitiveField(token)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT OR REPLACE INTO subscription_addresses (subscription_id, token, created_at) VALUES (?, ?, ?)`,
		id, sealed, util.NowUTC().Format(time.RFC3339))
	return err
}

// encryptSubscriptionTokens encrypts addresses that were saved before the workspace had a secret key.
func (s *Store) encryptSubscriptionTokens(ctx context.Context) error {
	rows, err := s.db.QueryContext(ctx, `SELECT subscription_id, token FROM subscription_addresses`)
	if err != nil {
		return err
	}
	defer rows.Close()
	plain := map[string]string{}
	for rows.Next() {
		var id, token string
		if err := rows.Scan(&id, &token); err != nil {
			return err
		}
		if !strings.HasPrefix(token, encryptedFieldPrefix) {
			plain[id] = token
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for id, token := range plain {
		sealed, err := encryptSensitiveField(token)
		if err != nil || sealed == token {
			return err
		}
		if _, err := s.db.ExecContext(ctx, `UPDATE subscription_addresses SET token=? WHERE subscription_id=? AND token=?`, sealed, id, token); err != nil {
			return err
		}
	}
	return nil
}

// SubscriptionToken returns the saved secret part of an address, or an empty text. A value that the
// present secret key does not open counts as not saved.
func (s *Store) SubscriptionToken(ctx context.Context, id string) (string, error) {
	if exists, err := s.tableExists(ctx, "subscription_addresses"); err != nil || !exists {
		return "", err
	}
	var sealed string
	err := s.db.QueryRowContext(ctx, `SELECT token FROM subscription_addresses WHERE subscription_id=?`, id).Scan(&sealed)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	token, err := decryptSensitiveField(sealed)
	if err != nil {
		return "", nil // the caller offers the other ways then
	}
	return token, nil
}
