package local

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"xraykeeper/internal/app/dto"
	"xraykeeper/internal/model"
)

// UserPlanSnapshot reads one SQLite snapshot. Identity values are hashed privately,
// never returned to callers; server private keys and SSH credentials are not read. The last
// string names a user that a new one with this name would meet in Xray.
func (s *Store) UserPlanSnapshot(ctx context.Context, username string) ([]dto.UserPlanTarget, string, bool, string, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, "", false, "", err
	}
	defer func() { _ = tx.Rollback() }()
	hash := sha256.New()
	limits := "quota_day,renewal"
	if s.noLimits {
		limits = "0 AS quota_day,'' AS renewal"
	}
	groups, err := s.groupsIn(ctx, tx)
	if err != nil {
		return nil, "", false, "", err
	}
	// Hash identity values as well as policy: updated_at has second precision and
	// cannot detect two changes made during the same second.
	queries := []string{
		`SELECT id,name,role,host,domain,enabled,primary_profile,enabled_profiles,` + s.portsColumn() + `,xray_version,reality_public_key,reality_short_ids,reality_server_name,reality_target,reality_min_client_version,updated_at FROM servers ORDER BY id`,
		`SELECT id,server_id,username,uuid,email,enabled,expiry_date,traffic_limit_byte,quota_enabled,quota_blocked,notes,tags_csv,updated_at,` + limits + ` FROM users ORDER BY id`,
	}
	if groups {
		queries = append(queries, `SELECT group_id,server_id FROM access_group_servers ORDER BY 1,2`, `SELECT group_id,username FROM access_group_people ORDER BY 1,2`,
			`SELECT proxy_server_id,backend_server_id FROM proxy_backends WHERE enabled=1 ORDER BY 1,2`,
			`SELECT username,uuid,email,enabled,expiry_date,traffic_limit_byte,quota_enabled,quota_day,renewal FROM people_without_server ORDER BY 1`)
	}
	for _, query := range queries {
		if err := hashPlanRows(ctx, tx, query, hash); err != nil {
			return nil, "", false, "", err
		}
	}
	rows, err := tx.QueryContext(ctx, `SELECT s.id,s.name,s.role,s.primary_profile,s.enabled_profiles,
		u.id,u.enabled,u.expiry_date,u.traffic_limit_byte,u.quota_enabled,u.quota_blocked,COALESCE(`+s.renewal()+`,'')
		FROM servers s LEFT JOIN users u ON u.server_id=s.id AND u.username=?
		WHERE s.enabled=1 ORDER BY s.name,s.id LIMIT 101`, username)
	if err != nil {
		return nil, "", false, "", err
	}
	defer rows.Close()
	targets := make([]dto.UserPlanTarget, 0)
	for rows.Next() {
		var srv model.Server
		var id, enabled, quota, quotaEnabled, blocked sql.NullInt64
		var expiry sql.NullString
		var renewal model.Renewal
		if err := rows.Scan(&srv.ID, &srv.Name, &srv.Role, &srv.PrimaryProfile, &srv.EnabledProfiles,
			&id, &enabled, &expiry, &quota, &quotaEnabled, &blocked, &renewal); err != nil {
			return nil, "", false, "", err
		}
		target := dto.UserPlanTarget{ServerID: fmt.Sprintf("node-%d", srv.ID), Name: srv.Name,
			Role: srv.NormalizedRole(), Profiles: srv.NormalizedEnabledProfiles(), Issues: []string{}}
		if renewal != "" {
			end, err := renewal.End(time.Now())
			if err != nil {
				return nil, "", false, "", err
			}
			expiry.String = end.Format(time.RFC3339)
		}
		if id.Valid {
			target.Before = &dto.UserPolicy{Enabled: enabled.Int64 == 1, ExpiresAt: expiry.String,
				QuotaEnabled: quotaEnabled.Int64 == 1, QuotaBlocked: blocked.Int64 == 1}
			if quota.Valid {
				target.Before.QuotaBytes = &quota.Int64
			}
			if expiry.Valid {
				if _, err := time.Parse(time.RFC3339, expiry.String); err != nil {
					target.Issues = append(target.Issues, "INVALID_EXPIRY")
				}
			}
		}
		targets = append(targets, target)
	}
	if err := rows.Err(); err != nil {
		return nil, "", false, "", err
	}
	if err := rows.Close(); err != nil {
		return nil, "", false, "", err
	}
	var conflict bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT u.username FROM users u JOIN servers s ON s.id=u.server_id
		WHERE s.enabled=1 GROUP BY u.username HAVING COUNT(DISTINCT u.uuid)>1 OR COUNT(DISTINCT u.email)>1)`).Scan(&conflict)
	if err != nil {
		return nil, "", false, "", err
	}
	like, err := planUserLike(ctx, tx, username, groups)
	if err != nil {
		return nil, "", false, "", err
	}
	if err := tx.Commit(); err != nil {
		return nil, "", false, "", err
	}
	return targets, hex.EncodeToString(hash.Sum(nil)), conflict, like, nil
}

func planUserLike(ctx context.Context, tx *sql.Tx, username string, groups bool) (string, error) {
	query := `SELECT username,email FROM (SELECT u.username,u.email,s.name FROM users u JOIN servers s ON s.id=u.server_id WHERE s.enabled=1`
	if groups {
		query += ` UNION ALL SELECT username,email,'' FROM people_without_server`
	}
	rows, err := tx.QueryContext(ctx, query+`) ORDER BY name,username`)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	var users []model.User
	for rows.Next() {
		var u model.User
		if err := rows.Scan(&u.Username, &u.Email); err != nil {
			return "", err
		}
		users = append(users, u)
	}
	found, _ := model.UserLike(users, username, username+"@global")
	return found.Username, rows.Err()
}

func hashPlanRows(ctx context.Context, tx *sql.Tx, query string, dst io.Writer) error {
	rows, err := tx.QueryContext(ctx, query)
	if err != nil {
		return err
	}
	defer rows.Close()
	columns, err := rows.Columns()
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(dst)
	if err := encoder.Encode(columns); err != nil {
		return err
	}
	values, pointers := make([]any, len(columns)), make([]any, len(columns))
	for i := range values {
		pointers[i] = &values[i]
	}
	for rows.Next() {
		if err := rows.Scan(pointers...); err != nil {
			return err
		}
		if err := encoder.Encode(values); err != nil {
			return err
		}
	}
	return rows.Err()
}
