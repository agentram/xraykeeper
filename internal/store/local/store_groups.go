package local

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"time"

	"xraykeeper/internal/model"
	"xraykeeper/internal/util"
)

// The tables of groups come with the first group, so a workspace without groups stays as it was.
// people_without_server keeps the ID, the end date and the limit of a person whom no server in use has,
// because the other records of people belong to servers.
var groupTables = []string{
	`CREATE TABLE IF NOT EXISTS access_groups (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL UNIQUE,
		created_at TEXT NOT NULL,
		updated_at TEXT NOT NULL
	);`,
	`CREATE TABLE IF NOT EXISTS access_group_servers (
		group_id INTEGER NOT NULL,
		server_id INTEGER NOT NULL,
		PRIMARY KEY(group_id, server_id),
		FOREIGN KEY(group_id) REFERENCES access_groups(id) ON DELETE CASCADE,
		FOREIGN KEY(server_id) REFERENCES servers(id) ON DELETE CASCADE
	);`,
	`CREATE TABLE IF NOT EXISTS access_group_people (
		group_id INTEGER NOT NULL,
		username TEXT NOT NULL,
		PRIMARY KEY(group_id, username),
		FOREIGN KEY(group_id) REFERENCES access_groups(id) ON DELETE CASCADE
	);`,
	`CREATE TABLE IF NOT EXISTS people_without_server (
		username TEXT PRIMARY KEY,
		uuid TEXT NOT NULL,
		email TEXT NOT NULL,
		enabled INTEGER NOT NULL DEFAULT 1,
		expiry_date TEXT,
		traffic_limit_byte INTEGER,
		quota_enabled INTEGER NOT NULL DEFAULT 1,
		notes TEXT NOT NULL DEFAULT '',
		tags_csv TEXT NOT NULL DEFAULT '',
		updated_at TEXT NOT NULL,
		quota_day INTEGER NOT NULL DEFAULT 0,
		renewal TEXT NOT NULL DEFAULT ''
	);`,
}

// markGroups keeps releases before 2.4.0 away: they would give everybody access to every server again.
func (s *Store) markGroups(ctx context.Context) error {
	return s.stampSchema(ctx, groupsSchemaVersion, groupsSchemaRelease)
}

// GroupsCloseToOlder reports whether the first group, traffic month or renewal keeps programs before model.GroupsRelease away
// from a workspace that they can open now.
func (s *Store) GroupsCloseToOlder(ctx context.Context) (bool, error) {
	var found int
	err := s.db.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&found)
	return found < groupsSchemaVersion, err
}

func (s *Store) groupsIn(ctx context.Context, tx *sql.Tx) (bool, error) {
	var count int
	err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='people_without_server'`).Scan(&count)
	return count > 0, err
}

func (s *Store) hasGroups(ctx context.Context) (bool, error) {
	return s.tableExists(ctx, "people_without_server")
}

// ListGroups returns the groups by name, with the IDs of their servers and the names of their people.
func (s *Store) ListGroups(ctx context.Context) ([]model.Group, error) {
	if exists, err := s.hasGroups(ctx); err != nil || !exists {
		return nil, err
	}
	var groups []model.Group
	index := map[int64]int{}
	if err := s.eachRow(ctx, `SELECT id, name FROM access_groups ORDER BY name COLLATE NOCASE, id`, func(rows *sql.Rows) error {
		g := model.Group{Servers: []int64{}, People: []string{}}
		if err := rows.Scan(&g.ID, &g.Name); err != nil {
			return err
		}
		index[g.ID] = len(groups)
		groups = append(groups, g)
		return nil
	}); err != nil {
		return nil, err
	}
	if err := s.eachRow(ctx, `SELECT group_id, server_id FROM access_group_servers ORDER BY group_id, server_id`, func(rows *sql.Rows) error {
		var group, server int64
		if err := rows.Scan(&group, &server); err != nil {
			return err
		}
		g := &groups[index[group]]
		g.Servers = append(g.Servers, server)
		return nil
	}); err != nil {
		return nil, err
	}
	return groups, s.eachRow(ctx, `SELECT group_id, username FROM access_group_people ORDER BY group_id, username`, func(rows *sql.Rows) error {
		var group int64
		var username string
		if err := rows.Scan(&group, &username); err != nil {
			return err
		}
		g := &groups[index[group]]
		g.People = append(g.People, username)
		return nil
	})
}

// PoolLinks returns which backends belong to which HA entry.
func (s *Store) PoolLinks(ctx context.Context) ([]model.PoolLink, error) {
	var links []model.PoolLink
	err := s.eachRow(ctx, `SELECT proxy_server_id, backend_server_id FROM proxy_backends WHERE enabled=1 ORDER BY id`, func(rows *sql.Rows) error {
		var link model.PoolLink
		if err := rows.Scan(&link.Entry, &link.Backend); err != nil {
			return err
		}
		links = append(links, link)
		return nil
	})
	return links, err
}

// Access returns who may use which server.
func (s *Store) Access(ctx context.Context) (*model.Access, error) {
	groups, err := s.ListGroups(ctx)
	if err != nil {
		return nil, err
	}
	var links []model.PoolLink
	if len(groups) > 0 {
		if links, err = s.PoolLinks(ctx); err != nil {
			return nil, err
		}
	}
	return model.NewAccess(groups, links), nil
}

// ListPeopleWithoutServer returns the people whom no server in use has, by name.
func (s *Store) ListPeopleWithoutServer(ctx context.Context) ([]model.User, error) {
	if exists, err := s.hasGroups(ctx); err != nil || !exists {
		return nil, err
	}
	var people []model.User
	err := s.eachRow(ctx, `SELECT 0, 0, username, uuid, email, enabled, expiry_date, traffic_limit_byte, quota_enabled, 0, NULL, notes, tags_csv, updated_at, updated_at, quota_day, renewal
		FROM people_without_server WHERE username NOT IN (SELECT u.username FROM users u JOIN servers s ON s.id=u.server_id WHERE s.enabled=1)
		ORDER BY username`, func(rows *sql.Rows) error {
		u, err := scanUserRows(rows)
		if err == nil {
			people = append(people, *u)
		}
		return err
	})
	return people, err
}

func (s *Store) eachRow(ctx context.Context, query string, scan func(*sql.Rows) error) error {
	rows, err := s.db.QueryContext(ctx, query)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := scan(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}

// saveGroups replaces all groups with the wanted ones. A group with ID 0 is new.
func saveGroups(ctx context.Context, tx *sql.Tx, groups []model.Group) error {
	for _, stmt := range groupTables {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	now := util.NowUTC().Format(time.RFC3339)
	rows, err := tx.QueryContext(ctx, `SELECT id FROM access_groups`)
	if err != nil {
		return err
	}
	var gone []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		if !slices.ContainsFunc(groups, func(g model.Group) bool { return g.ID == id }) {
			gone = append(gone, id)
		}
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	for _, stmt := range []string{`DELETE FROM access_group_servers`, `DELETE FROM access_group_people`} {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	for _, id := range gone {
		if _, err := tx.ExecContext(ctx, `DELETE FROM access_groups WHERE id=?`, id); err != nil {
			return err
		}
	}
	for _, g := range groups {
		if g.ID == 0 {
			res, err := tx.ExecContext(ctx, `INSERT INTO access_groups (name, created_at, updated_at) VALUES (?, ?, ?)`, g.Name, now, now)
			if err != nil {
				return err
			}
			if g.ID, err = res.LastInsertId(); err != nil {
				return err
			}
		} else if _, err := tx.ExecContext(ctx, `UPDATE access_groups SET name=?1, updated_at=?2 WHERE id=?3 AND name<>?1`, g.Name, now, g.ID); err != nil {
			return err
		}
		for _, server := range g.Servers {
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO access_group_servers (group_id, server_id) VALUES (?, ?)`, g.ID, server); err != nil {
				return err
			}
		}
		for _, username := range g.People {
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO access_group_people (group_id, username) VALUES (?, ?)`, g.ID, username); err != nil {
				return err
			}
		}
	}
	return nil
}

// savePeople keeps people without a server, and forgets those who are removed or have one again.
func savePeople(ctx context.Context, tx *sql.Tx, keep []model.User, forget []string) error {
	var exists int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='people_without_server'`).Scan(&exists); err != nil || exists == 0 {
		return err
	}
	now := util.NowUTC().Format(time.RFC3339)
	for _, u := range keep {
		if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO people_without_server
			(username, uuid, email, enabled, expiry_date, traffic_limit_byte, quota_enabled, notes, tags_csv, updated_at, quota_day, renewal) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			u.Username, u.UUID, u.Email, boolToInt(u.Enabled), nullableTime(storedExpiry(&u)), nullableInt64(u.TrafficLimitByte), boolToInt(u.QuotaEnabled), u.Notes, u.TagsCSV, now, u.QuotaDay, u.Renewal); err != nil {
			return err
		}
	}
	for _, username := range forget {
		for _, stmt := range []string{`DELETE FROM people_without_server WHERE username=?`, `DELETE FROM access_group_people WHERE username=?`} {
			if _, err := tx.ExecContext(ctx, stmt, username); err != nil {
				return err
			}
		}
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM people_without_server WHERE username IN (SELECT u.username FROM users u JOIN servers s ON s.id=u.server_id WHERE s.enabled=1)`)
	return err
}
