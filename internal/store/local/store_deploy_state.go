package local

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"xraykeeper/internal/model"
	"xraykeeper/internal/util"
)

// DeploySettingsHash fingerprints the server settings that the next deploy applies.
func (s *Store) DeploySettingsHash(ctx context.Context, srv model.Server) (string, error) {
	relations, err := s.deployRelations(ctx, srv)
	if err != nil {
		return "", err
	}
	return srv.DeploySettingsHash(relations), nil
}

// RecordDeploy stamps a successful deploy and the fingerprint of the settings
// it applied. The stored value names the deploy time it belongs to, so a later
// deploy by a version that does not record fingerprints reads as unknown.
// Saved deploy settings are no longer pending, except for the ones named here: the deploy used
// another value for them.
func (s *Store) RecordDeploy(ctx context.Context, serverID int64, hash string, stillPending ...string) error {
	return recordDeploy(ctx, s.db, serverID, hash, stillPending)
}

// RecordDeployRevision is RecordDeploy together with the revision that describes this deploy, so that
// the profiles and the version of an earlier revision never count for it.
func (s *Store) RecordDeployRevision(ctx context.Context, rev *model.DeployRevision, hash string, stillPending ...string) error {
	return s.recordRevision(ctx, rev, hash, stillPending, nil)
}

// RecordDeployOf is RecordDeployRevision for a deploy that brought waiting settings: srv is the server as
// it was deployed, and used what waited then. Something that began to wait meanwhile goes on waiting.
func (s *Store) RecordDeployOf(ctx context.Context, srv model.Server, used *model.WaitingSettings, rev *model.DeployRevision, hash string, stillPending ...string) error {
	if used == nil {
		return s.recordRevision(ctx, rev, hash, stillPending, nil)
	}
	private, err := encryptSensitiveField(srv.RealityPrivateKey)
	if err != nil {
		return err
	}
	client, err := encryptSensitiveField(srv.VLESSClientEncryption)
	if err != nil {
		return err
	}
	server, err := encryptSensitiveField(srv.VLESSServerDecryption)
	if err != nil {
		return err
	}
	token, err := encryptSensitiveField(srv.AgentToken)
	if err != nil {
		return err
	}
	obfs, err := encryptSensitiveField(srv.Hysteria2Obfs)
	if err != nil {
		return err
	}
	return s.recordRevision(ctx, rev, hash, stillPending, func(tx *sql.Tx) error {
		var waiting string
		if err := tx.QueryRowContext(ctx, `SELECT waiting_settings FROM servers WHERE id=?`, srv.ID).Scan(&waiting); err != nil {
			return err
		}
		plain, err := decryptSensitiveField(waiting)
		if err != nil {
			return err
		}
		if plain == used.Encode() {
			waiting = ""
		}
		_, err = tx.ExecContext(ctx, `UPDATE servers SET reality_private_key=?, reality_public_key=?, reality_short_ids=?, vless_client_encryption=?,
			vless_server_decryption=?, agent_token=?, profile_ports=?, hysteria2_obfs=?, waiting_settings=? WHERE id=?`,
			private, srv.RealityPublicKey, srv.RealityShortIDs, client, server, token, srv.ProfilePorts, obfs, waiting, srv.ID)
		return err
	})
}

func (s *Store) recordRevision(ctx context.Context, rev *model.DeployRevision, hash string, stillPending []string, more func(*sql.Tx) error) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		if more != nil {
			if err := more(tx); err != nil {
				return err
			}
		}
		if err := recordDeploy(ctx, tx, rev.ServerID, hash, stillPending); err != nil {
			return err
		}
		return addDeployRevision(ctx, tx, rev)
	})
}

func recordDeploy(ctx context.Context, db execer, serverID int64, hash string, stillPending []string) error {
	now := util.NowUTC().Format(time.RFC3339)
	settings := ""
	if hash != "" {
		settings = deploySettingsValue(now, hash)
	}
	if _, err := db.ExecContext(ctx, `UPDATE servers SET last_deploy_at=?, updated_at=?, deployed_settings=? WHERE id=?`, now, now, settings, serverID); err != nil {
		return err
	}
	_, err := db.ExecContext(ctx, `UPDATE deploy_settings SET pending=? WHERE server_id=?`, strings.Join(stillPending, ","), serverID)
	return err
}

// ClearDeploySettings makes the deploy state unknown, for example after a
// restore or cleanup changed the server runtime outside a deploy.
func (s *Store) ClearDeploySettings(ctx context.Context, serverID int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE servers SET deployed_settings='' WHERE id=?`, serverID)
	return err
}

// ClearDeploy forgets that the server was deployed, because nothing of it is left there.
func (s *Store) ClearDeploy(ctx context.Context, serverID int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE servers SET last_deploy_at=NULL, deployed_settings='' WHERE id=?`, serverID)
	return err
}

// DeployRecord is what the workspace remembers about the last deploy of a server.
type DeployRecord struct {
	At       string
	Settings string
	Pending  string // names of saved deploy settings that were not deployed
	// keys are the columns with the keys and ports of the server, as they are stored.
	keys [len(keyColumns)]string
}

// keyColumns are the columns that RecordDeployOf changes.
var keyColumns = [...]string{"reality_private_key", "reality_public_key", "reality_short_ids", "vless_client_encryption",
	"vless_server_decryption", "agent_token", "profile_ports", "hysteria2_obfs", "waiting_settings"}

// DeployRecord reads the record of the last deploy, for a return to the state before a new one.
func (s *Store) DeployRecord(ctx context.Context, serverID int64) (DeployRecord, error) {
	var r DeployRecord
	err := s.db.QueryRowContext(ctx, `SELECT COALESCE(last_deploy_at,''),COALESCE(deployed_settings,''),
		COALESCE((SELECT pending FROM deploy_settings WHERE server_id=servers.id),'') FROM servers WHERE id=?`, serverID).Scan(&r.At, &r.Settings, &r.Pending)
	if err != nil {
		return r, err
	}
	values := make([]any, len(r.keys))
	for i := range r.keys {
		values[i] = &r.keys[i]
	}
	err = s.db.QueryRowContext(ctx, `SELECT `+strings.Join(keyColumns[:], ",")+` FROM servers WHERE id=?`, serverID).Scan(values...) // #nosec G202 -- fixed names.
	return r, err
}

// RestoreDeployRecord writes a record that DeployRecord read.
func (s *Store) RestoreDeployRecord(ctx context.Context, serverID int64, r DeployRecord) error {
	if _, err := s.db.ExecContext(ctx, `UPDATE servers SET last_deploy_at=NULLIF(?,''), deployed_settings=? WHERE id=?`, r.At, r.Settings, serverID); err != nil {
		return err
	}
	if r.keys[0] != "" {
		values := make([]any, 0, len(r.keys)+1)
		for _, value := range r.keys {
			values = append(values, value)
		}
		if _, err := s.db.ExecContext(ctx, `UPDATE servers SET `+strings.Join(keyColumns[:], "=?,")+`=? WHERE id=?`, append(values, serverID)...); err != nil { // #nosec G202 -- fixed names.
			return err
		}
	}
	_, err := s.db.ExecContext(ctx, `UPDATE deploy_settings SET pending=? WHERE server_id=?`, r.Pending, serverID)
	return err
}

func deploySettingsValue(deployedAt, hash string) string {
	return model.DeploySettingsVersion + "|" + deployedAt + "|" + hash
}

// ServerDeployState reports domain, subscription and deploy state without
// returning addresses or credentials. It works on a read-only workspace that an
// older version created: missing tables or columns read as off or unknown.
func (s *Store) ServerDeployState(ctx context.Context, serverID int64) (model.ServerDeployState, error) {
	state := model.ServerDeployState{Subscription: model.SubscriptionOff, Deploy: model.DeployNever}
	recorded, err := s.hasColumn(ctx, "servers", "deployed_settings")
	if err != nil {
		return state, err
	}
	column := "''"
	if recorded {
		column = "deployed_settings"
	}
	var srv model.Server
	var lastDeploy, deployed string
	err = s.db.QueryRowContext(ctx, `SELECT id,role,host,domain,xray_version,reality_target,reality_server_name,
		reality_min_client_version,primary_profile,enabled_profiles,`+s.portsColumn()+`,proxy_preset,proxy_service_uuid,COALESCE(last_deploy_at,''),`+column+`
		FROM servers WHERE id=?`, serverID).Scan(&srv.ID, &srv.Role, &srv.Host, &srv.Domain, &srv.XrayVersion,
		&srv.RealityTarget, &srv.RealityServerName, &srv.RealityMinClientVersion, &srv.PrimaryProfile,
		&srv.EnabledProfiles, &srv.ProfilePorts, &srv.ProxyPreset, &srv.ProxyServiceUUID, &lastDeploy, &deployed)
	if err != nil {
		return state, err
	}
	state.HasDomain = srv.HasDomainName()
	if state.Next, err = s.nextDeploy(ctx, srv); err != nil {
		return state, err
	}
	if state.Delivery, err = s.optionalFlag(ctx, "delivery_hosts", `SELECT COUNT(*) FROM delivery_hosts WHERE server_id=?`, serverID); err != nil {
		return state, err
	}
	if optedIn, err := s.optionalFlag(ctx, "subscription_nodes", `SELECT COUNT(*) FROM subscription_nodes WHERE server_id=?`, serverID); err != nil {
		return state, err
	} else if optedIn {
		state.Subscription = model.SubscriptionPending
		published, err := s.optionalFlag(ctx, "subscription_nodes", `SELECT COUNT(*) FROM subscription_nodes WHERE server_id=? AND applied_config IS NOT NULL`, serverID)
		if err != nil {
			return state, err
		}
		if published {
			state.Subscription = model.SubscriptionPublished
		}
	}
	state.LastDeployAt = lastDeploy
	prefix := deploySettingsValue(lastDeploy, "")
	switch {
	case lastDeploy == "":
		state.Deploy = model.DeployNever
	case !strings.HasPrefix(deployed, prefix) || len(deployed) == len(prefix):
		// Not recorded, recorded by another fingerprint version, or recorded for an
		// earlier deploy than the last one.
		state.Deploy = model.DeployUnknown
	default:
		current, err := s.DeploySettingsHash(ctx, srv)
		if err != nil {
			return state, err
		}
		pending, err := s.optionalFlag(ctx, "deploy_settings", `SELECT COUNT(*) FROM deploy_settings WHERE server_id=? AND pending<>''`, serverID)
		if err != nil {
			return state, err
		}
		state.Deploy = model.DeployCurrent
		waits := false
		if !s.noPorts {
			if waits, err = s.optionalFlag(ctx, "servers", `SELECT COUNT(*) FROM servers WHERE id=? AND waiting_settings<>''`, serverID); err != nil {
				return state, err
			}
		}
		if pending || waits || current != strings.TrimPrefix(deployed, prefix) {
			state.Deploy = model.DeployPending
		}
		if state.Deployed, err = s.deployedProfiles(ctx, srv, state.Deploy); err != nil {
			return state, err
		}
	}
	return state, nil
}

// nextDeploy reads what waits. Someone who has no key for the secrets sees only the ports of the server.
func (s *Store) nextDeploy(ctx context.Context, srv model.Server) (model.NextDeploy, error) {
	next := model.NextDeploy{Ports: srv.ProfilePorts}
	if s.noPorts {
		return next, nil
	}
	var obfs, waiting string
	if err := s.db.QueryRowContext(ctx, `SELECT hysteria2_obfs,waiting_settings FROM servers WHERE id=?`, srv.ID).Scan(&obfs, &waiting); err != nil {
		return next, err
	}
	plain, err := decryptSensitiveField(waiting)
	if err != nil {
		return next, nil
	}
	if srv.Waiting, err = model.DecodeWaitingSettings(plain); err != nil {
		return next, err
	}
	srv.Hysteria2Obfs = obfs // only whether there is one
	after := srv.AfterDeploy()
	return model.NextDeploy{Ports: after.ProfilePorts, Obfuscated: after.ObfuscationMark() != "", Waits: srv.Waiting.Names()}, nil
}

// deployedProfiles reads the profiles from the record of the last deploy. The record of an older
// release does not name them; while nothing changed since that deploy, they are the saved ones.
func (s *Store) deployedProfiles(ctx context.Context, srv model.Server, deploy string) (model.DeployedProfiles, error) {
	rev, err := s.LatestDeployRevision(ctx, srv.ID)
	if err != nil || rev == nil {
		return model.DeployedProfiles{}, err
	}
	if primary, enabled := rev.Field("default"), rev.Field("profiles"); primary != "" && enabled != "" {
		return model.DeployedProfiles{Known: true, Primary: primary, Enabled: strings.Split(enabled, ","), OwnSite: rev.Field("own_site") == "true",
			Ports: model.ProfilePorts(rev.Field("ports")), Obfuscation: rev.Field("obfs")}, nil
	}
	if deploy != model.DeployCurrent {
		return model.DeployedProfiles{}, nil
	}
	return model.DeployedProfiles{Known: true, Primary: srv.NormalizedPrimaryProfile(), Enabled: srv.NormalizedEnabledProfiles(), Ports: srv.ProfilePorts, Obfuscation: srv.ObfuscationMark()}, nil
}

// ProfileFacts reads what the rules for profiles need besides the server record.
func (s *Store) ProfileFacts(ctx context.Context, serverID int64) (model.ProfileFacts, error) {
	var facts model.ProfileFacts
	var srv model.Server
	if err := s.db.QueryRowContext(ctx, `SELECT domain FROM servers WHERE id=?`, serverID).Scan(&srv.Domain); err != nil {
		return facts, err
	}
	facts.HasDomain = srv.HasDomainName()
	var err error
	if facts.Delivery, err = s.optionalFlag(ctx, "delivery_hosts", `SELECT COUNT(*) FROM delivery_hosts WHERE server_id=?`, serverID); err != nil {
		return facts, err
	}
	if exists, err := s.tableExists(ctx, "proxy_backends"); err != nil || !exists {
		return facts, err
	}
	if facts.Attached, err = s.BackendHasAttachedProxy(ctx, serverID); err != nil {
		return facts, err
	}
	// A detached backend still serves the entry until the entry is applied without it.
	entries, err := s.BackendEntryServers(ctx, serverID)
	if err != nil || len(entries) == 0 {
		return facts, err
	}
	return facts, s.db.QueryRowContext(ctx, `SELECT name FROM servers WHERE id=?`, entries[0]).Scan(&facts.Entry)
}

// deployRelations reads the HA pool and delivery settings that the server's deploy uses.
func (s *Store) deployRelations(ctx context.Context, srv model.Server) (model.DeployRelations, error) {
	var relations model.DeployRelations
	var err error
	if relations.Delivery, err = s.optionalFlag(ctx, "delivery_hosts", `SELECT COUNT(*) FROM delivery_hosts WHERE server_id=?`, srv.ID); err != nil {
		return relations, err
	}
	if srv.IsProxy() {
		rows, err := s.db.QueryContext(ctx, `SELECT pb.backend_server_id, pb.enabled, pb.priority, s.host, s.domain,
			s.reality_server_name, s.reality_public_key, s.reality_short_ids, s.proxy_service_uuid, s.primary_profile, s.enabled_profiles
			FROM proxy_backends pb JOIN servers s ON s.id = pb.backend_server_id WHERE pb.proxy_server_id=?`, srv.ID)
		if err != nil {
			return relations, err
		}
		defer rows.Close()
		for rows.Next() {
			var b model.DeployBackend
			var enabled int
			if err := rows.Scan(&b.ServerID, &enabled, &b.Priority, &b.Host, &b.Domain, &b.ServerName, &b.PublicKey,
				&b.ShortIDs, &b.ServiceUUID, &b.PrimaryProfile, &b.Profiles); err != nil {
				return relations, err
			}
			b.Enabled = enabled == 1
			relations.Backends = append(relations.Backends, b)
		}
		return relations, rows.Err()
	}
	// Same rule as the deploy bundle: an enabled link or a route of a deployed entry
	// keeps the service user.
	relations.EntryServers, err = s.BackendEntryServers(ctx, srv.ID)
	return relations, err
}

// optionalFlag counts rows in a table that an older workspace may not have yet.
func (s *Store) optionalFlag(ctx context.Context, table, query string, args ...any) (bool, error) {
	var exists int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&exists); err != nil {
		return false, err
	}
	if exists == 0 {
		return false, nil
	}
	var n int
	if err := s.db.QueryRowContext(ctx, query, args...).Scan(&n); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	return n > 0, nil
}

func (s *Store) hasColumn(ctx context.Context, table, column string) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM pragma_table_info(?) WHERE name=?`, table, column).Scan(&n)
	return n > 0, err
}
