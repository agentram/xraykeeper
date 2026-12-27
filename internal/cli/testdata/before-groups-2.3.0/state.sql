PRAGMA foreign_keys=OFF;
BEGIN TRANSACTION;
CREATE TABLE servers (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			name TEXT NOT NULL UNIQUE,
			role TEXT NOT NULL DEFAULT 'vpn',
			host TEXT NOT NULL,
			domain TEXT NOT NULL,
			ssh_user TEXT NOT NULL,
			ssh_port INTEGER NOT NULL DEFAULT 22,
			ssh_identity_file TEXT NOT NULL DEFAULT '',
			ssh_known_hosts_file TEXT NOT NULL DEFAULT '',
			ssh_strict_host_key INTEGER NOT NULL DEFAULT 1,
			xray_version TEXT NOT NULL,
			reality_private_key TEXT NOT NULL,
			reality_public_key TEXT NOT NULL,
			reality_short_ids TEXT NOT NULL,
			reality_server_name TEXT NOT NULL,
			reality_target TEXT NOT NULL,
			reality_min_client_version TEXT NOT NULL DEFAULT '',
			vless_client_encryption TEXT NOT NULL DEFAULT '',
			vless_server_decryption TEXT NOT NULL DEFAULT '',
			primary_profile TEXT NOT NULL DEFAULT 'vless-reality-tcp-vision',
			enabled_profiles TEXT NOT NULL DEFAULT 'vless-reality-tcp-vision',
			proxy_preset TEXT NOT NULL DEFAULT '',
			proxy_service_uuid TEXT NOT NULL DEFAULT '',
			enabled INTEGER NOT NULL DEFAULT 1,
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL,
			last_deploy_at TEXT,
			deployed_settings TEXT NOT NULL DEFAULT '',
			country TEXT NOT NULL DEFAULT '',
			country_manual INTEGER NOT NULL DEFAULT 0
		);
INSERT INTO servers VALUES(1,'edge','proxy','192.0.2.10','edge.example.test','root',22,'/home/operator/.ssh/id_ed25519','/home/operator/.ssh/known_hosts',1,'26.12.22','WI882a6ebjCn2M96VhOFha5Vl73mpmv4ePLDsVTiAlA','NWFHYD3QPwU4ymMOzHqUOsZuum1PxVOj9eJjJhNqgDA','15f066dc239bf8ba','www.trip.com','www.trip.com:443','','','','vless-reality-tcp-vision','vless-reality-tcp-vision','ru','',1,'2026-12-01T00:00:00Z','2026-12-01T00:00:00Z','2026-12-01T00:00:00Z','','',0);
INSERT INTO servers VALUES(2,'back1','vpn','192.0.2.11','back1.example.test','root',22,'/home/operator/.ssh/id_ed25519','/home/operator/.ssh/known_hosts',1,'26.12.22','CBaTrvRrUn8FGm88QFs6rmbPHQn_out0MG49ySpyD2w','p7nw_tSQLxvl0X6MERkmfurSFiNRNbXFdTMUdRjGDCw','ec5bdc6ea608a88f','www.trip.com','www.trip.com:443','','','','vless-reality-tcp-vision','vless-reality-tcp-vision','','d3e2ee21-50d6-4344-8a84-034b63db49b9',1,'2026-12-01T00:00:00Z','2026-12-01T00:00:00Z','2026-12-01T00:00:00Z','','',0);
INSERT INTO servers VALUES(3,'back2','vpn','192.0.2.12','back2.example.test','root',22,'/home/operator/.ssh/id_ed25519','/home/operator/.ssh/known_hosts',1,'26.12.22','CBaTrvRrUn8FGm88QFs6rmbPHQn_out0MG49ySpyD2w','p7nw_tSQLxvl0X6MERkmfurSFiNRNbXFdTMUdRjGDCw','ec5bdc6ea608a88f','www.trip.com','www.trip.com:443','','','','vless-reality-tcp-vision','vless-reality-tcp-vision','','d3e2ee21-50d6-4344-8a84-034b63db49b9',1,'2026-12-01T00:00:00Z','2026-12-01T00:00:00Z','2026-12-01T00:00:00Z','','',0);
INSERT INTO servers VALUES(4,'main','vpn','192.0.2.13','main.example.test','root',22,'/home/operator/.ssh/id_ed25519','/home/operator/.ssh/known_hosts',1,'26.12.22','CBaTrvRrUn8FGm88QFs6rmbPHQn_out0MG49ySpyD2w','p7nw_tSQLxvl0X6MERkmfurSFiNRNbXFdTMUdRjGDCw','ec5bdc6ea608a88f','www.trip.com','www.trip.com:443','','','','vless-reality-tcp-vision','vless-reality-tcp-vision','','',1,'2026-12-01T00:00:00Z','2026-12-01T00:00:00Z','2026-12-01T00:00:00Z','','',0);
INSERT INTO servers VALUES(5,'old','vpn','192.0.2.14','old.example.test','root',22,'/home/operator/.ssh/id_ed25519','/home/operator/.ssh/known_hosts',1,'26.12.22','CBaTrvRrUn8FGm88QFs6rmbPHQn_out0MG49ySpyD2w','p7nw_tSQLxvl0X6MERkmfurSFiNRNbXFdTMUdRjGDCw','ec5bdc6ea608a88f','www.trip.com','www.trip.com:443','','','','vless-reality-tcp-vision','vless-reality-tcp-vision','','',0,'2026-12-01T00:00:00Z','2026-12-01T00:00:00Z','2026-12-01T00:00:00Z','','',0);
CREATE TABLE subscription_nodes (
			server_id INTEGER PRIMARY KEY,
			applied_config BLOB,
			FOREIGN KEY(server_id) REFERENCES servers(id) ON DELETE CASCADE
		);
INSERT INTO subscription_nodes VALUES(1,NULL);
INSERT INTO subscription_nodes VALUES(4,NULL);
CREATE TABLE users (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			server_id INTEGER NOT NULL,
			username TEXT NOT NULL,
			uuid TEXT NOT NULL,
			email TEXT NOT NULL,
			enabled INTEGER NOT NULL DEFAULT 1,
			expiry_date TEXT,
			traffic_limit_byte INTEGER,
			quota_enabled INTEGER NOT NULL DEFAULT 1,
			quota_blocked INTEGER NOT NULL DEFAULT 0,
			quota_blocked_at TEXT,
			notes TEXT NOT NULL DEFAULT '',
			tags_csv TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL,
			UNIQUE(server_id, username),
			UNIQUE(server_id, email),
			FOREIGN KEY(server_id) REFERENCES servers(id) ON DELETE CASCADE
		);
INSERT INTO users VALUES(1,1,'alice','11111111-1111-4111-8111-111111111111','alice@global',1,NULL,NULL,1,0,NULL,'first floor','home,phone','2026-12-01T00:00:00Z','2026-12-01T00:00:00Z');
INSERT INTO users VALUES(2,2,'alice','11111111-1111-4111-8111-111111111111','alice@global',1,NULL,NULL,1,0,NULL,'first floor','home,phone','2026-12-01T00:00:00Z','2026-12-01T00:00:00Z');
INSERT INTO users VALUES(3,3,'alice','11111111-1111-4111-8111-111111111111','alice@global',1,NULL,NULL,1,0,NULL,'first floor','home,phone','2026-12-01T00:00:00Z','2026-12-01T00:00:00Z');
INSERT INTO users VALUES(4,4,'alice','11111111-1111-4111-8111-111111111111','alice@global',1,NULL,NULL,1,0,NULL,'first floor','home,phone','2026-12-01T00:00:00Z','2026-12-01T00:00:00Z');
INSERT INTO users VALUES(5,5,'alice','11111111-1111-4111-8111-111111111111','alice@global',1,NULL,NULL,1,0,NULL,'first floor','home,phone','2026-12-01T00:00:00Z','2026-12-01T00:00:00Z');
INSERT INTO users VALUES(6,1,'bob','22222222-2222-4222-8222-222222222222','bob@example.test',1,'2100-01-01T00:00:00Z',107374182400,1,0,NULL,'','','2026-12-01T00:00:00Z','2026-12-01T00:00:00Z');
INSERT INTO users VALUES(7,2,'bob','22222222-2222-4222-8222-222222222222','bob@example.test',1,'2100-01-01T00:00:00Z',107374182400,1,0,NULL,'','','2026-12-01T00:00:00Z','2026-12-01T00:00:00Z');
INSERT INTO users VALUES(8,3,'bob','22222222-2222-4222-8222-222222222222','bob@example.test',1,'2100-01-01T00:00:00Z',107374182400,1,0,NULL,'','','2026-12-01T00:00:00Z','2026-12-01T00:00:00Z');
INSERT INTO users VALUES(9,4,'bob','22222222-2222-4222-8222-222222222222','bob@example.test',1,'2100-01-01T00:00:00Z',107374182400,1,0,NULL,'','','2026-12-01T00:00:00Z','2026-12-01T00:00:00Z');
INSERT INTO users VALUES(10,5,'bob','22222222-2222-4222-8222-222222222222','bob@example.test',1,'2100-01-01T00:00:00Z',107374182400,1,0,NULL,'','','2026-12-01T00:00:00Z','2026-12-01T00:00:00Z');
INSERT INTO users VALUES(11,1,'carol','33333333-3333-4333-8333-333333333333','carol@global',0,NULL,NULL,1,0,NULL,'','','2026-12-01T00:00:00Z','2026-12-01T00:00:00Z');
INSERT INTO users VALUES(12,2,'carol','33333333-3333-4333-8333-333333333333','carol@global',0,NULL,NULL,1,0,NULL,'','','2026-12-01T00:00:00Z','2026-12-01T00:00:00Z');
INSERT INTO users VALUES(13,3,'carol','33333333-3333-4333-8333-333333333333','carol@global',0,NULL,NULL,1,0,NULL,'','','2026-12-01T00:00:00Z','2026-12-01T00:00:00Z');
INSERT INTO users VALUES(14,4,'carol','33333333-3333-4333-8333-333333333333','carol@global',0,NULL,NULL,1,0,NULL,'','','2026-12-01T00:00:00Z','2026-12-01T00:00:00Z');
INSERT INTO users VALUES(15,5,'carol','33333333-3333-4333-8333-333333333333','carol@global',0,NULL,NULL,1,0,NULL,'','','2026-12-01T00:00:00Z','2026-12-01T00:00:00Z');
INSERT INTO users VALUES(16,1,'dave','44444444-4444-4444-8444-444444444444','dave@global',1,NULL,NULL,1,0,NULL,'','','2026-12-01T00:00:00Z','2026-12-01T00:00:00Z');
INSERT INTO users VALUES(17,2,'dave','44444444-4444-4444-8444-444444444444','dave@global',1,NULL,NULL,1,0,NULL,'','','2026-12-01T00:00:00Z','2026-12-01T00:00:00Z');
INSERT INTO users VALUES(18,3,'dave','44444444-4444-4444-8444-444444444444','dave@global',1,NULL,NULL,1,0,NULL,'','','2026-12-01T00:00:00Z','2026-12-01T00:00:00Z');
INSERT INTO users VALUES(19,4,'dave','44444444-4444-4444-8444-444444444444','dave@global',1,NULL,NULL,1,0,NULL,'','','2026-12-01T00:00:00Z','2026-12-01T00:00:00Z');
CREATE TABLE user_tags (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			user_id INTEGER NOT NULL,
			tag TEXT NOT NULL,
			UNIQUE(user_id, tag),
			FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
		);
INSERT INTO user_tags VALUES(1,1,'home');
INSERT INTO user_tags VALUES(2,1,'phone');
INSERT INTO user_tags VALUES(3,2,'home');
INSERT INTO user_tags VALUES(4,2,'phone');
INSERT INTO user_tags VALUES(5,3,'home');
INSERT INTO user_tags VALUES(6,3,'phone');
INSERT INTO user_tags VALUES(7,4,'home');
INSERT INTO user_tags VALUES(8,4,'phone');
INSERT INTO user_tags VALUES(9,5,'home');
INSERT INTO user_tags VALUES(10,5,'phone');
CREATE TABLE deploy_revisions (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			server_id INTEGER NOT NULL,
			revision TEXT NOT NULL,
			config_hash TEXT NOT NULL,
			applied_by TEXT NOT NULL,
			applied_at TEXT NOT NULL,
			status TEXT NOT NULL,
			description TEXT NOT NULL DEFAULT '',
			FOREIGN KEY(server_id) REFERENCES servers(id) ON DELETE CASCADE
		);
CREATE TABLE backup_records (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			server_id INTEGER,
			type TEXT NOT NULL,
			path TEXT NOT NULL,
			sha256 TEXT NOT NULL,
			created_at TEXT NOT NULL,
			created_by TEXT NOT NULL,
			remote_path TEXT NOT NULL DEFAULT ''
		);
CREATE TABLE stats_cache (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			server_id INTEGER NOT NULL,
			email TEXT NOT NULL,
			window_type TEXT NOT NULL,
			window_start TEXT NOT NULL,
			uplink_bytes INTEGER NOT NULL,
			downlink_bytes INTEGER NOT NULL,
			updated_at TEXT NOT NULL,
			UNIQUE(server_id, email, window_type, window_start),
			FOREIGN KEY(server_id) REFERENCES servers(id) ON DELETE CASCADE
		);
CREATE TABLE delivery_hosts (
			server_id INTEGER PRIMARY KEY,
			created_at TEXT NOT NULL,
			FOREIGN KEY(server_id) REFERENCES servers(id) ON DELETE CASCADE
		);
CREATE TABLE pending_user_changes (
			server_id INTEGER NOT NULL,
			username TEXT NOT NULL,
			uuid TEXT NOT NULL,
			email TEXT NOT NULL,
			access INTEGER NOT NULL DEFAULT 1,
			quota INTEGER NOT NULL DEFAULT 0,
			created_at TEXT NOT NULL,
			PRIMARY KEY(server_id, username, uuid, email),
			FOREIGN KEY(server_id) REFERENCES servers(id) ON DELETE CASCADE
		);
INSERT INTO pending_user_changes VALUES(3,'dave','44444444-4444-4444-8444-444444444444','dave@global',1,0,'2026-12-01T00:00:00Z');
CREATE TABLE deploy_settings (
			server_id INTEGER PRIMARY KEY,
			settings TEXT NOT NULL,
			pending TEXT NOT NULL DEFAULT '',
			updated_at TEXT NOT NULL,
			FOREIGN KEY(server_id) REFERENCES servers(id) ON DELETE CASCADE
		);
CREATE TABLE known_changes (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			change_id TEXT NOT NULL UNIQUE,
			created_at TEXT NOT NULL
		);
CREATE TABLE proxy_backends (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			proxy_server_id INTEGER NOT NULL,
			backend_server_id INTEGER NOT NULL,
			enabled INTEGER NOT NULL DEFAULT 1,
			priority INTEGER NOT NULL DEFAULT 100,
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL,
			UNIQUE(proxy_server_id, backend_server_id),
			FOREIGN KEY(proxy_server_id) REFERENCES servers(id) ON DELETE CASCADE,
			FOREIGN KEY(backend_server_id) REFERENCES servers(id) ON DELETE CASCADE
		);
INSERT INTO proxy_backends VALUES(1,1,2,1,100,'2026-12-01T00:00:00Z','2026-12-01T00:00:00Z');
INSERT INTO proxy_backends VALUES(2,1,3,1,100,'2026-12-01T00:00:00Z','2026-12-01T00:00:00Z');
CREATE TABLE proxy_routes (
			proxy_server_id INTEGER NOT NULL,
			backend_server_id INTEGER NOT NULL,
			PRIMARY KEY(proxy_server_id, backend_server_id),
			FOREIGN KEY(proxy_server_id) REFERENCES servers(id) ON DELETE CASCADE,
			FOREIGN KEY(backend_server_id) REFERENCES servers(id) ON DELETE CASCADE
		);
CREATE TABLE workspace_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
INSERT INTO workspace_meta VALUES('min_release','1.24.0');
INSERT INTO sqlite_sequence VALUES('servers',5);
INSERT INTO sqlite_sequence VALUES('proxy_backends',2);
INSERT INTO sqlite_sequence VALUES('users',19);
INSERT INTO sqlite_sequence VALUES('user_tags',10);
COMMIT;
PRAGMA user_version = 1;
