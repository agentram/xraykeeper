# Security model

What XrayKeeper opens, blocks and stores, and how to keep it safe.

## What is encrypted on your computer

The local database `~/.xraykeeper/xraykeeper.db` is **not encrypted as a whole**. Without a [secret key](#encrypt-the-server-keys) nothing in it is encrypted. With a key:

| Encrypted | Plain text |
|---|---|
| REALITY private key of each server | user names, user IDs, notes and tags |
| both VLESS Encryption values | server names, addresses, SSH settings |
| token of the agent | public keys and short IDs of the servers |
| Hysteria2 obfuscation password | limits, end dates, groups, history |
| new keys and settings that wait for a deploy | |
| saved settings of each server and of its monitoring, with the bot tokens | |
| secret part of subscription addresses | |

A user ID is enough to connect, so use the disk encryption of your system too. The files next to the database, such as SSH keys and subscription bundles, are [not protected by the secret key](#local-workspace).

## What you answer for

You run the server, so you answer for it. Traffic of your users leaves with the address of your server.

- Read the rules of your provider. Complaints come to the provider and to you, and the provider can stop the server.
- Learn the law of your country and of the country of the server: whether a VPN may be run and shared, and what you must do when somebody complains.
- Give access only to people you know. `xraykeeper user disable --username <user>` takes it back.
- To keep BitTorrent and Tor out, see [this setting](#keep-bittorrent-and-tor-out).

## Scope

Recommended host model:

- Xray (`VLESS + REALITY`) on `443/tcp`
- Optional XHTTP fallback profile on a port of its own
- Optional VLESS Encryption + XHTTP profile on a port of its own
- Optional XHTTP + REALITY profile on `443/tcp`, or on `8443/tcp` next to the TLS profile
- Optional XHTTP + TLS profile on a secret path of the TLS profile; [a CDN in front](transports.md#through-a-cdn) can see user IDs and destinations
- Optional Hysteria2 profile on `443/udp`, with the certificate of the domain
- Optional self-SNI HTTPS camouflage profile on `443/tcp`, with a real certificate and an internal static fallback site
- SSH control plane on `22/tcp`
- `xraykeeper server protect` for the logins, the firewall and the updates of the server
- `xraykeeper` for runtime lifecycle
- No external reverse proxy, and no certificate in the recommended REALITY flow

## Threat-surface baseline

Public surface should stay minimal:

- Xray transport port (`443/tcp`)
- Optional HTTP challenge port (`80/tcp`) for the certificate of the TLS profile and Hysteria2; something answers there only during a check
- Optional Hysteria2 port (`443/udp`) when that profile is enabled
- Optional XHTTP + REALITY port (`8443/tcp`) when that profile is enabled next to the TLS profile
- Optional ports of the two XHTTP fallback profiles, [different on every server](transports.md#ports), when those profiles are enabled
- SSH (`22/tcp`)

Internal-only surfaces:

- Xray API
- `xraykeeper-agent` HTTP endpoint
- Monitoring internals unless explicitly tunneled
- Alertmanager -> `xraykeeper-telegram-bot` webhook path (internal Docker network)

## REALITY hardening guidance

Follow official Xray guidance:

- Use strict, explicit `serverNames`.
- Use a realistic, stable `reality_target`.
- Treat fallback as anti-active-probing/shared-port behavior.
- Understand failed auth traffic is forwarded to `target`.
- Treat `fp` and `spiderX` as client-link hardening knobs; they do not require server-side target rotation.

Operational rules:

- Do not use wildcard-style server names.
- Avoid placeholder `reality_target` values.
- Check a target with `xraykeeper server reality check <server>`; avoid one behind a CDN that anybody can join, because strangers could use the server as a relay.
- Keep `reality_server_name` aligned with a certificate name served by `reality_target`.
- Rotate `reality_target` / `serverNames` only as an operator change: update config, deploy, then issue new REALITY links.
- Keep `SECURITY_PROFILE=minimal` unless you need emergency rollback.
- Minimal profile adds protocol/domain blocking and threat DNS resolvers.
- Keep fallback rate limits disabled by default.
- Enable fallback limits only for explicit abuse control.

Settings of the minimal profile, saved with [`server set-settings`](upgrades.md#settings-of-a-server):

- `SECURITY_PROFILE=minimal|strict|off` (default `minimal`)
- `THREAT_DNS_SERVERS` (default `9.9.9.9,149.112.112.112`)

The servers in `THREAT_DNS_SERVERS` are asked without encryption, so the network of the provider can read which names
your users look up. An address that starts with `https://` is asked with encryption (DNS over HTTPS):

```bash
./xraykeeper server set-settings <server> THREAT_DNS_SERVERS=https://9.9.9.9/dns-query,https://149.112.112.112/dns-query
./xraykeeper deploy <server>
```

- Write the full address with its path, and an IP address instead of a name.
- In our test of 40 sites, three times each, a lookup took 14 ms with and without encryption (median). Only the first
  one after a start of Xray took longer, about 100 ms instead of 20 to 30 ms.
- Port 443 to the DNS server must be open. Xray does not go back to unencrypted lookups by itself.

Minimal profile runtime controls include:

- `protocol: ["bittorrent"] -> outboundTag: "block-torrent"`
- `domain: ["geosite:category-public-tracker"] -> outboundTag: "block-torrent"`
- Xray `dns.servers` with threat resolvers
- IPv6-literal destinations (`::/0`) -> `outboundTag: "block"` so IPv4-only VPS hosts fail fast instead of timing out on client-preferred IPv6 targets

### Keep BitTorrent and Tor out

`minimal` stops BitTorrent that shows its header, and public trackers. Many programs encrypt their connections, and over TCP these get through. When you answer for what people do with your server, use `strict`:

```bash
./xraykeeper server set-settings <server> SECURITY_PROFILE=strict
./xraykeeper deploy <server>
```

`strict` has everything of `minimal`, and also blocks:

- TCP to a bare address and a port from 1024 on, when Xray finds no HTTP and no TLS in it. That is how encrypted BitTorrent looks. Open stay the ports of messengers, of calls and of the remote desktop: 3389, 3478-3481, 4244, 5222, 5223, 5228-5230, 5242. What has a protocol of its own on such a port stops, also when the person typed a name, because most apps send only the address: some games, SSH on another port than 22, databases, VNC.
- The site and the usual ports of Tor (9001, 9030, 9050, 9051, 9150) and the addresses of Tor in the list of the Xray image. An entry server leaves this list to the servers behind it. Tor also has relays and bridges that are in no list, so this makes Tor hard to use and does not close it.

`user list` and the [Telegram bot](monitoring.md) say how many BitTorrent connections a server blocked in 7 days, and whose. They count what Xray recognized, without addresses, and only while [connection diagnostics](cli.md#connection-diagnostics) are on.

No filter finds everything. An older version of XrayKeeper refuses this value, so update every computer first. With an entry server set `strict` on the entry and on the servers behind it.

Rendered routing uses `domainStrategy=AsIs`, so IP-literal destinations remain visible to routing and diagnostics.
The default freedom outbound prefers IPv4 for domain resolution, and IPv6-literal destinations are blocked by default in the minimal profile.
This is intentional for small IPv4-only VPS hosts where mobile clients may otherwise connect successfully but hang on IPv6 targets that the host cannot route.

If a deploy fails because geosite resources are missing, see [security profile rollback](upgrades.md#runtime-security-profile-rollback).

Optional settings of the fallback rate limit:

- `REALITY_LIMIT_FALLBACK_UPLOAD_AFTER_BYTES`
- `REALITY_LIMIT_FALLBACK_UPLOAD_BYTES_PER_SEC`
- `REALITY_LIMIT_FALLBACK_UPLOAD_BURST_BYTES_PER_SEC`
- `REALITY_LIMIT_FALLBACK_DOWNLOAD_AFTER_BYTES`
- `REALITY_LIMIT_FALLBACK_DOWNLOAD_BYTES_PER_SEC`
- `REALITY_LIMIT_FALLBACK_DOWNLOAD_BURST_BYTES_PER_SEC`

On a REALITY server that delivers subscriptions, these limits also slow its own page and the updates of the subscriptions.

Note: Xray docs warn fallback rate limits may be fingerprintable. Use intentionally.

## Optional self-SNI HTTPS fallback

The `vless-tcp-tls-selfsni-web` profile is an explicit operator choice for hosts where a normal HTTPS response on the VPN domain is useful.
It differs from REALITY:

- REALITY uses an external `reality_target` for failed-auth behavior.
- self-SNI uses a real certificate for the server domain and Xray's VLESS TCP/TLS fallback.
- Xray remains the only public listener on `443/tcp`.
- The fallback web service is an internal Docker sidecar (`xraykeeper-web`) exposed only inside the Compose network.

`xraykeeper server certificate` gets the certificate and the server renews it, see [certificate](transports.md#certificate):

- The private key and the account key of the authority are made on the server and stay there. Backups on the server (`/opt/xraykeeper-backups`, for root only) contain them; backups on your computer do not.
- Xray may read the certificate and its key, but not the account key: `/opt/xraykeeper/certs/renewal` is for root alone.
- The agent sees the same directory, read-only, to report when the certificate ends.
- The container `xraykeeper-certificate` uses the network of the host with one right, to open port 80. It answers only the question of the authority, only during a check.
- The authority publishes the domain in public certificate logs. No email address is sent.

Keep the fallback site ordinary. Do not put VPN branding, operator notes, hidden diagnostics, tokens, or user-specific content on it.
The goal is a normal HTTPS response for accidental traffic and simple probes, not a public control surface.

The profile conflicts with `vless-reality-tcp-vision` because both use `443/tcp`.
To switch and verify, follow [TLS profile](transports.md#tls-profile).

Users need new links only when they switch to this profile.

## Optional VLESS Encryption + XHTTP

`vless-xhttp-vlessenc` is the encrypted XHTTP fallback on [a port of its own](transports.md#ports). It uses Xray's VLESS Encryption key agreement and replay protection, but it is not a replacement for testing the transport against the client networks that matter to you.

Allow its port in the panel of the provider. A firewall that `server protect` turned on gets the port with the next deploy. Then follow [enable and test](transports.md#enable-and-test).

The generated client link contains an `encryption` value. The matching server `decryption` value stays in the local workspace, encrypted when a [secret key](#encrypt-the-server-keys) is set, and must never be sent to users, logged, or pasted into a client. It works with XrayKeeper Tunnel and Mihomo; test another app before you rely on it. Do not combine this VLESS Encryption setting with the self-SNI profile because its TLS fallback path requires a normal VLESS inbound without `decryption`.

## Logins, firewall and updates

- Keep SSH on `22` in the recommended flow.
- Prefer key-only auth. `setup` can log in with a password once, only to the server whose fingerprint you confirmed. It keeps the password in memory until the key is installed, and never writes, logs or passes it to another program. Password logins go off with [`server protect`](first-server.md#protect-the-server), which `setup` offers.
- `server protect` changes the logins and the firewall only after it proved a login with the key alone. The server takes the change back by itself unless a new connection confirms it, and tries again when a step of that fails. The saved files are in `/var/lib/xraykeeper-protect`, only for `root`, and only until then.
- Where logins with a password stay on, `server protect` installs `fail2ban`, unless `sshd` slows down guessing itself (OpenSSH 9.8 and later).
- Security updates install themselves after `server protect`. The server does not restart by itself: `doctor` says when it should.
- Recommended host is clean xraykeeper-only.
- The Xray config is `root:<xray-gid> 0640`, so the Xray container can read it without making the REALITY private key and client UUIDs world-readable.
- A server that was prepared with the playbooks of version 2.5 or older keeps their settings, see [servers prepared with Ansible](ansible.md).

## Loopback conflict policy

`xraykeeper-agent` binds loopback host port `19000` by default.

If occupied, deploy with a different loopback port:

```bash
./xraykeeper server set-settings <server> AGENT_HOST_PORT=19005
./xraykeeper deploy <server>
```

`xraykeeper-telegram-bot` binds loopback host port `19001` by default for local event relay.
If occupied, set a different value:

```bash
./xraykeeper server set-settings <server> TELEGRAM_BOT_HOST_PORT=19002
./xraykeeper deploy <server>
```

## Capacity and retention defaults

- Backup archives: at most `21` on each server and `21` in the workspace; see [which backups are kept](upgrades.md#which-backups-are-kept).
- Remote pre-deploy snapshots (`xraykeeper-*`): keep latest `7`.
- Prometheus data: see [monitoring runtime defaults](monitoring.md#start-and-check).

## What the containers can do

Every container runs without the right to gain new privileges, with a read-only file system and a limit of
processes. All Linux capabilities are dropped, and a few come back where a program needs them: reading files
that belong to the account that deploys, the start of nginx, port 80 for the certificate, and the kernel log
for cAdvisor. An Xray image of your own works too, also when it runs as root.

Memory limits stop a program that goes wrong. They are well above what was measured under load:

| Container | Measured | Limit |
|---|---|---|
| Xray | 30 MB idle, 193 MB with 2,000 open connections | none, because it would disconnect everybody |
| HAProxy of an entry | 262 MB with 2,048 connections, the most that it accepts | 1 GB |
| Web page of the TLS profile | 53 MB with 1,500 connections | 1 GB |
| Agent | 33 MB with 1,000 people, 63 MB with 3,000 | 512 MB |
| Subscription delivery | 9 MB | 256 MB |
| Certificate | the program of the agent, without its data | 256 MB |
| Prometheus | 100 MB; 281 MB with 3,000 people and 20 panels at once | 512 MB |
| Grafana | 205 MB | 512 MB |
| cAdvisor | 52 MB | 512 MB |
| Alertmanager, node-exporter, Telegram bot | 36, 22 and 15 MB | 256 MB each |

When the whole server runs out of memory, Linux stops monitoring first, then the agent and delivery, and Xray last.
A container that was stopped starts again by itself.

### Closed to VPN users

VPN users cannot reach private addresses through the server: its containers, the server itself on its Docker addresses,
the network of the provider with the metadata service `169.254.169.254`, and other private and reserved ranges.
This is a rule in the configuration, so it does not depend on the version of Xray.

- Xray 26.5.3 and later also checks the address behind a name. For an older version on a VPN server Xray resolves
  names before it chooses the way. On an entry server with such an old version a name that points to a private
  address is not caught: run `xraykeeper update apply`.
- A DNS server at a private address in `THREAT_DNS_SERVERS` goes on working for Xray itself.

### The management interface of Xray

Only the agent reaches it. Both share the Docker network `xraykeeper-api`, which has no way out. Its addresses,
`192.0.2.0/29`, are reserved for documentation, so they do not collide with the networks of a provider or
of other containers. The web page, monitoring and the bot are in another network.

## Telegram bot boundaries

- Use file-backed secret token (`monitoring/secrets/telegram_bot_token`).
- Restrict operator access with owner-only policy (`TELEGRAM_OWNER_USER_ID`).
- The bot is read-only by default and never runs shell commands.
- `/restart` and `/heal` work only when you set an admin token. They are owner-only and ask for a second confirmation. Only with this token does the bot container get the Docker socket, which is as good as root on the server. Everything else in the bot works without it.
- Full VLESS links are owner-only:
  - `TELEGRAM_OWNER_USER_ID`
  - value must be exactly one numeric Telegram user ID
  - non-owner users receive deny response for `User link`
- Link generation config is auto-generated by deploy into `monitoring/telegram-bot/link-config.json`.
- Bot may send operator guide PDFs via `sendDocument`:
  - `TELEGRAM_CLIENTS_PDF_PATH` (English, default generated `clients.pdf`)
  - `TELEGRAM_CLIENTS_RU_PDF_PATH` (Russian, default generated `clients-ru.pdf`)
  - build both with `make docs-pdf` before deploy
- Never log or return token/private keys/password-like values.

## Secrets and state handling

Optional [subscription delivery](subscriptions.md) exposes prepared client bundles through per-subscription tokens. Give the delivery account only those bundles and TLS files, without control state or SSH keys. Tokens in URLs and bundle contents are credentials; suppress subscription paths in reverse-proxy logs. Delivery-token revocation stops downloads, while VPN-user disable/removal revokes credentials already imported by clients.

- The [local workspace](#local-workspace) holds the keys and user IDs of all servers.
- The operations journal (`~/.xraykeeper/operations/`) is encrypted with a key kept next to it. Credentials passed with an operation request, such as the Telegram bot token, stay in memory and are never written to it; a plan with such a value can only be started by the process that created it. Plan snapshots keep fingerprints instead of server private keys, but they still hold user records, so protect the journal like `xraykeeper.db`.
- A [copy of the workspace](workspace-copy.md) is encrypted with a password (Argon2id and ChaCha20-Poly1305), and a changed or cut file does not open. It holds everything, also SSH keys if you include them, so its password must be strong. The password is never an argument of a command and is never logged.
- While a copy is made and checked, its parts are not encrypted in `~/.xraykeeper/work`, next to the same data. While a copy is restored, they are in a private folder next to `~/.xraykeeper`, and with `--dry-run` in the folder for temporary files. All are removed at the end, also after Ctrl-C. After a crash the next export removes its folder, and the next import removes one that is older than a day.
- Remote runtime (`/opt/xraykeeper`) contains runtime secrets/config.
- Backups may contain secrets and must be treated as sensitive.
- Deploy keeps `/opt/xraykeeper/.env` at `0600` for the deploying account, keeps Xray config at `root:<xray-gid> 0640`, and treats remote backups/snapshots as sensitive because they may contain runtime secrets.
- Logs redact `vless://` and `hysteria2://` links and common secret-like inline values (`password`, `token`, `private_key`), but avoid logging secrets intentionally.

## Local workspace

XrayKeeper keeps its state on the computer that runs it, in `~/.xraykeeper` or the folder of `--data-dir`:

| Path | What it holds |
|---|---|
| `xraykeeper.db` | servers, their private keys, users with their IDs, quotas, deploy history, [settings](upgrades.md#settings-of-a-server) with the tokens of the Telegram bots |
| `backups/` | archives of this folder, as sensitive as the folder itself |
| `operations/` | the encrypted journal of changes and its key |
| `delivery/` | subscription bundles, setup codes, device activations, and the support contact and announcement |
| `secrets/` | the token of `xraykeeper-agent` |
| `ssh/` | the SSH key that `setup` made when the server had only a password |
| `observations/` | results of connection checks |
| `known_hosts` | host keys that you confirmed |
| `secret.key` | the optional key described below |

A user ID is a credential: whoever has it can connect as that user.

On macOS and Linux only your account can open the folder (`0700`, files `0600`). The next command
after an update also closes a workspace from an earlier version. XrayKeeper does not change parent
folders, the targets of links or other files that you keep there. If the file system does not allow
the change, XrayKeeper prints a warning and works on. Give `--data-dir` a folder of its own, because other
accounts lose access to it. On Windows the access rules of your user profile protect the folder.

The database records which version of XrayKeeper may use it. When a later version changes it in a way that
yours would damage, yours stops and names the version that it needs. Releases before 1.24.0 do not
check this, so update the command line and XrayKeeper Desk together.

### Replace the keys of a server

Every server that you add has its own REALITY key, short ID and VLESS Encryption key, and its own token for the
agent. Servers from before 2.7.0 can share them; whoever copies one of those servers knows the keys of all.

Replace the keys of a server when somebody else could read its files, or when it still shares them:

```bash
xraykeeper server rotate-keys <server>
xraykeeper deploy <server>
```

The first command changes nothing on the server. It names the people who need a new link, and `--cancel` takes the
new keys back until the deploy. After the deploy the old links of this server stop working. A subscription gets the
new ones with its next update, and until then its other servers go on working. If the deploy fails, the server
returns to its backup with the old keys, and the new ones wait again.

After `server restore` with a backup from before the replacement the server has the old keys: run
`xraykeeper deploy <server>`. Servers behind one entry server need [another order](ha.md#new-keys-for-a-pool).

### Encrypt the server keys

By default the database is plain text, and XrayKeeper prints a warning when it saves the keys of a server. Set a secret
key to encrypt [these values](#what-is-encrypted-on-your-computer):

```bash
(umask 077; openssl rand -hex 32 > ~/.xraykeeper/secret.key)
```

The variable `XRAYKEEPER_SECRET_KEY` with such a value works too and goes before the file. XrayKeeper Desk does
not see the variables of your terminal, so use the file if you use both. XrayKeeper reads the file from
`~/.xraykeeper` also with another `--data-dir`.

- What was saved before is encrypted when a command such as `server set-xray-version` or `server set-settings` saves it
  again.
  Older backups keep the plain text.
- The key does not encrypt the files of the subscriptions or anything on the servers.
- A backup of the workspace includes `secret.key` if the file is there. It does not include
  `XRAYKEEPER_SECRET_KEY`. A [copy of the workspace](workspace-copy.md) includes the key in both cases.

**Keep a copy of the key in a password manager.** Without it XrayKeeper cannot read the encrypted servers,
also from a backup. Commands stop with `sensitive field is encrypted but no key is configured`, or
with `decrypt sensitive field` when the key is a different one. The key cannot be reset, and XrayKeeper has
no command yet that changes it.

The servers and their users keep working when the key is lost. Each server has its own private key in
`/opt/xraykeeper/xray/config.json`, and [`server adopt`](workspace-copy.md#without-a-copy) reads it
from there into a new workspace. With a new private key every user needs a new link.

## Quota enforcement model

- Quota window is rolling last `30d`, or a month that starts on the day set with `user quota-period` at 00:00 UTC.
- Default quota is `300 GB` when per-user limit is unset and quota is enabled.
- User is blocked when `usage >= quota` and unblocked automatically when usage drops below quota window threshold.
- There is no speed limit per person.

## Security validation checklist

```bash
./xraykeeper doctor <server>
./xraykeeper server status <server>
./xraykeeper server logs <server> --service xray --tail 200
./xraykeeper server logs <server> --service xraykeeper-agent --tail 200
```

## Official references

- Xray transport: https://xtls.github.io/en/config/transport.html
- Xray fallback: https://xtls.github.io/en/config/features/fallback.html
- Xray inbound: https://xtls.github.io/en/config/inbound.html
