# Monitoring operations

For client-path HTTPS checks alongside runtime metrics, see [traffic probes and Xray Checker](probes.md).

There are two kinds, and a server has one of them:

- [`xraykeeper monitor`](#problems-found-by-the-server): a small service that finds problems by itself. A new server
  gets it from `setup`.
- [Prometheus and Grafana](#stack) with a Telegram bot: graphs and alerts, for a server with 2 GB of memory or more.
  Its commands `server monitor up` and `server monitor telegram-setup` and the menu of its bot end with version 3.0.0.
  [How the first kind takes its place](#replace-prometheus-and-grafana).

For graphs without that load on the server, run [Grafana at home](grafana.md) on your own computer.

## Problems found by the server

```bash
./xraykeeper monitor on <server>        # or --all
./xraykeeper monitor status             # all servers; add --json for a script
./xraykeeper monitor off <server>
```

`doctor` shows the open problems too. They are only warnings there, so they stop no update.

- A timer looks every minute as root and writes a small file into memory: numbers, names of services and the
  REALITY target. No users, no keys.
- A service of its own user reads that file and decides. It has no rights, cannot see `/opt/xraykeeper` or Docker, and
  opens no port. Once in 5 minutes it opens a TLS connection to the REALITY target, and one to Telegram when a bot is
  connected.
- `monitor status` also shows how many people are blocked by their traffic limit and how many have an access that ends
  within 2 days: numbers, no names.
- Both work with a full disk.
- A deploy and an update renew the monitoring where it is on. `server cleanup` removes it.
- It needs systemd, and it does not run beside Prometheus and Grafana: it [takes their place](#replace-prometheus-and-grafana).

A problem has to last before it counts, and it ends after two good rounds. The timer and the service each
work once a minute, so `monitor status` shows a problem up to two minutes later. One cause gives one problem: when the
container of Xray is down, nothing else is said about Xray.

| Check | Counts when | For | `--set` | Why this value |
|---|---|---|---|---|
| Xray, `xraykeeper-agent` | no answer, or no answer within 5 seconds | 3 min | `xray-for`, `agent-for`, `answer` | the alerts of Prometheus wait 2 minutes; one more, because a deploy starts the containers again |
| Docker | no answer | 3 min | `docker-for` | the same |
| Containers | down, or started again less than 90 seconds ago | 3 min | `container-for` | Docker waits up to a minute between two starts |
| Memory | less than 64 MB available | 2 min | `memory`, `memory-for` | the alert of Prometheus |
| Program stopped for lack of memory | the counter of the kernel grew | at once, for 10 min | `killed` | the window of the alert of Prometheus |
| Disk, inodes | less than 15% free; critical: 5% | 15 min; 5 min | `disk`, `disk-critical`, `inodes`, `inodes-critical` and each with `-for` | the limits of `doctor`; the times are a guess |
| Connection table | 70% full; critical: 90% | 5 min; 2 min | `connections`, `connections-critical` and each with `-for` | the alerts of Prometheus |
| Certificate | a quarter of its lifetime is left, 21 days at most; critical: it ended | 30 min | `certificate` (days), `certificate-for` | renewal starts at a third, so it failed for days already |
| [Monthly traffic](#monthly-allowance-of-a-server) | 80% and 100% of the allowance | at once | `traffic`, `traffic-critical` | the warning of the agent |
| REALITY target | three tries, 5 minutes apart, without a TLS answer | 10 min | `target-for`, `target-every` | a guess |
| Servers behind an entry | one does not work; critical: none works | 5 min; 2 min | `backends-for`, `backends-critical-for` | a guess |
| HAProxy, web page, delivery of subscriptions | no answer | 3 min | `haproxy-for`, `web-for`, `delivery-for` | the same as for Xray |
| Changes of people in Xray | the agent failed twice within 15 minutes | at once | `change-errors` | the alert of Prometheus |
| Processor | more than 90% busy, with what the provider takes for other servers | 15 min | `cpu`, `cpu-for` | the alert of Prometheus |
| Names | the address of the REALITY target cannot be found | 10 min | `names-for` | a guess |
| Restart of the server | an update has waited for it for 7 days | at once | `restart-due` | a guess |
| Security updates | they are on, and did not work for 3 days | 12 h | `updates`, `updates-for` | they run once a day; the rest is a guess |
| File of the timer | nothing new for 5 minutes | at once | `facts` | five missed rounds |
| XrayKeeper is not on the server any more | the folder is gone | 10 min | `removed-for` | a guess; said once, then the monitoring is silent |

```bash
./xraykeeper monitor on <server> --set disk=20 --set xray-for=5m
./xraykeeper monitor on <server> --set disk=default
```

The round of a minute and the two good rounds are fixed. Measured on a server limited to 1 GB
of memory: the service takes 11 MB, the timer another 11 MB for a moment every minute, and both together less than
0.1% of one processor.

### Messages through Telegram

1. In Telegram, open [@BotFather](https://t.me/BotFather), send `/newbot` and choose a name. It answers with a token.
   Take a new bot: one that another program uses is refused and left alone.

   ![Chat with BotFather: /newbot, a name, a username, and the answer with the token](images/monitor-1-botfather.svg)
2. Run `./xraykeeper monitor on --all` and paste the token. It is not shown.

   ![Terminal: the question for the token, the link, and "The chat is connected"](images/monitor-2-terminal.svg)
3. Open the link that appears and press Start. It works for 10 minutes and connects only your chat.

   ![Chat of the new bot with the button Start](images/monitor-3-start.svg)
4. Every server sends a test message.

   ![Chat of the bot: a test message, a problem with the next command, and its end](images/monitor-4-messages.svg)

That is all, also for servers that you add later. This computer does not have to reach Telegram; the servers do.

```bash
./xraykeeper monitor test <server>             # send a test message
./xraykeeper monitor mute <server> --for 2h    # 7 days at most; --end ends it
./xraykeeper monitor token --all               # another bot for all servers
./xraykeeper monitor token <server>            # a bot only for this server; --shared takes it back
./xraykeeper monitor off --all                 # remove all of it, and the token from this computer
```

For a script or a group: `monitor on --all --token-file <file> --chat-id <number>`. The bot has to be in the group.

- A message comes when a problem begins, when it gets worse and when it is over, and once a day while it stays. What
  happens in the same minute comes together. A message has the next command, and no names, addresses or links.
- Once a day without a sound: how many people are blocked by their limit or have an access that ends within 2 days.
- After a restart the server says how long it was away, from 5 minutes on.
- Without a way to Telegram it tries again after 1 minute, then more seldom, at the latest every 15. What was over in the
  meantime comes as one message with both times. At most 100 messages wait. `monitor status` and `doctor` say since when
  nothing gets out, and why.
- The token is in the workspace, encrypted when there is a [secret key](security.md#encrypt-the-server-keys), and on the
  servers in `/etc/xraykeeper-monitor/token`, for root and the service. Who has it can write as the bot. When a server is
  lost, get a new token from @BotFather and run `monitor token --all`.

### Buttons in the chat

When you have only your phone, the bot has a menu: the state and the numbers of each server, restarts, and the people with
their links. It is off until you turn it on:

```bash
./xraykeeper monitor on --all --remote             # state, services, traffic, restarts
./xraykeeper monitor on --all --remote --links     # also people, links and QR codes
./xraykeeper monitor on --all --no-remote          # all buttons off; --no-links: only the people
```

Servers that still have the old bot with the same token take presses away from the others, so replace the monitoring on
all of them first.

Every server then has one message in the chat that shows its state and changes in place. It moves to the end of the chat
when the server sends something or you write anything to the bot, for example `/menu`. The messages of `monitor test` have the same buttons and stay. If it is gone, a new one comes within an hour, or at once with `monitor test`.

| Button | What happens | At most |
|---|---|---|
| Status | open problems, services, traffic, and how many people have access, are blocked, near their limit or close to the end | |
| Services | what runs and since when; restarts one service, and asks first | 6 times an hour |
| Traffic | in all, and the allowance of the month. With `--links` also today, and who used the most | 200 times a day |
| People and links | with `--links`: access, end and traffic of each person, and who needs attention: blocked, from 80 % of the limit on, or the access ends within 2 days or ended in the last 7. A name opens the person, and from there comes the link with the QR code | 200 pages and 30 links a day |
| Restart VPN | asks first; restarts Xray, and HAProxy on an entry server. Connections break for a few seconds | 3 times an hour |
| Restart server | asks first; the message says when the server is back | once an hour |

- An answer takes a few seconds. Every screen goes back to the state after 2 minutes, a question
  ends then too, and each "Yes" works once.
- Numbers are up to a minute old.
- Only your own chat with the bot counts. Buttons do not work in a group.
- What a person stopped stays stopped. Nothing is restarted during a deploy, an update, a return to a backup or an
  installation of packages.
- `xraykeeper-agent` has to work for the people and the traffic; the restarts work without it.
- When the settings of this computer and of the server differ, the bot sends no plain link and asks for a deploy.
- The link is the subscription when this computer knows its address and the server delivers it. Otherwise it is the plain
  link, and the message says so. Copying the subscriptions to the server renews the addresses there.

**What you risk.** Whoever has your open Telegram can press the buttons: lock the phone and turn on two-step verification
in Telegram. Somebody with only the token of the bot cannot press or make buttons, because every server signs them with a
key of its own, but can read what is pressed and write as the bot.

**What Telegram sees.** Without `--links` only numbers. With it, the names of the people with their access and traffic, and
the links that you ask for, pass through Telegram, which can read messages of bots. The message with a link is deleted after 10 minutes, and before the bot is changed or the
monitoring is removed. When Telegram cannot be reached at that moment, the command says that a link stays. What the phone or
Telegram kept is not deleted. The link itself goes on working. `xraykeeper user new-link` ends one that got into wrong hands.

**When the phone is lost:** end its session in Telegram on another device (Settings, Devices), then turn the buttons off
with `monitor on --all --no-remote`. The bot and its token stay good.

**When the token got into wrong hands:** get a new one from @BotFather, which ends the old one, turn the buttons off with
`monitor on --all --no-remote`, connect the bot with `monitor token --all`, and turn them on again. Until then press
nothing that you did not ask for: somebody with the token can put the real "Yes" button of a server below another text.

**With two computers** that manage the same servers, `monitor on` and `monitor off` count as a change like a deploy: the
other computer stops until it has the present workspace. A deploy never turns on buttons that are off on the server.

`monitor status` says when presses do not arrive, for example because another program uses the bot.

The buttons need a server that runs and reaches Telegram. When it does not, the web panel of your provider restarts it from
the phone too.

A small program with root does the orders. It starts only when there is one, takes these few and nothing else, checks the
limits itself, and writes down each restart before it does it, so none is repeated. The service that talks to Telegram
still has no rights.

### Signs of life

A server that is off cannot write. A service outside can: it gets a sign of life every 5 minutes and writes to you when
they stop. Take one that has a free plan, for example healthchecks.io, make a check with a period of 5 minutes and a grace
time of 10, and give its address to the server:

```bash
./xraykeeper monitor on <server> --heartbeat https://<address of the check>    # none turns it off
```

Each server needs a check of its own. The signs come only while Xray answers, also from a muted server. The service learns
the address of the server and when it works, and nothing about people.

### Repair

Docker starts a program again when it ended. One that runs and does not answer stays as it is, so the server restarts it:
Xray, `xraykeeper-agent`, HAProxy, the web page and the delivery of subscriptions, each by its own check, after 3 minutes
without an answer.

- Xray only when its API and its public port are both silent. A REALITY target that does not answer, or a server without
  internet, is no reason.
- At most 3 times in 6 hours, 10 minutes apart. After that it only reports the problem.
- Never while a command changes the server, for example a deploy, an update or a return to a backup.
- What a person stopped stays stopped. Docker itself is started only when it failed; not while packages are being
  installed, and not on a full disk.
- The last lines of the log are saved first: `xraykeeper logs <server> --since 1h`.
- The server never restarts itself. You can do it [from the chat](#buttons-in-the-chat).

`monitor status` shows what was done in the last day. `xraykeeper monitor on <server> --no-repair` turns it off, and
`--repair` on again.

The part that repairs runs as root, because it needs Docker. It starts only when there is something to repair, has no
network, cannot see `/opt/xraykeeper`, and takes orders only from the timer, not from the service.

### Replace Prometheus and Grafana

An update changes nothing here. When you want the lighter monitoring:

```bash
./xraykeeper monitor on <server> --dry-run    # only show the plan
./xraykeeper monitor on <server>              # or --all; show the plan, ask, then do it
```

The plan says what goes, what stays and which bot writes to you. After your yes:

1. The new monitoring is installed and sends a test message with the bot and the chat that you use now.
2. Only then the old containers go, and their images when nothing else needs them. The VPN is not restarted.

When the test message does not arrive at Telegram, or you press Ctrl-C before that, the new monitoring is removed again
and the old one goes on. When something stops later, for example the connection, run the command again with `--replace`:
it goes on from there. `monitor status` and `doctor` say so while something of the old monitoring is left, and a deploy
does not start it again.

- The bot writes to one chat, the first one of the old setting. Its old menu is gone;
  [buttons](#buttons-in-the-chat) are the new one. With `--remote` they come when no server has an old bot with the
  same token any more.
- When this computer does not know the token of the old bot, you are asked for it.
- `--replace` answers the question for scripts. Then the token comes from `--token-file <file> --chat-id <number>`.
- The history of Prometheus and Grafana stays on the disk. `--delete-data` deletes it, now or later. It asks first,
  because nothing brings the history back.
- For graphs run [Grafana at home](grafana.md).

The way back works until 3.0.0. Settings, token and history are still there, and the images are downloaded again:

```bash
./xraykeeper monitor off <server>
./xraykeeper server monitor up <server>
```

### Remove it by hand

After `server cleanup` with a version before 2.6.0 the monitoring stays. `xraykeeper monitor off <server>` removes it.
Without the workspace, on the server:

```bash
systemctl disable --now xraykeeper-monitor-facts.timer xraykeeper-monitor-repair.path xraykeeper-monitor-order.path xraykeeper-monitor.service
rm -rf /etc/systemd/system/xraykeeper-monitor* /usr/local/lib/xraykeeper-monitor /etc/xraykeeper-monitor /var/lib/xraykeeper-monitor* /run/xraykeeper-monitor*
systemctl daemon-reload && userdel xraykeeper-monitor
```


## Stack

- Prometheus
- Alertmanager
- Grafana
- node_exporter
- cAdvisor
- `xraykeeper-agent` metrics endpoint
- `xraykeeper-telegram-bot` (Alertmanager relay + operator audit/admin assistant)

## Dashboards

Default Grafana folder `xraykeeper` includes:

- `xraykeeper Host Overview`
- `xraykeeper Containers Overview`
- `xraykeeper Agent Overview`
- `xraykeeper User Statistics (Local Server)` (per-user traffic and quota state for the current server)

The proxy dashboard is included in generated monitoring bundles and is active only on proxy nodes:

- `xraykeeper Proxy HA Overview`

`xraykeeper Host Overview` and `xraykeeper Containers Overview` include capacity-oriented panels:

- memory available and inode usage
- root disk free forecast (`predict_linear`, 24h)
- CPU usage by core
- container memory percent of host by service
- top CPU services
- restart pressure (15m)

`xraykeeper User Statistics` uses per-user `email` labels from `xraykeeper-agent` metrics. Treat Grafana/Prometheus access as sensitive.
User identities are mirrored cluster-wide by CLI flows, but this dashboard remains local per server.
Expiry state is also exported per user and uses UTC end-of-day semantics.
Sparse operational panels such as runtime operations, quota events, anomaly signals, and DB errors show zero when no events occurred in the selected window.
On a server with the TLS profile, `xraykeeper-agent` watches the certificate, and an alert comes 14 days before it ends.
Certificate panels show no configured certificate instead of treating the agent's sentinel value as an expired certificate.
If it is opened on a regular VPN host, the HAProxy scrape target is shown as not proxy and backend panels remain at zero.
Container presence cards use a two-minute cAdvisor freshness window and display `1` for present or `0` for missing.
Generated Grafana provisioning includes empty `alerting` and `plugins` directories so Grafana starts without missing-provisioning-directory noise.

Quota-related metrics count the last 30 days, or from the day of the month that `user quota-period` set for the user (UTC):

- `xraykeeper_agent_user_window_30d_usage_bytes`
- `xraykeeper_agent_user_window_30d_quota_bytes`
- `xraykeeper_agent_user_quota_percent`
- `xraykeeper_agent_user_quota_blocked`

The agent applies a traffic block again in every collection cycle, so a restart of Xray or of the server gives access back for one cycle at most. The notification comes only when a block starts or ends.

### Monthly allowance of a server

Many plans include a limited amount of traffic for a month. Tell XrayKeeper how much:

```bash
./xraykeeper server set-settings <server> TRAFFIC_ALLOWANCE_GB=1000 TRAFFIC_ALLOWANCE_DAY=5
./xraykeeper deploy <server>
```

- The agent adds up the traffic of all users, also removed ones, from that day at 00:00 UTC. It blocks nobody.
- The Telegram bot sends a warning at 80% and at 100%, each once a month. From 80% on `doctor` warns too, and
  `user list --server <server>` shows the sum.
- 1 GB is 10^9 bytes here, as providers count. The sum has what users sent and received. A provider that counts
  incoming and outgoing traffic of the server sees each byte twice: enter half of the plan then. Updates and
  other programs on the server are not in the sum, so leave some room.
- Metrics: `xraykeeper_agent_traffic_allowance_bytes` and `xraykeeper_agent_traffic_allowance_used_bytes`.

### End dates

Expiry-related metrics:

- `xraykeeper_agent_user_expiry_timestamp_seconds`
- `xraykeeper_agent_user_expired`
- `xraykeeper_agent_user_effective_enabled`
- `xraykeeper_agent_user_days_until_expiry`
- `xraykeeper_agent_users_expiring_2d`
- `xraykeeper_agent_users_expired`

Expiry semantics:

- operator input is date-only (`YYYY-MM-DD`)
- a date remains valid through the end of that UTC day
- the stored cutoff is the next day at `00:00:00 UTC`
- expired users are removed from effective runtime access even if their manual `enabled` flag is still `true`
- after an unexpected cold restart, enforcement is restored by the next agent startup/collector pass

## Connection diagnostics

`xraykeeper-agent` keeps lightweight connection diagnostics from the Xray access log.
The default mode is `basic`; disable it with `xraykeeper server set-settings <server> CONNECTION_DIAGNOSTICS=off` and a deploy.
This default collects per-user connection metadata for support, so operators who do not want that posture should set it to `off` explicitly.

The raw access log has full addresses of people and sites, so it lives only for a short time:

- it stays in the memory of the server, not in a file on its disk or in a backup; only a server with swap can move a part of its memory to the disk
- the agent reads it every 30 seconds and erases the lines that it counted
- when the agent does not run, the log stops growing at 16 MiB; the agent counts it and erases it when it starts
- a deploy removes the file of versions before 2.4.0, also from the snapshots of earlier deploys

With `off`, Xray writes no access log at all.

The agent stores only aggregates by default, for 7 days: last seen, accepted/rejected counts, destination family counts, top destination ports, and hashed source-network buckets (`IPv4 /24`, `IPv6 /56`).
It does not store payloads, URLs, full source IPs, real UUIDs, or raw access-log lines in SQLite.
Source-network counts are troubleshooting hints, not exact device counts, especially when one user profile is shared across several people or devices.

Operator commands:

```bash
./xraykeeper user diagnose --server <server> --username <user> --since 24h
./xraykeeper user diagnose --server <server> --username <user> --since 24h --json

./xraykeeper user debug start --server <server> --username <user> --duration 15m
./xraykeeper user debug list --server <server>
./xraykeeper user debug show --server <server> --username <user> --since 15m
./xraykeeper user debug stop --server <server> --username <user>
```

Targeted debug captures only events for the selected user while the short-lived session is active.
Duration defaults to `15m` and is capped at `24h`.
Stopping a debug session removes that user's captured debug events immediately; aggregate counters remain.
Use it for narrow support windows, for example when a user says the client is connected but one app does not load.

See [`cli.md`](cli.md) for the full `user diagnose` and `user debug` workflow, including how to list active debug sessions and interpret source-network counts.

Prometheus receives only low-cardinality connection metrics:

- `xraykeeper_agent_user_connection_last_seen_timestamp_seconds`
- `xraykeeper_agent_user_recent_connections`
- `xraykeeper_agent_user_recent_source_networks`
- `xraykeeper_agent_user_recent_ipv6_destinations`
- `xraykeeper_agent_connection_events_total`
- `xraykeeper_agent_connection_parse_errors_total`
- `xraykeeper_agent_connection_tailer_errors_total`

## Alert profile (balanced default)

Default alerts cover:

- host resource pressure (CPU, memory, low memory available, disk, inodes, disk-fill forecast)
- conntrack pressure (`XrayKeeperConntrackTableHigh`, `XrayKeeperConntrackTableCritical`) and missing conntrack metrics
- container presence/restart bursts and cAdvisor OOM events
- service pressure (`xray` high CPU, `prometheus` high memory, `grafana` high memory)
- agent health, collector runtime errors, cert expiry
- user expiry warning (`XrayKeeperUserExpirySoon`) when an effectively enabled user is within the next 2 days of expiry
- bot health (`XrayKeeperTelegramBotDown`, `XrayKeeperTelegramBotPollingStale`, `XrayKeeperTelegramBotSendFailures`)

Prometheus keeps up to `10d` of samples with a `512MB` TSDB size cap and WAL compression enabled.
Alertmanager starts with `--data.retention=168h` so weekly user-expiry repeats fit within retention.

Conntrack metrics are written every `60s` by a tiny host-side systemd timer, `xraykeeper-conntrack-metrics.timer`, into node-exporter's textfile collector. `server monitor up` and each deploy with monitoring install it, and `server cleanup` removes it. On a host without systemd the metric stays 0 and no conntrack alert fires. This avoids relying on container namespace conntrack counters and keeps node-exporter inside the private monitoring network.

Proxy nodes add:

- HAProxy metrics scrape
- HAProxy container presence alert
- foreign backend pool down alert
- backend health flapping alert

Bot metrics exported by `xraykeeper-telegram-bot`:

- `xraykeeper_telegram_bot_poll_last_success_timestamp_seconds`
- `xraykeeper_telegram_bot_poll_failures_total`
- `xraykeeper_telegram_bot_poll_failures_consecutive`
- `xraykeeper_telegram_bot_send_last_success_timestamp_seconds`
- `xraykeeper_telegram_bot_send_failures_total`
- `xraykeeper_telegram_bot_send_failures_consecutive`
- `xraykeeper_telegram_bot_watchdog_unhealthy`

## Telegram architecture

- Alert flow: `Alertmanager -> webhook -> xraykeeper-telegram-bot -> Telegram`
- Change events:
  - `xraykeeper` CLI sends runtime operation events to bot `/notify`
  - `xraykeeper-agent` sends quota block/unblock events to bot `/notify`
- Audit model:
  - Telegram bot uses long polling (`getUpdates`)
  - Bot `/health` is now real liveness/readiness, not a static `200 OK`
  - Bot `/metrics` is scraped by Prometheus
  - Button taps are handled via `callback_query` + `answerCallbackQuery`
  - Default mode is read-only audit (`Status`, `Services`, `Doctor`, `Users`, `Traffic`, `Quota`)
  - Optional owner-only mutating actions (`/restart`, `/heal`) are enabled only when `monitoring/secrets/telegram_admin_token` is non-empty
  - Mutating actions need the Docker socket and require two-step confirmation in chat. The bot container has the socket only while the token is set; a deploy or `server monitor up` applies a change
  - Bot reads only internal endpoints (`xraykeeper-agent`, `prometheus`, `alertmanager`, `grafana`, `node-exporter`, `cadvisor`, optional `haproxy`)
  - No public Telegram webhook endpoint is exposed
  - Bot surfaces local server traffic/quota view; global user identity mirroring is handled by CLI/state layer
  - `/users` shows expiry date and state (`no-exp`, `expiring`, `expired`)
  - `/doctor` includes `expiring_2d` and `expired` counts
  - Optional `User link` generation fails open: broken link config disables only that feature and does not stop alert delivery
  - Polling stale state is exposed through bot health/metrics while the process stays alive, so temporary Telegram API outages do not create a restart loop

```text
Telegram <-> xraykeeper-telegram-bot (long polling)
                  |
                  +-> xraykeeper-agent (/health, /stats/*, /quota/*, /quota/policies)
                  +-> Prometheus (/-/healthy)
                  +-> Alertmanager (/-/healthy)
                  +-> Grafana (/api/health)
                  +-> node_exporter (/metrics)
                  +-> cAdvisor (/healthz)
                  +-> optional HAProxy (/metrics on proxy nodes)
                  +-> Docker API (/var/run/docker.sock, only with an admin token)
                  +-> local clients.pdf + clients-ru.pdf (Guide PDF sendDocument, generated from docs/clients*.md)
```

## Start and check

```bash
./xraykeeper deploy <server>
./xraykeeper server monitor up <server>
./xraykeeper server monitor status <server>
```

Images are pinned by digest, so a server gets exactly the tested ones. If a host cannot pull them because of public-registry rate limits, name a mirror before `xraykeeper server monitor up`, for example `xraykeeper server set-settings <server> GRAFANA_IMAGE=registry.example.com/grafana/grafana:12.4.18`. An image that you set stays through updates. Images copied with `docker save` lose the digest, so set them by tag too.

Monitoring runtime defaults:

- Prometheus scrape/evaluation interval: `60s`
- Prometheus retention: `10d` with a `512MB` size cap
- Prometheus WAL compression: enabled
- One Prometheus query loads at most 5 million samples, and 4 run at once, so a large query cannot take the memory of the server
- Memory of a server with every profile and subscription delivery, Docker included, without file cache: `194 MB`, with monitoring `518 MB`. Measured with 1 GB of memory and few users; each 1,000 open connections add about `90 MB`. When memory runs out, monitoring stops first; see [limits](security.md#what-the-containers-can-do)
- cAdvisor housekeeping: `60s` (max `5m`)
- Critical host memory guard: `MemAvailable < 64MiB` for `2m`
- Container OOM events: alerted from cAdvisor
- Grafana background reporting and update checks: disabled
- Host memory and transient collector warnings use longer windows before firing, but still send resolved Telegram notifications.

If `monitoring/secrets/telegram_bot_token` is empty, `xraykeeper server monitor up` now starts the monitoring stack with `xraykeeper-telegram-bot` scaled to `0` (no restart loop).

Security note: with `telegram_admin_token` the bot container gets `/var/run/docker.sock`, which is as good as root on the server. Keep the owner account and the token protected. To take the access back, remove `TELEGRAM_ADMIN_TOKEN` with `set-settings`, delete `/opt/xraykeeper/monitoring/secrets/telegram_admin_token` on the server, and deploy.

## Telegram setup

### 1. Create a bot with BotFather

Open Telegram and start a chat with [@BotFather](https://t.me/BotFather):

```
/newbot
```

Follow the prompts — choose a display name (e.g. `My VPN Server`) and a username (e.g. `my_vpn_server_bot`).
BotFather replies with the bot token:

```
1234567890:ABCDefGhIJKlmNoPQRsTUvwXyZ-example123
```

Keep one bot per VPN server so alerts and interactive commands are scoped to that server only.

To retrieve a token for an existing bot: `/mybots` → select the bot → **API Token**.

### 2. Find your Telegram user ID (owner-user-id)

Open a chat with [@RawDataBot](https://t.me/RawDataBot) and send any message.
It replies with a JSON dump — your numeric user ID is in `message.from.id`:

```json
{
  "message": {
    "from": {
      "id": 123456789,
      ...
    }
  }
}
```

Use that number as `--owner-user-id`. The owner ID controls who can run read-only audit commands (user list, diagnostics, link lookup) from the bot chat.

### 3. Run one-shot setup

```bash
XRAYKEEPER_TELEGRAM_BOT_TOKEN=<token> \
./xraykeeper server monitor telegram-setup <server> \
  --owner-user-id <your-numeric-id>
```

This uploads the token, deploys the runtime bundle, starts the monitoring stack, and sends a test notification confirming the bot is connected. The workspace keeps the token and the IDs, so later deploys and a new installation have them.

### 4. Manual setup (alternative to one-shot)

Write the token directly to the host and save the IDs as [settings of the server](upgrades.md#settings-of-a-server):

```bash
ssh <ssh-user>@<server-ip> 'install -m 600 /dev/null /opt/xraykeeper/monitoring/secrets/telegram_bot_token'
ssh <ssh-user>@<server-ip> 'cat > /opt/xraykeeper/monitoring/secrets/telegram_bot_token'
```

```bash
./xraykeeper server set-settings <server> TELEGRAM_OWNER_USER_ID=<owner-user-id> TELEGRAM_NOTIFY_CHAT_IDS=<chat-id-1>

# Optional: enable owner-only /restart and /heal actions. The file has a long random secret.
XRAYKEEPER_TELEGRAM_ADMIN_TOKEN_FILE=<path> ./xraykeeper server set-settings <server> TELEGRAM_ADMIN_TOKEN
```

A deploy keeps the token file of the server. It replaces the file only after you change `TELEGRAM_BOT_TOKEN` itself with `set-settings` or `telegram-setup`. An installation on an empty machine uses the token saved in the workspace, so save a new token there too.

Then re-deploy and restart monitoring:

```bash
./xraykeeper deploy <server>
./xraykeeper server monitor down <server>
./xraykeeper server monitor up <server>
```

Owner id fallback behavior:

- If `TELEGRAM_OWNER_USER_ID` is empty during deploy, `xraykeeper` writes owner id from the first `TELEGRAM_NOTIFY_CHAT_IDS` entry.
- Recommended: keep `TELEGRAM_OWNER_USER_ID` explicit for predictable access control.
- If the link config file is missing or invalid after deploy, the bot still starts in alerting and audit mode and marks `User link` as disabled.

Official release binaries embed the Linux `xraykeeper-telegram-bot` runtime binary. A normal setup does not require a sidecar binary, local Go toolchain, or source checkout. `XRAYKEEPER_REPO_ROOT` is only needed for development builds without embedded runtime assets or unsupported runtime architectures.

## Telegram menu and commands

Main reply keyboard:

- `Home`
- `Status`
- `Doctor`
- `Services`
- `Users`
- `Traffic`
- `Quota`
- `Help`

Inline submenus:

- Services:
  - `Overview`
  - `Doctor`
  - per-service drilldowns (`Agent`, `Xray`, `Prometheus`, `Alertmanager`, `Grafana`, `Node Exporter`, `cAdvisor`, `Bot Self`, optional `HAProxy`)
  - owner recovery buttons (`Heal Unhealthy`, `Restart ...`) when admin token is configured
- Users:
  - `Refresh`
  - `Top`
  - `User link`
  - `Back`
- Traffic:
  - `Totals`
  - `Top 10`
  - `Today`
  - `Back`
- Quota:
  - `Summary`
  - `Over 80%`
  - `Over 95%`
  - `Blocked`
  - `Back`

Slash command fallback:

- `/start`, `/menu`
- `/status`
- `/services`
- `/doctor`
- `/users`
  - shows local quota/traffic plus mirrored expiry state
- `/traffic`
- `/quota`
- `/restart <service>`
- `/heal`
- `/guide` sends English and Russian client PDF guides when both assets are present
- `/help`
- `/cancel`

`User link` policy:

- Full `vless://...` output is owner-only (`TELEGRAM_OWNER_USER_ID`).
- Bot accepts username or full email for lookup.
- Bot reads user status from `GET /users/status` and quota policy from `GET /quota/policies`.
- Link generation uses auto-generated `monitoring/telegram-bot/link-config.json` from server deploy data.
- The bot sends the text link first and then a QR image for mobile import; both contain the full client credential and must be treated as secrets.
- Mutating actions are owner-only, require two-step confirmation, and are enabled only with `telegram_admin_token`.
- `/users`, `/traffic`, `/quota` report local server data; user identities are mirrored globally by `xraykeeper user` workflows.
- Expiry alerts are sent by Prometheus/Alertmanager/Telegram and repeat per normal alerting rules until resolved.

## Stop monitoring

```bash
./xraykeeper server monitor down <server>
```

To get a lighter monitoring instead, see [Replace Prometheus and Grafana](#replace-prometheus-and-grafana).

## Access Grafana safely

```bash
ssh -L 3000:127.0.0.1:3000 <ssh-user>@<server-ip>
```

Then open `http://127.0.0.1:3000` and sign in as `xraykeeper`. A monitoring that starts for the first time with
XrayKeeper 2.7.0 or later gets a random password. It is in `.env` on the server, and the workspace keeps it for the
next deploys:

```bash
sudo grep GRAFANA_ADMIN /opt/xraykeeper/.env
```

A monitoring that ran before keeps its password. When you never set one, it is `change-me-now`. Change it in Grafana
under your profile: Grafana reads `.env` only at its first start.

## Logs

```bash
./xraykeeper server logs <server> --service prometheus --tail 200
./xraykeeper server logs <server> --service alertmanager --tail 200
./xraykeeper server logs <server> --service xraykeeper-telegram-bot --tail 200
./xraykeeper server logs <server> --service grafana --tail 200
./xraykeeper server logs <server> --service xraykeeper-agent --tail 200
```

## Image pin overrides

If you need custom image tags, save them as [settings of the server](upgrades.md#settings-of-a-server) and deploy:

- `PROMETHEUS_IMAGE`
- `ALERTMANAGER_IMAGE`
- `GRAFANA_IMAGE`
- `NODE_EXPORTER_IMAGE`
- `CADVISOR_IMAGE`
- `TELEGRAM_BOT_IMAGE`
