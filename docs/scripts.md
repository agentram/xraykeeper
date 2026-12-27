# Use XrayKeeper from scripts

## Exit status

| Status | Meaning | What a script does |
|---|---|---|
| 0 | Done | goes on |
| 1 | Failed, for another reason than the ones below | reads the error |
| 2 | The command line or a list is wrong: a flag, a missing name, a value that is not allowed. Nothing was changed | corrects the command |
| 3 | A server did not answer over SSH or refused the login | tries again later |
| 4 | The command does not fit the workspace or the server as they are now: a name does not exist or is taken, or another command is running. Nothing was changed | reads the error; for `WORKSPACE_BUSY`, `SERVER_BUSY` and `STALE_PLAN` it tries again |
| 5 | A part is done: the change is saved, but not every server has it | reads `steps`; `xraykeeper deploy <server>` brings the change to a server that waits |

A command that a signal ends has a status of 128 or more. Before 2.4.0 every failure had status 1.

## JSON

With `--json` a command prints one JSON document to the standard output, also when it fails:

```bash
xraykeeper user add anna boris --json
```

```json
{
  "format": 1,
  "command": "user add",
  "ok": false,
  "exit": 5,
  "steps": [
    {"server": "nl1", "state": "succeeded"},
    {"server": "de1", "state": "recovery_required", "code": "SSH_HOST_UNREACHABLE", "message": "the server did not answer"}
  ],
  "error": {"code": "PARTIAL", "message": "the change of 2 users is saved, but not every server confirmed it"}
}
```

| Field | Content |
|---|---|
| `format` | Version of this document. New fields do not change it, so ignore fields that you do not know |
| `command`, `ok`, `exit` | The command, whether it is done, and its exit status |
| `dryRun` | The command had `--dry-run` and changed nothing |
| `data` | What the command lists, see below |
| `access` | Who gets (`gains`) and who loses (`losses`) which server, and who has none after the change (`withoutServer`). `noteDetails` has the notes with a stable `code`, see the [protocol](machine.md#change) |
| `steps` | What happened on each `server` or, with a `name`, in the workspace. The `state` is `succeeded`, `failed` (nothing was changed there), `recovery_required` (it did not end well: the server may have a part of the change), `blocked` (an earlier step failed) or `queued` (not started) |
| `content` | A link or a code. It gives access, so do not log it |
| `output` | The text that a person would see. It can change with every version |
| `warnings` | Notes that do not stop the command |
| `error` | `code`, `message`, what to do `next`, and `details` with one line for each problem of a list. Compare the `code`; the texts can change |

- Texts (`output`, `warnings` and every `message`) have `[address]`, `[identity]` or `[REDACTED]` in place of addresses, emails, IDs and secrets. `data` and `content` keep them.
- The document comes when the command ends. Log lines go to the standard error.
- If the command line cannot be read at all, for example because of an unknown flag before `--json`, there is only the text on the standard error and status 2.
- `doctor`, `update`, `stats`, `server test`, `server reality check`, `server reality suggest`, `user probe`, `user diagnose`, `user debug list` and `user debug show` had `--json` before 2.4.0. They keep their own documents without these fields; their errors go to the standard error, and the exit status is the one above.
- `setup`, `logs`, `server logs`, `observe run`, `subscription serve` and `machine` have no `--json`.

### Lists

| Command | `data` |
|---|---|
| `server list` | `servers`: `name`, `role` (`vpn` or `proxy`), `host`, `domain`, `country`, `in_use`, `ssh_user`, `ssh_port`, `xray_version`, `primary_profile`, `profiles`, `last_deploy_at` |
| `server settings` | `server`, `settings`: `name`, `value`, `default` (the value is the default one), `terminal` (from a variable of this terminal), `pending` (the next deploy applies it). Secrets are hidden |
| `server profile list` | `profiles` and `options`: the profiles of the server and which of them it can turn on |
| `server backend list` | `proxy`, `backends`: `server`, `priority`, `enabled` |
| `server backup list` | `workspace` and `server`: `created`, `reason`, `bytes`, `path` |
| `server free-space` | `server`, `removed`, `images`: `name`, `bytes` |
| `server protect` | `server`, `steps`: `part` (`ssh`, `firewall`, `updates`, `swap`, `system`), `state` (`ready`, `planned`, `skipped`, `kept` for a part that it cannot change safely, `done`, `failed`), `text`, `next`, and for `system` also `settings`: `name` (`conntrack`, `journal`, `panic`, `live-restore`, `time`, `fail2ban`), `state`, `text`, `next`; `closes`: `port`, `network`, `process`; `notes`. Without `--yes` it changes nothing and ends with `PROTECT_CONFIRM_REQUIRED`; add `--dry-run` for the plan |
| `server inspect` | A list of host keys: `fingerprint`, `line` |
| `user list` | `server`, `users`: `username`, `email`, `state` (`ok`, `expiring`, `expired`, `disabled`, `blocked`), `enabled`, `expiry_date`, `renewal`, `quota_day`, `quota_bytes`, `used_bytes`, `source_networks` (networks of the last 24 hours), `many_networks`. The last four are missing when the server does not answer or does not say it. `allowance`: `gb`, `day`, `start`, `used_bytes`, or `null` |
| `user show` | The record of one user, as without `--json`. It has the UUID, which gives access |
| `user top`, `stats user` | `server`, `date`, `users`: `username`, `email`, `uplink_bytes`, `downlink_bytes` |
| `user new-link` | `username`, `address` (`keep`, `new`, `none`), `sendLink`, `waiting` (servers where the old link still works), `deliveryWaits` (the server that delivers the subscriptions does not have the change yet), `message`. The new address or the links are in `content`. Without `--yes` it changes nothing and ends with `CONFIRM_REQUIRED`; a person with a subscription also needs `--keep-address` or `--new-address` |
| `user links`, `user add --links` | `folder`, `files`: `username`, `file`; `without_access` |
| `group list` | `groups`: `name`, `servers`, `people`, `peopleTotal` |
| `group show` | One group with the same fields |
| `subscription list` | `subscriptions`: `username`, `id`, `state`, `profiles`, `revision`, `updated_at` |
| `subscription info` | `support_url`, `profile_page_url`, `announce` |
| `observe status`, `user plan`, `config render` | The document that they print without `--json` |
| `monitor status` | `servers`: `server`, `state` (`off`, `works`, `silent` when it is installed and does not work, `unknown`), `last_seen`, `changed_limits`, `old_monitoring` (Prometheus and Grafana are there), `error`, `error_code`, `problems`: `check`, `level` (`warning`, `critical`), `text`, `started`, `hidden` (another problem hides whether it is still there), `next`; `repairs` (it restarts a service that hangs), `remote` and `links` (buttons in the chat restart the server, send links), `buttons_problem` (presses do not arrive: `messages`, `webhook`), `repaired`: `at`, `service`, `result` (`repaired`, `failed`, `left`), `reason` of `left` (`stopped`, `disk`, `runs`), `log_saved`, `text`; `people`: `blocked`, `ending`; `messages`: `state` (`off`, `works`, `failing`, `muted`), `bot`, `own_bot`, `last_sent`, `failing_since`, `reason` (`unreachable`, `token`, `chat`, `too_many`, `refused`), `muted_until`; `heartbeat`: `last`, `failing_since` |
| `version` | `version` |

`server status` and `server monitor status` have only `output`; for checks use `doctor --json`.

Bytes are bytes, dates are `YYYY-MM-DD`, and times are UTC in RFC 3339.

## A program that stays connected

`xraykeeper machine` answers many requests in one process and can show a change before it makes it. See its [protocol](machine.md).
