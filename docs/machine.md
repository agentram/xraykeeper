# Protocol of `xraykeeper machine`

[XrayKeeper Desk](https://github.com/agentram/xraykeeper-desk) and other programs on your computer use this protocol. It opens no port: the program starts `xraykeeper` and talks over its standard input and output. For single commands `--json` is simpler, see [scripts](scripts.md).

```bash
xraykeeper machine --stdio --protocol 1
```

## Messages

Each line is one JSON object of at most 1 MiB. The next request may start after the answer to the last one.

```json
{"id":"1","method":"engine.hello","params":{"protocolVersion":1}}
{"id":"1","result":{"protocolVersion":1,"engineVersion":"2.4.0","capabilities":["inventory.read","operations.run"]}}
{"id":"2","method":"servers.list","params":{"limit":50}}
{"id":"2","error":{"code":"WORKSPACE_UNAVAILABLE","message":"The request could not be completed (WORKSPACE_UNAVAILABLE)."}}
```

- `id` has 1 to 64 letters, digits, `-` or `_`. `params` is always an object, `{}` when there is nothing to say.
- An unknown name in the envelope or in `params` is refused with `INVALID_REQUEST` or `INVALID_PARAMS`.
- `engine.hello` comes first; before it everything is refused with `HANDSHAKE_REQUIRED`, and another version with `PROTOCOL_MISMATCH`. Look for what you need in `capabilities`, not at the version of the engine.
- An `error` has a `code` and a `message` without private data. Compare the `code`. Some errors have `details`: for `PEOPLE_INVALID` and other problems of a list one text for each problem, where `line 4` counts the lines of the list as you sent it; for `PERSON_WITHOUT_SERVER` the names of the people, at most 1000.
- Within protocol 1 results get new fields, and a client ignores those that it does not know. A field that is there keeps its name and meaning.
- The end of the input ends the process. An operation that runs then stops, and `operations.resume` goes on with it.

## Read

| Method | `params` | Result | Capability |
|---|---|---|---|
| `workspace.summary` | `{}` | `state`, `servers`, `enabledServers`, `users`, `readOnly` | `inventory.read` |
| `servers.list` | `cursor`, `limit` | `items`, `nextCursor` | `inventory.read` |
| `users.list` | `cursor`, `limit` | `items`, `nextCursor` | `users.read` |
| `groups.list` | `{}` | `items` | `groups.read` |
| `groups.people` | `group`, `cursor`, `limit` | `items`, `nextCursor` | `groups.read` |
| `users.plan` | `action` (`create`, `enable`, `disable`), `username`, `expiry`, `quotaBytes`, `expectedDigest` | What the change would do on each server | `users.plan.read` |
| `checks.users` | `serverId`, `cursor`, `limit` | `items`: names that a check can use | `checks.users.read` |
| `checks.run` | `serverId`, `username`, `profile` | One check with real traffic | `checks.run` |

A page has 1 to 100 rows, for `groups.people` up to 1000. Send `nextCursor` as `cursor` for the next page; without it the list is complete.

## Change

Every change is an operation in three steps. All of them need the capability `operations.run`.

1. `operations.catalog` (`{}`) lists the actions: `id`, `fields`, `arguments`, whether an action changes something (`mutation`) and whether it is `destructive`. The ids follow the commands: `user add` is `user.add`, and the actions for several people start with `user.many.`.
2. `operations.plan` with `action`, `values` (texts by the name of a field) and `arguments` (a list) changes nothing. The plan has an `id`, a `digest`, the `targets` and, when people get or lose servers, `access`. A plan is good for 15 minutes.
3. `operations.start` with `planId`, `digest`, `key` (your own id of this start; the same key never starts twice) and `"confirmed": true` starts the job. If the workspace changed after the plan, the job ends with `STALE_PLAN`: plan again.

`access` in a plan says what the operator should read before the change:

| Field | Content |
|---|---|
| `gains`, `losses` | Who gets and who loses access on a server: `serverId`, `server`, `inUse`, `people` (at most 100 names), `total` |
| `withoutServer`, `withoutServerTotal` | People who have no server in use after the change. Without the value `allow-no-server` the plan is refused with `PERSON_WITHOUT_SERVER` |
| `notes` | Texts for the operator |
| `noteDetails` | The same notes in the same order with a `code`, the `text` and the fields below |

| `code` of a note | Fields | Meaning |
|---|---|---|
| `PEOPLE_COUNT` | `total`, `changed` | How many people the list has, and for how many of them something changes |
| `WORKSPACE_RELEASE` | `release` | After the change the workspace opens only in this version or later |
| `ACCESS_TURNED_ON` | `people`, `peopleTotal` | These people are disabled, and the new end date enables them |
| `SERVER_WAITS` | `servers` | The workspace has the change already, but these servers still wait for it and get it now |
| `SERVER_LOGIN` | | The change decides who can log in to the server itself. `server.protect` has it. A job without the value `yes` changes nothing, ends with `PROTECT_CONFIRM_REQUIRED` and returns the plan of the server as `text` |
| `NEW_LINK_WAITS` | `servers` | These servers still have an older ID of the person. The operation finishes that and makes no other ID |
| `ADDRESS_ENDS` | `phones`, `codes`, `addressSaved` | The address of the subscription ends. So many phones that were set up with a code, and so many unused codes, lose their updates |
| `ADDRESS_STAYS` | `phones`, `codes`, `addressSaved` | The subscription keeps its address, and links and phones get the new ID with the next update |
| `OPEN_CONNECTIONS` | `servers` | Xray on these servers can keep a connection that is open now |

| Method | `params` | Result |
|---|---|---|
| `operations.list` | `{}` | The jobs: `id`, `state`, `code`, `steps`; the latest ones with `progress`, if the engine has the capability `operations.progress` |
| `operations.result` | `id` | `text`, and if there is one `data`, `content` (a link or a code, which gives access) and `qrData` |
| `operations.cancel` | `id` | Stops a job after the part that it works on |
| `operations.resume` | `id` | Goes on with a job in the state `recovery_required` or `partial` |

The `state` of a job is `queued`, `running`, `succeeded`, `partial` (some servers have the change), `failed`, `blocked` (another command works) or `recovery_required` (it stopped in the middle).

### A new link for a person

`user.new-link` gives a person a new ID. Everything else about the person stays.

| Value | Content |
|---|---|
| `username` | The person |
| `address` | `keep` or `new`: what happens to the address of the subscription. Without it the plan for a person with a subscription ends with `ADDRESS_CHOICE_REQUIRED`. Ask the operator whether somebody else got the address or a phone is lost: yes is `new`, no is `keep` |
| `again` | `true` makes another ID although a server still waits to lose an older one |
| `lang` | Language of the text for the person: `en`, `ru`, `zh` |

The result has `content` when the person needs something new: the address of the subscription or the links, one on each line. Its `data` has `username`, `address` (`keep`, `new` or `none` for a person without a subscription), `sendLink`, `waiting` (servers where the old link still works), `deliveryWaits` (true when the server that delivers the subscriptions does not have the change yet) and `message`, the text for the person. A job in the state `partial` has this result too. While the program runs, it ends old IDs by itself on servers that answer again.

`user.subscription.issue` with the `format` `link` returns the present address and changes nothing. When the workspace does not have the address, the plan ends with `LINK_NOT_SAVED`; then send `present-address` with the address that the person has, or `new-address` with `true`. The plan of a new address has the note `ADDRESS_ENDS`; show it before the start.

`access.install` (`host`, `port`, `user`, `password`, `fingerprint`; capability `access.install`) logs in once with a password and installs an SSH key. It is no operation, because the journal of operations must not have the password.

## Watch

| Method | `params` | What it does |
|---|---|---|
| `desk.snapshot`, `desk.pause` | `{}` | State and traffic of all servers; stop the reading |
| `desk.configure` | `enabled`, `trafficConfirmed` | Turn the reading and the checks on or off |
| `desk.routes` | `serverId`, `username`, `cursor`, `limit` | Results of the checks |
| `observer.status`, `observer.start`, `observer.stop` | `{}` | [Automatic observation](observation.md) |
| `observer.configure` | A policy | Save a policy |
| `observer.run` | `policyId`, `trafficConfirmed` | Run a policy once |
| `observer.remove`, `observer.cancel` | `id` | Remove a policy; stop a run |
| `diagnostics.start` | `engine`, `targets`, `trafficConfirmed` | Start a diagnostic tool |
| `integrations.install` | `engine` | Install a tool with a known checksum |
| `integrations.setup` | `engine`, `path`, `sha256` | Use a tool that is there already |

In a snapshot, `sourceNetworks` of a person is the number of networks of the last 24 hours. It is missing when the server does not say it.

The capabilities are `telemetry.read` for `desk.*`, `observer.read`, `observer.configure`, `observer.run`, `diagnostics.run` and `integrations.install`. Checks send traffic through your servers, so they need `trafficConfirmed`.
