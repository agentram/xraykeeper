# Workspace of Core 2.3.0, before groups

Synthetic state made with the command line of 2.3.0 from documentation addresses and `example.test` names. No
server was contacted.

- `state.sql`: `sqlite3 xraykeeper.db .dump` and the schema number. An HA entry `edge` with the backends `back1` and
  `back2`, a server `main`, and `old`, which was taken out of use before `dave` was added. `alice` has notes and
  tags, `bob` an end date and a limit, `carol` is disabled. One change of `dave` waits for `back2`.
- `outputs.json`: what 2.3.0 gave the servers and the people: configurations, policies, links, subscriptions, the
  lists and plans of Desk, and the previews of the commands.

All keys are synthetic. Do not make these files again with a later release: the test compares it with 2.3.0.
