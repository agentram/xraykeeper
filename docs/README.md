# XrayKeeper documentation

New here? Follow the [quick start](../README.md#quick-start). It goes from a clean server to a connected client.

## For operators

**Set up**

- [Your first server](first-server.md): choose a server, step by step, protect it, make the first copy
- [Protect the server](first-server.md#protect-the-server): SSH logins, firewall and updates with one command
- [Command guide](cli.md): servers, users, statistics and diagnostics
- [Connection profiles](transports.md): which one to choose, client support

**Share access**

- [Client guide](clients.md) ([Russian](clients-ru.md)): what to send to the people who connect
- [Subscriptions](subscriptions.md): one link or setup code that keeps profiles up to date

**Run**

- [Troubleshooting](troubleshooting.md): start here when something does not work
- [Upgrades, backup and recovery](upgrades.md): verify the download, update, roll back, restore and uninstall, and [if this project stops](upgrades.md#if-this-project-stops)
- [Copy of the workspace](workspace-copy.md): one encrypted file with servers, users and keys, how to restore it, and what to do without one
- [Monitoring](monitoring.md): the server finds problems by itself, repairs and writes to Telegram
- [Grafana at home](grafana.md): graphs of your servers on your own computer
- [High availability](ha.md): one entry server in front of several VPN servers
- [Traffic probes](probes.md): check real HTTPS traffic through a user's access
- [Automatic observation](observation.md): scheduled checks from your computer
- [Scripts](scripts.md): JSON output and exit status of every command
- [Security model](security.md): what is encrypted, open, stored and blocked, and [what you answer for](security.md#what-you-answer-for)
- [Servers prepared with Ansible](ansible.md): what stays and what to change

## For developers

- [Development guide](../DEVELOPMENT.md): architecture, code layout and invariants
- [Contributing](../CONTRIBUTING.md) and the [GitHub workflow](github-workflow.md)
- [Protocol for programs](machine.md): how XrayKeeper Desk talks to the command line tool
- [Testing](testing.md)
- [CI and releases](ci.md)
- [Changelog](../CHANGELOG.md)

## Related projects

- [XrayKeeper Desk](https://github.com/agentram/xraykeeper-desk): desktop app for operators, [with a demo in the browser](https://agentram.github.io/xraykeeper/demo/)
- [XrayKeeper Tunnel](https://github.com/agentram/xraykeeper-android): phone app for Android, [with a demo](https://agentram.github.io/xraykeeper/demo/#phones)
