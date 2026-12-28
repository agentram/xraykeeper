# Servers prepared with Ansible

Until version 2.5 the repository had Ansible playbooks that prepared a server. They are gone since 2.6.0: [`server init`](first-server.md) installs Docker, and [`server protect`](first-server.md#protect-the-server) sets the logins, the firewall and the updates.

**You do not have to do anything.** Updates of XrayKeeper leave what the playbooks set as it is, and it keeps working. `server protect` finds the parts that are set already and does not change them. Two lines of its plan are new: the server restarts by itself after a crash of the kernel, and the greeting after a login shows the present state. If you chose a time zone, add `--skip zone`: otherwise it changes to UTC.

If you want to go on with the playbooks, take them from the [last release that has them](https://github.com/agentram/xraykeeper/tree/2.5.0/ansible), with [their guide](https://github.com/agentram/xraykeeper/blob/2.5.0/README.ansible.md). They get no more fixes. Do not run them on a server after `server protect`: both would change the firewall and the logins.

## What stays on the server

| Part | Files |
| --- | --- |
| Logins | `/etc/ssh/sshd_config.d/50-xraykeeper-hardening.conf`, `/etc/fail2ban/jail.d/xraykeeper.local` |
| Firewall | rules of `ufw` |
| Security updates | `/etc/apt/apt.conf.d/20auto-upgrades`, `52xraykeeper-unattended-upgrades` |
| Limits | `/etc/systemd/journald.conf.d/60-xraykeeper.conf`, `/etc/sysctl.d/98-xraykeeper-conntrack.conf`, `/etc/modules-load.d/98-xraykeeper-conntrack.conf` |
| Docker | the package source, `/etc/docker/daemon.json` |
| Greeting after a login | `/etc/update-motd.d/99-xraykeeper` |

`server cleanup` does not remove any of them.

## What to change

### A new profile needs a new port

`deploy` opens ports only in a firewall that `server protect` set up. With the firewall of the playbooks, run `server protect <server>` once, or open the port yourself, for example `ufw allow 13180/tcp`.

### The certificate of certbot

With `xraykeeper_camouflage_enabled: true` the playbooks got the certificate of the TLS profile, and certbot renews it. That goes on. To let XrayKeeper renew it instead, [take it over](transports.md#certificate).

### The block of Tor exits

`xraykeeper_block_tor_exit_nodes: true` never kept Tor exits away from the VPN: Docker redirects the ports of containers before that rule. Remove it on the server as `root`:

```bash
systemctl disable --now xraykeeper-tor-exit-update.timer
rm -f /etc/systemd/system/xraykeeper-tor-exit-update.{service,timer} /usr/local/sbin/xraykeeper-tor-exit-update.sh
systemctl daemon-reload
iptables -D INPUT -p tcp --dport 443 -m set --match-set xraykeeper_tor_exit src -j DROP
ipset destroy xraykeeper_tor_exit
```

### Your inventory

It has addresses and perhaps passwords. Keep it outside the source folder of XrayKeeper, or delete it when you no longer need it.
