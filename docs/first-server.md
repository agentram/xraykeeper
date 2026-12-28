# Your first server

The [quick start](../README.md#quick-start) needs one command. This page helps you choose a server, shows the same steps one by one, and covers moving to another computer and removing everything.

## Choose a server

| What | Advice |
| --- | --- |
| Size | The smallest plan with 1 virtual processor, 1 GB of memory and 10 GB of disk is enough for a family or a small group. The services take about 150 MB of memory. Take 2 GB if you want [monitoring](monitoring.md) on the same server |
| Processor | x86-64 or ARM64. XrayKeeper sees which one it is |
| System | Debian 12 or newer, or Ubuntu 22.04 or newer, without other programs on port 443 |
| Price | Such a plan usually costs a few dollars a month. Check how much traffic it includes: each person gets 300 GB in 30 days unless you set another limit |
| People | The network is the limit, not the processor. One person who watches video uses 5 to 25 Mbit/s, so 100 Mbit/s carry about ten at the same moment |
| Place | Near the people for speed, in a country whose sites and rules suit them |
| Address | An IPv4 address of its own. Without it many networks cannot reach the server |

### Ports

| Port | When | Who connects |
| --- | --- | --- |
| `22/tcp`, or your SSH port | always | only you |
| `443/tcp` | always | everyone who uses the VPN |
| `80/tcp` | only for subscriptions from the server, the TLS profile and Hysteria2, to get and renew the certificate | the certificate authority |
| `443/udp` | only with the profile `hysteria2` | everyone who uses this profile |
| `8443/tcp` | only with `vless-xhttp-reality` next to the TLS profile | everyone who uses this profile |
| a random TCP port | only with the profile `vless-xhttp-vlessenc` or `vless-xhttp-plain`; `server profile list <server>` shows it | everyone who uses this profile |

A firewall can be in two places: in the panel of the provider, and on the server. The first one is yours to change. [`server protect`](#protect-the-server) opens the ports on the server.

### Domain

`setup` offers a domain, and you can go on without one. Decide with this:

| You want | Domain |
| --- | --- |
| A few links, as simple as possible | Not needed. The links have the address of the server in them. When somebody blocks this address, or the server moves, **everybody needs a new link** |
| Links that survive a new address | Yes. You change the record of the domain, and the links go on |
| [Subscriptions](subscriptions.md): people get new servers and settings without a new link | Yes, from the start. Links from before the domain have the address in them and do not update themselves |

Any domain will do, also a cheap one. Its name is visible to the networks of the people, so choose one that says nothing about a VPN. For subscriptions keep REALITY, the default, and [turn delivery on](subscriptions.md#from-your-own-server) after `setup`: a second server or another profile is not needed.

## Protect the server

A new server lets everybody on the internet try passwords, and every program on it can be reached. `setup` offers to change that. For a server that you have already:

```bash
./xraykeeper server protect <server>
```

It shows a plan and asks once. It changes only what is missing, so you can run it again at any time:

| Part | What it does |
| --- | --- |
| `ssh` | Logins with a password stop working. Before that it proves that your key alone opens a new connection. The port of SSH stays |
| `firewall` | Turns on `ufw` with the ports of SSH and of your profiles. Your own rules stay, and a later `deploy` opens the ports of new profiles |
| `updates` | Security updates install themselves. They do not restart the server: do it yourself when `doctor` asks for it |
| `swap` | A swap file of 1 GB, only with little memory and no swap |
| `system` | Settings for a server that runs for months, see [below](#settings-of-the-system) |

- `--dry-run` before `server` shows the plan and changes nothing. `--yes` does not ask, and `--skip swap,updates` leaves parts out.
- The plan lists the ports in use that the firewall closes. Keep one open with `--allow 8443/tcp`.
- **A lost login comes back.** The server itself takes the change of the logins and of the firewall back after 5 minutes, or at its next start, unless a new connection with your key works before. That also covers a lost connection and a computer that went to sleep. When a step of the return fails, the server tries again for a few minutes and at its next start; what it saved is in `/var/lib/xraykeeper-protect`. It cannot help when `sshd` or `systemd` of the server is broken: for that keep the console of your provider at hand.
- After a return the new rules stay in a `ufw` that was off before, where they do nothing. In a `ufw` that was on, they are deleted again. `ufw show added` lists them with the comment `xraykeeper`.
- It leaves the logins alone when somebody changed the settings of `sshd` and never loaded them, because loading them could lock you out. Load them yourself first.
- A `Match` block in the settings of `sshd` can keep passwords on for some accounts. It stays, and the command names it.
- Another firewall on the server stays as it is. Open the ports there yourself.
- Docker publishes the ports of the VPN past `ufw`, so closing one of them there does not turn a profile off. Over IPv6 `ufw` does filter most containers: the plan names the ports that close there. Port `80/tcp` does need a rule, and the command adds it for a server with a certificate.
- `ufw` stops traffic that the server forwards for another VPN, such as WireGuard. The plan names its interface and the command that lets it through.
- A firewall in the panel of the provider is a different one, and nobody can see it from the server. The command names a TCP port that does not answer from your computer. It cannot check UDP.

It needs Debian or Ubuntu with `systemd`, and `root` or a user with passwordless `sudo`.

### Settings of the system

The part `system` has ten settings. The plan has a line for each one, and each one stands alone: when one fails, it takes itself back and the others go on. Leave one out with its name, for example `--skip greeting,zone,swappiness,bbr`. `doctor` does not ask for these last four.

| Setting | What changes | Where |
| --- | --- | --- |
| Table of connections | 65,536 places, and a silent connection keeps its place for a day instead of five. When the table is full, new connections fail | `/etc/sysctl.d/10-xraykeeper-conntrack.conf`, `/etc/modules-load.d/xraykeeper.conf` |
| Journal | at most 200 MB on a disk of up to 40 GB. **Older entries are deleted and do not come back** | `/etc/systemd/journald.conf.d/10-xraykeeper.conf` |
| Restart after a crash | a kernel that crashed restarts after 10 seconds instead of never | `/etc/sysctl.d/10-xraykeeper-panic.conf` |
| Restart of Docker | containers go on while Docker itself restarts (`live-restore`). Docker reads the setting without a restart | one line in `/etc/docker/daemon.json`; the rest of the file stays |
| Clock | the time synchronization of the system is on, when nothing else does it | `timedatectl set-ntp true` |
| Guessing of passwords | `fail2ban`, only where logins with a password stay on and `sshd` does not slow down guessing itself (before OpenSSH 9.8). It never blocks the address that you run the command from | `/etc/fail2ban/jail.d/xraykeeper-sshd.local` |
| Time zone | UTC, so the logs of all servers show the same time. Jobs of `cron` with a fixed hour follow UTC, too | `timedatectl set-timezone UTC` |
| Speed with loss | BBR instead of cubic. On a line that loses packets a download stays fast: 82 instead of 9 Mbit/s with 0.5 % loss in our test, and 81 instead of 93 without loss. Xray takes it at its next start, for example with a deploy | `/etc/sysctl.d/10-xraykeeper-bbr.conf` |
| Use of swap | `vm.swappiness` = 10 instead of 60 on a server with swap: programs stay in memory longer before they go to the swap file | `/etc/sysctl.d/10-xraykeeper-swap.conf` |
| Greeting | a login shows the version, the open problems and the next commands, and no news of Ubuntu | `/etc/update-motd.d/99-xraykeeper`, `/etc/default/motd-news` |

- A value that somebody set stays, larger or smaller, and the plan names its file. The time zone is the exception: every other zone changes to UTC, and `--skip zone` keeps it. A file that you add later with a higher number wins over ours.
- `daemon.json` stays as it is when it cannot be read, turns `live-restore` off, or changed after Docker last read it. The same holds for Docker in a swarm or with this setting as an argument: there Docker would not start again.
- In a container of a provider (LXC, OpenVZ) the kernel and the clock belong to the provider, so these settings stay.
- When your address changes, run the command again before you try passwords: `fail2ban` knows only the addresses of earlier runs.

To go back, delete the file and restart the server. For Docker set `"live-restore": false` and run `sudo systemctl reload docker`: without the line Docker keeps the setting until its next start. For the clock run `sudo timedatectl set-ntp false`, for the time zone `sudo timedatectl set-timezone <zone>`, for the news of Ubuntu set `ENABLED=1` in `/etc/default/motd-news`, and for `fail2ban` run `sudo apt-get purge fail2ban`.

### By hand

Without `systemd` the command leaves the logins and the firewall alone. Keep one window with a login open, and check a new login in a second one before you close it:

```bash
printf 'PasswordAuthentication no\nKbdInteractiveAuthentication no\n' > /etc/ssh/sshd_config.d/00-xraykeeper.conf
sshd -t        # then reload sshd
ufw allow <ssh-port>/tcp && ufw allow 443/tcp && ufw enable
```

## Which profile

A profile is the way in which an app connects. Start with the default and add another one only when somebody's network blocks it.

| Situation | Profile |
| --- | --- |
| Start here. Works with the most apps, needs no domain | `vless-reality-tcp-vision` |
| REALITY connects, but is slow or breaks | `vless-xhttp-reality`, on the same port |
| REALITY is blocked, and you have a domain | `vless-tcp-tls-selfsni-web`, on port 443 in place of REALITY |
| The address of the server is blocked, and you have a domain | `vless-xhttp-tls` next to the TLS profile, [through a CDN](transports.md#through-a-cdn) |
| Connections over TCP are slow, and you have a domain | `hysteria2`, on `443/udp` next to the others |
| Port 443 is blocked or slow | `vless-xhttp-vlessenc`, next to the first one |

To add the last one, look up its port with `./xraykeeper server profile list <server>`, open it in the panel of the provider, then:

```bash
./xraykeeper server profile enable <server> vless-xhttp-vlessenc
./xraykeeper deploy <server>
./xraykeeper user link --server <server> --username <user> --profile vless-xhttp-vlessenc
```

The TLS profile needs [a domain](#add-a-domain-later), open port 80 and a certificate that XrayKeeper gets and renews. It takes the place of REALITY, so old links with REALITY stop working:

```bash
./xraykeeper server certificate <server>
./xraykeeper server profile switch <server> vless-tcp-tls-selfsni-web
./xraykeeper deploy <server>
```

[Connection profiles](transports.md) has the details and the apps that support each one.

## Add a domain later

`setup` works with the bare address of the server. [A domain](#domain) makes links survive a new address, and [subscriptions](subscriptions.md) and the TLS profile need one. Create an `A` record that points to the server, then:

```bash
./xraykeeper server set-domain <server> <domain>
./xraykeeper deploy <server>
```

New links use the domain. The old ones keep working while the address stays the same. When it changes or somebody blocks it, their owners need a new link, so replace them in good time.

## Set up without questions

Every question of `setup` has a flag, so a script can run it. The fingerprint must come from the console of your provider:

```bash
./xraykeeper setup --host <server-ip> --trust-fingerprint SHA256:<...> --ssh-identity ~/.ssh/id_ed25519 --username <user>
```

A script cannot give a password: the server must accept the SSH key already.

## Step by step

These are the commands behind `setup`. In PowerShell, write each on one line without `\`, and use `$HOME` instead of `~`.

1. Log in once and compare the fingerprint with the one in the console of your provider:

   ```bash
   ssh -i <ssh-private-key> root@<server-ip>
   ```

   No key yet? Run `ssh-keygen -t ed25519` and add the contents of `~/.ssh/id_ed25519.pub` in the panel of your provider. If the key has a passphrase, run `ssh-add ~/.ssh/id_ed25519` first, because XrayKeeper cannot ask for it. On Windows, start the agent first in PowerShell as administrator: `Set-Service ssh-agent -StartupType Automatic; Start-Service ssh-agent`.

2. Save the server. The name is yours to choose. Without a domain, write the address in its place:

   ```bash
   ./xraykeeper server add \
     --name <server> \
     --host <server-ip> \
     --domain <domain> \
     --ssh-user root \
     --ssh-identity <ssh-private-key>
   ```

3. Check it, install it, and check the result. No line of `doctor` should say `FAIL`:

   ```bash
   ./xraykeeper server test <server>
   ./xraykeeper server init <server>
   ./xraykeeper doctor <server>
   ```

4. Create access for a person, test it from your computer, and show the QR code:

   ```bash
   ./xraykeeper user add --username <user>
   ./xraykeeper user probe --server <server> --username <user>
   ./xraykeeper user link --server <server> --username <user>
   ```

## Verify the download

Releases cannot be changed after they are published, and GitHub signs the list of their files. With the [GitHub CLI](https://cli.github.com):

```bash
gh release verify-asset <version> xraykeeper-macos-arm64.tar.gz -R agentram/xraykeeper
```

From 2.7.0 on GitHub also proves which workflow and commit of this repository built a file:

```bash
gh attestation verify xraykeeper-macos-arm64.tar.gz --repo agentram/xraykeeper
```

Without the GitHub CLI, download `checksums.txt` from the same release into the same folder:

```bash
shasum -a 256 --ignore-missing -c checksums.txt
```

On Linux the command is `sha256sum --ignore-missing -c checksums.txt`. The checksums show that the file is complete; only the signature shows that it comes from this project.

## Complete commands with Tab

```bash
xraykeeper completion --help
```

shows the line to add for bash, zsh, fish and PowerShell. The program must be in your `PATH`.

## Move to another computer

Everything XrayKeeper knows is in one folder of your computer, the workspace. The servers do not notice the move. What to do depends on what you have:

| You have | Do this |
| --- | --- |
| The old computer, or a [copy of the workspace](workspace-copy.md) | Export and import, as below |
| Only an older copy | Import it, then see [changes from an older copy](#changes-from-an-older-copy) |
| Neither | [Read the records from the server](workspace-copy.md#without-a-copy) with `server adopt` |

Do not copy the folder by hand: the paths of keys in it belong to the old computer.

1. Close XrayKeeper Desk and let running commands finish on the old computer. Then write everything to one encrypted file:

   ```bash
   ./xraykeeper workspace export <folder>
   ```

2. Install the same or a newer version on the new computer, take the file there and restore it:

   ```bash
   ./xraykeeper workspace import <file>
   ```

3. Do what the command lists, for example copy an SSH key that was outside the workspace. Then check each server with `./xraykeeper doctor <server>`.
4. Work from one computer only: two copies do not know about each other's changes. Delete the folder on the old computer when the new one works.

[Copy of the workspace](workspace-copy.md) explains what is in the file and how to make copies on a schedule.

### Changes from an older copy

Each server remembers its last change. When it was made from another computer or another copy of the workspace, a change from this one is refused with `STATE_OUTDATED`, because it could bring removed people back and remove new ones. This also happens after you import an older copy. Nothing changes on the server. Then either:

- make the change on the other computer, or bring its workspace here with [export and import](workspace-copy.md); or
- go on from this computer on purpose. The first command shows which users differ, the second accepts it. From then on the next deploy or user change replaces what the other computer changed, so deploy right away:

  ```bash
  ./xraykeeper server take-over <server>
  ./xraykeeper server take-over <server> --confirm <server>
  ./xraykeeper deploy <server>
  ```

Checks, `restart`, `server backup` and `server cleanup` work from every copy. The command line and XrayKeeper Desk on one computer use the same folder and never refuse each other. A server without a recorded change accepts the next one, and the record starts then. Version 2.1 and older neither check nor write the record, so update XrayKeeper on every computer.

A server that you [adopted](workspace-copy.md#without-a-copy) and that still waits for your answer cannot be taken over. Remove it from the workspace and adopt it again: this reads the later changes too.

## Uninstall

Links stop working with the first command. Backups on the server stay unless you add `--remove-backups`.

```bash
./xraykeeper server cleanup <server> --confirm CLEANUP
./xraykeeper server remove <server> --confirm <server>
```

Docker stays on the server. If you made the server only for XrayKeeper, you can delete it at the provider instead.

On your computer delete the program and, when no server is left, the folder `~/.xraykeeper`. This folder holds your keys and users.
