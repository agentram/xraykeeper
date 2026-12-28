# Grafana at home

Graphs of your servers on your own computer. Prometheus and Grafana run here and read the numbers of
`xraykeeper-agent` through SSH, so the server gets no extra programs and no extra open ports.

You do not need this to be told about problems: [`xraykeeper monitor`](monitoring.md#problems-found-by-the-server)
does that. It runs beside it.

You get two dashboards: the program of XrayKeeper on the server, and traffic, limits and end dates of each person.
There are no graphs of memory, processor or disk.

**The numbers have the names of people, so the history on this computer has them too.**

## What you need

- Docker: Docker Desktop on macOS and Windows, Docker with the Compose plugin on Linux.
- SSH access to the server, the same that XrayKeeper uses.
- The folder [`examples/grafana-home`](../examples/grafana-home) of this repository.

## 1. Open the tunnel

Keep this command running in its own window. Use the user and address of your server.

macOS and Windows:

```bash
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:19000:127.0.0.1:19000 <ssh-user>@<server-ip>
```

Linux with Docker Engine: a container cannot reach `127.0.0.1` of the computer, so give the tunnel the address of
Docker (`ip -4 addr show docker0` shows it, usually `172.17.0.1`):

```bash
ssh -N -o ExitOnForwardFailure=yes -L 172.17.0.1:19000:127.0.0.1:19000 <ssh-user>@<server-ip>
```

A firewall on Linux may also need to allow connections from Docker to port 19000.

`19000` at the end is the port of the agent on the server. If you changed `XRAYKEEPER_AGENT_HOST_PORT`, use your
number there.

## 2. Choose a password and start

In the folder `examples/grafana-home`, make a file named `.env` with one line, a password of your own made of letters
and digits:

```text
GRAFANA_ADMIN_PASSWORD=<your-password>
```

```bash
docker compose up -d
```

Open <http://127.0.0.1:3000> and sign in as `xraykeeper` with that password. The dashboards are in the folder
`xraykeeper`. Traffic and counts appear within a few minutes. Both pages open only from this computer.

## The token of the agent

You need none. The agent gives its numbers to whoever reaches its port, and that port is reachable only on the server
itself and through your tunnel. The agent does have a token, but it is the password for changing people on the
servers: do not copy it into these files.

## Several servers

Open one more tunnel on another local port, for example `-L 127.0.0.1:19001:127.0.0.1:19000`, add an entry with that
port and a name in `prometheus.yml`, and run `docker compose restart prometheus`. Choose the server at the top of a
dashboard.

## Stop and delete

```bash
docker compose stop        # stop, the history stays
docker compose start       # start again
docker compose down        # remove the programs, the history stays
docker compose down -v     # also delete the history and the Grafana password
```

Close the tunnel with Ctrl+C. The password in `.env` is taken at the first start; a later change of the file does not
change it.
