# Installation and connecting

AgentFlick installs in two ways. Both are a single command and run from the same folder.

| Profile | What runs | What for |
|---|---|---|
| `lab` | Relay, panel, two agents, tools, shop, hostile agent, fake outside world | Demonstration, trials, measurement |
| `production` | Relay and panel only | Protecting real agents (production) |

The only requirements are Docker (Compose v2) and `openssl`. The target server is Ubuntu 24.04; it was tested on
macOS on the developer's machine.

## 1. Lab

```bash
git clone https://github.com/AgentFlick/agentflick.git && cd agentflick
```

```bash
deploy/agentflick.sh
```

The script creates the `.env` file (permissions 600), generates the panel's admin key, builds every service and
waits until they are healthy. The key is not printed. If you need to see it to log in to the panel:

```bash
grep PANEL_ADMIN_TOKEN .env
```

Addresses: panel <http://127.0.0.1:8000>, shop <http://127.0.0.1:8081>, attacker's screen
<http://127.0.0.1:8082>. All of them are only on the machine's own `127.0.0.1` address.

Turning on agent identity in the lab (optional): put `AGENT_A_TOKEN` and `AGENT_B_TOKEN` in `.env` (generate them
with `openssl rand -hex 24`), then run `deploy/agentflick.sh` again. To make identity mandatory, add
`RELAY_AUTH_UNAUTHENTICATED=reject`.

## 2. Production

```bash
deploy/agentflick.sh production
```

The script:

1. Writes `COMPOSE_FILE=deploy/compose.yml` into `.env`. From then on every `docker compose ...` command run at the
   repository root targets the production installation.
2. Generates the `PANEL_ADMIN_TOKEN` and `AGENT_A_TOKEN` keys and writes `RELAY_AUTH_UNAUTHENTICATED=reject` (a
   client that presents no identity gets 407).
3. Copies the zone template to `deploy/production/zones.yaml`. This file is yours; git does not track it.

Then fill in the zones and restart the relay:

```bash
nano deploy/production/zones.yaml
```

```bash
docker compose restart relay
```

| Zone | What goes in |
|---|---|
| `sensitive_source` | Protected data: CRM, file server, database API |
| `untrusted_content` | Outside content that could trick the agent: open web, incoming email |
| `allowed` | SaaS services the company uses |
| `trusted` | The agent's own infrastructure (model provider). Outside both rules; fill it in with care. |
| `agent` | Other agents reached through the relay |
| `sensitive_write`, `shared_store` | Internal endpoints that change state; internal data that others also write |

Every address not on the list counts as an external target. Zones can also be changed from the panel's Admin tab.

**Different zones must be on different addresses.** The relay cannot see the `Host` header inside the encrypted
request. If two names on the zone list resolve to the same IP address (same server, same load balancer or CDN
edge) and the names are in different zones, the agent can open the connection with an allowed name and name the
other one inside (domain fronting). That is why the relay never opens such a connection (`shared_zone_block`) and
logs shared addresses at startup. If both names are in the same zone there is no problem. If you cannot put them
on separate addresses, choose a provider that enforces the name-to-address match, or turn this check off with
`address_check.deny_shared_zones: false` (when off, only the startup warning is written).

### Connecting an agent

Three rules:

1. The agent container joins only the `agentflick-agents` network (Compose:
   `networks: {agentflick-agents: {external: true}}`). Because this network is `internal`, the agent has no path other
   than the relay.
2. The proxy address carries the agent's name and key: `HTTPS_PROXY=http://agent-a:<AGENT_A_TOKEN>@relay:8080`.
3. The agent has no published port and no other network.

Test agent:

```bash
docker compose --env-file .env -f deploy/example-agent.yml run --rm agent
```

The expected output is `200`; the `example.com` connection appears under the name `agent-a` in the panel's
Monitoring tab.

Ready-made pieces (client settings, zone files, alert rules, a task boundary): [examples/](../examples/README.md).

For a second agent, add `AGENT_B_TOKEN` to `.env`. For other names, add an entry to the relay's configuration
(`agentflick/relay/config.yaml`, `auth.agents`); you write either the name of the environment variable (`token_env`) or a
digest (`token_sha256`), never the key itself. To generate a digest:

```bash
docker compose exec relay python -m agentflick.relay.ctl token <agent-name>
```

## 3. Connecting remotely

No new port is opened on the server. You connect from your own computer through an SSH tunnel:

```bash
deploy/connect.sh user@server
```

In production only the panel is forwarded:

```bash
deploy/connect.sh user@server production
```

While the tunnel is open, <http://127.0.0.1:8000> is the panel on the server. If the local port is taken, change
it with `LOCAL_PANEL=18000 deploy/connect.sh ...`. Press `Ctrl+C` to close it.

## 4. Operations

| Task | Command |
|---|---|
| Status | `docker compose ps` |
| Relay log | `docker compose logs -f relay` |
| Change mode | `docker compose exec relay python -m agentflick.relay.ctl mode strict` |
| Reset the session | `docker compose exec relay python -m agentflick.relay.ctl reset` |
| Update | `git pull && deploy/agentflick.sh <profile>` |
| Stop | `docker compose down` |
| Delete everything (log included) | `docker compose down -v` |

Note: session state (Two-of-Three Rule flags, pending approvals) and the mode chosen in the panel live in the
relay's memory. When the relay restarts, the flags are reset and the mode returns to the `RELAY_MODE` value. That
is why the relay does not come back up by itself after a crash (lab), or must be pinned with `RELAY_MODE`
(production).

## 5. Security notes

- The `.env` file holds the keys; its permissions are 600 and it is outside git. The output of
  `docker compose config` and `docker inspect` also shows the keys; do not paste it anywhere.
- The CONNECT request between the agent and the relay is unencrypted. The agent and the relay must be on the same
  machine, on the `agentflick-agents` network.
- Every container runs with capabilities dropped, a read-only root file system and a memory limit.
- Known gap: the images have not yet moved to a non-root user.
- The relay does not rotate the event log (one line per TLS record). Rotate it with `logrotate` and **`copytruncate`**: the
  relay keeps the file open, so a rename would leave it writing to the old file. Deleted lines include the audit trail of
  admin changes; ship them first if you need them (`PANEL_OTLP_ENDPOINT`).

## 6. Channels the relay does not see

The relay sees only the TCP CONNECT traffic that comes to it. The production setup (`deploy/compose.yml`) puts the
agent on the `agentflick-agents` network, which is `internal: true`: no packet is routed out of this network, so UDP,
direct TCP and external DNS servers are already closed; no extra iptables rule is needed. Verify after installing:

```bash
deploy/test-firewall.sh   # external name resolution via DNS, direct UDP/DNS, HTTPS bypassing the relay: all three must be "closed"
```

Tested on Docker 29.6: on an internal network the embedded DNS (127.0.0.11) does not resolve external names, so the
DNS tunnel is closed; the same check reports "open" on a non-internal network. On older Docker versions the embedded
DNS may resolve external names through the host: the script reports this as "OPEN"; update Docker.

On Kubernetes the same result comes from a NetworkPolicy that allows the agent pod's egress only to the relay and
kube-dns; because kube-dns resolves external names, closing the DNS tunnel needs a resolver limited to in-cluster names.

Remaining blind spots and proposed fixes: [invisible-channels.md](invisible-channels.md).
