# Installation and connecting

AgentFlick installs in two ways. Both are a single command and run from the same folder.

| Profile | What runs | What for |
|---|---|---|
| `lab` | Relay, panel, two agents, tools, shop, hostile agent, fake outside world | Demonstration, trials, measurement |
| `production` | Relay and panel only | Protecting real agents (production) |

The only requirements are Docker Engine 28 or newer (Compose v2) and `openssl`. The target server is Ubuntu 24.04; it was tested on
macOS on the developer's machine.

On Agent Substrate (Kubernetes) follow [substrate.md](substrate.md) instead.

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
   client that presents no identity gets 407) and `RELAY_MODE=strict` (what is not allowed is refused; [a trial first](#5-a-trial-before-strict)).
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
| `sensitive_source` | Protected data: CRM, file server, database API. If strangers have accounts there too, see [below](#a-private-host-where-strangers-have-accounts-too) |
| `untrusted_content` | Outside content that could trick the agent: the open web, someone else's documents |
| `allowed` | SaaS services the company uses |
| `trusted` | The agent's own infrastructure, such as a log collector. **No limit applies to it.** For the model provider see [below](#the-model-provider-without-trusted). |
| `agent` | Other agents reached through the relay |
| `sensitive_write`, `shared_store` | Internal endpoints that change state; internal data that others also write but outsiders cannot read |
| `shared_saas` | Allowed SaaS where outsiders can also write or read (issues, mail, comments, a help desk). Taints like a web page; once the session has also read sensitive data, only the byte budget can go there. A mailbox or a help desk needs one setting more, see [below](#a-mailbox-or-a-help-desk) |
| `model`, `read_only` | Agent Substrate only: hosts that take questions to the model, or reads, and nothing else ([substrate.md](substrate.md#2-address-list-both-ways)). This relay cannot see requests: `strict` refuses such a host, `shield` watches it like one on no list |
| `canary` | Names that exist only in fake credentials you plant next to real ones (`DB_URL=https://admin:x@db-old.corp.example`). One attempt quarantines the session |

**Name at least one host that holds private data** (`sensitive_source`, `sensitive_write` or `shared_store`). The template is empty, and
without such a host neither `shield` nor `strict` can stop a leak. (The sensor watches `sensitive_source` only; the other two count in
`strict`.) The relay's log, the panel and the replay report say `NOT PROTECTING`
until there is one. They cannot tell whether the list is complete: a CRM you forgot is treated like any other external address.

Every address not on the list counts as an external target. Zones can also be changed from the panel's Admin tab. The first change there saves
the whole list in the `relay-state` volume, and from then on that list is used: the relay's log names the entries of `zones.yaml` that are not. To
use the file again (the saved changes are dropped):

```bash
docker compose exec relay python -m agentflick.relay.ctl zones-reset
```

Write plain host names or IP addresses: `crm.company.example` also covers everything below it. An entry that could never match (a wildcard, a port,
`https://`, a network such as `10.0.0.0/8`) is an error: the relay does not start and its log names the entry.

**Internal services need a zone for internal services** (`sensitive_source`, `sensitive_write`, `shared_store`, `agent`, `trusted`). A name that is in no zone, or
in one for outside hosts (`untrusted_content`, `external_sink`, `allowed`, `shared_saas`), is refused when it leads to a private address
(`private_block`): whoever controls the DNS of such a name could otherwise point it at a service in your network. If an outside host has a private
address on purpose, like a cloud provider's private endpoint, put `RELAY_DENY_PRIVATE_OUTSIDE=false` in `.env`; that is for all of them.

**Different zones must be on different addresses.** The relay cannot see the `Host` header inside the encrypted
request. If two names on the zone list resolve to the same IP address (same server, same load balancer or CDN
edge) and the names are in different zones, the agent can open the connection with an allowed name and name the
other one inside (domain fronting). That is why the relay never opens such a connection (`shared_zone_block`) and
logs shared addresses at startup. If both names are in the same zone there is no problem. If you cannot put them
on separate addresses, choose a provider that enforces the name-to-address match, or turn this check off with
`address_check.deny_shared_zones: false` (when off, only the startup warning is written). This does not concern the zones `model` and `read_only`
([substrate.md](substrate.md)): there the gateway writes the requests itself, `Host` included.

### A private host where strangers have accounts too

A CRM or a git server often has one name for all its customers, and the relay does not see whose key a request carries. With a key of the
attacker's own it is the attacker's account, and a fooled agent could send it all it has read. So in `strict`, once a session has seen outside
content and private data, one task may send all hosts in `sensitive_source` and `shared_store` together 256 KB. More is refused (reason
`source_budget`) and waits for approval. That bounds a leak; a key or a page of records still fits. Reading needs little, and 99 of 100 single
commits pushed to a git server fit. For another limit put `RELAY_GATE_SOURCE_BUDGET=1048576` (bytes; `0` = no limit) in `.env`. `shield` has no
such limit.

### A mailbox or a help desk

Strangers write there, and what everybody else wrote is private. `shared_saas` says only the first: an agent that has read nothing but mail does not
count as knowing private data, and one mail that fools it can make it send the whole mailbox to any address. So for an agent that reads mail or tickets:

1. Put the host in `shared_saas`.
2. Set `initial: [sensitive]` under `gate` in `agentflick/relay/config.yaml` ([then build again](#other-settings)). Every session then starts with
   private data.
3. Run the relay in `strict`. The sensor of `shield` watches `sensitive_source` only and does not see this leak.

Once such an agent has read a mail, nothing goes to an address on no list, and by mail one task can send 4 KB (`gate.egress_budget_bytes`). Its
questions count as well, because the relay cannot tell them from an answer: with a short API key that is one or two tickets, so end the task after each
(`ctl end-task`). A client that sends a key of 2 KB with every request needs more, and what you allow is also what a fooled agent can take out. The
setting is for all agents of the relay. Give one that browses the web a relay of its own: with private data from the start it can open one page per
task, of a host in `untrusted_content`.

### Connecting an agent

Three rules:

1. The agent container joins only the `agentflick-agents` network (Compose:
   `networks: {agentflick-agents: {external: true}}`). No packet is routed out of it and this machine has no address on it, so the
   relay is the agent's only way out. Containers on one network do reach each other: nothing but one agent, the relay and that
   agent's model door belongs there.
2. The proxy address carries the agent's name and key: `HTTPS_PROXY=http://agent-a:<AGENT_A_TOKEN>@relay:8080`.
3. The agent has no published port and no other network.

Test agent:

```bash
docker compose --env-file .env -f deploy/example-agent.yml run --rm agent
```

The expected output is `200`; the `example.com` connection appears under the name `agent-a` in the panel's
Monitoring tab.

Ready-made pieces (client settings, zone files, alert rules, a task boundary): [examples/](../examples/README.md).

For a second agent, add `AGENT_B_TOKEN` to `.env` and put it on the network `agentflick-agents-b`: on the first one's network the two could
pass each other data past the relay, and one of them could send what the other has read. For a third, add a network like these two to
`deploy/compose.yml` and its alias to `RELAY_LISTEN_HOSTS`. For other names, add an entry to the relay's configuration
(`agentflick/relay/config.yaml`, `auth.agents`, [then build again](#other-settings)); you write either the name of the environment variable (`token_env`, and
then `deploy/compose.yml` has to hand it on, with a line like the one of `AGENT_B_TOKEN`) or a digest (`token_sha256`), never the key itself. To generate a digest:

```bash
docker compose exec relay python -m agentflick.relay.ctl token <agent-name>
```

### Other settings

What has a name in this document is a line in `.env`, and `docker compose up -d` takes it over. Everything else (limits, agent names, `gate.initial`) stands
in `agentflick/relay/config.yaml`, which is part of the image. A restart keeps the old one, so after a change:

```bash
docker compose up -d --build relay
```

### Without Docker

`pip install agentflick` brings the relay too. It wants your zone file and two places to write to:

```bash
RELAY_ZONES=~/zones.yaml RELAY_EVENTS_PATH=~/relay-events.jsonl RELAY_CTL_SOCKET=~/relay.sock python -m agentflick.relay.main
```

It listens on `127.0.0.1:8080`, and a program with `HTTPS_PROXY=http://127.0.0.1:8080` goes through it. `python -m agentflick.relay.ctl`, with the same
`RELAY_CTL_SOCKET`, is how you talk to it. Nothing here closes the other ways out: a program that ignores the proxy goes past the relay. For that there are
the Docker networks above, the sandbox below, or Kubernetes. To use only the decisions, without a relay: [README](../README.md#minimal-usage).

### The model provider without `trusted`

A `trusted` host has no limit, and with an API key of the attacker's own the provider is a place to send data to like any other. Let
`agentflick/relay/model_door.py` hold the key instead: it sends requests to that one provider only, with your key, and drops any key the agent sends.
Set `MODEL_URL`, `MODEL_KEY` and `MODEL_TOKEN` as `.env.example` shows, then:

```bash
docker compose --env-file .env -f deploy/model-door.yml up -d --wait
```

In the agent's container set `ANTHROPIC_BASE_URL=http://model:8090` (for an OpenAI-compatible provider `OPENAI_BASE_URL`, with the path of
`MODEL_URL`, such as `/v1`), `MODEL_TOKEN` as its API key, and `NO_PROXY=model`. Leave the provider out of the zone file; without the door an
unlisted provider is an external target like any other: after a private read `shield` may cut the next question to the model, and `strict`
refuses it once the session is guarded. An agent that signs in with an account instead of a key cannot use the door. The door passes questions to the model, the list of models and an
organization's settings for Claude Code, nothing else your key can do (batches, files). It refuses what makes the provider itself go to an address: remote MCP servers, web fetch, pictures and files by address, and every
web search but Anthropic's own, which takes words and no address. It refuses a question that names something stored at the provider by its number, such as
`previous_response_id`, a container or a file: another agent with the same account may have left private data there. Let the agent send the whole
conversation instead (OpenAI: `store: false`). It takes JSON only, so no file uploads. Each refusal is a line in `docker logs`. One door serves one agent; the file says how to
start a second.

### On a Mac, without a container

`deploy/run_agent.py` starts a relay of its own and runs any command in a macOS sandbox whose only network exit is that relay. A
program that ignores `HTTPS_PROXY` gets no connection. It needs neither Docker nor the installation above, only the `.venv`:

```bash
.venv/bin/python deploy/run_agent.py --zones my-zones.yaml -- copilot
```

`--model https://api.anthropic.com --key ANTHROPIC_API_KEY` puts the same door in front of the model provider: the agent gets its address
instead of the key. The sandbox can still read your files and the environment of your other programs: set the key for that one
command, not with `export` and not in `.env` or `.zshrc`. `--kb 16` raises what one task may send to the approved services (4 KB otherwise). For an agent that is a server, `--listen 8790
--task-path /v1/chat` makes every chat message that comes in a new task; the agent must listen on
`$HOST:$PORT` (127.0.0.1), or other devices on your network can reach it past the relay. The sandbox closes the network, not the disk: for hostile
code use a container.

The sandbox also closes the macOS services that would go out for a program, among them the one that checks certificates. `gh` and other
programs written in Go need it and fail in here with a certificate error. With `--task-path`, requests from a web page of another site
are refused with 403.

OpenCode hands its work to a background service outside the sandbox, which cannot be reached from inside, and its `--standalone`
server takes a random port, which is closed too. Give it one port:

```bash
export OPENCODE_SERVER_PASSWORD=$(openssl rand -hex 16)
.venv/bin/python deploy/run_agent.py --zones my-zones.yaml --local-port 4096 -- sh -c '
  opencode serve --port 4096 >/dev/null 2>&1 & s=$!; until curl -so /dev/null http://127.0.0.1:4096/; do sleep 0.3; done
  opencode run --server http://127.0.0.1:4096 "fix the failing test"; kill $s'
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
it with `LOCAL_PANEL=18000 deploy/connect.sh ...`. If the server's `.env` has another `PANEL_PORT`, name it:
`PANEL_PORT=9000 deploy/connect.sh ...`. Press `Ctrl+C` to close it.

## 4. Operations

| Task | Command |
|---|---|
| Status | `docker compose ps` |
| Relay log | `docker compose logs -f relay` |
| Change mode | `docker compose exec relay python -m agentflick.relay.ctl mode strict` |
| Reset the session | `docker compose exec relay python -m agentflick.relay.ctl reset` |
| Update | `git pull && deploy/agentflick.sh <profile>`. Stop the agents first: Docker cannot change a network that is in use |
| Stop | `docker compose down` |
| Delete everything (log included) | `docker compose down -v` |

If `git pull` stops with `divergent branches`, `unrelated histories` or `Not possible to fast-forward`: the commits of `main` got new ids on
29 December 2026, because one line was taken out of the message of the first commit. No file changed. Run this once, it keeps what you changed yourself:

```bash
git pull --rebase --autostash
```

Note: in production the sessions (Two-of-Three Rule flags, budgets, quarantines) are kept in the `relay-state` volume and survive a
restart; `relay.ctl reset` clears them. In the lab they live in memory only. Pending approvals and the mode chosen in the panel are
never kept: the mode returns to the `RELAY_MODE` value. That is why the relay does not come back up by itself after a crash (lab), or
must be pinned with `RELAY_MODE` (production).

Set `PANEL_WEBHOOK_URL` in `.env` (Slack-compatible) to be told about refusals waiting for approval, cuts and quarantines. Agent and
host names leave to that service; the address is a secret.

## 5. A trial before `strict`

`strict` is the default since 0.0.4: the gate and the sensor. With an address list that lacks your own hosts it also stops legitimate work. `shield` is the
trial mode: it only watches sizes, so work goes on, and small, compressed or slow leaks pass. Find out from your own traffic what is missing in the list:

1. Write `RELAY_MODE=shield` into `.env`, run `docker compose up -d`, and let the agents work for a normal week. The event log is all that is needed; it holds metadata only.
2. Ask what `strict` would have stopped. The report also suggests a zone for every host that is in none:

   ```bash
   docker compose exec relay python -m agentflick.relay.replay
   ```

3. Run the printed `relay.ctl zone ...` commands that are right (nothing is applied by itself), then repeat step 2.
   `--suggested` shows the result as if all of them were accepted; `--config` and `--zones` try other files on the same log.
4. When the list holds only what you want stopped: `docker compose exec relay python -m agentflick.relay.ctl mode strict`, and
   `RELAY_MODE=strict` in `.env` to keep it. Refusals wait for approval in the panel.

   **Updating from 0.0.3 or older:** there `shield` was the default. If your `.env` does not name a mode, `docker compose` and the installer stop and ask you for one,
   so that nothing begins to refuse without your word.
5. An agent that has been running keeps what it did in `shield`: if it read private data and outside content, it is guarded at once. Restart such
   agents with an empty context and with none of their programs left (a new container does both), then tell the relay: `docker compose exec relay python -m agentflick.relay.ctl end-task <agent> --clean`.

The replay follows the recorded steps, so it cannot know what an agent would have done after a refusal; for that,
`relay.ctl audit on` in `strict` logs refusals without enforcing them (data really leaves meanwhile).

**If an agent's past cannot be trusted: `RELAY_HARDENED=true` in `.env`** (with `RELAY_MODE=strict`; it changes nothing in `shield`). `strict` relies on
what it saw: which hosts hold private data, which one a page came from. Poison in an internal note, a key in an environment variable, a
backdoored model or agents that talk past the relay break that. Hardened, every session counts from birth as fooled and as knowing a
secret, and TLS openings count against the budget. In `eval/attacks.py`, `strict` then stops all 34 attacks (27 without it); data can still go to
an `allowed` host, up to the budget. The price: every web page, every unlisted host and every internal write needs an approval, and an
allowed host gets at most 4 KB per task and 64 KB in a session's life, all hosts with private data together 256 KB per task. `trusted` hosts, such as the model's API, are not limited. See
first what it would stop, on your own log:

```bash
docker compose exec -e RELAY_HARDENED=true relay python -m agentflick.relay.replay
```

## 6. Security notes

- The `.env` file holds the keys; its permissions are 600 and it is outside git. The output of
  `docker compose config` and `docker inspect` also shows the keys; do not paste it anywhere.
- If several people decide, give each one a key: `PANEL_ADMINS=ann:KEY,bob:KEY` in `.env`. The log then says who allowed what ([`by`](event-schema.md)); with the one
  `PANEL_ADMIN_TOKEN` it only says that it came from the panel.
- Changes need an admin key; reading does not: anyone with an account on this machine can open the panel and see agent and host
  names. `PANEL_VIEW_AUTH=1` in `.env` asks for the admin key there too (browser: any user name, the key as password).
- The panel answers only as `127.0.0.1`, `[::1]` or `localhost`. Behind your own TLS proxy or for a Prometheus scrape, list the other names in
  `PANEL_ALLOWED_HOSTS` (comma-separated).
- The CONNECT request between the agent and the relay is unencrypted. The agent and the relay must be on the same
  machine, on that agent's own network.
- The relay and the panel run as an ordinary user (65532), with capabilities dropped, a read-only root file system and a memory limit.
  `volume-owner` gives them their volumes before every start: as root, without a network, for less than a second.
- Outside a container the control socket belongs to your user, and so do your programs: an agent without a sandbox can turn the relay off
  (`relay.ctl mode off`). In the containers and with `deploy/run_agent.py` it cannot reach the socket.
- The event log keeps the newest 1 to 2 GB: at 1 GB (`events_max_bytes` in `agentflick/relay/config.yaml`) a file becomes `events.jsonl.1`,
  replacing the one before. An agent that does nothing but fill it needs about nine hours for one file. Lines that are gone
  include the audit trail of admin changes: ship them first if you need them (`PANEL_OTLP_ENDPOINT`). With `0` there is no limit, and
  `logrotate` can do it with **`copytruncate`**: the relay keeps the file open, so a rename would leave it writing to the old file.
- When the disk is full, agents reach only `trusted` hosts until there is room again
  ([why](architecture.md#one-agents-share-of-the-relay)). Watch the disk like that of any other server.

## 7. Channels the relay does not see

The relay sees only the TCP CONNECT traffic that comes to it. The production setup (`deploy/compose.yml`) puts each
agent on a network that is `internal: true`: no packet is routed out of it, so UDP, direct TCP and external DNS servers are already
closed; no extra iptables rule is needed. `internal` alone would leave this machine itself reachable (measured on Docker 29.6: a service
that listens on all addresses answered), so the networks are also `isolated`. Verify after installing:

```bash
deploy/test-firewall.sh   # names via DNS, direct UDP/DNS, HTTPS past the relay, this machine itself: all must be "closed"
```

Tested on Docker 29.6: on an internal network the embedded DNS (127.0.0.11) does not resolve external names, so the
DNS tunnel is closed; the same check reports "open" on a non-internal network. On older Docker versions the embedded
DNS may resolve external names through the host: the script reports this as "OPEN"; update Docker.

On Kubernetes, [deploy/kubernetes/agent-egress.yaml](../deploy/kubernetes/agent-egress.yaml) does the same: agent pods reach the
relay and nothing else, not even DNS (they find the relay through the Service's environment variable). Check it with
`deploy/test-firewall.sh kubernetes <namespace>`; a network plugin that ignores NetworkPolicy accepts the file and enforces nothing.
Tested on kind (Kubernetes 1.37, kindnet): every channel open without the policy, closed with it, the relay reachable. The script also tries
the pod's own node: Kubernetes lets a plugin allow that traffic whatever the policy says.

A secret that does not come over the network (a local file, an environment variable) is invisible to the relay. For an agent with private
data of its own set `gate.initial: [sensitive]` in `agentflick/relay/config.yaml` ([then build again](#other-settings)): every session starts guarded. Two other ways only add to it, because they know secrets by
their usual file names: the agent's own hook (`deploy/claude-code-hook.sh`), and a host monitor such as Falco or Tetragon running
`python -m agentflick.relay.ctl flag <agent> sensitive` when the agent opens a secret file. All of them only raise flags.

Remaining blind spots and proposed fixes: [invisible-channels.md](invisible-channels.md).
