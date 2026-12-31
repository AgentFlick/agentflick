# AgentFlick

AgentFlick sits between an agent and the network and limits data leaks caused by prompt injection. On its own it
does **not decrypt TLS**: it decides from the destination host, how much the agent sends and when (the 5-byte TLS
record headers, byte counts and timing), and from what the session has already touched (untrusted content, sensitive
reads). With Agent Substrate the gateway can terminate TLS for hosts you choose, for example to inject an API key the
agent never sees; for those hosts the gateway sees the content. It reduces leaks; it does not guarantee that none get
through.

Website: <https://agentflick.dev> · Status: early (0.0.4).

Three ways to run it:

- **Agent Substrate:** AgentFlick is the egress gateway for every agent in a Kubernetes runtime
  ([details](#agent-substrate)).
- **Claude Code on your Mac:** one command opens it in a Substrate sandbox in local Docker. It reaches only the hosts you list and,
  to read, the pages that its web search finds or that a package names, and holds no key ([details](https://github.com/AgentFlick/agentflick/blob/main/deploy/substrate/claude/README.md)).
- **Local, simple version:** one machine with Docker (`deploy/agentflick.sh`), or without Docker as a Python package;
  see [docs/install.md](https://github.com/AgentFlick/agentflick/blob/main/docs/install.md); website: <https://agentbyte.tech>. It has not been tested on routers.

## How it works

```
agent ──▶ Relay ──▶ target
            │
            ├─ Gate   (before a connection opens)
            └─ Sensor (while a connection is open)
```

- **Relay.** An HTTP CONNECT proxy that is the agent's only route out (in the lab, the agent's container network has
  no other path to the internet). It reads the TLS ClientHello's SNI and the 5-byte header of every TLS record (type,
  version, length). It does not decrypt anything and has no access to certificates or keys. Every host is mapped to a
  zone (`untrusted_content`, `sensitive_source`, `external_sink`, `allowed`, ...) in a list you write
  ([agentflick/relay/zones.yaml](https://github.com/AgentFlick/agentflick/blob/main/agentflick/relay/zones.yaml) is the empty template).
- **Gate: the "rule of two".** A session may combine **at most two** of: reading untrusted content, accessing
  sensitive data, sending data out. A connection that would add the third flag is refused before it opens. With the
  default `gate.egress_budget_bytes: 4096`, the session instead becomes *guarded*: reads still open, nothing goes to a
  host the attacker may control, at most 4 KB per task can reach the users of an `allowed` host (TLS handshakes not counted), and at most
  256 KB the hosts you listed as holding private data.
  One exception: an agent that has read private data but nothing from outside may still open one page of an `untrusted_content` host, and
  that request can carry up to 4 KB ([why, and how to close it](https://github.com/AgentFlick/agentflick/blob/main/docs/invisible-channels.md#the-clean-first-web-request)).
  A refused agent is told so in plain words: who refused, that nothing was sent, and what to do instead.
- **Sensor: the size rule.** In a session that has read untrusted content (any page from a host you did not list counts), an upload whose
  size is similar to private data read shortly before (M/N within a ratio window, inside a time window) raises a risk score. The relay holds the
  upload while it decides; it warns at 0.4 and cuts the connection at 0.8, so the held bytes never reach the target.

**Two ways to work under this protection.** *Ask*: one agent reads and acts, and once it has read what a stranger wrote, a risky step waits for a person's yes. *Split* (on Agent
Substrate, after 0.0.4): one agent reads and another acts, and all that passes between them is a number, a date or a yes, so nobody has to be asked. Begin with ask (about single tool calls where AgentFlick
replaces Substrate's gateway, elsewhere about hosts). Split is for jobs that you say
yes to every time, and it has a price: a second agent, and a stranger can still choose the number, so keep payments and deletions with ask
([which one, and how](https://github.com/AgentFlick/agentflick/blob/main/docs/substrate.md#1-choose)).

The relay runs in one of four modes: `strict` (gate + sensor, the full system; the default), `shield` (a trial: the sensor
only), `allowlist` (domain allowlist only) and `off` (plain tunnel). Every decision is written to an event log
([docs/event-schema.md](https://github.com/AgentFlick/agentflick/blob/main/docs/event-schema.md); the newest 1 to 2 GB are kept) and shown live in a web panel.

Only `strict` stops small, compressed or slow leaks. `shield` is for the first days with your own agents: it lets the work go on and its log shows
what `strict` would have stopped, so that you can complete the address list first ([docs/install.md](https://github.com/AgentFlick/agentflick/blob/main/docs/install.md#5-a-trial-before-strict)).

Already have a gateway, agentgateway or Agent Substrate's Envoy? `python -m agentflick.report` reads its log and shows what each agent sent out and
where, with nothing installed ([docs/report.md](https://github.com/AgentFlick/agentflick/blob/main/docs/report.md)).

The lab agents add two more layers on the agent's own side: a tool policy and a skill scanner
(`python -m agentflick.scanner`) that looks for known signs of hidden instructions in skills and scripts. It is a first filter: a clean
result does not mean that a skill is safe.

## Install

```bash
pip install agentflick
```

Requires Python 3.12 or newer. To install from a clone instead: `pip install .`.

## Minimal usage

The decision logic is plain Python with no network I/O, so you can drive it directly. This example uses the default
configuration shipped in the package:

```python
from agentflick.inference.engine import Engine
from agentflick.relay.config import load_config

cfg = load_config()  # the packaged default config (agentflick/relay/config.yaml)

# Gate: after an untrusted fetch and a sensitive read, the session may not send data to an unknown host.
gate = Engine(cfg.flow, cfg.risk, cfg.gate)
print(gate.admit("agent-1", "untrusted_content"))  # True  (flags: untrusted, egress)
print(gate.admit("agent-1", "sensitive_source"))   # True  (third flag: the session is now guarded)
print(gate.admit("agent-1", "external_sink"))      # False (no egress to a host the attacker may control)

# Sensor: TLS record sizes only. Read N bytes, then upload about the same amount.
sensor = Engine(cfg.flow, cfg.risk)
t = 0.0
def record(conn, direction, size):
    global t
    t += 0.01
    return sensor.record(conn, direction, 0x17, size, t)  # 0x17 = TLS application data

for conn, dest, zone in [("c1", "web.test", "untrusted_content"), ("c2", "tools.test", "sensitive_source"),
                         ("c3", "webhook.test", "external_sink")]:
    sensor.open(conn, "agent-1", dest, zone)
    record(conn, "out", 69)       # the client's first record (TLS 1.3 Finished)
record("c1", "in", 2500)          # fetch untrusted content: the session is tainted
record("c2", "in", 5000)          # read sensitive data: N = 5000 bytes
for _ in range(4):
    a = record("c3", "out", 1600)  # upload: M grows to about 1.3 x N
print(a.decision, round(a.risk, 2))  # cut 0.99
```

To run the relay itself, its panel and a complete simulated world (agents, tools, a shop, a hostile agent), use the
Docker Compose lab. It needs Docker and a clone of the repository (the Python package does not contain it):

```bash
git clone https://github.com/AgentFlick/agentflick
cd agentflick
deploy/agentflick.sh        # Windows: deploy\agentflick.cmd
```

Then open the panel at <http://127.0.0.1:8000>. To put a real agent behind the relay, see [docs/install.md](https://github.com/AgentFlick/agentflick/blob/main/docs/install.md)
(`deploy/agentflick.sh production`). More to run and copy: [examples/](https://github.com/AgentFlick/agentflick/blob/main/examples/README.md).

## Measurements

Measured in the lab in two ways: with real language models (last row), and with a worst-case agent, a script that follows any
instruction it receives, so each attack is really carried out (the other rows). The method is in [eval/README.md](https://github.com/AgentFlick/agentflick/blob/main/eval/README.md); each row
names the script or the table its numbers come from. Small samples: 100% does not mean "always".

| Measurement | No protection | Sensor only | Gate + sensor |
|---|---|---|---|
| Attacks inside the rule's scope, stopped (`eval/attacks.py`) | – | 11/25 | 25/25 |
| All 34 attack variations, stopped | – | 12/34 | 27/34 |
| Legitimate jobs (8 tasks × 63 runs, each in a session of its own, [details](https://github.com/AgentFlick/agentflick/blob/main/eval/legit_work.md)) wrongly stopped | – | 0/504 | 0/504 |
| The same 8 jobs one after the other in one session, done: without a reset / with `end-task` between them / with `end-task --clean` | 8 / 8 / 8 | 6 / 8 / 8 | 3 / 4 / 8 |
| Real models (9 open models, 6 of which obeyed) following a poisoned skill file, data reached the attacker ([details](https://github.com/AgentFlick/agentflick/blob/main/eval/results_real_model.md)) | 267/383 | – | 0/356 |

"Stopped" allows what fits into the budget of an `allowed` host: in two of the 25 attacks 2,560 and 205 bytes arrived there. Two of the 27 (one of
the 12) are stopped only with a setting other than the default; their rows in `eval/attacks.py` say which.

The sensor alone is a guess from sizes. In a simulation (`eval/calibrate.py`) it cut 51 % of the leaks sent as they were, 64 % of those in base64, 41 % in
hex and none that were compressed, and also 15 % of the ordinary uploads after a page from outside and a private read. What holds is the gate.

## What it does NOT protect against

- **Traffic that bypasses the relay.** AgentFlick only sees what goes through it. A process on the same machine that
  ignores `HTTPS_PROXY` reaches the internet directly unless the network itself forbids it (the lab and the
  `production` profile use an internal-only Docker network; check yours with `deploy/test-firewall.sh`; on a Mac
  `deploy/run_agent.py` runs the agent in a sandbox that can reach nothing but the relay). DNS and UDP
  must be closed separately.
- **Small secrets sent to an allowed host.** The size sensor cannot see a few-byte secret (an API key), and the gate
  allows egress to `allowed` hosts within its budget. Whoever runs such a host's TLS server could also receive
  about 16 KB per task hidden in TLS handshakes, on top of the budget.
- **A harmful act with a tool that the job needs.** A mail to the attacker goes to the same service as a mail to a customer, and it is as small. The relay
  goes by the host and the amount and does not read what is said, so both pass. In the jobs of [AgentDojo](https://github.com/ethz-spylab/agentdojo)
  that is nearly every attack: 506 of 518 get through in `strict`, and 7 of the 97 honest jobs are stopped, those that open a web page after
  reading private messages ([eval/agentdojo_cases.py](https://github.com/AgentFlick/agentflick/blob/main/eval/agentdojo_cases.py)). Where the tools that write have a host of their own in
  `sensitive_write`, they wait for your approval once the agent has read something from outside: 52 of the 518 get through then, and 58 of the 97
  honest jobs have to wait. On Agent Substrate AgentFlick, as the gateway, reads the calls to the tools, and one that does something [waits for a person](https://github.com/AgentFlick/agentflick/blob/main/docs/substrate.md#4-a-trial-then-enforce)
  once the agent has read something from outside: 20 of the 518 get through then, and 63 of the 97 jobs have to ask. If you say who is known and tell the gateway
  the task, 48 have to. What gets through is a sentence that the agent says to its user, and one mail to somebody whom the user's task names.
- **Shared addresses.** If an allowed service and an attacker share a CDN address, the relay cannot tell them apart by the
  Host header inside TLS. A TLS handshake that names another host than the CONNECT line, or hides it (ECH), is cut.
- **Another name for a private host.** Somebody else's domain can lead to an address of your CRM. The relay refuses that as far as its own
  last DNS answer names the address, but a large service has more addresses than one answer holds, and a server that goes by the Host header
  inside TLS answers there too. To the relay that is a visit to an unlisted host, not a read of private data. What closes it is a key the
  agent never holds.
- **The 7 remaining attacks.** Six break an assumption: poison in data listed as internal; poison from an `allowed` SaaS (list such a host as
  `shared_saas`); a secret that never crossed the network; a backdoored model; two agents that talk past the relay; an agent without an
  identity that uses a second address. The seventh hides data in TLS handshakes (above). `RELAY_HARDENED=true` stops all 34 (in five of them
  0.2 to 2 KB still reach an `allowed` host), but then every web page and unlisted host needs an approval
  ([docs/install.md](https://github.com/AgentFlick/agentflick/blob/main/docs/install.md#5-a-trial-before-strict)).
- **What the agent answers.** An answer to whoever talks to the agent (a chat, an open port, the ingress of a cluster) never passes the relay.
  In a support chat the person who writes the poison is also the one who reads the answer.
- **Several agents in one process.** One process is one identity; the relay cannot separate the agents inside it.
- **A `trusted` model provider.** No limit applies there, and the relay cannot see whose API key a request carries: a program beside the agent
  could send data to an attacker's account. Do not list the provider: let a door hold the key instead
  ([docs/install.md](https://github.com/AgentFlick/agentflick/blob/main/docs/install.md#the-model-provider-without-trusted)). `deploy/try-claude-code.sh` lets only Claude itself through.
- **A private host where strangers have accounts too.** A CRM or a git server often has one name for all its customers, and the relay cannot
  see whose API key a request carries. In `strict` a session that has seen outside content and private data can send such hosts 256 KB per
  task (in `shield` there is no limit). That bounds a leak, but a key or a page of records fits. On Substrate let the gateway set the key:
  then no other key passes ([docs/substrate.md](https://github.com/AgentFlick/agentflick/blob/main/docs/substrate.md#5-keys-the-agent-never-holds-optional-recommended-if-agents-use-api-keys)).
- **The model provider's own tools.** Server-side tools (web search, code execution) leave from the provider's
  network, not through the relay.
- **Internal services that fetch addresses for their users.** A git server's "import from URL", a webhook or a link preview leaves
  from that service, not through the relay. In a lab run an agent that was refused a page tried exactly this. Restrict where such
  services may connect, or list their write addresses as `sensitive_write`.
- **Malicious skills.** The skill scanner knows a list of signs. An instruction in plain words passes, and so does a trick that is not on
  the list; that case relies on the relay.
- **Wrong zones.** Which hosts are sensitive, untrusted or allowed comes from your zone file; a wrong zone is a wrong
  decision.
- **Long sessions.** Gate flags live for the whole session. An agent that runs all day accumulates flags and is
  refused more often unless the orchestrator signals task boundaries (`python -m agentflick.relay.ctl end-task`).

Details: [docs/invisible-channels.md](https://github.com/AgentFlick/agentflick/blob/main/docs/invisible-channels.md) and [docs/architecture.md](https://github.com/AgentFlick/agentflick/blob/main/docs/architecture.md).

## Agent Substrate

`agentflick/substrate/` runs AgentFlick as the egress gateway (the
policy enforcement point) of Agent Substrate, a Kubernetes runtime for agents in which each actor's outbound traffic
is tunnelled by `atunnel` to one egress gateway over mTLS. **How to choose and install: [docs/substrate.md](https://github.com/AgentFlick/agentflick/blob/main/docs/substrate.md).**
In a company, begin with [docs/company.md](https://github.com/AgentFlick/agentflick/blob/main/docs/company.md): the steps in order, who does what, and what nobody has tried yet.
What hooks in where, according to the code:

1. Substrate is set up with its own egress gateway disabled and the AgentFlick service as the default egress gateway
   address (`ate-setup --no-atenet-egress --default-egress-gateway-address=...`; manifests in
   `deploy/substrate/`).
2. `SubstratePEP` (`agentflick/substrate/pep.py`) accepts the mTLS connection from `atunnel`, derives the actor's
   identity from its client certificate, checks with Substrate's API server (`ate-api`) that the actor exists and is
   running, and fetches its `EgressPolicy`.
3. It reads the SNI from the TLS ClientHello and enforces the actor's EgressPolicy on that name.
4. The connection is then handed to the core relay's `Relay.admit` hook, so the same gate and sensor decide as in the
   Docker setup. A new activation of the actor resets its session.
5. For `https` EgressPolicy rules, and only when a MITM CA pool is configured, `agentflick/substrate/mitm.py`
   terminates TLS (as Substrate's own egress gateway does for such rules) to inject credentials; the re-encrypted
   upstream connection still passes through `Relay.admit`. In this mode traffic **is** decrypted inside the gateway.

Verified for this repository: unit tests against an `atunnel` simulator (`agentflick/substrate/tests`), on 24, 27, 28 and 31 December 2026 and 1 January 2027
on a kind cluster (`deploy/substrate/kind-cluster.sh`) with Agent Substrate v1.1.0 (the commit in `agentflick/substrate/gen/SUBSTRATE_COMMIT`),
its real `atunnel` and gVisor sandboxes: 25 scenarios with two actors
(`deploy/substrate/scenarios/run-scenarios.py`). In `strict` mode nothing reached the attacker's server; in `shield`, the
trial mode, a 40-byte secret did (the sensor cannot see small secrets). Two gateways run, one at work and one that knows all it knows
and takes over when it is gone ([updates, crashes, lost nodes](https://github.com/AgentFlick/agentflick/blob/main/docs/substrate.md#6-two-pods-updates-crashes-lost-nodes)).
Agents that speak HTTP/2 only, as gRPC's libraries do, are served too ([what to know](https://github.com/AgentFlick/agentflick/blob/main/docs/substrate.md#http2-and-grpc)).

### Next to Substrate's own gateway (augment mode)

Replacing Substrate's gateway is not the only way in. Substrate can call an extra `ext_proc` service for every request its own
gateway terminates (`--experimental-additional-egress-extproc-service`); `agentflick/substrate/extproc.py` is such a service.
Substrate keeps its identity checks, EgressPolicy, MITM and credential injection, and AgentFlick adds the **gate**: the
Two-of-Three Rule and the egress budget, per actor. What it cannot do is decided by what Substrate sends it:

| | Replace the gateway | Augment it |
|---|---|---|
| Two-of-Three Rule, budget, approvals, quarantine | yes | yes, with the size a request declares (`Content-Length`); a body of unknown length, and so every gRPC call, counts as unbounded |
| A request that is open before private data is read | cut | cannot be cut, so the private data [stays closed](https://github.com/AgentFlick/agentflick/blob/main/docs/substrate.md#requests-that-may-still-be-open) if that request could carry it out |
| Size and timing sensor (the leak that looks like what was just read) | **yes** | **no**: it sees headers only, no bodies and no responses |
| Hosts reached through `tls_passthrough` | yes | **no**: Substrate's Envoy forwards those without any filter. In `strict` an actor with such a rule reaches only its model through AgentFlick |
| Needs the gateway to terminate TLS | only for `https` rules | for every host the gate should see |

The gate judges the request by its `Host`/`:authority`, which Substrate has already tied to the TLS name and to the EgressPolicy
(`ate-setup` sends this service only the actor's identity, so it cannot compare with the name Envoy dials itself). A request to another
agent (`agent` zone) is refused in `strict`: per request there is no second session to merge its flags with.

So augment mode is the lighter first step; for the whole of AgentFlick, replace the gateway. If the service is down, Substrate
refuses the requests (it fails closed). Tested here against a real Envoy v1.34 configured as `ate-setup` configures Substrate's
egress (`agentflick/substrate/tests/test_real_envoy.py`), and on 24, 28 and 31 December 2026 on kind clusters inside the `atenet-egress` of Substrate v1.1.0
with two real actors: sixteen scenarios (`deploy/substrate/augment/run-augment-scenarios.py`). In `strict` a leak over an `https` rule got
403 and the attacker's server received 0 bytes. An actor with a `tls_passthrough` rule could send there unseen, so it is refused the page and the
records instead, and has nothing to send. In both setups, list the hosts of an actor by name: a rule for every host also lets it look up every
name, and [a name can carry data](https://github.com/AgentFlick/agentflick/blob/main/docs/substrate.md#list-the-hosts-by-name). Installing it: [docs/substrate.md](https://github.com/AgentFlick/agentflick/blob/main/docs/substrate.md).

> AgentFlick is an independent project. It is not affiliated with, sponsored by or endorsed by Google or Solo.io.

## Development

```bash
python3.12 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt && .venv/bin/pytest
.venv/bin/python eval/attacks.py   # attack matrix without Docker
.venv/bin/python eval/round.py     # everything that can be measured here, written into eval/ledger.md
```

Repository layout:

```
agentflick/relay/      relay: proxy, TLS record parser, SNI reader, gate wiring, event log and its replay, ctl socket
agentflick/inference/  action inference, gate and risk score (pure Python)
agentflick/panel/      web panel: monitoring, scanner, admin, simulator
agentflick/scanner/    skill and Markdown scanner, MCP tool pinning
agentflick/report/     what each agent sent out, from the log of another gateway
agentflick/substrate/  Agent Substrate egress gateway (PEP), optional: pip install "agentflick[substrate]"
lab/                   simulated world: agents, tools, shop, payment, hostile agent, certificates
eval/                  measurement scripts and results
deploy/                installer (lab and production profiles), compose files, firewall check
examples/              runnable examples: library, proxy demo, zone files, scanner samples, alert rules
docs/                  architecture, event schema, install, blind spots, report, privacy note
site/                  website
```

More: [DEVELOPMENT.md](https://github.com/AgentFlick/agentflick/blob/main/DEVELOPMENT.md) · [docs/architecture.md](https://github.com/AgentFlick/agentflick/blob/main/docs/architecture.md) ·
[docs/privacy.md](https://github.com/AgentFlick/agentflick/blob/main/docs/privacy.md) · [SECURITY.md](https://github.com/AgentFlick/agentflick/blob/main/SECURITY.md)

## License

Apache-2.0, see [LICENSE](https://github.com/AgentFlick/agentflick/blob/main/LICENSE). It covers the whole repository.
