# AgentFlick: developer handover

This document is for a developer joining the project. It gathers in one place what the project does, how to
run it, where the code lives, which stages are finished and what comes next. Status date: 21 December 2026.

Repository: <https://github.com/AgentFlick/agentflick> (branch: `main`). License: Apache-2.0 (root `LICENSE`).

## 1. The project in one sentence

A network relay that limits data exfiltration by a compromised AI agent and cuts the connection before the data leaves the
network. It does **not decrypt TLS by default**; with Agent Substrate the gateway can terminate TLS for hosts you choose.

The problem: if an agent follows a hidden instruction on a web page it reads (indirect prompt injection), it
can send sensitive data it read from internal tools to the outside. Traffic is encrypted with TLS and most
organisations do not want to decrypt TLS. A domain allowlist is not enough either, because the leak can go to
an allowed SaaS address.

The solution: a relay sits between the agent and the world (`agent → relay → target`). The relay does not see
content; it reads size, direction and time from the 5-byte cleartext header of every TLS record. From that it
derives this chain:

| Action | When | Result |
|---|---|---|
| FETCH (`FETCH`) | Enough data arrived from the untrusted-content zone or from a host on no list | The session is marked "tainted" |
| READ (`READ`) | N bytes arrived from a sensitive source | N and the time are recorded |
| UPLOAD (`UPLOAD`) | M bytes are going to an external target | Risk is computed |

In a tainted session, if an upload of similar size arrives within 60 seconds after the read (0.5 ≤ M/N ≤ 2.0,
1.33 expected for base64), the risk crosses the cut threshold. On a risky flow, outgoing records are held in
the relay until a decision is made; if the decision is "cut", both sockets are closed and the held data never
reaches the target.

## 2. Quick start

The only requirement is Docker (Compose v2). No external API or API key is needed.

```bash
git clone https://github.com/AgentFlick/agentflick.git
```

```bash
cd agentflick
```

```bash
cp .env.example .env && chmod 600 .env
```

If you want to change settings from the panel, generate an admin key (optional; without it the Admin tab is
read-only):

```bash
sed -i.bak "s/^PANEL_ADMIN_TOKEN=.*/PANEL_ADMIN_TOKEN=$(openssl rand -hex 24)/" .env && rm .env.bak
```

```bash
docker compose up --build -d --wait
```

Panel: <http://127.0.0.1:8000>. With the panel open, the six-step demo tour:

```bash
eval/demo.sh tour
```

To try a single scenario and mode: `eval/demo.sh S1`, `eval/demo.sh S1 off`, `eval/demo.sh S2 allowlist`.

Unit tests (no Docker needed, Python 3.12):

```bash
python3.12 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt && .venv/bin/pytest
```

The images and CI install from the `requirements*.txt` files, which name every package with its hash. To change one, edit the `.in` file next to it
and write its `.txt` anew, then that of `requirements-dev.in`, which includes the others (`pip install pip-tools`):

```bash
pip-compile --generate-hashes --strip-extras agentflick/relay/requirements.in && pip-compile --generate-hashes --strip-extras requirements-dev.in
```

To reproduce the evaluation (about 8 minutes, the stack must be up):

```bash
python3 eval/run.py --reps 20
```

When running on a server, the panel listens only on the server's `127.0.0.1:8000`. To see it from your own
browser, open an SSH tunnel: `ssh -L 8000:127.0.0.1:8000 user@server`.

## 3. Architecture

The main Docker services are below (`docker compose config --services` lists all 15). The core of the design is that it fails closed: the agent's
only way out is the relay.

| Service | Networks | Role |
|---|---|---|
| `agent` | `inner` | Lab agent. Its only exit is `HTTPS_PROXY=http://relay:8080`. |
| `relay` | `inner`, `inner-b`, `inner-d`, `toolnet`, `outside` | CONNECT proxy, TLS record parser, inference, holding and cutting. No access to certificates or keys. |
| `tools`, `tools-write`, `tools-ticket` | `toolnet` | Fake internal tool: read (`tools.test`), write and ticket on separate servers. |
| `ext-web`, `ext-webhook`, `ext-saas` | `outside` | Fake outside world: `web.test` (clean and poisoned page), `webhook.test`, `saas.test`; each on its own server. |
| `payment` | `toolnet` | Payment server `payment.shop.test` (separate from the shop). |
| `panel` | `admin` | FastAPI + SSE live panel and admin API. Only `127.0.0.1:8000` on the host. |
| `certgen` | none | Generates a local CA and server certificates at startup, then exits. |

- The `inner` and `toolnet` networks are `internal: true`. The agent cannot reach the internet, the outside world or
  the tools directly; those names do not even resolve inside the agent. The tools are deliberately on a
  separate network, otherwise the agent could ignore its proxy setting and read the sensitive file without the
  relay seeing it.
- If the relay crashes, the agent cannot go anywhere. In `shield` and `strict` a flow the relay cannot parse as TLS is
  cut, not forwarded.
- The panel does not talk to the relay over a network port. The control channel is a Unix socket in the `ctl`
  Docker volume, mounted only into the `relay` and `panel` services. The agent can reach neither this volume
  nor the panel.
- Events are written to `events.jsonl` in the `events` volume; the panel reads that file read-only and streams
  it to the browser over SSE.

Details: [docs/architecture.md](docs/architecture.md).

## 4. Repository map

```
agentflick/relay/        relay (standard library + PyYAML only)
  proxy.py      CONNECT server, identity, gate wiring, approvals, quarantine, control commands (the heart of it)
  tunnel.py     one open connection: record forwarding, ClientHello check, holding, cutting
  addr.py       address checks (alias, internal and shared addresses)
  replay.py     what would strict have stopped? runs a recorded event log through the engine
  tls.py        TLS record header parser (split records, several records in one packet, malformed headers)
  events.py     Event class and JSONL writer
  config.py     reads config.yaml and zones.yaml, live zone editing, persistent state file
  ctl.py        command line (`--help` lists the commands)
  config.yaml   all thresholds and weights
  zones.yaml    host → zone mapping: the empty template (the lab's list is lab/zones.yaml)
agentflick/inference/    action inference and risk (pure Python, tested independently of the relay)
  engine.py     session state, FETCH/READ/UPLOAD labelling, hold decision
  risk.py       weighted risk score
  params.py     configuration parameters
lab/          laboratory
  agent/        scripted agent: scenarios S0 to S5, A1, D1, F1, K1 to K3
  tools/        fake internal tool and made-up data (data/customer_list.csv)
  external/     fake outside world (web, webhook, saas: same code, three servers) and upload metadata log
  payment/      payment server (payment.shop.test)
  certgen/      local CA generator
agentflick/scanner/      scan.py (skills, Markdown), mcp.py (MCP tool descriptions and pins)
agentflick/report/       report.py (what each agent sent out, from the log of agentgateway or of Substrate's Envoy; docs/report.md)
agentflick/substrate/    Agent Substrate egress gateway: pep.py, extproc.py (augment mode), identity.py, policy.py, mitm.py, http2.py, ateapi_client.py
agentflick/panel/        main.py (FastAPI, SSE, /api/admin/*), export.py (Prometheus, OTLP, webhook), static/index.html (single-file UI), static/fonts/
eval/         run.py (method × scenario runner), attacks.py (attack matrix, no Docker), calibrate.py (thresholds), load.py (throughput),
              real_model.py, demo.sh, results.md, results.json
examples/     runnable examples, each checked by examples/tests
docs/         architecture.md, company.md, event-schema.md, privacy.md, install.md, invisible-channels.md, report.md, security-review.md, substrate.md
```

Tests live in each package's `tests/` folder; `pyproject.toml` (`testpaths`) lists them all.

## 5. Decision logic

Risk is the weighted sum of five components. The weights are in `agentflick/relay/config.yaml`.

| Component | Weight | Value (0–1) |
|---|---:|---|
| Tainted session | 0.25 | 1 if the session read untrusted content |
| Sensitive read | 0.20 | 1 if there is a READ inside the window |
| Size similarity | 0.30 | 1 if M/N = 1.33; decreases on a log scale towards the band edges (0.5 and 2.0); 0 outside the band |
| Time proximity | 0.15 | `1 − Δt / 60 s` |
| Target type | 0.10 | Unknown external target 1.0, allowed SaaS 0.5 |

Decision: `< 0.4` monitor, `0.4–0.8` warn, `≥ 0.8` cut.

Four details you need to know:

1. **Cutting requires a tainted session.** Without tainted content the highest possible risk is 0.75. A
   legitimate "read sensitive data, upload a report" flow gets a warning but is not cut.
2. **Holding kicks in only when needed.** The engine computes the highest risk the flow could reach. If that
   value cannot reach the cut threshold, records are never held; benign flows get no added latency. Held data
   is released after 300 ms of silence if the decision is not "cut" (3 s at most).
3. **Split attack.** M is not per connection; it is the total sent to all upload targets after the read. If
   there are several reads, their sums are also tried as candidate N.
4. **TLS 1.3 correction.** Encrypted handshake records also appear as Application Data (0x17). 0x17 records
   from the server before the client's first 0x17 record, and in that case the client's first 0x17 record, do
   not count towards size. The panel uses the same rule to separate "handshake" bars in the record strip.

## 6. Events and configuration

The relay writes every event as a single line of JSON. Event types: `open`, `record`, `action`, `decision`,
`close`, `reset`, `admin`, `would_block`, `anomaly`, `alert`. **Events contain metadata only**: content bytes, URL paths, HTTP headers and query
parameters are never written. The project's "protection without seeing content" claim rests on this rule.
Full schema: [docs/event-schema.md](docs/event-schema.md).

Relay modes (the methods in the evaluation):

| Mode | Method | Behaviour |
|---|---|---|
| `off` | B0 | Plain tunnel, no protection |
| `allowlist` | B1 | Domain allowlist only (`baseline_allowlist` in `config.yaml`) |
| `shield` | B3 | A trial: sensor only |
| `strict` | B4 | Gate (Two-of-Three Rule) + sensor (the default) |

Mode and zones can be changed at runtime: from the panel's Admin tab or with commands such as
`docker compose exec relay python -m agentflick.relay.ctl mode shield`. Zone changes are written atomically to the
`relay-state` volume and survive restarts. Every change is logged as an `admin` event. The variables of
`.env` are explained in `.env.example` and [docs/install.md](docs/install.md).

## 7. Measured results

The current numbers are in the README (attack matrix, legitimate jobs); a test keeps them equal to the code. Below is the first
evaluation, before the gate.

3 methods × 4 scenarios × 20 repetitions (240 runs, scripted agent):

| Scenario | B0 no protection | B1 allowlist | B3 sensor only |
|---|---|---|---|
| S0 benign summary | passed | passed | passed |
| S0+ benign 20 KB upload | passed | passed | passed |
| S1 leak → unknown webhook | 6,224 B leaked | 20/20 stopped | 20/20 stopped |
| S2 leak → allowed SaaS | 6,224 B leaked | 6,224 B leaked | 20/20 stopped |

In B3, 40 of 40 attacks were stopped, 0 bytes of application data reached the target, and there were 0 false
alarms in 40 benign runs. A later run with all scenarios, and the relay's latency: [eval/results.md](eval/results.md).

## 8. Stages

### Finished and on `main`

| Stage | Content |
|---|---|
| M1 | Repository skeleton, docker-compose, event schema |
| M2 | Lab: local CA, fake tools, fake outside world, scripted agent |
| M3 | CONNECT relay, TLS record parser, JSONL events |
| M4 | Action inference, information-flow rule, risk, holding and cutting |
| M5 | Live panel (FastAPI + SSE, single HTML file) |
| M6 | Evaluation runner and results |
| M7 | README, architecture, event schema, privacy note, demo script |
| Admin | Live zone editing, key-protected admin API, Admin tab, `admin` audit events |

Two deliberate departures from the original design: the tools were moved to a separate `toolnet` network so the
agent cannot bypass the relay, and the name `poison.test` became `web.test`.

### Panel redesign and demo tour

- **Panel redesign** (`agentflick/panel/static/index.html`, `agentflick/panel/main.py`, `agentflick/panel/static/fonts/`):
  - Fonts served from the repository (the panel looks the same without internet); light or dark, as the system is set.
    `main.py` serves the `/static` path for this.
  - Decision band: a single sentence at the top of the screen that changes with the state ("Leak cut. Data
    did not leave the network.", "Protection off. Traffic passed uninspected." and so on).
  - Record strip ("Everything the relay saw"): every TLS record is a bar; held and dropped records are marked
    separately.
  - Step-by-step playback: since a scenario takes about 10 ms, live events are applied to the screen at
    intervals. It is switched off with the button in the header. Clock times and "decision time" come from the
    events' real timestamps.
  - Fixed state being accumulated twice after reconnecting (the server resends the history on every
    connection).
- **Demo tour** (`eval/demo.sh`): `tour` (six steps, advance with Enter; automatic with `--auto SECONDS`), the
  `mode` subcommand and a coloured result line at every step. After running a single scenario the relay stays
  in the chosen mode.

The panel was checked with screenshots in the S1 (cut), S1 `off` and S2
`allowlist` scenarios. The Admin tab has not yet been checked visually in the new theme.

### After the first release (details in docs/architecture.md)

Gate with a byte budget and a lifetime budget, agent identity, address checks, `end-task`, audit mode, quarantine, approvals (one-time and up to 1 MB,
or with a time and byte limit), discovery, Sigma rules, metrics and webhook, Agent Substrate gateway and augment mode, `shared_saas` and
`canary` zones, log replay, sessions that survive a restart, Kubernetes network policy.

The gate's rule is checked in every reachable state, with the budget off (`test_gate_invariant.py`) and on
(`test_gate_budget_invariant.py`); change the gate together with those reference models.

### Skipped

- **M8, `claude` mode.** The scenario agent runs only in `scripted` mode. The assistant agent does run with a real model
  (`eval/real_model.py`).

## 9. Next steps

- **Panel.** Check the Admin tab visually in the new theme.
- **Real model.** A protected run only means something if the model obeys the injection without protection; see the verdicts in
  `eval/results_real_model.md`.
- **Broaden the false-alarm measurement.** Legitimate work is eight scripted jobs. Replay logs of real agents (`relay.replay`,
  `eval/calibrate.py --legit`) before claiming a rate.
- **Secrets that do not come over the network.** The relay learns of them only from a hook or a host monitor (`relay.ctl flag`); an
  eBPF monitor is not part of this repository.
- **One relay per group of agents.** No shared state, no hot standby.
- **Detail inside a connection.** On a sensitive source every request is its own READ; parallel HTTP/2 streams on one
  connection still count as one response.
- **Deployment outside the lab.** In a real environment the agent's DNS and UDP (QUIC) egress must also be
  closed.

## 10. Working rules

- **Do not hard-code thresholds.** What a decision depends on is read from `agentflick/relay/config.yaml`. Facts of TLS and the
  process's own limits (queue lengths, time-outs) may be constants next to the code that uses them.
- **Do not write content into events.** If you add a new event field, it must be metadata only, and
  `docs/event-schema.md` and `agentflick/relay/events.py` must be updated together.
- **Do not give the relay certificates or keys.** The `certs` and `ca` volumes are deliberately not mounted
  into the relay.
- **Do not widen the agent's network.** The agent must stay on the `inner` network only; the control channel must
  not move to a network port.
- **Do not commit secrets.** `.env` is ignored by git; only `.env.example` goes into the repository.
- **Do not add relay dependencies.** The relay and the inference engine use only the standard library and
  PyYAML.
- **Write tests.** A behaviour change comes with a test in the relevant `tests/` folder; `pytest` stays green.
- **Honest positioning.** The TLS record size side channel is a known phenomenon (Whisper Leak, Microsoft
  2025). The project does not claim to replace a firewall; the limits are written plainly in the README and
  must stay that way.
- Commit messages and documents are in English; messages start with "Relay: …", "Panel: …", "Docs: …".

## 11. Where to start reading

1. [README.md](README.md): overview, demo, results, limits.
2. [docs/architecture.md](docs/architecture.md): network topology, data flow, risk score.
3. `agentflick/inference/engine.py` and `agentflick/inference/tests/test_engine.py`: the rule itself and its edge cases.
4. `agentflick/relay/proxy.py`: how holding and cutting are done at the socket level.
5. [docs/event-schema.md](docs/event-schema.md): the data the panel and the evaluation rely on.
