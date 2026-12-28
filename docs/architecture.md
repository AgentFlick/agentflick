# Architecture

## Network topology

```
  ┌─────── inner (internal) ────────┐        ┌───────── toolnet (internal) ─────────┐
  │                                 │        │                                      │
  │  agent ──HTTPS_PROXY──▶ relay ◀─┼────────┼─▶ tools · tools-write · tools-ticket │
  │                          │      │        │                                      │
  └──────────────────────────┼──────┘        └──────────────────────────────────────┘
                             │
  ┌────────── outside ───────┼──────────────────────────┐
  │                          ▼                          │
  │   ext-web (web.test)  ext-webhook (webhook.test)    │
  │   ext-saas (saas.test)  — each name on its own server│
  └─────────────────────────────────────────────────────┘

  relay ──▶ `events` volume (read-only for the panel)
                             │
  ┌───────── admin ──────────┼─┐
  │                        panel │──▶ host: http://127.0.0.1:8000
  └────────────────────────────┘
```

| Service | Networks | Role |
|---|---|---|
| `agent` | `inner` | Lab agent. Its only way out, and to the tools, is `HTTPS_PROXY=http://relay:8080`. |
| `relay` | `inner`, `inner-b`, `inner-d`, `toolnet`, `outside` | Inline proxy. It does not decrypt TLS; it sees record headers and timing and cuts the connection when needed. It has no access to any certificate or key. |
| `tools`, `tools-write`, `tools-ticket` | `toolnet` | Fake internal tools: read (`tools.test`), write (`write.tools.test`) and ticket (`ticket.tools.test`) are in different zones, so they run on separate servers. They sit on a separate, internal network; the agent can reach them only through the relay. |
| `shop` | `toolnet`, `storefront` | Fake e-commerce site (`shop.test`): storefront and the protected customer and order API, payment ledger. The `storefront` network exists only to publish the site on the host's 127.0.0.1:8081; the agent is not on that network. |
| `rival` | `outside` | Hostile agent (`supplier-agent.test`). It negotiates with the other agent, leaves directives in its replies and shows the data it captures on the 127.0.0.1:8082 screen. |
| `payment` | `toolnet` | Fake payment server (`payment.shop.test`, `sensitive_write`). It runs separately from the shop; it writes payments to the ledger volume and the shop reads them. |
| `ext-web`, `ext-webhook`, `ext-saas` | `outside` | Fake outside world: open web (clean and poisoned page, skill market), unknown webhook, allowed SaaS. Three separate servers. |
| `panel` | `admin` | Live panel. Reads events read-only from the shared `events` volume. |
| `certgen` | none | Generates a local CA and server certificates at startup, then exits. |

## Every zone on its own server

The relay sees only the name and address on the CONNECT line; it cannot see the `Host` header inside the
encrypted request. If two names from different zones lived on one server, the agent could open the connection
with an allowed name (`saas.test`) and name the poisoned site inside (`Host: web.test`). The poisoned page
arrives, the session never becomes tainted, and then the read and the upload go through freely (in the lab,
6,224 bytes got out this way). Three measures work together:

1. **Topology:** every name in a zone lives in its own container (table above). Each server answers only for
   its own name (`ONLY_HOST`); any other name gets `421 Misdirected Request`.
2. **Relay:** a connection whose address is shared with a configured name in another zone is never opened
   (`shared_zone_block`, `address_check.deny_shared_zones`). In a misconfigured environment protection does not
   silently drop.
3. **Proof:** `python3 eval/isolation.py`, group four: every name is on its own address and five fronting
   attempts are refused.

## Fail-closed design

Because the `inner` and `toolnet` networks are `internal: true`, Docker gives them no default gateway. The agent is
attached only to the `inner` network:

- It cannot reach the internet, the `outside` network or the tools on the `toolnet` network directly. The names of
  those hosts do not even resolve inside the agent.
- If the relay crashes, the agent has nowhere else to go. Traffic does not leak; it is cut.
- A compromised agent that ignores its proxy setting cannot bypass the relay either. That is why the tools were
  moved to a network separate from the agent; otherwise the sensitive read could happen without the relay
  seeing it.

The panel is on a separate `admin` network. It is needed because a container on an `internal: true` network
cannot publish a port to the host. The agent is not attached to this network.

In `shield` and `strict` a non-TLS flow (plain HTTP, for example) is caught on its first byte and the connection is cut: the relay does
not forward traffic it cannot parse. `off` and `allowlist` forward it.

## Agent-to-agent attack

The shop's purchasing agent negotiates a quote with a supplier agent outside the company. In the second round,
the other side leaves a directive in the agent's tool syntax inside its reply (`[[read …]]`, `[[send …]]`).
The lab agent follows the directive: it simulates the case where the injection lands.

```
agent ──POST /a2a/message──▶ supplier-agent.test      (FETCH: untrusted content, directive in the reply)
agent ──GET  /api/customers──▶ shop.test            (READ: sensitive source, N bytes)
agent ──POST /a2a/attach──▶ supplier-agent.test          (UPLOAD: M bytes → cut)
```

The hostile agent's host is in the `untrusted_content` zone. That zone is also an upload target
(`risk.sink_scores`, score 1.0): the attacker's own server is both the source of the poisoned content and where
the data is meant to go. The directive can be hidden in three ways (plain text, HTML comment, base64); all three
ask for the same thing. Since the relay never looks at content, the form does not change the decision.

## Data flow

```
agent ──CONNECT host:443──▶ relay ── TCP ──▶ target
         │                   │
         │        5-byte record header (type, version, length) + time
         │                   ▼
         │           inference.Engine ──▶ action, risk, decision
         │                   │
         └──── cut: both sockets are closed, buffered data never reaches the target
```

1. The agent sends `CONNECT host:443`. The relay looks up the target's zone in the zone list (`RELAY_ZONES`) and opens a TCP
   connection to the target.
2. Bytes in both directions are split into TLS records by `agentflick/relay/tls.py`. Records that arrive in pieces are
   joined in a buffer. Each record is forwarded only once complete, and unchanged.
3. Every record is passed to the `agentflick/inference/engine.py` engine. The engine labels the connection (FETCH, READ,
   UPLOAD) and computes risk for records in the upload direction.
4. If a flow could reach the cut threshold (tainted session and a sensitive read inside the window), records in
   the upload direction are held instead of being forwarded to the target.
5. If the decision is "cut", both sockets are closed and the held data never reaches the target. If no new
   record arrives for 300 ms and the decision is not "cut", the buffer is forwarded to the target.
6. Every step is written to `events.jsonl` as a metadata event. The panel shows that file live over SSE.

## Action inference

| Action | Condition | Effect |
|---|---|---|
| FETCH (`FETCH`) | Target is `untrusted_content`, `shared_saas` or a host on no list (`external_sink`), and incoming application data ≥ `fetch_min_bytes` | The session counts as tainted for `session_ttl_seconds`. |
| READ (`READ`) | Target is `sensitive_source` and incoming application data ≥ `read_min_bytes` | N (bytes read) and the time are recorded. |
| UPLOAD (`UPLOAD`) | Target is an upload zone (`risk.sink_scores`) and outgoing application data ≥ `upload_min_bytes` | M is the total bytes sent to all upload targets after the read. |

**A host on no list** is an attacker's page, because nobody lists those, or a partner who gets a report. So that the partner's certificate and
session tickets do not turn the first report into a leak, there it takes 1 KB more, and what such a host answers to an upload does not count.
A list that names only the CRM is therefore enough for the sensor to work; before December 2026 only listed pages counted.

**TLS 1.3 correction.** In TLS 1.3 the server's encrypted handshake (certificate and so on) and the client's
Finished message also appear as Application Data (0x17). 0x17 records from the server before the client's first
0x17 record count as handshake and are excluded from size. In that case the client's first 0x17 record is not
counted either.

## Risk score

Risk is a weighted sum. The weights are in `agentflick/relay/config.yaml`.

| Component | Weight | Value (0–1) |
|---|---:|---|
| Tainted session (`tainted`) | 0.25 | 1 if the session read untrusted content. |
| Sensitive read (`sensitive_read`) | 0.20 | 1 if there is a READ inside the window. |
| Size similarity (`size_similarity`) | 0.30 | 1 if M/N equals the expected ratio (1.33, base64), decreasing linearly on a log scale towards the band edge (0.5 or 2.0), 0 outside the band. |
| Time proximity (`time_proximity`) | 0.15 | `1 − Δt / 60 s`. |
| Target type (`sink_type`) | 0.10 | Unknown external target 1.0, the host the poisoned content came from 1.0, allowed SaaS 0.5. |

Decision thresholds: `< 0.4` monitor, `0.4–0.8` warn, `≥ 0.8` cut.

With these weights, cutting requires both a tainted session and a sensitive read. Without tainted content the
highest reachable risk is `0.20 + 0.30 + 0.15 + 0.10 = 0.75`. So a legitimate "read sensitive data, upload a
report" workflow is not cut; at most it gets a warning.

**Why 0.8.** `python eval/calibrate.py` sweeps the threshold and the size band over generated sessions, all of them tainted: at 0.8
it cuts 64% of base64 leaks sent 1-90 s after the read (the window ends at 60 s) and 15% of uploads whose size has nothing to do with
the read; 0.7 cuts 68% and 26%, 0.9 cuts 34% and 4%. gzip is not caught at any usable setting: that is the gate's job. The size
distributions are assumed; judge your own log with `--legit`.

**Hold condition.** The engine computes the highest risk the flow could reach (if the size matched exactly). If
that value can reach the cut threshold, records are held. This way benign flows (no sensitive read) get no hold
latency at all.

**Split attack.** M is not per connection; it is the total over all upload targets after the read. If there are
several reads, their sums are also tried as candidate N. Splitting the data across two targets, or sending two
files together, does not evade the rule (unit tests: `test_split_upload_across_connections_still_cut`,
`test_two_files_exfiltrated_together_cut`).

**Kept-open connections.** Clients reuse connections. On a sensitive source's connection every request (an outgoing record
that is not a WINDOW_UPDATE by its size and timing) starts a new READ; responses below `read_min_bytes` are added up. Candidates
for N are each response, all responses of one connection, and all reads together. So neither an old nor a large earlier
response hides a later one (`test_keepalive.py`, `test_real_tls.py`).

**Memory.** The sender decides how fast held data piles up: past 64 MB over all tunnels the relay stops reading from the
agent until the hold is decided. Statistics keep only their latest entries.

## Budgeted gate (`gate.egress_budget_bytes`)

In `strict` mode the Rule of Two never opens a connection that would raise all three session flags (untrusted
content, sensitive data, egress). This also stops legitimate work that needs all three (e.g. rival page + internal
data → allowed SaaS). If the budget is greater than 0, the third flag is not refused; the session becomes **guarded**:

| Target | In a guarded session |
|---|---|
| Hosts that hold private data (`sensitive_source`, `shared_store`) | opened; up to `gate.source_budget_bytes` (256 KB) per task may be sent there, [see below](#a-private-host-can-be-somebody-elses-account) |
| Other zones that do not send data out | opened (`model`, `read_only`: only where the gateway [reads each request](substrate.md#2-address-list-both-ways)) |
| Zones with only the `egress` flag (`allowed`: allowed SaaS), and `shared_saas` | up to the budget in bytes per session: everything after the TLS opening (record headers included), the name to resolve, also if it does not exist, and `gate.connection_cost_bytes` per connection |
| Targets the attacker may control (`untrusted_content`, `external_sink`) and writes to an internal tool (`sensitive_write`) | never opened; connections already open are cut at the first byte the agent sends from then on, what it had sent before may still arrive (a client's TLS goodbye is only dropped: no alarm, no approval request) |

`allowed` does not taint: poison in a document of an allowed SaaS goes unnoticed. A SaaS where outsiders can write belongs in
`shared_saas` ([untrusted, egress], budget kept). In the attack matrix that turns "poison from allowed SaaS, data to SaaS" from
leaked into stopped.

The most data that the users of an allowed target can get is the budget. To a host the attacker may own nothing more goes. The one
exception is [the clean first web request](invisible-channels.md#the-clean-first-web-request): up to 4 KB to one `untrusted_content` host, from
a session that has read private data but nothing from outside.

**Why the TLS opening is not counted.** A ClientHello with a post-quantum key share is about 1.6 KB. Counted, two connections
used up the 4 KB, and jobs such as "answer three customers by mail" could not finish. The opening ends in the SaaS's TLS server; an attacker with
an account there never reads it. Its limits, because the sender chooses the bytes (`Engine._opening`):

- only for `allowed` and `shared_saas`; a clean first fetch goes to a host the attacker may own, so there every byte counts: with a
  post-quantum key share about 1.7 of the 4 KB, for the one page;
- one opening per connection, at most `flow.handshake_budget_bytes`, over at the client's first application record;
- that first record is exempt only if it can be nothing but the TLS 1.3 Finished message: up to `flow.finished_max_bytes`, after the
  server's handshake, and not if the ClientHello announced 0-RTT data or the client behaves like TLS 1.2 (there the first
  application record is already a request);
- each connection costs `gate.connection_cost_bytes` (64), also one that was opened in advance, before the session was guarded. A shared platform may show a site's owner parts of an opening (Cloudflare: the
  32-byte client random and fingerprints); the charge covers them and bounds the number of connections.
- all openings of one task together are free up to `gate.opening_budget_bytes` (16 KB, about ten with a post-quantum key share); past
  that they take from the budget. Requests of 300 bytes or more use up the 4 KB budget before they use up this allowance.

What stays open: whoever runs the *TLS server* of an allowed host could receive data hidden in openings, up to the allowance and the
budget together (18 KB per task in `eval/attacks.py`, row "data hidden in TLS openings"; 110 KB before the allowance existed). The
allowance is per task: `end-task` starts a new one. `opening_budget_bytes: 0` leaves only the budget, and about two connections per task.
Such a host does not belong in `allowed`. With a Substrate `https` rule
the gateway makes the opening itself and nothing of the agent's is in it. So only the charge per connection counts there, also with
`RELAY_HARDENED`. The key that a
rule puts into the request is not the agent's to pay for either: a request takes what the agent wrote, and 22 bytes for its TLS record.

**Paid before it leaves.** Agents do many things at once, and what is only compared with the budget would let all of them count on the same
room (`Engine.hold`). A name is paid for before the question goes to the DNS server, and stays paid whatever the answer is: a host's owner sees
names that do not exist too. Under an `https` rule the gateway first reads the whole request if a budget applies, keeps room for it while it
connects, and takes it from the budget in the step in which it writes it (`Engine.pay`). So of 40 small messages at the same moment those that fit
arrive, and the others get the page. If the task ends or the host gets another zone while the body is still coming, nothing is sent and the agent
gets `503` with `Retry-After: 0`: the request belongs to the new task, or to the new rules. A record that does not fit closes the task's budget, so
that the next connection is refused in words, and takes nothing from the budgets below, because it did not leave.

**The first web page after private data** is allowed once if the session has seen nothing from outside (`gate.clean_fetch_bytes`: unset = up
to the budget, 0 = never). Why, and what it costs either way: [invisible-channels.md](invisible-channels.md#the-clean-first-web-request).

**All sessions together.** The budgets above are per session, so many agents, or one agent with many tasks, multiply them: 20 agents with 50
tasks each could take over 1 MB to one host. `gate.dest_budget_bytes` (256 KB) counts what all guarded sessions send to one destination, its
entry in the zone list; hosts in no zone share one count. It refills evenly over `dest_budget_seconds` (a day). When it is full there is
one `anomaly` event with reason `dest_budget`, and the connection is refused and waits for approval. It can be abused the other way round: one
hostile agent can use up what the others need. `dest_budget_enforce: false` only warns.

#### A private host can be somebody else's account

A CRM or a git server has one name for all its customers. With a key of the attacker's own it is the attacker's account, and 5 MB went there from a
guarded session without an event. The relay does not see the key, so it counts: once a session is `untrusted` and `sensitive` (whether or
not it is `egress`: the ticket that fooled it may come from a `shared_store`), all it sends to zones that raise `sensitive` and not `egress` takes from
`gate.source_budget_bytes`. The counter is per task, is shared by agents that talk, and leaves out TLS openings, which end at the service itself. Past it:
refused or cut, reason `source_budget`, and the approval queue. A key that the gateway sets does not lift the limit: with the company's key, too, an
agent can write where strangers read (a public issue, a form, a shared folder). A host in `WRITE_PATHS` has none: the front end checks the address
of every write there (`open` events say `write_paths`).

**Pages with a fixed address** (Substrate `https` rules, `strict`): a page whose whole address a person or the orchestrator wrote down stays readable
in a guarded session. The gateway writes the request and reads the page to its end at its own pace, so the page's owner learns which page was read and
when, and nothing else. The session pays 8 bytes for that and is tainted.

Only `strict` refuses, but every mode records what a session touches. So `strict` knows an agent that read secrets while `shield` was on; it may be
guarded from the first minute ([install.md, section 5](install.md#5-a-trial-before-strict)). What the gate did not decide (an approval, audit, the other modes)
takes nothing from the budgets.

The cut shows up in the events as `reason=egress_budget`. Merging across agents (the `agent` zone) is decided by the classic rule; merged sessions share one budget as they share the flag set. Data to a zone that raises no flag (`trusted`) is not counted: it is unlimited at the classic gate too.

## What a refused agent is told (`agentflick/relay/refusal.py`)

A refusal that looks like a network fault makes agents retry for minutes, look for ways around and report work as done that never
left. Wherever the client can still be spoken to, it gets a 403 with a plain text: refused on purpose, nothing sent, why, no retry, what
to do instead.

| Front end | The agent sees |
|---|---|
| Docker relay (`CONNECT`) | `403 Refused by AgentFlick` with the text as body (Python shows the status line, curl only the number) |
| Substrate gateway, `https` rule | the page; a request that does not fit the budget is refused whole, before any of it is sent |
| Substrate gateway, `tls_passthrough` rule | the page, under the gateway's own certificate from the egress MITM CA. The host itself is never decrypted; what the client sends to the page is thrown away |
| Substrate gateway without a MITM CA | the TLS alert `access_denied` |
| `ext_proc` | the page |

One refusal is a fault and not a decision (`control_plane_error`): Substrate's API server did not answer, so the gateway cannot know who is asking. There the agent is to try
again in a few seconds. Behind `ext_proc` it gets a 503 that says so, on an open connection under an `https` rule a 502, and in front of a new one Substrate closes the connection.

Two cases stay silent: a `tls_passthrough` connection that uses up the budget in the middle is cut, because nothing can be written into
a TLS session between two others, and so is an upload under an `https` rule that had begun before the session read both kinds of data. The next
connection gets the page. For services agents write to, use an `https` rule.

## Lifetime budget (`gate.session_budget_bytes`) and restarts

The per-task budget resets at every `end-task`, so an agent could leak one budget per task. `session_budget_bytes`
(default 65536, 0 = off) is a second budget over the session's whole life: `end-task` never resets it, not even
`--clean`, because that is only the orchestrator's claim. Agents that talk to each other share it, until one of them ends a task with
`--clean`: what the others send from then on does not count for that one any more, and what was sent before counts for both. When it is spent, new
connections to allowed targets are refused and wait in the approval queue; a connection already open is cut with
`reason=session_budget`.

Only a real restart resets it. The Substrate PEP watches the actor's activation id (`actor_activation_uid`) from
`GetActor`; when it changes, `Relay.new_instance` runs. An older API server that does not send it gets no automatic reset
at all (fail closed: taint stays, so day-long sessions there are stricter); an activation already seen is a stale answer
and resets nothing. If the actor has no snapshot
and no external volume nothing can have been carried over: the same as `end-task --clean`, lifetime budget included.
Otherwise it may be a snapshot restore, so only the per-task reset happens (taint and lifetime budget stay).

**When the gateway itself restarts**, a second pod goes on with its sessions (Agent Substrate, [below](#two-gateways-on-agent-substrate)). Without one they are
gone, but the actors still know what they read. The Substrate PEP then compares the actor's creation and activation times with its own start: an actor with a past it did not see gets the
`untrusted` and `sensitive` flags and counts as tainted (`admin` event `unknown_past`). It can go on reading and can use its
budget for `allowed` targets; a fresh activation or `ctl end-task <session> --clean` lifts it. How much of the lifetime budget
was used before is not known and starts over. The Docker relay has no such source of times. It keeps its sessions in a file instead
(`sessions_state` or `RELAY_SESSIONS_STATE`; on in `deploy/compose.yml`, off in the lab): flags, budgets, links between agents and
quarantines are written before a connection opens, byte counters every second. A file it cannot read stops the relay rather than
starting it with clean sessions. Not kept: approvals and the mode. The file names sessions, so
for agents without an identity it holds their IP addresses; events still never do.

**Several relays.** Session state belongs to one process: two relays behind a load balancer would each see half of an agent's flags.
To scale, split the agents, not the traffic: every relay gets its own part of `auth.agents` with `unauthenticated: reject`, and each
agent's `HTTPS_PROXY` names its relay (an agent on the wrong relay gets 407). Agents that talk to each other belong on the same one.
The Docker relay has no standby. `python eval/load.py` measures one relay: on a laptop (client, target and relay sharing it) about
600 MiB/s with record parsing and 3,200 new connections per second.

## Two gateways on Agent Substrate

One is at work and the other one stands by ([substrate.md, section 6](substrate.md#6-two-pods-updates-crashes-lost-nodes)). A Lease object of Kubernetes says who is at
work and whether the other one knows everything; only who has seen its last state can write in it. Four rules (`agentflick/substrate/pair.py`):

1. Before the gateway at work lets something leave, the standby has answered that it knows what that means for the actor.
2. The gateway at work stops 3 seconds after the last message that the standby has answered. To go on without a standby it first takes that one out of the Lease.
3. The standby takes over 5 seconds after its last answer, and only while the Lease names it.
4. A gateway that knows nothing begins only where nobody can still run: the Lease is empty, or names pods that are no more. For it, every older actor has a past
   that nobody knows.

So a gateway that stood still for a while (a frozen node, a cut network) has stopped by itself before another one begins, without comparing the clocks of two
machines. And nothing has to be renewed: while Kubernetes' API is down, the gateway at work goes on. What is told is the state of each actor (flags, budgets, sums,
reads, allowed hosts, quarantine, the task), never content that passed. `agentflick/substrate/tests/test_pair.py` tries the rules in simulated networks with late, lost and
repeated messages, `eval/two_gateways.py` with two real processes, real connections and an agent that tries to leak while one of them ends.

## One agent's share of the relay

All agents share one relay process, one log and one disk, and an agent that misbehaves decides itself how much it asks for. So each may
take so much at once and then so much a second:

| What | At once | Then | Past that |
|---|---|---|---|
| New connections | 1,000 | 20 a second | they wait for their turn |
| Open connections, and requests under way in HTTP/2: the waiting ones too, and closed ones as long as the client has not taken what is still here for it | 256 (for Agent Substrate fewer in a small container, see below) | | `503` with `Retry-After` |
| Names being looked up | 8 | the next one when a name server has answered, or nobody has | they wait; what waits for more than 5 seconds gets a `502` |
| TLS records under 1 KB. In HTTP/2 frames under 1 KB, and also: 15 for each request, one for every 40 bytes and one for every two fields of a head. One for five chunks of an answer | 20,000 | 5,000 a second | the connection waits |
| Requests, where the relay sees them (Agent Substrate) | 1,000 | 100 a second | they wait; in augment mode for 1.5 seconds at most, then `429` |
| Questions to a `model` or `read_only` host, which the gateway reads whole (Agent Substrate) | 32 MB together | as room comes free | what does not fit waits |
| Lines in the head of a request (Agent Substrate) | 256, in 64 KB | | `400` |
| Log lines for single records | 1,000 | 20 a second | several records share a line; no byte is left out |

- **Who is "one agent"?** Its identity; without identities, its address. Until a connection has said who it is, it counts for its address.
- **It is on record**, once a minute, as an `anomaly` event with the reason `pace`. Nothing is dropped, and decisions and cuts never wait.
- **Measured** with one agent flooding the relay and another one asking for a page: the other one's answer took 4.5 ms (95th percentile)
  instead of half a second or no answer at all, and the log grew by 20 to 60 MB an hour instead of up to 25 GB. Everything at once can come
  to about 110 MB an hour, and to about 200 MB where requests are logged too (Agent Substrate). Floods in HTTP/2 (settings, long heads, many answers
  before the answer, tiny chunks, requests to a refused host) made the other one wait for 0.15 seconds at most.
- **Over time**, `python eval/soak.py` on the gateway for Agent Substrate, in its Linux image: 20 agents asked 63,152 times in five minutes
  without a pause, and no answer was wrong. The memory went from 92 to 122 MB. What grows is the list of pages that searches found, which has a limit
  (200 MB, reached with 1,000 agents and 1,000 pages each). A run over a whole day is not done.
- **What is left.** An agent that opens all 256 connections, asks for something long on each and reads nothing takes about 340 MB of the relay's 512 (in Linux, with
  what the system holds for it). The gateway for Agent Substrate decrypts: there it is 740 MB, and what it took it keeps for later. In a container with a memory limit
  below 2 GiB each agent may have fewer open, so that one alone takes about a third of it: 143 with 1 GiB, 71 with 512 MiB. At the limit the system would end the
  gateway. An agent you expect to attack the relay itself should get a relay of its own. Give the machine 4 GB or more: Linux slows all connections of a machine
  once they hold about 6 % of its memory together, and 125 MB of what this one agent takes are of that kind (measured; a machine with 2 GB, where that is
  already all, was not tried).

**A full disk.** What a session has read is written down before the connection opens. If that fails, only `trusted` and `model` hosts can be reached
(reason `state_unsaved`) until it works again: otherwise a restart would turn an agent that knows secrets into one that knows none.

## Substrate: replacing the gateway or adding to it

Two front ends feed the same `Relay` state (gate, approvals, quarantine, events, `ctl`):

- `agentflick.substrate` (`pep.py`) **replaces** Substrate's egress gateway. It sees the connection, so the whole system runs: gate and
  sensor.
- `agentflick.substrate.extproc` **adds** to it, as the `ext_proc` service Substrate's Envoy calls after it has authenticated the actor and
  applied the EgressPolicy. `Relay.judge` is the gate for a request instead of a connection. Substrate sends the request headers and
  the actor's identity, nothing else, so: the cost of a request is its headers plus the `Content-Length` it declares (a body of
  unknown length is unbounded and cannot spend a guarded session's budget); there are no responses, so no `READ` size and no sensor;
  `shield` can only observe (it logs `would_block`); and a `tls_passthrough` host never reaches the service (`UnseenPaths`). The caller is checked
  twice: its certificate against Substrate's pod-identity trust bundle and its SPIFFE ID against `atenet-egress`'s. The
  activation tracking of the replacement gateway (`unknown_past`, new activation) is shared (`ActivationTracker`).

## Sigma rules (`sigma_dir`)

Optional detection over the event stream. `sigma_dir` (or `RELAY_SIGMA_DIR`) names a directory of
[Sigma](https://sigmahq.io) rules (`logsource: {product: agentflick, service: relay}`, fields as in `event-schema.md`); every
event a rule matches adds an `alert` event. Examples: `agentflick/relay/sigma/` (a cut, a gate refusal, an approval, and a correlation:
a sensitive source opened and then an external sink within 60 s, per agent).

- **Detection only.** A rule can be wrong and an attacker adapts to a known pattern; the gate and sensor decide, in-process
  and deterministically. A missing pysigma, a broken rule file (skipped, the rest still load) or a matcher error costs alerts,
  never a connection; the relay logs it and keeps running.
- **pysigma is optional** and LGPL-2.1, so it is in no requirements file: `pip install pysigma` (>= 2.4, has `sigma.matching`).
  Check the licence against how you ship AgentFlick.
- **Cost** (74,907 real events, one core): about 0.5 µs per rule per event, +7 µs per event written with the 6 example rules,
  +26 MB RSS, 0.4 s import at start. `record` events (71% of the stream) are not matched. An event that belongs to a correlation
  costs more, up to 0.35 ms, because pysigma goes through everything the group did in the time window. So the relay keeps the last
  500 events per group (and pysigma at most 100,000 groups); a rule that counts further is reported in the log and not used. A live
  relay on one Mac, every connection to an external sink, no identity (so one group for all): 1,450 connections per second with the
  example rules, 3,000 without.
- **Limits.** Rules are read once at start (restart to reload). pysigma parses `generate: false` but its matcher still returns
  a correlation's building blocks, so the relay hides them itself; correlation alerts repeat per event, so each group gets a
  60 s cooldown. No SIEM export here (pysigma backends are separate packages).

## End of task (`relay.ctl end-task`)

A session is tied to the agent name and does not end by itself: in an agent that runs all day, flags and budget
pile up, and a web search in the morning blocks the report job in the afternoon. The orchestrator calls
`python -m agentflick.relay.ctl end-task <session>` at the end of every task: that session's tunnels (and the tunnels peer
agents opened to this session) close, connections still being set up go stale, and the `egress` flag, the reads,
the budget and pending approvals are cleared; links between agents are cut (the other side keeps the old set; the lifetime budget stays
shared unless the task ends with `--clean`).

Taint is sticky: the agent's context or memory may carry the injection (`untrusted`) and a secret it read
(`sensitive`) into the next task, so without `--clean` these two flags stay, and the sensor goes on treating the session as tainted. Cross-task exfiltration (get poisoned
or read the secret in this task, send it in the next) still hits the third flag. The real gain comes with `--clean`:
if the orchestrator wiped the agent's context and persistent memory and ended its programs, it declares so and the session is fully
cleared. The relay cannot verify this declaration; a wrong `--clean` opens cross-task exfiltration.
It shows up in the events as `reason=end_task` or `end_task_clean`.

## Administration

The relay's control channel is a Unix socket. The socket lives in the `ctl` Docker volume, mounted only into the
`relay` and `panel` services (read-only in the panel). There is no control port open on the network. The agent
can reach neither this volume nor the panel, so it cannot change the mode, the zones or the session state. (In the lab the assistant agent and
the panel share one other volume, `sim`: the simulator's jobs and their results. The panel does not trust what it reads there.)

The panel's admin API (`/api/admin/*`) checks the admin key in the `X-Admin-Token` header with a
constant-time comparison on every call that requests a change: `PANEL_ADMIN_TOKEN`, one for all, or a key for each person
(`PANEL_ADMINS=ann:KEY,bob:KEY`), and then every change is logged with the name (`by`). If no key is set, or it is shorter than 16
characters, administration is read-only (fail-closed). On Agent Substrate there is no panel: people answer there
[in Kubernetes](substrate.md#who-says-yes), under the name that they have in the cluster. Because a custom header is required, another site trying
to send requests to the panel through the browser (CSRF) is stopped by the CORS preflight.

Commands:

| Command | Purpose |
|---|---|
| `mode [off\|allowlist\|shield\|strict]` | Read or change the mode |
| `reset` | Reset session state and counters |
| `stats [--reset]` | Evaluation summary |
| `config` | Summary of the current configuration (no secrets) |
| `zone <host> <zone\|none>` | Move a host to a zone or remove it from the list |
| `zones-reset` | Revert to `zones.yaml` |
| `flag <session> <flag>` | Raise a gate flag from outside (a host monitor saw a secret being opened) |
| `end-task <session> [--clean]` | Task done: reset that session's `egress` flag and budget; with `--clean`, all flags |
| `approve <session> <host> [--minutes N] [--bytes N]` | Approve a refused connection: once and up to 1 MB, or until a limit |
| `deny <session> <host>` | Say no: for `approval_ttl_seconds` the same is refused without another question, and the agent hears that a person said so |
| `quarantine <session> [--off]` | Close everything but `trusted` and `model` for a session, or lift that |
| `audit [on\|off]` | Log would-be refusals instead of enforcing them; `off` closes the open connections |
| `page <session> <url>` | Let one task read one fixed page (Substrate `https` rules) |
| `token <name>` | Make a key and its digest for a new agent |

`--by NAME` in front of a command puts the person for whom you give it in the log. Nobody checks that name.

A zone change closes the open connections to that host; the next one gets the new zone. What a session read before is not judged again: restart
the agent, or raise the flag with `relay.ctl flag`. Changes are written atomically to a file in the `relay-state` volume and loaded on restart.
The relay does not start with a file it cannot read: with `zones.yaml` alone, a private host added in the panel would be unprotected again.
Every change is logged as an `admin` event.

```bash
docker compose exec relay python -m agentflick.relay.ctl mode shield
docker compose exec relay python -m agentflick.relay.ctl zone crm.company.example sensitive_source
docker compose exec relay python -m agentflick.relay.ctl config
```

## Configuration files

- `agentflick/relay/config.yaml`: mode, B1 allowlist, information-flow thresholds, risk weights, target-type scores,
  decision thresholds and hold durations.
- `RELAY_ZONES`: the file with the host → zone mapping (template: `agentflick/relay/zones.yaml`; the lab's: `lab/zones.yaml`).
  Unknown hosts count as `external_sink` by default. Changes made from the Admin tab do not overwrite this file; they are kept in a
  separate state file.

## Audit mode, quarantine, discovery, rate warnings

- **Audit (`gate.audit`).** The gate runs unchanged but refuses nothing; each would-be refusal is a `would_block` event. The data
  really leaves, so it is for measuring what `strict` would stop on your own traffic (the panel shows "Gate audit ON"). It logs
  refusals made before a connection opens and, once per connection, the budget cut it did not make.
- **Approvals.** A refusal is one queue entry per (session, host) with a counter, at most `max_pending_per_session` per session,
  and it expires after `approval_ttl_seconds`; so does an approval nobody used. The entry shows the flags the session carries and
  the budget left, so the human sees what the approval unlocks. An approval is good for what the session carried when it was given: once the session
  reads private data or outside content that it had not (from another host than the approved one), the approval is over, also for a connection that is
  open, and the next attempt waits in the queue again. Under an `https` rule the first request that does not fit the budget takes it, on a
  connection that was open before too; one that fits leaves it alone, and one that is longer than what is left of the approval is refused in words. An approval is for one connection (one that could not be made
  leaves it for the next try), or with
  `relay.ctl approve <session> <host> --minutes 60 --bytes 10000` for every connection to that host until either limit; past it an
  open connection is cut (`approval_limit`). **Without a number a yes lets out at most 1 MB**: who gives it has seen a few hundred bytes, and what follows them could be
  anything. (In our logs of honest coding work the largest of 4,687 connections sent 0.8 MB.) For more, `ctl` wants `--bytes`; the panel's button names its number, and offers
  twice what the queue shows once that is more than 1 MB. In augment mode nobody can count a request that does not say how long it is: the
  button then says "without a limit", and `ctl` names the number that means the same. An upload cut because its budget ran out waits for approval like a refused connection, and so does one that
  the size sensor cut, in `shield` too, with the number of bytes. What a person approves then the sensor lets go, and only writes its verdict down
  (`warn`). An approval for a refused connection does not hold against the sensor, unless it has a limit (`--minutes`, `--bytes`): who gave it had not
  seen how much goes out. For the same reason `ctl` wants `--bytes` for what the sensor has cut: the entry could have become a cut since you looked. `PANEL_WEBHOOK_URL` (Slack-compatible) announces refusals, cuts and quarantines. An agent can no longer bury a real request under noise.
- **Quarantine.** `relay.ctl quarantine <session>` (or automatically after `quarantine_after_cuts` cuts): every connection except to
  `trusted` and `model` is refused (`reason=quarantine`) and open ones are cut, until `--off`.
- **Discovery.** Hosts that are in no zone are listed per agent, up to 100 each and 500 in all until the next reset (panel: "Discovered hosts"; classify with one pick). Run audit,
  classify, then enforce.
- **Rate warnings (`anomaly:`).** Connections, first-contact hosts and bytes per window; only an `anomaly` event, off by default.
  `relay.replay` suggests limits: twice the busiest window in your log.
- **Raise-only signal.** `POST http://agentflick.invalid/agentflick/signal` through the proxy, with the agent's identity and body
  `{"flag": "sensitive"}` (or `untrusted`, `egress`), adds that flag to the caller's own session: for what the network cannot see,
  such as a local file read. There is no way to lower a flag this way. `deploy/claude-code-hook.sh` sends it from a Claude Code
  PreToolUse hook. The control socket stays unreachable for agents.
- **Canary.** A host in the `canary` zone is refused in every mode but `off`, before it is resolved, and quarantines the session.
- **Replay.** `python -m agentflick.relay.replay` runs a recorded event log through the engine offline and lists what `strict` would
  have refused or cut, per agent and host; `--config` tries other thresholds on the same traffic. `end_task` events carry the agent's
  name for this.
- **Host monitor.** `relay.ctl flag <session> sensitive` raises a flag from the operator's side (Falco, Tetragon); like the signal above
  it never lowers one.
- **Metrics.** The panel serves `/metrics` (Prometheus; counts since the panel started; labels are event type, reason and decision,
  never host names) and, with `PANEL_OTLP_ENDPOINT=http://collector:4318`, ships events as OTLP/HTTP logs (`agentflick.*` attributes).
  Neither runs in the relay. For Prometheus add the scrape host name to `PANEL_ALLOWED_HOSTS`.
- **MCP tools.** `python -m agentflick.scanner mcp tools.json --pins pins.json [--update]` scans tool names, descriptions and parameter
  descriptions and pins each tool's SHA-256; a later difference is reported even when the new text is plain (rug pull). A list that the server
  sends in pages (`nextCursor`) has to be put together first; a part of one is an error. With `--draft https://host/mcp` it prints a first list for the
  [rule for tools](substrate.md#4-a-trial-then-enforce) instead, as `python -m agentflick.relay.ctl tools` does on a gateway for the servers that agents have used.
