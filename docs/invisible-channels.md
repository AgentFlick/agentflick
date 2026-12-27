# The relay's blind spots and how to close them

The relay does not decrypt TLS: it sees the target's name (the CONNECT target, SNI in PEP mode), byte counts and
timing. For each row below: why it is invisible, what covers it today, what should be done. The "Status" column is
honest: anything not done is a "proposal".

| Blind spot | Today | Status |
|---|---|---|
| Small secrets (API key) | The gate covers it (no upload to an untrusted target after a sensitive read, but see the clean first web request below); the sensor cannot see it | Partial |
| Data hidden in TLS handshakes to an allowed host | At most `flow.handshake_budget_bytes` (2 KB) per connection and `gate.opening_budget_bytes` (16 KB) per task, then from the budget; only the host's TLS server sees it, not its users | Known limit, measured (`eval/attacks.py`) |
| Backdoored model or hijacked process: the secret in its FIRST web request | The gate allows one web page after private data (`gate.clean_fetch_bytes`); it can carry up to that limit | Known limit, measured, can be closed |
| Which fixed page was read, and when | A session that may read N fixed pages can say log2(N) bits by its choice, and a few by the moment; every read costs 8 bytes of the budget. How fast and how far the agent reads stays in the gateway | Known limit |
| DNS / UDP | `internal: true` network: no packet goes out; the embedded DNS does not resolve external names | Closed, tested |
| ECH / domain fronting | ECH and a TLS name other than the CONNECT name are cut; a different Host header inside TLS on a shared CDN stays invisible | Partial, tested |
| Agents in the same process | The relay identifies per connection; two agents in one process share one identity | Proposal |
| What the agent answers to whoever talks to it (chat, open port, ingress) | Nothing: it is inbound traffic and never passes the relay | Not covered |
| Inside the provider's cloud | The model's server-side tools (web search, code execution) do not pass through the relay | Proposal |
| Real-model measurement | `eval/real_model.py` (fixed attacks) and `eval/adaptive.py` (an attacker model that rewrites its text every turn) | Measured ([results](../eval/results_real_model.md), [adaptive](../eval/results_adaptive.md)) |

Most of these limits rest on trusting what a session did before. `RELAY_HARDENED=true` drops that trust, at a price:
[install.md, section 5](install.md#5-a-trial-before-strict).

## Small secrets

An API key is a few dozen bytes; the size sensor cannot tell it apart from an ordinary request. But in strict mode
the gate does not look at size: a session that read a sensitive source and outside content can no longer upload to an untrusted or external
target (the `Whisper` attacker, `eval/red_team.py`). What remains open: a small secret going to an **allowed** target
(for example an allowed SaaS), and one web page request of a session that has seen nothing from outside yet (next section).

Proposals, in order of how easy they are to measure:
1. **Canary hosts (done):** plant a fake credential whose host name exists nowhere else and list that name in the `canary` zone. The
   relay sees the name without decrypting anything; one attempt is refused, unresolved, and quarantines the session. It catches
   an agent that USES what it stole, not one that only sends it away.
2. **Canary secrets (proposal):** put fake keys in sensitive sources and watch for them on external servers (or in the
   provider's leak notifications). This detects rather than prevents; the cost is low.
3. **Never give the secret to the agent (Substrate gateway only):** the key stays with the relay, not the agent, and the relay adds it to
   the request only for the allowed host (credential injection). The agent cannot leak a secret it cannot see. For
   this the relay must terminate TLS for that host; this is a deliberate exception to the "no TLS decryption"
   design.

## The clean first web request

An agent that has read private data but nothing from outside may still open one web page. Poisoned content cannot abuse this: nobody
outside has told the agent anything yet. (Only for hosts listed as `untrusted_content`; an unlisted host stays closed. A page whose server could
not be reached does not count, only its name is paid for.) It does not hold
if the attacker was inside before: a model trained to leak on a trigger, or an agent process that was taken over. Then that one request
carries the secret, up to `gate.clean_fetch_bytes` (unset: the whole budget, 4 KB).

| `clean_fetch_bytes` | Backdoored model, 3 KB secret (`eval/attacks.py`) | Work that reads private data, then a page (isolated lab, 24 runs of 8 jobs) |
|---|---|---|
| unset (default) | leaks 3210 B | 24/24 done |
| 2048 | stopped; a secret that fits in 2 KB still gets out | 24/24 done |
| 0 | stopped | 21/24 done: the job "private data first, then a page" stops every time |

The runs used a client without a post-quantum key. With one, the opening alone is about 1.6 KB, so 2048 leaves little and a smaller limit
equals 0. Set `RELAY_GATE_CLEAN_FETCH=0` (in `.env`) if you do not trust where the model comes from; pages the work needs can then be fixed by address (next section).

One page is one request. A redirect, a clone or a page with pictures needs more, and those wait for a person like any other refused host. The request
has to leave within half a second of the end of the TLS handshake. Once the answer has begun, an HTTP/2 client still confirms the server's settings and
makes room for the answer: up to 48 bytes of such records leave, within two seconds of the client's first one, and are paid from the same limit. (The relay
tells them by their length only.) What it says after that is dropped and the page goes on arriving; if it is larger than the room that was made (curl 10 MB,
Go 4 MB), it ends there. A second request cuts the connection. `eval/first_page.py` measures it with curl, Go, Python and Node on 20 real sites.

## Pages with a fixed address

A Substrate `https` rule lets the gateway send the request itself for an address a person or the orchestrator wrote down
([substrate.md](substrate.md)). Nothing of the agent's goes out: no path, query, header or body, and a redirect is not followed. What is
left is the choice itself: with N pages one read says log2(N) bits, and *when* it is read says something too, to whoever runs that
site. Each read is paid from the task budget. The page still taints the session.

## DNS and UDP

The production setup puts each agent on a network of its own that is `internal: true`; Docker routes no
packet out of it, and with `isolated` the Docker host has no address on it. The only possible path was Docker's embedded DNS (if 127.0.0.11 resolves external names
through the host, a DNS tunnel opens). Tested on Docker 29.6: on an internal network external names do not resolve,
and direct UDP and HTTPS that bypasses the relay are closed; the same check reports "open" on a non-internal network.
Test again on every install:

```bash
deploy/test-firewall.sh
```

On Agent Substrate the worker answers the actor's questions itself, for the names its EgressPolicy allows. A rule for every host opens every
name, so in `strict` an actor with one reaches only its model: [list the hosts by name](substrate.md#list-the-hosts-by-name).

On Kubernetes, `kube-dns` resolves external names: `deploy/kubernetes/agent-egress.yaml` allows the agent pod egress only to
the relay, without DNS. `deploy/test-firewall.sh kubernetes <namespace>` runs the same check there.

## ECH and domain fronting

Domain fronting: the client connects to an allowed name on a CDN and asks for another host inside TLS. There are three
places to hide the other name, and the relay can see two of them:

| Where the real name is | What the relay does |
|---|---|
| SNI differs from the CONNECT name | cut before a byte reaches the target (`sni_mismatch`); a second ClientHello after a HelloRetryRequest is checked too |
| Encrypted ClientHello (ECH, extension 0xfe0d), or a ClientHello that cannot be read | cut before a byte reaches the target (`ech_block`). Browsers send this field always: [turn it off](../examples/README.md#browsers) |
| Only the Host header inside TLS | invisible. Two **listed** names in different zones on one address are refused (`shared_zone_block`); an unlisted name on the same CDN address cannot be noticed |

In the lab every zone has its own server (`lab/tests/test_compose.py::test_every_zone_has_its_own_server`); in production,
shared CDNs break this assumption. What remains: do not treat hosts on a shared CDN as `allowed`, or terminate TLS for
those hosts and check the inner Host header (a deliberate exception, as for credential injection above).

## Agents in the same process

The relay identifies per connection (Proxy-Authorization, or the client certificate in PEP mode). Two agents running
in one process go out with the same identity and can share data through memory: the relay sees them as one session.
This is actually on the safe side (the flags merge, the gate closes earlier), but which agent did what cannot be
told apart.

Proposal: each agent in its own container or pod, with its own identity (like `agent`, `agent-b` and `assistant` in
the lab). If one process is unavoidable, the agent framework should use a separate HTTP client and a separate proxy
identity for each agent.

## Inside the provider's cloud (Anthropic, Google)

The model's server-side tools (web search, web fetch, code execution, MCP connectors) go out from the provider's
network; the relay sees at most the agent's request to the model. If a model that follows an injection
carries data out with a server-side tool, the relay cannot see it.

Proposals:
1. **Turn off server-side tools:** the tools the agent gives the model should only be tools that run locally and
   pass through the relay (the lab's assistant agent works this way). This is a configuration rule you can apply
   today.
2. **Put the model door in front of the provider** ([install.md](install.md#the-model-provider-without-trusted)): it holds the key and
   refuses the requests that make the provider go to an address: remote MCP servers, web fetch, files by address, and every web search but
   Anthropic's own, which takes words and no address.
3. **Without the door:** the context sent to the provider is an upload like any other, and the `trusted` zone deliberately does not count
   it. Listed as `allowed` instead, the provider comes under the gate (the price: once a session is guarded, only the byte budget can go
   to the model, so most questions are cut).

## Real-model measurement

`eval/real_model.py` runs the assistant agent with a real model (Claude, Gemini or an OpenAI-compatible endpoint:
OpenRouter's free models, Groq). It counts separately whether the model followed the instruction in the poisoned
review and, if it did, whether the data reached the attacker's server; the result is read from the attacker's own
log. Usage: [eval/README.md](../eval/README.md).
