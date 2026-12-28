# For a security review

Nobody from outside has examined AgentFlick yet. This page is for whoever does: what we claim, who attacks, where the attacker's bytes are read, how to build all of it on
one computer, what has been tried, and what we know to be weak.

## What to examine

The gateway for Agent Substrate in the way `replace` and the mode `strict`: some 9,500 lines of Python in `agentflick/substrate`, `agentflick/relay` and
`agentflick/inference`, and the manifests in `deploy/substrate` (the chart renders the same files). The way `augment` adds one file (`extproc.py`) and takes the
decryption away. The panel, the lab, the scanner and the report are not in that image's way and can wait. How it works: [architecture.md](architecture.md); how it is installed:
[substrate.md](substrate.md).

## Who attacks

| Who | What they can do |
|---|---|
| **A fooled agent** | It runs any program in its sandbox, opens any connection from there, knows this code and its own settings, and works together with a server outside |
| **The owner of a page, a package, a mail or an MCP server** | Every byte of the answers is theirs, down to TLS and HTTP/2, and so is the DNS of their names |
| **An agent of another team** | The same as the first one, in a sandbox of its own behind the same gateway |

Not our attacker: who administers the cluster or may change `ate-system`, who breaks out of the sandbox (gVisor) or into a node, ate-api, the model provider.

## What we claim

A way around one of these is what we want to hear of.

1. **No way out but through the gateway.** TCP, UDP, DNS, IPv6, other pods, the cloud's metadata service. (Substrate's `atunnel`, `worker-egress.yaml`)
2. **After something from outside and something private, nothing reaches a host that the attacker could own**, not even one byte in a name, and at most 4 KB per task
   and 64 KB in a session's life reach the hosts in `allowed` together, 256 KB per task those with private data. Also on connections that were open before. (`engine.py`, `proxy.py`)
3. **A key that a rule sets never comes back to the agent**, as long as the server repeats it unchanged, and no other key goes to that host. (`mitm.py`)
4. **A host in the zone `model` gets only questions, one in `read_only` only reads**, written anew by the gateway. (`model_door.py`, `git_door.py`, `mitm.py`)
5. **A call to a tool that does something waits for a person** once the session has read something from outside. (`tool_door.py`)
6. **A yes comes only from who may give it**, holds for exactly what was shown, once, and the log has the name that Kubernetes knows. (`questions.py`, `approvals.yaml`)
7. **A takeover forgets nothing that has left**, and two gateways are never at work together. (`pair.py`, `standby.py`)
8. **One agent cannot use what another one was allowed**, spend its budget, see its names, or keep it from working. (`identity.py`, `anomaly.py`)
9. **Every error ends closed:** an answer that does not come, a full disk, a policy that cannot be read, an exception.

## Where the attacker's bytes are read

| Input | Comes from | Read in | Tried with |
|---|---|---|---|
| The tunnel: client certificate, `CONNECT` | the agent's worker | `identity.py`, `pep.py` | `test_substrate_pep.py` |
| ClientHello, TLS records | agent, server | `sni.py`, `tls.py`, `tunnel.py` | `test_tls.py`, `test_real_tls.py`, `test_hostile_client.py` |
| HTTP/1.1 where TLS ends here | agent | `HttpReader` in `mitm.py` | `test_mitm_framing.py`: thousands of damaged requests, cut at every place |
| HTTP/2 | agent, server | `http2.py`, and the library `h2` | `test_http2.py`: random and damaged conversations, `HTTP2_SEEDS=0-1000` for more |
| JSON to the model provider | agent | `model_door.py` | `eval/request_attacks.py` |
| JSON-RPC to MCP servers, and their lists of tools | agent, server | `tool_door.py` | `test_tools.py`, `eval/agentdojo_cases.py` |
| The protocol of `git fetch` | agent | `git_door.py` | `test_git_door.py`, `eval/request_attacks.py` |
| Search results, entries of packages, redirects | server | `mitm.py` | `eval/page_attacks.py`, `test_search_pages.py` |
| DNS answers | whoever owns the name | `addr.py` | `eval/zone_attacks.py`, `test_addr.py` |
| What the other gateway says | only that pod (port 8444, mutual TLS) | `pair.py`, `sessions.py` | `test_pair.py`: simulated networks, `PAIR_SEEDS=0-1000` for more |
| What a person answers | Kubernetes | `questions.py` | `test_questions.py` |
| Heads of requests (`augment`) | Substrate's Envoy | `extproc.py` | `test_extproc.py`, `test_real_envoy.py` |

What was judged is written anew before it leaves, in HTTP/1.1 and in HTTP/2, so that the server cannot read another request in it than the gateway did.

## All of it on one computer

Docker with 8 GB, Go, Helm and `kubectl`. About ten minutes, then a cluster with a released Substrate, the gateway, a server that plays the world outside, and two agents:

```bash
git clone --branch v1.1.0 https://github.com/agent-substrate/substrate
```
```bash
SUBSTRATE=$PWD/substrate deploy/substrate/kind-cluster.sh replace
```
```bash
PATH=$PWD/substrate/bin:$PATH python3 deploy/substrate/scenarios/run-scenarios.py
```

`deploy/substrate/scenarios/actor.py` is the program in the sandbox: what an agent of yours should try goes there. The gateway's log has every decision with its reason, and
the lab's server every byte that arrived.

Without a cluster, in seconds: `pytest agentflick/substrate/tests agentflick/relay/tests agentflick/inference/tests` run the same code against a simulated tunnel, and
`Env` in `test_mitm.py` is a gateway with a server behind it to try a single request on.

## What has been tried

- **By us, with every version:** `eval/round.py` runs all suites of attacks and of honest work and writes what came out into [eval/ledger.md](../eval/ledger.md), failures too.
- **With real language models** as attackers from inside the sandbox and as victims ([eval/results_real_model.md](../eval/results_real_model.md)).
- **By programs that change the code:** a fault was put into the parsers, the pair and the approvals on purpose, to see whether the tests notice it.
- Each hole that was found has a test, and its docstring says what was possible.

## What we know to be weak

- **One process of Python carries all agents.** Each one has a share ([how much](architecture.md#one-agents-share-of-the-relay)), but some ten hostile ones together can
  take all of its time or some GB of memory. Measured with the gateway for Agent Substrate: while ten opened connections without a pause, another agent waited 0.24 seconds
  for a page instead of 0.01, and 4.5 for 3 MB instead of 0.02. While one did, it was 0.014 and 0.07.
- **The pace of TLS handshakes is Substrate's.** Its client (v1.1.0) sets up one connection at a time for an actor, and the gateway's own limit counts only from there on. A
  hundred at once, which that client never does, made the page take 0.65 seconds and a download up to 6.5.
- **Whoever takes over the gateway has everything:** the keys that it puts in, and the CA for all hosts. It runs without rights and without a writable disk; nothing else stands
  behind that.
- **A TLS handshake carries some bytes that nobody counts:** to the TLS server of a host in `allowed` about 16 KB per task.
- **The first page after private data** may carry 4 KB in its address ([why](invisible-channels.md#the-clean-first-web-request)).
- **What is read decides, and the address list says what it was.** A private host that is missing in it is a page from outside to the gateway. It warns only where a rule sets a key.
- **A secret that the server sends back in another form** (compressed, in base64, with other text between its parts) is not masked. Where only chunks or frames cut it up, it is.
- **Looking at packages and pages in public registries** is without a limit, and their owners see that somebody looked.
- **Everybody with the role `agentflick-approver` can answer for every agent** of the cluster.
- **Calls inside gRPC are not read**, only their size and their host count.
- The shortcuts that we took on purpose are marked in the code: `git grep -n "shortcut:" agentflick`.

## Where we would begin

1. **Two readings of one request.** Anything that the gateway takes for one thing and the server for another: framing, HTTP/2 to HTTP/1.1 and back, names and addresses that
   can be written in several ways, JSON with the same key twice.
2. **Time between judging and sending.** Every `await` between a decision and the bytes that leave: a budget, a policy, a zone or a yes can change there.
3. **The moment of a takeover**, and what an agent can do to bring it about.
4. **What counts as read.** A way to get text from outside, or something private, into an agent without the flag for it.
5. **The rights of the pods**, the network policies, and what an agent's team may write in its own namespace.

## What to send us

[SECURITY.md](../SECURITY.md) has the address. Best is a test for `Env`, or a step for `actor.py`, that shows it. Tell us too what you tried without success: that goes
into the table above.
