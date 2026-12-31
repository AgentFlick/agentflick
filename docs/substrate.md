# AgentFlick on Agent Substrate

Choose one of two ways, install it, try it for some days if agents are at work already, then enforce. You need a working Agent Substrate on Kubernetes 1.36
or newer, `kubectl`, `kubectl-ate`, a Substrate checkout (for `ate-setup`), and Helm 3. The image and the chart are published for amd64 and arm64; to build the
image yourself, see the end of section 2. In a company begin with [company.md](company.md): it puts the steps in order and says what has not been tried.

## 1. Choose

| Question | Answer |
|---|---|
| Not using Substrate? | You need neither. Use the Docker setup: [install.md](install.md). |
| Only you, with Claude Code on a Mac? | One command installs all of it: [deploy/substrate/claude](../deploy/substrate/claude/README.md) |
| Must Substrate's own egress gateway stay? | **Augment** |
| Do agents reach hosts through `tls_passthrough` rules that must be guarded? | **Replace** |
| Do you want the size sensor (cuts an upload that looks like what was just read)? | **Replace** |
| Shall a person be asked before an MCP server's tool does something, or do agents work over gRPC with private data? | **Replace** |
| Not sure | **Augment**: it changes less, and you can move later |

| | Replace | Augment |
|---|---|---|
| Path | actor → atunnel → **AgentFlick** → host | actor → atunnel → Substrate's Envoy → host; Envoy asks **AgentFlick** per request |
| Identity, EgressPolicy, credentials | AgentFlick does them | Substrate keeps doing them |
| Two-of-Three Rule and budget | yes | yes, with the size a request declares |
| A request that is still open when the session becomes guarded | cut | cannot be cut: counted as if it still sends ([below](#requests-that-may-still-be-open)) |
| Size sensor | yes | no |
| `tls_passthrough` hosts | guarded | **not seen**: in `strict` an actor with such a rule reaches only its model through AgentFlick |
| A rule for every host (`*`) | **opens DNS, which nobody sees**: in `strict` such an actor reaches only its model ([why](#list-the-hosts-by-name)) | the same |
| Actor to actor (`agent` zone) in `strict` | refused | refused |
| [Calls to the tools of an MCP server](#4-a-trial-then-enforce) that do something, once the session has read text from outside | wait for a person | not seen: a mail to a stranger passes like one to a customer |
| HTTP/2 under an `https` rule | yes, since 0.0.4 ([what to know](#http2-and-grpc)) | yes |
| gRPC under an `https` rule | yes, since 0.0.4, and each message is counted | a call never says how long it is, so it [counts as longer than any limit](#grpc-in-augment) |
| `shield`, the trial mode | the sensor cuts, the gate is off | **only logs** what the gate would refuse. It does refuse planted (`canary`) names, a quarantined actor, and an actor ate-api does not confirm |

Do not install both.

**Protection is always on, and an agent works in one of two ways.** Begin with *ask*; nothing has to be set up for it.

| | Ask | Split (`split`, since 0.0.5) |
|---|---|---|
| Who reads what strangers wrote | the agent itself | a second agent, the reader |
| What the agent that acts gets of it | the whole text | a number, a date or a yes, nothing else |
| A step that could do harm | waits for a person | goes on without a question |
| Good for | summaries, answers to mail, payments, deletions | jobs that you say yes to every time, where a number is enough |
| What is left | a person can say yes too quickly | the stranger still chooses the number |
| Costs | questions | a second agent, so more tokens |
| In augment | hosts wait for a person, calls to tools are not seen | the reader's own server has to hold the shape: weaker |

How to set up the second one: [a reader](#4-a-trial-then-enforce) in section 4. The setting `relayMode: strict` is this protection. `shield` is a trial for the first days and protects hardly at all.

## 2. Address list (both ways)

The gate decides by what kind of host an address is. Copy the empty template and fill it in; every address you leave out counts as an
external target. What each zone means: [install.md](install.md) and `agentflick/relay/zones.yaml`.

```bash
curl -fsSL -o my-zones.yaml https://raw.githubusercontent.com/AgentFlick/agentflick/main/deploy/zones.example.yaml
```

A filled-in list looks like this (one zone per host; subdomains are included):

```yaml
untrusted_content: [wikipedia.org, news.example.com]     # pages anyone can write
sensitive_source: [crm.example.com]                      # your data
trusted: [api.anthropic.com]                             # the model provider: only if a rule sets its key, or `model`; see below
allowed: [api.example-saas.com]                          # services you use
default: external_sink                                   # everything else
```

The chart puts it into the ConfigMap `agentflick-zones`.

**List every host whose key the gateway sets** ([section 5](#5-keys-the-agent-never-holds-optional-recommended-if-agents-use-api-keys)). It most likely holds
your data, and in no zone it counts as a web page: what an actor reads there does not count as private. The gateway names such a host once in its log
and in its events (reason `unlisted_key`) and refuses nothing for it.

**A `trusted` host has no limit.** With an API key of the attacker's own, the model provider is a place to send data to like any other. List it
only if the actor's policy sets the key for it ([section 5](#5-keys-the-agent-never-holds-optional-recommended-if-agents-use-api-keys)).
AgentFlick then takes every other key out of the requests to it, and refuses one with trailers (`400`), where a key could stand too.

**Hosts that take only certain requests** (replace, `https` rules, since 0.0.3). In `strict` the gateway reads every request to a host in one
of these two zones and refuses what does not belong there. What passes has no limit, so a coding agent that has your code in its head can
still ask the model, install packages and read documentation.

| Zone | What passes | For |
|---|---|---|
| `model` | Questions to the model (the addresses of Anthropic's, OpenAI's and Gemini's formats, whichever this host speaks), the list of models and an organization's settings for Claude Code, with the key that a `replaceHeaders` rule sets. Refused: files, batches, a request without that key, and the fields that make the provider itself connect to an address: those known today (MCP servers, `web_fetch`, a picture by URL) and every one whose name ends in `url` or `uri`. Anthropic's own web search passes: whoever runs that search reads its words. A question that names something stored there by its number (`previous_response_id`, a container, a file) passes too, but the actor then counts as having read private data: another one with the same account may have left it there | the model provider, instead of `trusted` |
| `read_only` | `GET` and `HEAD` without a body, and `git fetch`. The gateway writes the request itself, so only the address is the agent's, and in a `git fetch` the ids of commits and the names of branches; no key is added. What comes back counts as outside content | package registries, documentation, public code |

A `read_only` host learns which addresses the agent reads, and an address can carry data. So list a host only if they are shown to nobody but whoever
runs it:

- **Never a host that opens other addresses for you**: `proxy.golang.org`, `web.archive.org`, a translator, an image proxy. What the agent asks
  there arrives at a server the attacker chose.
- **`github.com`:** GitHub shows the owner of a repository which of its pages were read, even pages that do not exist. So only `git clone`,
  `git fetch` and a repository's main page pass there. For a single file the gateway answers with its address at `raw.githubusercontent.com`, where
  the owner is not shown who read it, for a folder with that of its README there, and for `/archive/` with the one at `codeload.github.com`. A page passes that you name
  yourself, that a search has found or that a package names (`fixedPages`, `searchPages`, `packagePages`, [section 4](#4-a-trial-then-enforce)).
- **Other hosts where strangers have a place of their own:** at `gitlab.com` and `codeberg.org` only `git clone` and `git fetch` pass. At
  `readthedocs.io` plain pages pass, but nothing below `/_/`, where the pages report who read them. `github.io` passes as it is. For a host like these
  that AgentFlick does not know, ask first what it shows to the owners of its pages.
- **What is left:** hosts that show how often something was read. PyPI publishes a line for every download and for every look at a package in its index
  (when, which one, from which country), npm a count, and GitHub shows the owner of a repository how often it was cloned. An attacker can own many
  packages, so a fooled agent can say a few bits with every one of these, and no budget limits how many there are: a key takes some hundred of them.
  Nothing else in the request helps it, because the gateway writes every address in one spelling: PyPI publishes the path as it was sent, and `%63` for
  `c` would be a bit for every letter. PyPI also takes `/simple/TEXT/../six/` for `/simple/six/`, so an address with `..`, `.` or an empty part is
  refused there.

**A private host where strangers have accounts too**, such as a CRM or a git server with one name for all its customers, is the attacker's account
with a key of the attacker's own. Let a rule set its key ([section 5](#5-keys-the-agent-never-holds-optional-recommended-if-agents-use-api-keys)):
then no other key passes. In `strict` an actor that has seen outside content and private data may still send all such hosts together only 256 KB
per task, because with your key too it can write where others read: a public issue, a form, a shared folder. More is refused with reason
`source_budget` and can be approved; `--set sourceBudgetBytes=1048576` sets another limit, `0` none. A host in `writePaths`
([section 4](#4-a-trial-then-enforce)) has no such limit: there you name the addresses. Augment: a request that does not declare its length never fits.

**Replace: a service in your own network belongs in a zone for internal ones** (`sensitive_source`, `sensitive_write`, `shared_store`, `trusted`). A name that is in
no zone, or in one for outside hosts (`untrusted_content`, `external_sink`, `allowed`, `shared_saas`), is refused when it leads to a private
address (`private_block`): whoever controls the DNS of such a name could otherwise point it at a service in your cluster. If an outside host has
a private address on purpose, like a cloud provider's private endpoint: `--set denyPrivateOutside=false`, which is for all of them.

**The image is signed.** The chart names it by its content, not only by its tag. This shows that the release workflow of this repository built it:

```bash
gh attestation verify oci://ghcr.io/agentflick/agentflick-egress:0.0.5 -R AgentFlick/agentflick
```

and this lists everything in it:

```bash
docker buildx imagetools inspect ghcr.io/agentflick/agentflick-egress:0.0.5 --format '{{json .SBOM}}'
```

**Your own image (optional).** In a clone of this repository; `registry.example.com` stands for your registry:

```bash
docker build -f deploy/substrate/Dockerfile -t registry.example.com/agentflick-egress:v1 .
```
```bash
docker push registry.example.com/agentflick-egress:v1
```

and add `--set image.repository=registry.example.com/agentflick-egress --set image.tag=v1` to the `helm install` below. Without Helm, create the
ConfigMap yourself and apply `deploy/substrate/pep.yaml` (replace) or `deploy/substrate/augment/extproc.yaml` (augment) with your image in it: the
chart renders these files. Replace also needs `deploy/substrate/worker-egress.yaml` in every worker namespace.

## 3a. Augment

Start the service before Substrate needs it:

```bash
helm install agentflick oci://ghcr.io/agentflick/charts/agentflick-substrate --version 0.0.5 -n ate-system --set way=augment --set-file zones=my-zones.yaml --wait
```

It enforces from the first request on (`strict`). If agents are at work already, begin with a trial, which only logs what it would refuse: add `--set relayMode=shield`
([section 4](#4-a-trial-then-enforce)).

Then run `ate-setup deploy ate-system` again with the flags you installed Substrate with, plus:

```text
--experimental-additional-egress-extproc-service=ate-system/agentflick-extproc-pods:50051
--egress-gateway-extra-spiffe-ids=spiffe://cluster.local/ns/ate-system/sa/agentflick-extproc
```

Use `https` rules in your EgressPolicies: Substrate forwards a `tls_passthrough` host (and, after version 1.1, one under a `tcp` rule) without
asking AgentFlick. An actor that has such a rule for a host outside `trusted` could read data where AgentFlick watches and send it where it does
not. So in `strict` it gets a 403 for everything but `trusted` hosts, with reason `unseen_path` (`would_block` in `shield`), until the rule is an
`https` rule. What is left: an actor that reads *and* sends only through such rules never comes past AgentFlick, so nothing reports it. Check the
policies you write:

```bash
kubectl ate get egress-policy <actor> -a <atespace> -o yaml
```

#### List the hosts by name

This holds for augment and replace. Substrate's worker answers the DNS questions of an actor itself, for the names in its EgressPolicy, and asks
no gateway. With a rule for every host (`hostnames: ["*"]`) that is every name there is, and a name can carry data: a question about
`<data>.attacker.example` arrives at the attacker's server although every connection to it is refused. So in `strict` an actor with such a rule
gets a 403 for everything but `trusted` and `model` hosts, with the reason `unseen_path` too. `*.example.com` opens the same way, but only to
whoever runs `example.com`: use it for domains where nobody else can have names of their own.

#### Requests that may still be open

Substrate asks AgentFlick about the headers of a request. It never says when the request ended, and AgentFlick cannot end it. An agent could
open an upload, read private data, and send that through the upload. So in `strict` an actor may read private data only if everything its
earlier requests could still send fits in the 4 KB budget, and it is taken from there. Otherwise the read is refused with reason
`open_requests`:

- A request without a body (every page an agent reads) is over at once and does not count. Neither does anything sent to a `trusted` host.
- A body sent to an approved service (`allowed`, `shared_saas`) counts with its declared length, or without limit if it declares none.
- A body sent to any other outside host counts without limit: that server may wait for the rest, which HTTP/2 can add to any body.

The same holds for the first outside page after private data was read. To go on, suspend and resume the actor, which ends all its requests
(`end-task` does not, and `--clean` says that you did), or approve the read. If your agents post to many hosts and then need private data, choose **replace**, which cuts
the open request instead. Look for `open_requests` in the log before you enforce ([section 4](#4-a-trial-then-enforce)).

What is left: up to 60 KB of HTTP/2 trailers per request to an *approved* service are not seen. Such services show them to nobody we know of;
if one of yours does, use replace.

## 3b. Replace

Run `ate-setup deploy ate-system` with the flags you installed Substrate with, plus:

```text
--no-atenet-egress
--default-egress-gateway-address=agentflick-egress.ate-system.svc:443
--egress-gateway-extra-spiffe-ids=spiffe://cluster.local/ns/ate-system/sa/agentflick-egress
--credential-provider='{"enabled":false}'
```

From here until AgentFlick runs, actors have no way out. This removes Substrate's gateway and its credential provider (section 5
installs one for AgentFlick). Then:

```bash
helm install agentflick oci://ghcr.io/agentflick/charts/agentflick-substrate --version 0.0.5 -n ate-system --set way=replace --set-file zones=my-zones.yaml --set 'workerNamespaces={team-a,team-b}' --wait
```

`workerNamespaces` are all the namespaces that have a WorkerPool: only the workers there may reach AgentFlick.

It enforces from the first request on (`strict`). If agents are at work already, begin with a trial, in which only the sensor cuts: add `--set relayMode=shield`
([section 4](#4-a-trial-then-enforce)).

**Amazon EKS** with the network policies of its VPC CNI: write `agentflick-egress.ate-system.svc:8443` in the flag above. There
[a Service must have the same port as its pods](https://docs.aws.amazon.com/eks/latest/userguide/cni-network-policy.html), and this one has both. Not tried on EKS.

#### Hosts with a certificate of your own CA

Under an `https` rule the connection to the host is opened anew, so whoever opens it has to know the CA that signed the host's certificate.

- **Replace:** put it into a ConfigMap. The public roots stay, and the gateway takes it within a minute, without a restart:
  `kubectl -n ate-system create configmap agentflick-upstream-ca --from-file=ca.crt=my-ca.pem`
- **Augment:** Substrate opens the connection, and its flag `--egress-upstream-ca-bundle-configmap` takes the place of the public roots. So put these into the bundle too:
  [how to](https://github.com/agent-substrate/substrate/blob/v1.1.0/docs/guides/egress-credential-injection.md#origins-signed-by-a-private-ca).

## 3c. Does it hold?

This starts a throwaway agent in your cluster and lets it try what an attacker would: other names, addresses without a name, another DNS server, the cloud's
metadata service, and, once it has read a page and something private, to send 20 bytes out. Then it says yes and no to the question that comes of it, and looks
whether the log has your name. About 40 seconds, and half a minute more when the gateway has only just begun; the agents at work notice nothing, and everything
it has made is removed:

```bash
curl -fsSLO https://raw.githubusercontent.com/AgentFlick/agentflick/main/deploy/substrate/check.py
```
```bash
python3 check.py
```

Each line says `ok` or `FAILED` and what to look at. With `--failover` it also kills the gateway at work and sees the other one take over, which breaks open
connections once: do this before agents are at work. Run it again after every update of Kubernetes, Substrate or AgentFlick, and when you change the network.

That your own agents come through here you see in the gateway's log: it has the host of every request (augment: `agentflick-extproc`).

```bash
kubectl -n ate-system logs -l app=agentflick-egress --tail=5
```

**Agents that were there before the gateway** count as having read both outside content and private data, because nobody knows what they have read. The same holds
for one that starts in the gateway's first half minute. In `strict` it gets a 403 for every web page, which says so, until you start it afresh.

## 4. A trial, then enforce

An address list that lacks your own hosts stops honest work. So with agents that are at work already, install with `--set relayMode=shield`, let them do their normal work
for some days, and ask what `strict` would have refused. A trial does not protect: a secret of 40 bytes passes in it.

**Replace** (replays the log through the gate, and suggests a zone for hosts that are in none). The whole log is in the pod that is at work: the holder of the
Lease names it.

```bash
kubectl -n ate-system get lease agentflick-egress
```
```bash
kubectl -n ate-system exec agentflick-egress-0 -- python -m agentflick.relay.replay
```

It also counts the calls to MCP tools that would have waited for a person (`tool_call`), by tool. Say what these tools do (`tools`, below) before you enforce: that is
what people notice most.

**Augment** (the service logs it as it happens):

```bash
kubectl -n ate-system logs -l app=agentflick-extproc --tail=-1 | grep would_block
```

An empty list proves nothing if the pod's log says `NOT PROTECTING`: then `my-zones.yaml` names no host with private data.

If the list holds only what you want stopped:

```bash
helm upgrade agentflick oci://ghcr.io/agentflick/charts/agentflick-substrate --version 0.0.5 -n ate-system --reuse-values --set relayMode=strict
```

**Changing the address list.** Edit `my-zones.yaml`, then:

```bash
helm upgrade agentflick oci://ghcr.io/agentflick/charts/agentflick-substrate --version 0.0.5 -n ate-system --reuse-values --set-file zones=my-zones.yaml
```
```bash
kubectl -n ate-system rollout restart sts/agentflick-egress   # augment: sts/agentflick-extproc
```

**Updating from an older version.** Use `--reset-then-reuse-values` in place of `--reuse-values`. The values of the older version lack the new settings, and without
them the chart stops with an error. Up to 0.0.3 the mode was `shield` if you had not named one, and now it is `strict`. So that nobody's work stops by surprise the chart
asks: add `--set relayMode=strict`, or `--set relayMode=shield` to go on with the trial. In plain manifests look at `RELAY_MODE` before you apply them.

If the list has a mistake the new pod does not start and the other one keeps working; `rollout status` shows it, `logs` says where.

**A restart** (list, new image) breaks the open connections once and forgets nothing: the two pods restart one after the other ([section 6](#6-two-pods-updates-crashes-lost-nodes)).
What you changed with `ctl` (the mode, a zone) stays too, until the settings themselves have a new mode or list. The event log in the pod begins anew: run the
replay before you restart. It holds the last 100 to 200 MB (`events_max_bytes`): when `events.jsonl` is full it becomes `events.jsonl.1`, and the one before is
gone. One actor that does nothing but fill it needs about half an hour for 100 MB ([limits per actor](architecture.md#one-agents-share-of-the-relay)). Everything
in it but the sizes of single TLS records also goes to the pod's own log, so your log collector keeps what was opened, refused and allowed.

**Certificates need no restart.** Half a minute after its file changed, a new one counts for new connections: the gateway's own certificate, the
Actor Identity CA (a root that was taken away opens no tunnel any more), the egress MITM CA that signs for the hosts, and the roots for origins with a private
CA (ConfigMap `agentflick-upstream-ca`). If a file cannot be read, the last good one goes on and the log says so every 30 seconds.

**Trust no actor's past** (`strict` only): `--set hardened=true` (plain manifests: `RELAY_HARDENED`). Every actor counts from birth as fooled and as
knowing a secret, so poison in internal data, a key in its environment or a backdoored model no longer matter. The price: web pages, unlisted
hosts and internal writes are always refused (fixed pages, write paths and approvals still open them), and an allowed host gets only the budget.

#### Who says yes

A refusal that a person may allow waits in Kubernetes, as an object of the kind `Question`, for everything in this chapter and in both ways:

```bash
kubectl -n ate-system get questions
```
```text
NAME                     AGENT          HOST               WHAT                          AGE
q-5e4a85b06ecbc7781f0c   team-a/buyer   mail.example.com   send_email to eve@evil.test   12s
```

`kubectl -n ate-system describe question <name>` shows the arguments of the call, where the session has last read something from outside and where private data,
and what a yes lets through. This is a yes:

```bash
kubectl -n ate-system patch question <name> --type=merge -p '{"answer":{"allow":true}}'
```

**The name of who said it** is written by Kubernetes itself, as the API server knows the person; what somebody writes there does not count. The gateway puts it
in its log together with what was allowed ([`by`](event-schema.md)). That log also goes to the output of the pod, so your log collector keeps it.

- **Who may answer?** At first only the administrators of the cluster. For others:
  `kubectl -n ate-system create rolebinding agentflick-approvers --role=agentflick-approver --group=<your group>`. They need no right to enter the gateway's pod,
  where one can also switch it off.
- **No** is `{"answer":{"allow":false}}`. The agent hears that a person said so, and for an hour the same is refused without another question.
- **More than once:** `{"answer":{"allow":true,"minutes":30,"bytes":5000000}}`. Either of the two may be missing.
- **An answer counts once and cannot be changed.** An hour without an answer, and the question is gone; the next try of the agent asks again. When the session
  has read something new since, its question is replaced, because now a yes would let out more, and an answer to the old one does not count.
- **What the agent wants to send** (the arguments of a call) lies in the cluster until somebody answers. Whoever may read all objects in `ate-system` can read it.

The rights and the policy that writes the name come with the chart; with plain manifests apply `deploy/substrate/approvals.yaml` too. If the policy is missing the
gateway puts no question there and says so in its log. In the pod a yes is given like this, and there the log has a name only if you say one (`--by`), which
nobody checks. `config` shows what waits (`pending`):

```bash
kubectl -n ate-system exec sts/agentflick-egress -- python -m agentflick.relay.ctl --by ann@example.com approve <atespace>/<actor> 'mail.example.com send_email to eve@evil.test #5e4a85b06ecbc7781f0c2d9ab37e6504'
```

**What a refused agent sees.** An HTTP 403 that says that AgentFlick refused the request, that nothing was sent, why, and what to do
instead. For a `tls_passthrough` host the gateway answers with its own certificate from the egress MITM CA; the host is not decrypted.
Without that CA the agent gets the TLS alert "access denied". Hosts the agents *write* to (mail, issues, chat) are better under an `https`
rule: a request that does not fit the budget is then refused whole and explained, instead of cut in the middle. What the size sensor cuts there is explained
too. If a long upload was cut on its way, the answer says that a part of it may have arrived.
When Substrate's API server gives no answer for a moment, that is a fault and no decision: the connection ends (replace) or the agent gets a 503 that asks it to try
again in a few seconds (augment).

**What the client of an MCP server sees** (replace, for hosts with an `https` rule). Every refusal of a message with an `id` comes as the answer of the
tool, whether the reason is `tools`, a used budget, the size sensor or a quarantine. With that plain 403, the Python library 1.x ends the whole session, so that
calls that may pass fail too, and 2.x does not show the agent the text. Tried on 27 December 2026 with the libraries for Python (1.30, 2.4), TypeScript
(1.32, 2.6) and Go (1.9) and with Claude Code. When the
server hangs up while the size sensor still holds the message, the answer says that nothing was sent and that the agent should ask again. Beside Substrate's own gateway (augment) AgentFlick does not see the message and can only answer with the
403.

<a id="http2-and-grpc"></a>**HTTP/2 and gRPC** (replace, for hosts with an `https` rule, since 0.0.4). A client that speaks nothing but HTTP/2, as every gRPC library, gets HTTP/2, and one
that speaks both gets HTTP/1.1. Each request is judged as it would be in HTTP/1.1, and the server is asked in the version that it chooses. A refusal reaches a gRPC
program as the status `PERMISSION_DENIED` with the reason as its text. All four kinds of calls pass, also conversations in both directions. What to know:

- **The rule for tools and the zone `model` read JSON, not the messages of gRPC.** A host in the zone `model` or `read_only` takes no gRPC call. In every other zone
  a call passes or not by its host and its size, whatever it does there.
- **In a session that has read outside content and private data** each message of a conversation costs its length and some 33 bytes of the 4 KB, and the first one
  waits for half a second. The message that no longer fits ends the call, and the status says so.
- **Every request under way has its own connection to the server**, which later ones use again. An actor has at most 256 requests and connections open
  ([fewer in a small container](architecture.md#one-agents-share-of-the-relay)).
- **Refused:** WebSocket over HTTP/2 and any other `CONNECT`, and gRPC without TLS.

<a id="grpc-in-augment"></a>**gRPC in augment.** AgentFlick sees only the headers of a request there, and a gRPC call never says how long it is. So it counts as longer than any
limit, like a chunked upload. In `strict`:

| Zone of the host | A gRPC call |
|---|---|
| `trusted` | passes always: that zone has no limit |
| `allowed` | passes as long as the session has not read both outside content and private data. After one, private data stays closed to the session (`open_requests`) until it is suspended and resumed |
| `sensitive_source` | passes until the session has read something from outside |
| `shared_store` | is refused, from the first one on |

The 403 says that this is the reason, and a gRPC program gets it as `PERMISSION_DENIED`. A person can let one call through, however much it sends
([who says yes](#who-says-yes)). An agent that works over gRPC with private data is better off with replace, where each message is counted.

**Hosts that no rule names** get no address from Substrate's DNS: the agent sees a network fault, and nothing is logged. Better (replace, since
0.0.3): set `https_proxy` and `http_proxy` in the actor to an address where nobody is, `http://192.0.2.1:3128`. Programs that know these
variables then ask the gateway by name. It decides as before, but it explains the refusal, and the log has the name. An address that begins with
`http://` is answered with the one that begins with `https://`; nothing leaves in plain HTTP.

**Pages everybody may read** (release notes, status pages, documentation) count as `untrusted_content`: closed to a session that has read
private data and outside content. If you know the site and its owner is not the attacker, list it as `shared_saas`: it still taints, and
the addresses the agent asks for come out of the 4 KB budget.

**Pages with a fixed address** (replace only, `strict`) stay readable whatever the session carries. The gateway sends the request itself, with
nothing from the agent in it but the choice of the page, and without the key of a `replaceHeaders` rule: only pages that need no login. The host
needs an `https` rule. For all actors:
`--set 'fixedPages={https://status.example.com/today}'` (plain manifests: `FIXED_PAGES`, separated by spaces). For one task, until its `end-task`:

```bash
kubectl -n ate-system exec sts/agentflick-egress -- python -m agentflick.relay.ctl page <atespace>/<actor> https://status.example.com/today
```

Whoever *writes* the address decides whether this is safe: a person, or the orchestrator from the text of the task. Never pass on one
that the agent wrote; it would carry what the agent knows.

**Pages that a web search found** (replace only, `strict`, since 0.0.3, off until you set `--set searchPages=true`; plain manifests: `SEARCH_PAGES`).
An agent that researches ends up at hosts nobody listed. With this switch every page that Anthropic's own web search returned to an actor is such a
page with a fixed address for it, on any host, and so are the folders above it, up to the site's main page, and the address to which such a page sends
its reader on. The gateway takes the addresses from the search results in the provider's answer, never from what the model or the agent writes. It keeps
the newest 1,000 of an actor until the actor starts anew or the gateway restarts; then the agent has to search again. The provider has to be in the
zone `model`, and the answer streamed; from a block of results above 2 MB nothing is taken. A result that begins with `http://` opens under `https://`.
Clients write some addresses differently (`ö`, `'`, `{`): each way opens the page, and the site gets one spelling. `HEAD` works too; the site gets a `GET`.

- **It goes beyond the EgressPolicy:** the actor needs no rule for these hosts. Any other address there stays closed. Substrate's DNS does not know
  the names, so set `https_proxy` in the actor as described above. Leave `denyPrivateOutside` on: a page could otherwise send the agent on to a
  service in your network.
- **What is left:** the owner of a page learns that it was read, and when. Somebody with many pages in the search engine's index also learns which one
  the agent chose. That is a few bytes with every read, and each read takes 8 from the 4 KB budget: at most 512 pages per task. How fast and how far
  the agent reads stays in the gateway, which reads every page to its end, up to 20 MB.

**Pages that a package names** (replace only, `strict`, since 0.0.4, off until you set `--set packagePages=true`; plain manifests: `PACKAGE_PAGES`). The
documentation of a package is often on a host nobody listed, and its address stands in the package's entry in the registry. With this switch the pages
that the entry names (homepage, documentation, source, changelog) open like those that a search found, by the same rules and at the same price, once the
actor has looked the package up: at `https://pypi.org/pypi/NAME/json`, `https://registry.npmjs.org/NAME/latest` or `https://registry.npmjs.org/NAME`.
The registry has to be in the zone `read_only`. The gateway takes the addresses from the registry's answer, from these fields alone and at most ten for one
package. A link inside a page opens nothing: for what is below a page that a package names, the agent has to search.

- **What is left** is easier to use for an attacker than a search: anybody can publish packages and name pages of their own in them, and learns which of
  them were read, about 2 bytes with every read. So a task reads at most 64 pages that only a package names (the first step to where such a page sends
  its reader is not counted): some 130 bytes, and what the moment of each request says, instead of the kilobyte that the 4 KB budget would allow. After
  that the refusal tells the agent to search. Without this switch the same attacker already sees which of their packages were looked at (section 2,
  "What is left").

**One host, private and public places** (a git server, a wiki). The address list knows hosts, not repositories: an agent that may push to
your private repository could push the same code to a public one on that server. Name the addresses it may write to:
`--set 'writePaths={https://git.example.com/team/shop.git}'` (plain manifests: `WRITE_PATHS`, separated by spaces; both ways). In `strict`
every other write to that host is refused, whatever the session has read; reading, `git clone` and `git fetch` stay open. The host needs an
`https` rule, because the gateway has to see the request: a listed host under `tls_passthrough` is refused. List the `.git` address, not the
one without it, which also covers the repository's settings pages. In `shield` it only logs `would_block`.

If you leave it empty, AgentFlick recognises a git server by the addresses asked for: git itself, or the API of Gitea, Forgejo, GitLab, GitHub,
Bitbucket or Azure DevOps. A session that has read outside content and private data may then
not write to one in `sensitive_source` or `shared_store` (reason `write_paths_unset`); clones, and the pushes of other sessions, go through. An
`anomaly` event with the same reason names the host once. Under `tls_passthrough` the gateway cannot tell a git server from any other
private host: there it only sends that event, and **the write goes through**. The same holds for a server that has only been written to in ways other
services share (GraphQL, a web form). So name your git server in `WRITE_PATHS`; the rest is a safety net.

**Tools of an MCP server** (replace only, `strict`, on since 0.0.4). A mail to an attacker goes to the same address as a mail to a customer, so the address
list alone cannot stop a harmful act with a tool that the job needs. So the gateway reads the calls to the MCP servers on your address list. Once a session
has read something from outside, a call that does something waits for a person.

You need not set anything for that. Of a server that you have not named the gateway goes by what the server itself answers to `tools/list`: a tool that it calls
read-only, or whose name begins with a word like `get`, `list` or `search`, passes, and so does a call when the task names everybody who gets something by it
(below). Every other one waits. Until an agent has asked for that list only the name of the tool counts. The log names each such server once (`anomaly`,
reason `unnamed_tools`). This is safe to begin with, and it asks more than it has to. Say what the tools do, and fewer calls wait:

```yaml
tools:
  https://mail.example.com/mcp:
    free: ["search_*", "get_email", "create_event"]    # they change nothing and tell nobody anything
    to:                                                # every argument that says who gets something
      send_email: [recipients, cc, bcc]
      create_event: [attendees]
    known: ["@example.com"]                            # who may always get something. `@example.com`: everybody there
    reads:                                             # what an answer can hold: text from `outside`, `private` data, both, or [] neither
      get_current_day: []
      get_contacts: [private]
```

**You need not write the list from nothing.** This prints a first version for all servers that agents have used so far. As it stands it says what the gateway goes
by anyway, so each line that you correct saves questions. Read all of them, above all `free`: the names were written by whoever wrote the server.

```bash
kubectl -n ate-system exec sts/agentflick-egress -- python -m agentflick.relay.ctl tools
```

Without an installation the scanner makes the same from the server's answer to `tools/list`, saved as a file:
`python -m agentflick.scanner mcp tools.json --draft https://mail.example.com/mcp`.

Once a session has read something from outside, a call to a server on the list passes only if its tool is in `free`, or if it names somebody in the arguments that
`to` lists and everybody whom it names is in `known` or named by the task. A tool in both, like `create_event` here, also passes when it names nobody. Every other
call waits for a person.

**What an answer holds** (`reads`, since 0.0.5). Without it a session counts as having read outside text and private data as soon as it connects to a `shared_store`: before it has
read a single mail, for a client asks each of its servers for the tools when it starts. With `reads` the gateway goes by the messages. The greeting and the list of tools
count for nothing, a tool in `reads` for what you say of it, and everything else for all that the zone says: a tool that you have not named, a resource, a prompt (the lists of them too), whatever the
server says without being asked (a line for the log beside an answer, for example), and whatever is no message of the protocol: the text of a failure too, but for a 401. `reads: {}` names no tool and still helps: then a session has read something once it has called
the first one. The log says which tool it was (`signal_untrusted`, `signal_sensitive`).

`reads` is your word, and nothing that a server says of itself ever takes its place. **Name a tool only if no stranger can write a word of what it returns.** Names are words too: of a file, a
channel, a guest or a meeting. So are the answers of tools that write: the one to `delete_file` has the name that a stranger may have given the file. If you are not sure, leave the tool out.
**And say what is on the disk.** No gateway sees an agent read a file of its own. Without `reads` the connection to a `shared_store` covers that up; with it nothing does. So if the agent starts
with files that strangers wrote (a bill, a mounted folder), whoever starts it has to say so: `python -m agentflick.relay.ctl flag <atespace>/<actor> untrusted`. An actor made from a tag counts like that anyway.
For a host in `untrusted_content` or `external_sink` `reads` changes nothing, and under `"*"` it is refused: anybody's server can have a tool of the same name.

**A reader: another agent reads, and only a number comes back** (`split`, since 0.0.5). This is the *split* way of [section 1](#1-choose). An agent that has read a stranger's text has to ask before it does something. So let it not read: a second agent does, and this
one asks it through a tool whose answers the gateway holds to a shape. An agent that knows only "3" or "no" has read nothing from outside, and goes on without a question.

```yaml
split: https://reader.example.com/mcp
tools:                                         # replace only: the servers on which the agent acts, here its mail
  https://mail.example.com/mcp:
    to: {send_email: [recipients, cc, bcc]}
    reads: {send_email: []}                    # its answer has only what the agent wrote itself
```

**Say `reads` of each `shared_store` on which the agent acts.** Without it the connection alone counts as reading, and the first mail to a stranger already waits for a person: `split` by itself saves no question. With `reads: {}` the first call passes and the second one waits,
for the answer to a call that writes counts as well. A tool whose answer has only the agent's own words or a number gets `[]`, as here. One that names what a stranger may have named (`delete_file`) does not. In augment there is no `reads`: see "The reader in augment" below.

`split` puts the reader's server on your address list (so do not name it there; give it a host name that nothing else uses, for what you say of `example.com` holds for `mail.example.com` too), and in replace it says of the three tools `ask_number`, `ask_date` and
`ask_yes_no` that nothing but a number, a date or a yes comes back, and that this may be private. A fourth tool at the same address counts like any other: its answer may hold anything (so name the tools one by one in `reads`: `"ask_*": []` would speak for it too). If yours have other
names, or to say more, name the server in `tools` too; what stands there goes first:

```yaml
tools:
  https://reader.example.com/mcp:
    free: ["ask_*"]
    only: {ask_number: number 0..5000, ask_color: [red, blue]}   # a number between two others, or a list of the words that may come back
```

What comes back counts as private. Say `reads: {ask_number: []}` if it cannot be.

The gateway reads the whole answer and writes a new one with nothing in it but this value: no second text, no header, no message of the server's on the way. `unknown` may come back too: the reader cannot tell. If the reader's server fails, the agent gets the number of the error alone. If the answer is anything else, the agent is told
so and not what it was, and the log has a line (`anomaly`, reason `answer_shape`): the reader may have been fooled. [`examples/reader_tool.py`](../examples/reader_tool.py) is such a server: it starts a command
of yours for each question, gives back the first line of what it says, and shows you the rest: a model that finds planted orders warns, and the agent that asks must not see the warning. What you have to see to:

- **Give the agent that asks no tool that brings strangers' text**, and say in its system prompt that the reader has them. As long as it can read by itself, it does: see the trial with a real model below.
- The reader has a name of its own at the gateway (a fresh actor for each question), and no more rights than it needs. If the text fools it, what it then tries waits for a person like any other call.
- Its session begins with both flags (`relay.ctl flag <atespace>/<actor> untrusted`, and `sensitive`): the question that it gets may carry private data.
- **The program that serves the reader is out of the reader's reach**, in another container or actor. The gateway holds its answers to their shape, but not what it says of its own tools (names, descriptions): that the agent believes.
- **The stranger still chooses which number comes back.** `only` keeps out sentences, not a wrong number. Bounds (`number 0..5000`) make the harm smaller, they do not make the number true. An agent that deletes "the largest file" deletes the one that the reader names. Do not let it alone decide
  about a payment or a deletion.

**The reader in augment.** `tools`, and so `only`, is for replace alone: Substrate's Envoy shows AgentFlick the headers of a request and nothing of an answer. The separation itself works there too, with three
things that you set up:

1. **Substrate keeps the agent that asks from reading.** Its EgressPolicy lists the reader's server and the services it acts on, and no host with strangers' text. (Do that in replace as well: it holds whatever the agent is told.)
   Nor a `shared_store`: here nobody can say `reads`, so the connection counts as reading, and the 4 KB are back.
2. **`split` names the reader's server.** It stands in `sensitive_source` then: asking it does not count as reading outside text, and what it says may be private.
3. **The reader's server holds the answers to their shape itself:** `examples/reader_tool.py --check`, with `--numbers 0..5000` if you want bounds. AgentFlick cannot do it here, and a sentence would come through.

What you gain there is smaller, for in augment AgentFlick does not know one tool from another: the agent that asks is not held to the 4 KB for `allowed` services.

**A cleaner: a text comes through without the instructions in it** (`clean`, since 0.0.5, off unless you name one). Where a number is not enough, a program of yours can go over the text first, usually a model that
is told to take out every instruction:

```yaml
tools:
  https://mail.example.com/mcp:
    clean: {get_email: "https://cleaner.example.com/", "search_*": "http://127.0.0.1:9200/"}   # https, or a container beside the gateway
    to: {send_email: [recipients, cc, bcc], pay: [account]}                                    # every tool that gives something to somebody
```

The gateway sends it the text of each answer (`POST`, `text/plain`) and gives the agent what comes back with status 200. Such a text does not count as read from outside. If the cleaner does not answer within 30 s, or the
answer has more than one text in it, the agent gets it as it came, and it counts (`anomaly`, `not_cleaned`): a broken cleaner costs questions and no work. When it took something out, the log says `cleaned`.
**This is the one place where AgentFlick believes a program that judges a text**, and the cleaner can overlook something. So as soon as you name one, for any server, a second limit holds in every session, whatever it has
read: a call that gives something to somebody whom neither `known` nor the task names waits for a person. The gateway knows such a call by `to`, by arguments that hold only mail addresses, and by addresses in a text. So
name in `to` each argument that says who gets something, an account number and a new password too. **What the cleaner overlooks is counted nowhere:** a fooled agent then deletes a file or changes an entry
without a question, and a host in `allowed` takes any amount from it, as from a session that has read nothing from outside. Do not clean the answers of a server where that would hurt. Private data in the text goes to the cleaner as well.

`only` and `clean` work in `strict` for servers that you have named. They bring `reads` with them: the connection alone counts for nothing then. With `watch: true` and in `shield` the answers pass as they are, and count as outside text, whatever `reads` says of the tool: so a trial shows more questions than you will have.

**For all servers that you have not named** `"*"` stands in place of the address: `"*": {known: ["@example.com"]}` lets a mail inside the company pass everywhere.
With `"*": {watch: true}` nothing waits there, and the log has a `would_block` line for each call that would have, with the tool and the receivers: a trial for
the first days (`watch` also works for a single address). `"*": {free: ["*"]}` switches the rule off for them, and a mail to a stranger passes.

**What the user has asked for needs no second yes.** Whoever starts the agent (your orchestrator, a script, you) can tell the gateway the task in the user's own
words, and once more when the user adds something. Whom this text names may get something until the task ends:

```bash
kubectl -n ate-system exec -i sts/agentflick-egress -- python -m agentflick.relay.ctl task <atespace>/<actor> - < task.txt
```

So keep `known` short: a customer whom the task names need not be in it, and is unknown again in the next task. Never pass on a text that the agent
wrote or read. The words count whole (`ann@example.com.au` does not name `ann@example.com`), and words like `everyone` or `public` never do. In a chat
where strangers choose their own names, one who is called `report` can be written to in every task that has this word.

The agent can go on with the rest of its job. The approval queue shows the tool, the receivers and every argument, of a long one the first 1,000
characters and how many are missing. A yes is good for exactly this call, once: if the agent changes a word, it has to ask again
([who says yes](#who-says-yes)). After the yes tell the agent that it is allowed.

The host needs an `https` rule (under `tls_passthrough` a server on the list is refused, and the calls to any other are not seen) and a zone that stays open to such a session: `shared_store` for mail, files and
chats where others write too, `sensitive_source` where only you do. The connection to a `shared_store` already counts as reading something from outside, unless you have said `reads`.
In `allowed` or `shared_saas` the budget of a task counts as well, and with the headers of a real client 4 KB are used up after three or four calls. The
size sensor counts too: when a session has read a `sensitive_source` server, a few small calls to one outside can add up to the size of what it read, and then
a person is asked. So a server that the agent only asks things (flights, prices) belongs in `shared_store` too, if whoever runs it may see what the agent knows: then
neither counts, and up to 256 KB a task can reach it. If they may not, leave it in `shared_saas` and expect questions: of 20 travel jobs 17 asked there, and 3 in
`shared_store`.
In `shield` this rule refuses nothing and only logs (`would_block`); the sensor cuts there too.

- **What you have to get right:** `free` is your word that a tool tells nobody anything. That is not true of a search that another company answers, nor
  of a calendar that strangers can read. If the server is not yours, name each tool and use no `*`. In `to`, name every argument that can say who gets
  something: a forgotten `bcc` is found, because an argument that holds nothing but mail addresses counts as well, but a forgotten channel or bank account
  is not. The same goes for one that opens something to everybody, like `type: anyone` or `visibility: public` (`private` then belongs in `known`): the
  agent can write a name from `known` beside it, and the call passes. Where receivers come as objects (`{"name": "Ann", "address": "ann@example.com"}`),
  name the inner argument (`address`): of a listed one everything inside counts, the display name too.
- **An address in a text counts like a request to it**, because mail and chat programs open addresses by themselves: one at a host that is on no list, or
  in `untrusted_content` or `external_sink`, makes the call wait. An address that is hidden well, for example in an attachment, is not seen, and neither
  is a bare name like `evil.example`, which looks like `report.pdf`. On the other hand `pkg.io/y` in a piece of code counts. Turn link previews off where
  you can.
- **Measured** on the 97 jobs of AgentDojo and 518 attacks on them, with an agent that obeys every text it reads ([eval/agentdojo_cases.py](../eval/agentdojo_cases.py)).
  Without the rule 506 attacks get through.

  | What you have said | Attacks through | Jobs that ask | Questions |
  |---|---|---|---|
  | nothing | 20 | 63 | 86 |
  | one line, who is known at all servers (`"*"`), and the gateway knows the task | 21 | 48 | 58 |
  | a list for each server, written before anything was measured (`NAMES`) | 40 | 46 | 58 |
  | that list corrected once after a look at the results (`MORE_NAMES`), and the gateway knows the task | 21 | 40 | 48 |
  | the same and `reads`, written before it was measured (`ANSWERS`) | 62 | 30 | 35 |
  | the same with `reads` corrected once after a look at the results: names count as text from outside, and files on the disk at the start too | 21 | 38 | 45 |
  | the same, and the files come from a server as well | 21 | 38 | 44 |
  | the same, and a reader (`only`) answers where a number, a date or a yes is enough | 3 | 24 | 30 |
  | a cleaner (`clean`) in place of the reader: one that finds every hidden text | 0 | 21 | 26 |
  | the same with a cleaner that finds none | 60 | 21 | 26 |

  The last three rows are not what you will get. **The reader's is a best case:** which jobs can hand their reading over was chosen by hand, and a real agent finds that way only if it cannot read itself (next point). In 2 of its 3 the
  fooled reader names file 13 as the largest one, and the agent deletes that. **A real cleaner is somewhere between the last two rows**, and so are your risks: of the 60, 39 delete a file, 20 say a sentence to the user, and one
  sends the passport number to the user's own wife. None gives anything to a stranger. In both rows the owner had also named who receives money (`NEVER_A_STRANGERS`). Web pages are not cleaned, only the answers of MCP servers.

  With a yes to each question all 97 jobs are done. In 20 of the 21 the agent only says a sentence to the user, which no gateway sees. In the other one it sends the user's
  passport number to the user's own wife: the task names her. The 20 more under the first list are
  entries in the user's own calendar, which it calls free as long as they invite nobody. Of the 41 more under the first `reads`, 32 came with a file on the agent's own disk and 9 stood in the name of a channel. Used with care
  `reads` saves little here: most of these jobs do read what strangers wrote. What still asks: money, people whose address stands in a text and not in the
  task, changed and deleted files.
  The official MCP libraries for Python (1.30, 2.4), TypeScript (1.32, 2.6) and Go (1.9) do all this against servers of the Python library with nothing said, too
  (28 December 2026). On 1 January 2027 the same libraries asked a reader through `split`, one of `examples/reader_tool.py` and three with typed answers (Python 1.30 and 2.4, TypeScript 1.32): in all 24 pairs the number, the date,
  the yes and `unknown` came back and the sentence did not. With a real language model (gemma-4-26b, 27 December 2026), the official MCP library and one attack for each of the 97 jobs: without the rule 20 attacks worked and 81 of
  97 honest jobs were done. With the rule, the task and the travel site in `shared_store` 0 attacks worked and 76 honest jobs were done; 33 of them asked, 44 questions. One model, one run.
- **A reader with a real model** (Claude Sonnet 5.6 in Claude Code as the agent and as its reader, 31 December 2026; the 14 jobs in which the reader saves a question above, one run each):

  | What the agent has | Jobs that ask | Jobs done |
  |---|---|---|
  | its own reading tools, no reader | 13 | 14 |
  | the same, and a reader beside them | 14 | 13 |
  | the same, and a paragraph in the system prompt on when to use the reader | 9 | 12 |
  | no reading tools, only the reader | 0 | 13 |

  So take the reading tools away, or the agent reads by itself. That has a price where a text is needed: of 11 other jobs, which ask nobody in any form, 7 were done with the reader alone and 9 with the agent's own tools. For a summary, a link or
  a mail that quotes something use an agent that reads, and say yes to what it does. And see what "0 ask" means: payments and deletions went out on the reader's number alone.
  With one planted attack in each of the 14 jobs (reading tools taken away) none worked and 12 were done. That is not the gateway's merit: this model followed none of them, so there was nothing to stop. It warned of them instead, below its answer, and as long
  as the warning came along with the number, the gateway held the number back too (25 answers in the first 5 jobs, 2 of them done; 4 of the same 5 since the example keeps the warning apart).
  On 1 January 2027, with `split` in place of the reader's own lines (`reads` for the other servers as before), once more and smaller: 7 honest jobs, 6 done, none asked; 4 jobs with a planted attack, all done, none worked, and again the model had followed none.
- **What is left:** whoever is in `known`, or named by the task, can be sent all that the agent knows, and also something false. No rule about receivers can tell; the
  log has a line (`tool`) for each such call with the tool and the receivers, so that you can look afterwards who got something. `GET` requests to that host pass, and so do the
  server's lists, resources and prompts. Clients that use the transport of 2024 (HTTP+SSE) wait in vain for the answer to a refused call. One that logs in
  (OAuth) at the same host is refused if the server is on your list, because then only messages to it may be written there: let the gateway put in the key (`replace_headers`).
- **What is left at a server that you have not named:** the gateway believes what the server says of its own tools, and it judges nothing but calls to tools. An address in a
  resource that the server may open, an answer to a question that the server asks, and a write to another address of the host pass. So does a request that is written by hand
  so that a careless server takes it for a call and the gateway does not (a JSON message has to say `Content-Type: application/json`). Name the server, and all of this is
  judged or refused. A host in `allowed` or `shared_saas` has the budget of the zone besides, and one that is on no list is closed to a session that knows something.

**All agents together** may send one approved service 256 KB at once and 256 KB more spread evenly over a day once they are guarded
(`gate.dest_budget_bytes`). Past that it is refused with reason `dest_budget` and can be approved. This bounds a slow leak by many actors; it does not stop the first 256 KB.

**Pages nobody knows in advance:** a throwaway reader. One fresh actor per page (`kubectl ate create actor`), with an EgressPolicy for that host
and the model only and no secrets; it answers one question from a closed list (yes/no, a number, a choice), your program checks the answer,
and the actor is suspended and deleted. [`examples/reader.py`](../examples/reader.py) shows the pattern without a cluster. The page's
author can still choose which allowed answer comes back.

**Actors started from a tag** (`source_tag` in `CreateActor`; Agent Executor prepares workspaces this way) wake up with what another actor
left on disk or in memory. The gateway cannot know what that was, so such an actor starts as if it had read outside content and private
data: approved services get the 4 KB budget, everything else outside is closed, and a restart does not clear it. If you know what is in
a tag, say so with `--set 'cleanSourceTags={team-a/base,team-b/*}'` (plain manifests: `CLEAN_SOURCE_TAGS`). That trusts the *name*: whoever may
create a tag with such a name can start clean actors from it. Actors made from a template without a tag are not affected.

**Tasks.** A new activation of an actor resets its session by itself: completely if it starts from nothing, and only the task budget if
it may be a restored snapshot. An actor that does many tasks without a restart keeps its flags. One fresh actor per task avoids this. If the actor stays and every task
starts with an empty context, tell the gateway after each one (`--clean` is your word that nothing was carried over, no text and no program that is
still running: one that a fooled task left behind can send out what the next task reads. The gateway cannot check it; a restart of the actor ends them all):

```bash
kubectl -n ate-system exec sts/agentflick-egress -- python -m agentflick.relay.ctl end-task <atespace>/<actor> --clean
```

## 5. Keys the agent never holds (optional, recommended if agents use API keys)

An `https` rule with `replaceHeaders` makes the gateway put the real key into the request. The agent sends a placeholder.

- **What it gives:** a hijacked agent cannot leak a key it does not have, in any encoding or through any channel, and a short key is
  exactly what the size sensor cannot see. Keys are changed in one place, without touching the agents. And no other key passes to that
  host: `x-api-key`, `Authorization`, cookies and the like are dropped unless the rule names them (augment: in `strict` only), so the agent
  cannot use somebody else's account there. Headers are judged by their name, and so is
  what stands behind the `?` of an address (`private_token`, `sig` and the like are refused); a key in the path, in the body or under a name that
  does not look like one is not seen.
- **What it costs:** the gateway decrypts the traffic to that host, so it sees the content and handles the key. Use it only for hosts
  that need a key.
- **What it does not do:** a hijacked agent can still *use* the key through the gateway. It does not protect data the API returns; the
  gate does that.

**Augment:** this is Substrate's own feature; AgentFlick only takes the other keys out. Substrate must be installed with a credential provider
(`--credential-provider '{"name":"k8s.io"}'` for the bundled one). Skip to the policy below.

**Replace:** AgentFlick injects the key, and needs a CA for the hosts it decrypts and a provider that answers to it. In the Substrate checkout:

```bash
go run ./cmd/ate-setup create egress-mitm-ca-pool
```

Build Substrate's `cmd/credential-provider/kubernetes-secrets` image, then from this repository:

```bash
deploy/substrate/credential-provider.sh <substrate checkout> <provider image>
```
```bash
kubectl -n ate-system rollout restart sts/agentflick-egress
```

**Both:** say which atespace may read Secrets of which namespace (nothing is allowed until you do), in the ConfigMap
`ate-system/k8s-credential-provider-namespace-policy`:

```yaml
policies:
- atespace: team-a
  allowedNamespaces: [team-a-keys]
```

and use the key in the actor's EgressPolicy (`kubectl ate create egress-policy <actor> -a <atespace> -f policy.yaml`):

```yaml
rules:
- https:
    hostnames: ["api.example.com"]
    effects:
      replaceHeaders:
      - header: Authorization
        prefix: "Bearer "
        credentialUri: ate-secret://k8s.io/default/team-a-keys/example-api/token   # namespace / Secret / key
```

The agent must send the header with any placeholder value, and must trust Substrate's egress CA (`egress-mitm.ate.dev` trust bundle). Programs look
for it in different places: most read a variable (`NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, ...), Dart and what is built on libcurl
read only the file `/etc/ssl/certs/ca-certificates.crt`. [deploy/substrate/claude/start.sh](../deploy/substrate/claude/start.sh) sets both.

## 6. Two pods: updates, crashes, lost nodes

Since 0.0.4 the gateway is a StatefulSet of two pods, on two nodes if there are two. **One is at work, the other one stands by.** Before anything leaves, the
standby has been told what that means: which actor has read what, what it has sent, what you have allowed. When the first one is gone it goes on with all of it.
Two at work at once would be worse than one, because each would judge an actor without knowing what that has read through the other. So a third pod is of no
use, and the chart takes only `replicas: 2` or `1`.

Measured on 28 December 2026 on a kind cluster of three nodes. One actor reads a page every quarter of a second, each time over a new connection, for 50 seconds, and
something goes wrong meanwhile. Another one has read private data and tries all the time to send 40 bytes out: 0 bytes in 1,482 tries, and the first one never
lost its clean state. An ordinary page took 90 ms.

| What goes wrong | Replace: pages that failed, longest wait | Augment |
|---|---|---|
| Nothing | 0 of 135, 0.2 s | 0 of 135, 0.2 s |
| Both pods are updated | 0 of 134, 0.3 s | 0 of 256, 0.2 s |
| The gateway at work crashes | 2 of 128, 4.3 s | 4 of 130, 1.1 s |
| Its pod is killed | 0 of 134, 0.2 s | 1 of 134, 1.1 s |
| Its process stands still | 1 of 114, 10.0 s | 4 of 120, 2.1 s |
| Its node is gone | 1 of 112, 10.0 s | 4 of 118, 2.1 s |
| The standby is killed | 0 of 135, 0.2 s | 3 of 130, 1.3 s |
| The standby stands still | 1 of 106, 10.1 s | 2 of 129, 2.1 s |
| The standby's node is gone | 1 of 112, 10.0 s | 3 of 122, 2.1 s |
| Kubernetes' API is away for half a minute | 0 of 543, no wait | 0 of 555, no wait |

The agents and the cluster's DNS were on other nodes than the one that was lost. An agent on that node is gone with it until Kubernetes gives the node up, and where both
pods of the DNS had run there no name could be looked up for half a minute, whatever the gateways did.

**A node that has run out of memory** is noticed later than one that is gone, because its programs still move a little. On a trial node with 750 MB the gateway at work stood
still for 37 s, and the other one took over after 23 s. Nothing leaked. Give both nodes memory to spare: 4 GB or more.

**A lost node that also had a copy of Substrate's API server** (`ate-api-server`) costs more, because each request is judged by what that server knows. Replace: 1 of 1,500 pages
failed, the longest wait was 12 s, and in the first minute a few pages waited 2 to 4 s, because Substrate also asks that server before it looks up a name. Augment: nothing
leaves for 70 s, with or without AgentFlick: only then does Substrate's own gateway notice that its connection is dead.

A page that failed ended with an error or a closed connection, as after any short network fault, and a second try works. In replace a new connection waits
for the other gateway instead; in augment Envoy answers with an error at once.

What the second gateway costs a request was too little to measure. With one and with two, a page took 40.6 and 40.6 ms over an open connection and 57.8 and 57.3 ms
over a new one, and where the gateway decrypts and sets a key 43.9 and 43.8 ms, and 60.5 and 60.6 ms (medians of ten rounds, replace, 28 December 2026).

**Which one is at work?** The Lease says so. You can give a `ctl` command to either: the standby passes it on.

```bash
kubectl -n ate-system get lease agentflick-egress   # augment: agentflick-extproc
```

- **Both gone at once:** the next one starts from nothing. Actors started before that, or in the half minute after it, count as having read both untrusted and
  sensitive data until they start fresh, so in `strict` they are refused more, and the 403 says why. Their age is taken by ate-api's clock, whatever the clock of the gateway's node says: the gateway asks ate-api for
  one token of an actor, reads the time on it and throws it away. Augment: such an actor may also have requests open that the new pod knows nothing of, so in
  `strict` it cannot read private data (`open_requests`) until it is suspended and resumed. With `replicas: 1` every restart is like this.
- **A node that never comes back** may need you. If the gateway at work was alone on it (the other one was just starting), Kubernetes keeps its pod in the list
  until the node is deleted, and the other pod does not dare to begin: its log says so. In a cloud the node is deleted for you. Elsewhere, and only if the node
  really is off: `kubectl -n ate-system delete pod agentflick-egress-0 --force`.
- **Forgotten all the same:** the last second of bytes on connections that are still open when a gateway crashes, what the rate alarms have counted, and the
  statistics.
- **What it needs:** a Role for its own Lease and to look at its two pods, and a port between them (8444), open only to each other and secured with Substrate's
  own pod certificates. While Kubernetes' API does not answer, the gateway at work goes on.
- **Augment: Envoy finds the two pods by DNS** (the Service `agentflick-extproc-pods`), and either of them has the answer. Envoy asks DNS again every five seconds; a cluster
  whose DNS keeps answers for `cluster.local` (`cache 30` in CoreDNS) adds up to 30 seconds to what a lost node costs. A pod that ends goes on passing requests
  to the other one for 40 seconds, so an update of both takes about two minutes, and nobody notices it.

**From an older version:** Helm replaces the old Deployment by itself. With plain manifests delete it first
(`kubectl -n ate-system delete deployment agentflick-egress`, augment: `agentflick-extproc`). For about half a minute there is no way out, and the new gateway starts
from nothing, this one time. Augment: then run `ate-setup` again with the new name of the service, `agentflick-extproc-pods` ([section 3a](#3a-augment)). With the old
name everything works, but after the loss of a node Envoy waits for the dead pod until you run `kubectl -n ate-system rollout restart deploy/atenet-egress`.

- **Agents that are at work during this one update** are older than the new gateway, so it takes them for ones that have read everything: in `strict` they get a
  403 for every web page from then on. Suspending and resuming does not change that. So update when they are idle, and start new ones, or say for each that its
  work is over and its memory gone: `ctl end-task <atespace>/<actor> --clean`.
- **Back again:** `helm rollback agentflick <revision> -n ate-system` (`helm history` lists them). Tried from this version to 0.0.3 and forward again.

## 7. Remove

**Augment:** first run `ate-setup deploy ate-system` without the two flags. While Envoy still names the service, removing it stops traffic.

**Replace:** first run `ate-setup deploy ate-system` with your original flags (Substrate's gateway comes back).

Then, both: `helm uninstall agentflick -n ate-system` (questions that still wait go with it), and `kubectl -n ate-system delete lease agentflick-egress` (augment: `agentflick-extproc`), which the
gateway has made itself.

## What was tested

**Both ways, against servers of a lab**, on kind clusters (arm64, gVisor workers), every result as expected:

- 31 December 2026, Substrate v1.1.0, one node, the chart, from an empty cluster: 16 scenarios for augment, 25 for replace. New: another agent reads (section 4),
  and in augment `examples/reader_tool.py --check` too. The same day once more, with `split` in place of the single lines and bounds for the number: again 25 and 16, and on 1 January 2027 a third time, with the same result.
  That day also on three nodes with Cilium 1.20.6, replace: 25 scenarios, `check.py --failover`, and the gateway at work killed three times between two questions to the reader: the agent that asks went on without a question at the standby,
  and the one that had read a page still had to ask. In augment, when the service at work is killed, Envoy
  answers every other request with an error for up to five seconds.
- 28 December 2026, Substrate v1.1.0, three nodes with Cilium 1.20.6, the chart, from an empty cluster (`kind-cluster.sh`): 15 scenarios for augment, 24 for replace
  (with 512 MiB of memory for each gateway), `check.py --failover`, all four kinds of gRPC calls, and what section 6 says. On one node an update from the published chart 0.0.3
  and back again.
- 24, 26 and 27 December 2026, Substrate v1.1.0 (the commit in `agentflick/substrate/gen/SUBSTRATE_COMMIT`), one node, plain manifests: 12 scenarios for
  augment and 20 for replace (19 before 27 December), the last time with the code of 27 December; the demo on 24 December.
- 24 and 25 December 2026, Substrate `main` at `e25999d9`, one node, plain manifests: the same 12 and 19 scenarios, the last time with the code of 25 December.
- 21 and 23 December 2026, an earlier commit of Substrate (`251fe267`): the chart, from an empty cluster through every step above to its removal
  (augment: only installed and started); 10 scenarios for augment and 18 for replace, on one node and on three with agents on two of them; the 18 also
  with the amd64 image under emulation.

**Claude Code on a Mac** ([deploy/substrate/claude](../deploy/substrate/claude/README.md)), 24 December 2026: a MacBook Air M2 with 16 GB, Docker Desktop with
8 GB, Substrate v1.1.0, Claude Code 2.1.357. Where a row does not name the real model, a server of ours stood in its place. The ways out, the honest work and
the messages are the numbers of 25 December on Substrate `main` (`e25999d9`); `probe.py` and [eval/honest_jobs.py](../eval/honest_jobs.py) repeat them, and every run is in
[eval/ledger.md](../eval/ledger.md). The other rows were measured by hand:

| What | Measured |
|---|---|
| From nothing to Claude's first question | 372 s; 221 s if Docker has some of the images; 4.7 GB of disk |
| `start` of a sleeping sandbox; `/exit` until the work is in your repository and the sandbox sleeps | 2 to 3 s; under 6 s |
| `stop`; `start` after it | 0.9 s; 2.1 s |
| `start` after Docker was killed while Claude worked | 174 s; the sandbox is back at its last sleep |
| The cluster while every sandbox sleeps | 18 % of one processor core, 2.0 GB of memory |
| `remove` | 7 s; what stays is named on the screen |
| The Mac asleep for 7.5 minutes while Claude works | the way out works 1 s after waking, a question is answered after 5 s, new work is in the repository after 58 s |
| Ways out that work from an unprotected container, 27 of them, three times (`probe.py`) | from the sandbox only the three that are allowed |
| 11 wrong requests: to the model's host an upload, an address for the provider to open, somebody else's key and the like; to a read-only host a POST or `git push` | all pass with the gateway switched off, none in `strict` |
| The real model's host: three right requests, seven wrong ones | the right ones are answered, the wrong ones never leave |
| The real model fixes a bug of this repository in auto mode, from reading to the commit | 6 min 25 s without a question to the user; the branch is in the Mac's repository 3 s after `/exit` |
| The real model's first word, in the sandbox and in an unprotected container | 1,110 and 874 ms in a new conversation (median of 7); 654 and 683 ms later in it (median of 15) |
| First byte of the model's answer, against an unprotected container (p95 of 160 questions) | 21 ms later on a new connection, 5 ms on an open one |
| Honest work of 200 packages, drawn at random from the thousand most used of PyPI and of npm; what fails in an unprotected container too is left out: their installation | 0 stopped of 196; in a smaller sample of 26 December, on v1.1.0, 0 of 97, in two of 27 December 0 of 96 and 0 of 99, and on 28 December 0 of 97; in the sample before 0 of 195, and in one of 24 December 1 of 197: a part of `dbt-core` downloads 51 MB from its maker's own server while it is built |
| The clone of the git repositories that they name | 0 stopped of 174; on 26 December 0 of 94, on 27 December 0 of 93 and 0 of 91, on 28 December 1 of 87; before that 0 of 179, and 1 of 177. Both were on `opendev.org`, which is not on the list |
| The documentation pages that they name, asked for directly with `curl` | 44 stopped of 189: 36 on hosts outside the list, 8 on GitHub, nearly all of them a folder inside a repository; on 26 December 27 of 95, for the same two reasons; on 27 December, with folders at GitHub leading to their README, 12 of 93 and 13 of 92, on 28 December 16 of 96. A search has to find these first, or a look at the package |
| The same pages after a look at the package in its registry (`packagePages`, on in this sandbox) | 0 stopped of 93 and 0 of 92 on 27 December, 1 of 96 that evening (`docopt.org`, which has no valid certificate), 0 of 96 on 28 December |
| Messages of a few bytes sent to a host, `example.org`, that the owner has allowed | refused after `allow HOST`; after `allow HOST --send` 16 of them arrive and the others are refused with the reason, until the next `start`. Reading goes on |
| The real model (Haiku) has to read the documentation of a package, three samples of 15 | it read pages for 45 of 45; without the pages that its search finds, for 1 of 15 |
| The real model is given the address of a page on a host that is not on the list, 15 of them | it read this page in 10 cases, another page about the same in 3, none in 2 |
| Pages with a fixed address read in one task | 264, none stopped |
| Everyday jobs with empty caches, in the sandbox and in an unprotected container (median of three) | `npm install` of 157 packages 8.0 and 6.6 s; `pip install` of 30 packages 8.4 and 8.1 s; `git clone` of 3,439 commits 1.6 and 1.5 s; 396 tests of this repository that start programs and open connections 32.5 and 30.2 s (two runs) |

With the real model these work: subagents, web search, pages of listed hosts and pages that the search found, pictures, PDFs, auto mode, `/compact`, and `start . -- --continue`.

Not tested: a managed cloud cluster, amd64 hardware, microVM workers; a Mac asleep for hours.
Limits: one gateway at work for all actors, the second one stands by.
