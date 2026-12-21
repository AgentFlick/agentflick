# AgentFlick on Agent Substrate

Choose one of two ways, install it, watch, then enforce. You need a working Agent Substrate, `kubectl`, `kubectl-ate`, a Substrate
checkout (for `ate-setup`), Docker, and an image registry your cluster can pull from. There is no published image or Helm chart yet.

## 1. Choose

| Question | Answer |
|---|---|
| Not using Substrate? | You need neither. Use the Docker setup: [install.md](install.md). |
| Must Substrate's own egress gateway stay? | **Augment** |
| Do agents reach hosts through `tls_passthrough` rules that must be guarded? | **Replace** |
| Do you want the size sensor (cuts an upload that looks like what was just read)? | **Replace** |
| Not sure | **Augment**: it changes less, and you can move later |

| | Replace | Augment |
|---|---|---|
| Path | actor → atunnel → **AgentFlick** → host | actor → atunnel → Substrate's Envoy → host; Envoy asks **AgentFlick** per request |
| Identity, EgressPolicy, credentials | AgentFlick does them | Substrate keeps doing them |
| Two-of-Three Rule and budget | yes | yes, with the size a request declares |
| Size sensor | yes | no |
| `tls_passthrough` hosts | guarded | **not seen at all** |
| Actor to actor (`agent` zone) in `strict` | the flags of both are merged | refused |
| `shield` mode | the sensor cuts, the gate is off | **only logs** what the gate would refuse; nothing is stopped |

Do not install both.

## 2. Address list and image (both ways)

The gate decides by what kind of host an address is. Copy the empty template and fill it in; every address you leave out counts as an
external target. What each zone means: [install.md](install.md) and `agentflick/relay/zones.yaml`.

```bash
cp deploy/zones.example.yaml my-zones.yaml
```
```bash
kubectl -n ate-system create configmap agentflick-zones --from-file=zones.yaml=my-zones.yaml
```

Build the image and push it to your registry (`registry.example.com` below stands for yours):

```bash
docker build -f deploy/substrate/Dockerfile -t registry.example.com/agentflick-egress:v1 .
```
```bash
docker push registry.example.com/agentflick-egress:v1
```

## 3a. Augment

Start the service before Substrate needs it:

```bash
sed 's|localhost:5001/agentflick-egress:dev|registry.example.com/agentflick-egress:v1|' deploy/substrate/augment/extproc.yaml | kubectl apply -f -
```
```bash
kubectl -n ate-system rollout status deploy/agentflick-extproc
```

The file starts in `strict`. To watch first (nothing is stopped meanwhile):

```bash
kubectl -n ate-system set env deploy/agentflick-extproc RELAY_MODE=shield
```

Then run `ate-setup deploy ate-system` again with the flags you installed Substrate with, plus:

```text
--experimental-additional-egress-extproc-service=ate-system/agentflick-extproc:50051
--egress-gateway-extra-spiffe-ids=spiffe://cluster.local/ns/ate-system/sa/agentflick-extproc
```

Use `https` rules in your EgressPolicies: a `tls_passthrough` host goes around AgentFlick.

## 3b. Replace

Run `ate-setup deploy ate-system` with the flags you installed Substrate with, plus:

```text
--no-atenet-egress
--default-egress-gateway-address=agentflick-egress.ate-system.svc:443
--egress-gateway-extra-spiffe-ids=spiffe://cluster.local/ns/ate-system/sa/agentflick-egress
--credential-provider={"enabled":false}
```

From here until AgentFlick runs, actors have no way out. This removes Substrate's gateway and its credential provider (section 5
installs one for AgentFlick). Then:

```bash
sed 's|localhost:5001/agentflick-egress:dev|registry.example.com/agentflick-egress:v1|' deploy/substrate/pep.yaml | kubectl apply -f -
```
```bash
kubectl -n ate-system rollout status deploy/agentflick-egress
```

Let the workers reach it, once in every namespace that has a WorkerPool:

```bash
kubectl -n <worker namespace> apply -f deploy/substrate/worker-egress.yaml
```

The file starts in `shield`: the sensor cuts, the gate is off.

## 4. Watch, then enforce

Let the agents do their normal work in `shield`, then ask what `strict` would have refused.

**Replace** (replays the log through the gate, and suggests a zone for hosts that are in none):

```bash
kubectl -n ate-system exec deploy/agentflick-egress -- python -m agentflick.relay.replay /tmp/agentflick/events.jsonl
```

**Augment** (the service logs it as it happens):

```bash
kubectl -n ate-system exec deploy/agentflick-extproc -- grep would_block /tmp/agentflick/events.jsonl
```

If the list holds only what you want stopped (from here on, for augment write `agentflick-extproc` instead of `agentflick-egress`):

```bash
kubectl -n ate-system set env deploy/agentflick-egress RELAY_MODE=strict
```

**Changing the address list.** Edit `my-zones.yaml`, then:

```bash
kubectl -n ate-system create configmap agentflick-zones --from-file=zones.yaml=my-zones.yaml --dry-run=client -o yaml | kubectl apply -f -
```
```bash
kubectl -n ate-system rollout restart deploy/agentflick-egress
```

If the list has a mistake the new pod does not start and the old one keeps working; `rollout status` shows it, `logs` says where.

**Every restart costs something** (mode, list, new image): sessions and the event log are in memory. Actors older than the restart
count as having read both untrusted and sensitive data until they start fresh, so in `strict` they are refused more. Read the log before
you restart.

**Tasks.** A new activation of an actor resets its session by itself: completely if it starts from nothing, and only the task budget if
it may be a restored snapshot. An actor that does many tasks without a restart keeps its flags. One fresh actor per task avoids this.

## 5. Keys the agent never holds (optional, recommended if agents use API keys)

An `https` rule with `replaceHeaders` makes the gateway put the real key into the request. The agent sends a placeholder.

- **What it gives:** a hijacked agent cannot leak a key it does not have, in any encoding or through any channel, and a short key is
  exactly what the size sensor cannot see. Keys are changed in one place, without touching the agents.
- **What it costs:** the gateway decrypts the traffic to that host, so it sees the content and handles the key. Use it only for hosts
  that need a key.
- **What it does not do:** a hijacked agent can still *use* the key through the gateway. It does not protect data the API returns; the
  gate does that.

**Augment:** this is Substrate's own feature and AgentFlick changes nothing in it. Substrate must be installed with a credential provider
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
kubectl -n ate-system rollout restart deploy/agentflick-egress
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

The agent must send the header with any placeholder value, and must trust Substrate's egress CA (`egress-mitm.ate.dev` trust bundle).

## 6. Remove

**Augment:** first run `ate-setup deploy ate-system` without the two flags. While Envoy still names the service, removing it stops traffic.
Then `kubectl delete -f deploy/substrate/augment/extproc.yaml`.

**Replace:** run `ate-setup deploy ate-system` with your original flags (Substrate's gateway comes back), then
`kubectl delete -f deploy/substrate/pep.yaml` and delete the `agentflick-egress` NetworkPolicy in every worker namespace.

Both: `kubectl -n ate-system delete configmap agentflick-zones`.

## What was tested

On 21 December 2026, on one kind cluster with the Substrate commit in `agentflick/substrate/gen/SUBSTRATE_COMMIT`: both ways, one after the
other, with these manifests; 17 scenarios for replace, 10 for augment, all as expected, key injection in both. Substrate was already
installed there: its gateway was switched with `ate-setup deploy atenet` and the API server's flags were set directly, so
`ate-setup deploy ate-system` with the flags above has not been run from an empty cluster.
Limits: one replica only; HTTP/1.1 only where AgentFlick decrypts.
