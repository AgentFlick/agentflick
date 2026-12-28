# What did the agents send yesterday, and where?

`python -m agentflick.report` answers that from the log your gateway already writes. It reads one file and prints a table. It installs nothing in
your cluster, sends nothing anywhere, writes no file and stops nothing.

It reads the logs of [agentgateway](https://agentgateway.dev) and of the Envoy that Agent Substrate uses as its egress gateway.

```bash
pip install agentflick
kubectl logs -n GATEWAY-NAMESPACE -l gateway.networking.k8s.io/gateway-name=GATEWAY --since=24h --tail=-1 > gate.log
python -m agentflick.report gate.log --inside internal.example
```

```text
2026-12-25 01:00:01 to 01:00:12 UTC, 12 requests from 4 agents. The gateway refused 1 of them: not counted.

support/a: 9,041 bytes to 3 places outside
         9,017   api.github.com          1 request
            18   docs.python.org         1 request
             6   paste.unknown.example   1 request
...
Not counted above: 3 requests (36 bytes) to your own places, 0 (0 bytes) to a model.
2 requests larger than 4 KB: support/a 1, support/c 1. AgentFlick's gate would have asked a person
about each, and about small ones too once they add up.
```

(A made-up day.) Look at the first line: `kubectl logs` gives only the newest log file of the container (10 MB unless your cluster says otherwise), so a
busy day may be cut short. The command asks every pod of an agentgateway by its label: `kubectl logs deploy/NAME` reads one pod only, and in a trial
with two it showed 53 of 96 requests. For another gateway take the label of its pods (`kubectl get pods --show-labels`).

## What is counted

- **Bytes** are the path of the address and the body. Headers are not in the log, so every number is the least that left.
- **Outside** is every place that is not your own and not a known model provider. Your own are private network addresses, names without a dot or with an
  ending such as `.internal`, and what you name with `--inside` (as often as you like; subdomains count too). A model provider the report does not
  know can be named that way too.
- What the gateway refused did not leave and is not counted. What the service refused did leave and is. What the gateway tried to pass on is counted
  too when nobody answered: the log does not say how much of it left.
- For MCP servers behind agentgateway the place is `mcp/NAME`, the name of the target. If the server is yours: `--inside NAME`. `mcp/?` is a message
  that names no server: the start of a connection, or the question which tools there are, which goes to all of them. If all are yours: `--inside '?'`.

A key can stand in the path of an address, so paths are never printed. At the end the report lists what the log does not show. An empty or unreadable
file is an error, not a clean report.

## agentgateway: two fields to add

Without the first the report knows how many requests there were, but not their size. Without the second it lists agents by network address, except under
Agent Substrate, where the name is there already. If you have a policy for the access log, add the fields there instead of making a second one.

```yaml
apiVersion: agentgateway.dev/v1alpha1
kind: AgentgatewayPolicy
metadata: {name: agentflick-log, namespace: GATEWAY-NAMESPACE}
spec:
  targetRefs: [{group: gateway.networking.k8s.io, kind: Gateway, name: GATEWAY}]
  frontend:
    accessLog:
      attributes:
        add:
        - {name: http.request.size, expression: 'request.headers["content-length"]'}
        - {name: agent, expression: 'source.unverifiedWorkload.namespace + "/" + source.unverifiedWorkload.serviceAccount'}
```

An agent is then called by its namespace and service account, so agents that share an account (often `default`) stand in one row. What does not run in a
pod is listed by its address. The gateway finds the name by the network address: enough for a report, not for a decision.

Tried with agentgateway 1.8.1 on 26 December 2026, as one program with a configuration file and in a small cluster with this policy: for ordinary
requests the report gave exactly the bytes that arrived at each place outside. A body sent in pieces has no `content-length` and gets a `+`. A message
to an MCP server or a model is counted as the agent sent it, and the gateway writes it anew, so a few bytes more or less arrive. Both sets of names in
its log are read, its own and OpenTelemetry's (`preset: otel`).

Let it write JSON: an `AgentgatewayParameters` in the same namespace with `spec: {logging: {format: json}}`, named in the Gateway under
`spec.infrastructure.parametersRef` (as one program: `config.logging.format: json`). Its text log puts names as they come, up to version 1.8, so an
agent could write a line about another one.

## Envoy under Agent Substrate: all requests, not a sample

Out of the box this Envoy writes the errors and about 1 % of the rest. A report from that is a sample, and the file does not show which it is, so the
report always reminds you. One call to Envoy's admin port makes it write everything, without a restart:
`POST /runtime_modify?access_log.min_status=0`. The part of an address behind the `?` is never in this log.
