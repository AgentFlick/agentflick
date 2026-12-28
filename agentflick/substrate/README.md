# agentflick/substrate

Runs AgentFlick as the egress gateway (policy enforcement point) of Agent Substrate. Apache-2.0, like the rest of the repository.

- `pep.py`, `identity.py`, `policy.py`, `ateapi_client.py`: atunnel mTLS identity, ate-api, EgressPolicy; traffic goes through the core's `Relay.admit` hook.
- `mitm.py`: TLS termination and credential injection for `https` rules.
- `extproc.py`: the other way in: an Envoy `ext_proc` service next to Substrate's own gateway (gate only, no size sensor);
  manifests and cluster scenarios in `deploy/substrate/augment/`.
- `gen/`: generated Substrate API stubs (`deploy/substrate/hack/gen-ateapi.sh`).
- `tests/`: unit tests with an atunnel simulator (`python -m pytest agentflick/substrate/tests`).
- `deploy/substrate/` (repository root): image, manifests, a check for every installation (`check.py`), a cluster to try things in
  (`SUBSTRATE=<substrate checkout> deploy/substrate/kind-cluster.sh replace`), and 24 scenarios there: ordinary work, leaks, evasions, restarts
  (`python deploy/substrate/scenarios/run-scenarios.py`).

How to choose between the two and install: [docs/substrate.md](../../docs/substrate.md).

Image: `docker build -f deploy/substrate/Dockerfile -t agentflick-egress .` (from the repository root).
Install the extra dependencies with `pip install "agentflick[substrate]"`.
