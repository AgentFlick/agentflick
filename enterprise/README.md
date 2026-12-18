# enterprise/ (proprietary)

This folder is outside the root Apache-2.0 license: [LICENSE](LICENSE).

- `substrate/`: runs AgentFlick as Agent Substrate's egress gateway (PEP): atunnel mTLS identity, ate-api,
  EgressPolicy, MITM + credential injection for `https` rules; traffic goes through the core's `Relay.admit` hook.
- `tests/`: unit tests with an atunnel simulator (`python -m pytest enterprise/tests`).
- `deploy/substrate/`: image, manifests, kind demo (`SUBSTRATE=<substrate checkout> deploy/substrate/run-kind-demo.sh`).
- `hack/gen-ateapi.sh`: regenerates the Substrate API stubs.

Image: `docker build -f enterprise/deploy/substrate/Dockerfile -t agentflick-egress .` (from the repository root).
