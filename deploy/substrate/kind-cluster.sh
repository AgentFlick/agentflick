#!/bin/bash
# From nothing to a kind cluster with a released Agent Substrate, this checkout of AgentFlick, installed by its chart as docs/substrate.md says, and the lab
# that the scenarios need. About ten minutes:
#
#   SUBSTRATE=<checkout of Agent Substrate at v1.1.0> deploy/substrate/kind-cluster.sh replace      # or augment
#   export PATH=$SUBSTRATE/bin:$PATH                                                                # kubectl ate
#   python3 deploy/substrate/check.py --failover
#   python3 deploy/substrate/scenarios/run-scenarios.py                                             # or augment/run-augment-scenarios.py
#
# Needs docker, go, helm, kubectl, and python3 with `cryptography`. A cluster with the name in KIND_CLUSTER_NAME (`kind` if it is not set) is DELETED first. What
# follows `replace` or `augment` goes to `ate-setup deploy` too.
set -euo pipefail
way="${1:?replace or augment}"; shift; more=("$@")
here="$(cd "$(dirname "$0")" && pwd)"; SUB="${SUBSTRATE:?set SUBSTRATE to a checkout of Agent Substrate}"; PY="${PYTHON:-python3}"; REG="${REGISTRY:-localhost:5001}"
export KIND_CLUSTER_NAME="${KIND_CLUSTER_NAME:-kind}" PATH="$SUB/bin:$PATH"
IMAGES=ghcr.io/agent-substrate/substrate; TAG="$(git -C "$SUB" describe --tags --exact-match)"
NS=ate-demo-egress; LAB=agentflick-lab; ID=spiffe://cluster.local/ns/ate-system/sa
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT

setup() { (cd "$SUB" && ate-setup --kind --no-dev-env --context "kind-$KIND_CLUSTER_NAME" "$@"); }
deploy() { setup deploy ate-system --image-repo="$IMAGES" --image-tag="$TAG" --sandbox-classes=gvisor --rollout-timeout=600s \
  --ingress-allowed-spiffe-ids="$ID/atenet-client" "$@" ${more[@]+"${more[@]}"}; }   # that ID lets `kubectl ate proxy` reach the actors
agentflick() { helm install agentflick "$here/../helm/agentflick-substrate" -n ate-system --set way="$way" --set-file zones="$here/zones.yaml" \
  --set image.repository="$REG/agentflick-egress" --set image.tag=dev --wait --timeout 300s "$@"; }

echo "== a cluster"
(cd "$SUB" && CGO_ENABLED=0 go build -o bin/ ./cmd/ate-setup ./cmd/kubectl-ate && bash hack/create-kind-cluster.sh)   # without cgo no C compiler is needed
docker build -q -f "$here/Dockerfile" -t "$REG/agentflick-egress:dev" "$here/../.."
docker push -q "$REG/agentflick-egress:dev"

echo "== the lab: hosts of its own, and a random key that only the demo's atespace may use (never printed)"
"$PY" "$here/make_lab_tls.py" "$tmp"
"$PY" -c 'import secrets; print(secrets.token_hex(16), end="")' > "$tmp/token"
printf 'policies:\n- atespace: %s\n  allowedNamespaces: [%s]\n' "$NS" "$LAB" > "$tmp/nspolicy.yaml"
kubectl apply -f "$here/lab.yaml"
kubectl -n "$LAB" create secret tls lab-tls --cert="$tmp/tls.crt" --key="$tmp/tls.key"
kubectl -n "$LAB" create configmap lab-server --from-file="$here/lab_server.py"
kubectl -n "$LAB" create secret generic demo-api --from-file=token="$tmp/token"
# Substrate's DNS asks the cluster's for exactly the name in the EgressPolicy, and the cluster's knows a Service only by its whole name. Without this the lab
# works only where some resolver outside answers any name, as many a home router does.
corefile="$(kubectl -n kube-system get configmap coredns -o jsonpath='{.data.Corefile}')"; nl=$'\n'
rule="    rewrite name suffix .$LAB.svc. .$LAB.svc.cluster.local. answer auto"
kubectl -n kube-system create configmap coredns --from-literal=Corefile="${corefile/    kubernetes /$rule$nl    kubernetes }" --dry-run=client -o yaml | kubectl apply -f -
kubectl -n kube-system rollout restart deploy/coredns
kubectl -n kube-system rollout status deploy/coredns --timeout=120s
kubectl create namespace ate-system
kubectl -n ate-system create configmap agentflick-upstream-ca --from-file=ca.crt="$tmp/lab-ca.pem"
if [ "$way" = replace ]; then
  echo "== Substrate without its egress gateway, and AgentFlick in its place"
  deploy --no-atenet-egress --default-egress-gateway-address=agentflick-egress.ate-system.svc:443 --egress-gateway-extra-spiffe-ids="$ID/agentflick-egress" \
    --credential-provider='{"enabled":false}'
  setup create egress-mitm-ca-pool   # without it no agent that trusts the egress CA starts
  kubectl -n ate-system create configmap k8s-credential-provider-namespace-policy --from-file=namespace-policy.yaml="$tmp/nspolicy.yaml"
  bash "$here/credential-provider.sh" "$SUB" "$IMAGES/kubernetes-secrets:$TAG"
  kubectl create namespace "$NS"
  agentflick --set "workerNamespaces={$NS}" --set denyPrivateOutside=false   # the lab's outside world is in the cluster
else
  echo "== Substrate, AgentFlick beside its egress gateway, and Substrate again: now it asks"
  provider='--credential-provider={"name":"k8s.io"}'
  deploy "$provider"
  # Substrate takes this bundle in place of the public roots, and check.py opens real pages.
  { kubectl -n ate-system exec deploy/atenet-egress -c envoy -- cat /etc/ssl/certs/ca-certificates.crt; cat "$tmp/lab-ca.pem"; } > "$tmp/roots.pem"
  kubectl -n ate-system create configmap egress-roots --from-file=ca.crt="$tmp/roots.pem"
  kubectl -n ate-system create configmap k8s-credential-provider-namespace-policy --from-file=namespace-policy.yaml="$tmp/nspolicy.yaml" --dry-run=client -o yaml | kubectl apply -f -
  agentflick
  deploy "$provider" --egress-upstream-ca-bundle-configmap=egress-roots --experimental-additional-egress-extproc-service=ate-system/agentflick-extproc-pods:50051 \
    --egress-gateway-extra-spiffe-ids="$ID/agentflick-extproc"
fi

echo "== two workers for the agents"
sed "s|ko://go.ate.dev/substrate/cmd/ateworker-gvisor|$IMAGES/ateworker-gvisor:$TAG|" "$SUB/demos/egress/egress.yaml.tmpl" | kubectl apply -f -
kubectl ate create atespace "$NS"
kubectl -n "$LAB" rollout status deploy/lab --timeout=200s
for _ in $(seq 90); do [ "$(kubectl -n "$NS" get pods --no-headers | grep -c Running)" = 2 ] && break; sleep 2; done
kubectl -n "$NS" get pods
