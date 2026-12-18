#!/bin/bash
# Deploys Substrate's reference Kubernetes Secrets credential provider for the AgentFlick PEP.
# `ate-setup --no-atenet-egress` removes the bundled one; this renders the upstream manifest with
#   --injector-identity = the PEP's SPIFFE ID (the provider admits one injector)
#   ingress from app=agentflick-egress instead of app=atenet-egress.
# Usage: credential-provider.sh <substrate checkout> <image ref>
set -euo pipefail
src="${1:?substrate checkout}"; image="${2:?provider image}"
pep_id="spiffe://cluster.local/ns/ate-system/sa/agentflick-egress"
sed -e "s|ko://go.ate.dev/substrate/cmd/credential-provider/kubernetes-secrets|$image|" \
    -e "s|        - \"--log-level=info\"|        - \"--log-level=info\"\n        - \"--injector-identity=$pep_id\"|" \
    -e "s|app: atenet-egress|app: agentflick-egress|" \
    "$src/manifests/egress-credential-injection/k8s-credential-provider.yaml" | kubectl apply -f -
# The namespace policy grants nothing until an admin edits it; create it only when absent.
kubectl -n ate-system get configmap k8s-credential-provider-namespace-policy >/dev/null 2>&1 ||
  kubectl apply -f "$src/manifests/egress-credential-injection/namespace-policy.yaml"
kubectl -n ate-system rollout status deploy/k8s-credential-provider --timeout=180s
