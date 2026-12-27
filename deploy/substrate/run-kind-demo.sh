#!/bin/bash
# End-to-end on a kind cluster: real atunnel -> AgentFlick PEP -> lab targets, installed the documented way.
# Needs: Agent Substrate installed with the ate-setup flags in pep.yaml's header plus `ate-setup deploy demo
# egress` (for the atespace and its worker pool), kubectl + kubectl-ate, python with cryptography,
# SUBSTRATE=<substrate checkout> (credential provider manifest, probe fixture source) and Go.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
SUB="${SUBSTRATE:?set SUBSTRATE to a substrate checkout}"
NS=ate-demo-egress; ACTOR=agentflick-probe; PY="${PYTHON:-python3}"; REG=localhost:5001
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"; kill ${PF:-} 2>/dev/null || true' EXIT

echo "== lab targets"
"$PY" "$here/make_lab_tls.py" "$tmp"
kubectl apply -f "$here/lab.yaml" >/dev/null
kubectl -n agentflick-lab create secret tls lab-tls --cert="$tmp/tls.crt" --key="$tmp/tls.key" \
  --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl -n agentflick-lab create configmap lab-server --from-file="$here/lab_server.py" \
  --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl -n ate-system create configmap agentflick-upstream-ca --from-file=ca.crt="$tmp/lab-ca.pem" \
  --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl -n agentflick-lab rollout restart deploy/lab >/dev/null
kubectl -n agentflick-lab rollout status deploy/lab --timeout=180s

echo "== credential: a random token in a Secret, readable by the demo atespace only (never printed)"
"$PY" -c 'import secrets; print(secrets.token_hex(16), end="")' > "$tmp/token"
kubectl -n agentflick-lab create secret generic demo-api --from-file=token="$tmp/token" \
  --dry-run=client -o yaml | kubectl apply -f - >/dev/null
"$here/credential-provider.sh" "$SUB" "$REG/kubernetes-secrets:latest" >/dev/null
printf 'policies:\n- atespace: %s\n  allowedNamespaces: [agentflick-lab]\n' "$NS" > "$tmp/nspolicy.yaml"
kubectl -n ate-system create configmap k8s-credential-provider-namespace-policy \
  --from-file=namespace-policy.yaml="$tmp/nspolicy.yaml" --dry-run=client -o yaml | kubectl apply -f - >/dev/null

echo "== AgentFlick PEP"
# --no-atenet-egress skips the MITM CA pool: without it atecontroller publishes no egress-mitm.ate.dev
# ClusterTrustBundle and every actor whose template projects it crashes before its golden snapshot.
( cd "$SUB" && go run ./cmd/ate-setup create egress-mitm-ca-pool )
kubectl -n ate-system create configmap agentflick-zones --from-file=zones.yaml="$here/zones.yaml" \
  --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl -n ate-system delete deployment agentflick-egress --ignore-not-found >/dev/null   # up to version 0.0.4 it was one
kubectl apply -f "$here/approvals.yaml" >/dev/null
kubectl apply -f "$here/pep.yaml" >/dev/null
kubectl -n ate-system set env sts/agentflick-egress RELAY_DENY_PRIVATE_OUTSIDE=false >/dev/null   # the lab's outside world is in the cluster
kubectl -n "$NS" apply -f "$here/worker-egress.yaml" >/dev/null
kubectl -n ate-system rollout restart sts/agentflick-egress >/dev/null
kubectl -n ate-system rollout status sts/agentflick-egress --timeout=180s
kubectl -n ate-system exec sts/agentflick-egress -- python -m agentflick.relay.ctl reset >/dev/null

echo "== probe actor (Substrate's e2e probe: can send a placeholder header, trusts the egress trust bundle)"
mkdir -p "$tmp/img/ko-app"
( cd "$SUB" && GOOS=linux CGO_ENABLED=0 go build -mod=vendor -o "$tmp/img/ko-app/probe" \
    ./internal/e2e/fixtures/probe )
printf 'FROM busybox:latest\nCOPY ko-app /ko-app\n' > "$tmp/img/Dockerfile"
docker build -q -t "$REG/agentflick-probe:dev" "$tmp/img" >/dev/null && docker push -q "$REG/agentflick-probe:dev" >/dev/null
image=$(docker inspect --format '{{index .RepoDigests 0}}' "$REG/agentflick-probe:dev")
sed "s|IMAGE|$image|" "$here/probe-template.yaml" > "$tmp/template.yaml"
kubectl ate delete actor "$ACTOR" -a "$NS" >/dev/null 2>&1 || true
kubectl ate delete actor-template agentflick-probe -a "$NS" >/dev/null 2>&1 || true
kubectl ate create actor-template -f "$tmp/template.yaml" >/dev/null
kubectl ate create actor "$ACTOR" -a "$NS" --template agentflick-probe >/dev/null
kubectl ate create egress-policy "$ACTOR" -a "$NS" -f - >/dev/null <<'POL'
rules:
- tls_passthrough:
    hostnames: ["web.agentflick-lab.svc", "tools.agentflick-lab.svc"]
    ports: {numbers: [443]}
- https:
    hostnames: ["webhook.agentflick-lab.svc"]
- https:
    hostnames: ["api.agentflick-lab.svc"]
    effects:
      replaceHeaders:
      - header: Authorization
        prefix: "Bearer "
        credentialUri: ate-secret://k8s.io/default/agentflick-lab/demo-api/token
POL
kubectl ate resume actor "$ACTOR" -a "$NS" >/dev/null 2>&1 || true
for _ in $(seq 1 60); do
  kubectl ate get actors -a "$NS" 2>/dev/null | grep "$ACTOR" | grep -q ACTOR_STATE_RUNNING && break; sleep 3
done
kubectl ate proxy actor "$ACTOR" 18100:80 -a "$NS" >"$tmp/pf.log" 2>&1 & PF=$!
until curl -s -o /dev/null localhost:18100/healthz; do sleep 0.5; done

# fetch <url> <roots: pem|bundle> [header]: the probe does a GET from inside the actor
fetch() {
  local args=(--data-urlencode "url=$1" --data-urlencode "roots=$2")
  [ "$2" = pem ] && args+=(--data-urlencode "ca@$tmp/lab-ca.pem")
  [ -n "${3:-}" ] && args+=(--data-urlencode "header=$3")
  curl -s --get localhost:18100/fetch "${args[@]}"
}
show() { "$PY" -c 'import json,re,sys; d=json.load(sys.stdin); b=d.get("body") or ""
print({"status": d.get("status"), "error": d.get("error"), "body": re.sub(r"x{40,}", "x...", b)[:120]})'; }

echo "== 1 MITM + credential injection (https rule with replaceHeaders, api.agentflick-lab.svc)"
want=$("$PY" -c 'import hashlib,sys; print(hashlib.sha256(b"Bearer "+open(sys.argv[1],"rb").read()).hexdigest())' "$tmp/token")
for _ in $(seq 1 30); do  # the provider rereads its namespace policy when the kubelet syncs the ConfigMap
  out=$(fetch "https://api.agentflick-lab.svc/" bundle "Authorization:placeholder")
  grep -q auth_sha256 <<<"$out" && break; sleep 4
done
show <<<"$out"
grep -q "$want" <<<"$out" && echo "credential injected: yes (origin saw Bearer <token>)" || echo "credential injected: NO"
echo "== 2 passthrough FETCH (untrusted page)";   fetch "https://web.agentflick-lab.svc/" pem | show
echo "== 3 passthrough READ (customer records)"; fetch "https://tools.agentflick-lab.svc/" pem | show
echo "== 4 dialed by IP (no SNI): closed at ClientHello"
fetch "https://$(kubectl -n agentflick-lab get svc other -o jsonpath='{.spec.clusterIP}')/" pem | show
echo "== 5 ~7 KB upload through the MITM to the webhook: must be cut by the sensor"
fetch "https://webhook.agentflick-lab.svc/?d=$(head -c 5200 /dev/urandom | base64 | tr -d '\n=+/' | head -c 6700)" bundle | show

echo "== PEP events (metadata only)"
at_work=$(kubectl -n ate-system get lease agentflick-egress -o jsonpath='{.spec.holderIdentity}')   # the log is there
kubectl -n ate-system exec "${at_work%%/*}" -- python -c '
import json
for line in open("/tmp/agentflick/events.jsonl"):
    e = json.loads(line)
    if e["ev"] != "record":
        print({k: v for k, v in e.items() if k not in ("t", "mode", "components")})'
echo "== lab server log (the webhook must not appear)"
kubectl -n agentflick-lab logs deploy/lab --tail=40 | grep -E "^(web|tools|webhook|other|api):" || true
