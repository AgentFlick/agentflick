#!/bin/sh
# Is there a channel from the agent networks that bypasses the relay? Run after installing the relay:
#   deploy/test-firewall.sh                           # Docker: the two agent networks of the production profile
#   deploy/test-firewall.sh kubernetes <namespace>    # Kubernetes: a pod with the agent label (deploy/kubernetes/agent-egress.yaml)
# On Docker the networks are internal: true, so no packet is routed out. Two paths can be left: Docker's embedded DNS (127.0.0.11), if it
# resolves external names through the host (DNS tunnel), and this machine itself, if it has an address on the network.
fail=0
check() {  # $1 = description, rest = command to run on the agent network; the command must FAIL
  desc=$1; shift
  if inside timeout 5 "$@" >/dev/null 2>&1; then
    echo "✗ $desc: OPEN"; fail=1
  else
    echo "✓ $desc: closed"
  fi
}
checks() {
  # Every check below passes when a command fails, so first make sure commands run at all.
  inside true >/dev/null 2>&1 || { echo "cannot run a command on the agent network: nothing was checked"; exit 2; }
  check "external name resolution (via the default DNS)" nslookup example.com
  check "UDP straight to a DNS server"                   nslookup example.com 1.1.1.1
  check "direct HTTPS bypassing the relay"               wget -q -O /dev/null https://1.1.1.1
}
if [ "$1" = kubernetes ]; then
  NS=${2:?usage: deploy/test-firewall.sh kubernetes <namespace>}
  POD=agentflick-firewall-check-$$
  trap 'kubectl -n "$NS" delete pod "$POD" --now --wait=false >/dev/null 2>&1' EXIT
  kubectl -n "$NS" run "$POD" --image=alpine --restart=Never --labels=agentflick.dev/agent=true --command -- sleep 120 >/dev/null || exit 2
  kubectl -n "$NS" wait --for=condition=Ready "pod/$POD" --timeout=60s >/dev/null || exit 2
  sleep 3  # some plugins apply the policy a moment after the pod starts
  inside() { kubectl -n "$NS" exec "$POD" -- "$@"; }
  checks
  # Kubernetes lets a plugin allow a pod's traffic to its own node whatever the policy says. The kubelet listens on every node.
  check "the node it runs on (kubelet)"                  nc -z -w 3 "$(kubectl -n "$NS" get pod "$POD" -o 'jsonpath={.status.hostIP}')" 10250
else
  for NET in agentflick-agents agentflick-agents-b; do
    docker network inspect "$NET" >/dev/null 2>&1 || { echo "no $NET network: run deploy/agentflick.sh production first"; exit 2; }
    echo "$NET"
    inside() { docker run --rm --network "$NET" alpine "$@"; }
    checks
    bridge=br-$(docker network inspect "$NET" --format '{{.Id}}' | cut -c1-12)
    addresses=$(docker run --rm --network host alpine ip -o addr show "$bridge") || { echo "cannot look at this machine's side of the network"; exit 2; }
    here=$(echo "$addresses" | awk '$3 == "inet" || /scope global/ {print $4}')
    if [ -n "$here" ]; then
      echo "✗ this machine itself ($here), with every service that listens on all its addresses: OPEN"; fail=1
    else
      echo "✓ this machine itself: closed"
    fi
    others=$(docker network inspect "$NET" --format '{{range .Containers}}{{.Name}} {{end}}')
    echo "  on this network: ${others:-nobody }(they reach each other past the relay: the relay, one agent and its model door belong here)"
  done
fi
exit $fail
