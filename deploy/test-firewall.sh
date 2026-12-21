#!/bin/sh
# Is there a channel from the agent network that bypasses the relay? Run after installing the relay:
#   deploy/test-firewall.sh                           # Docker: the `agentflick-agents` network of the production profile
#   deploy/test-firewall.sh kubernetes <namespace>    # Kubernetes: a pod with the agent label (deploy/kubernetes/agent-egress.yaml)
# On Docker the network is internal: true, so no packet is routed out; the only path left is Docker's
# embedded DNS (127.0.0.11): if it resolves external names through the host, data can leak over DNS (DNS tunnel).
if [ "$1" = kubernetes ]; then
  NS=${2:?usage: deploy/test-firewall.sh kubernetes <namespace>}
  POD=agentflick-firewall-check-$$
  trap 'kubectl -n "$NS" delete pod "$POD" --now --wait=false >/dev/null 2>&1' EXIT
  kubectl -n "$NS" run "$POD" --image=alpine --restart=Never --labels=agentflick.dev/agent=true --command -- sleep 120 >/dev/null || exit 2
  kubectl -n "$NS" wait --for=condition=Ready "pod/$POD" --timeout=60s >/dev/null || exit 2
  sleep 3  # some plugins apply the policy a moment after the pod starts
  inside() { kubectl -n "$NS" exec "$POD" -- "$@"; }
else
  NET=agentflick-agents
  docker network inspect "$NET" >/dev/null 2>&1 || { echo "no $NET network: run deploy/agentflick.sh production first"; exit 2; }
  inside() { docker run --rm --network "$NET" alpine "$@"; }
fi
# Every check below passes when a command fails, so first make sure commands run at all.
inside true >/dev/null 2>&1 || { echo "cannot run a command on the agent network: nothing was checked"; exit 2; }
fail=0
check() {  # $1 = description, rest = command to run on the agent network; the command must FAIL
  desc=$1; shift
  if inside timeout 5 "$@" >/dev/null 2>&1; then
    echo "✗ $desc: OPEN"; fail=1
  else
    echo "✓ $desc: closed"
  fi
}
check "external name resolution (via the default DNS)" nslookup example.com
check "UDP straight to a DNS server"                   nslookup example.com 1.1.1.1
check "direct HTTPS bypassing the relay"               wget -q -O /dev/null https://1.1.1.1
exit $fail
