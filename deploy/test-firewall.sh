#!/bin/sh
# Is there a channel from the agent network that bypasses the relay? Run after installing the relay: deploy/test-firewall.sh
# The `agentflick-agents` network is internal: true, so no packet is routed out; the only path left is Docker's
# embedded DNS (127.0.0.11): if it resolves external names through the host, data can leak over DNS (DNS tunnel).
NET=agentflick-agents
docker network inspect "$NET" >/dev/null 2>&1 || { echo "no $NET network: run deploy/agentflick.sh production first"; exit 2; }
fail=0
check() {  # $1 = description, rest = command to run on the agent network; the command must FAIL
  desc=$1; shift
  if docker run --rm --network "$NET" alpine timeout 5 "$@" >/dev/null 2>&1; then
    echo "✗ $desc: OPEN"; fail=1
  else
    echo "✓ $desc: closed"
  fi
}
check "external name resolution (via embedded DNS)" nslookup example.com
check "UDP straight to a DNS server"                nslookup example.com 1.1.1.1
check "direct HTTPS bypassing the relay"            wget -q -O /dev/null https://1.1.1.1
exit $fail
