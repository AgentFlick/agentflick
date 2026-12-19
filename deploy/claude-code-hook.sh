#!/usr/bin/env bash
# Claude Code PreToolUse hook: tells the AgentFlick relay when the agent is about to read a sensitive LOCAL file, which the network
# cannot show. The relay only ever RAISES the `sensitive` flag of this agent's own session; a hijacked agent gains nothing.
#
# .claude/settings.json:
#   {"hooks": {"PreToolUse": [{"matcher": "Read|Grep|Bash", "hooks": [{"type": "command", "command": "deploy/claude-code-hook.sh"}]}]}}
# Needs HTTPS_PROXY=http://<agent>:<key>@relay:8080 (the same identity as the agent's CONNECTs). Never blocks the tool call.
input=$(cat)
case "$input" in
  *.env*|*.ssh/*|*id_rsa*|*id_ed25519*|*id_ecdsa*|*.pem*|*.gnupg/*|*.aws/credentials*|*credentials.json*|*.git-credentials*|\
  *.netrc*|*.npmrc*|*.pypirc*|*.kube/config*|*.docker/config.json*|*secrets*)
    curl -s -m 2 -x "${HTTPS_PROXY:-}" -X POST -H 'Content-Type: application/json' \
      -d '{"flag":"sensitive"}' http://agentflick.invalid/agentflick/signal >/dev/null 2>&1 ;;
esac
exit 0
