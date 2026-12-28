#!/usr/bin/env bash
# AgentFlick installer. One command, safe to re-run.
#
#   deploy/agentflick.sh            lab (all services: agents, tools, shop, panel...)
#   deploy/agentflick.sh lab        same as above
#   deploy/agentflick.sh production relay and panel only; for protecting real agents
#
# What it does:
#   1. If .env is missing, creates it from .env.example, readable by its owner only (600).
#   2. Generates missing keys (PANEL_ADMIN_TOKEN; in production also AGENT_A_TOKEN). Never touches an existing key.
#      Keys are never written to the screen, a log or a command argument.
#   3. In production: writes COMPOSE_FILE=deploy/compose.yml and copies the zone template to deploy/production/zones.yaml.
#   4. Stops if the other profile is running (both profiles use the same port).
#   5. docker compose up --build -d --wait; then prints how to connect.
set -euo pipefail

cd "$(dirname "$0")/.."

profile="${1:-lab}"
case "$profile" in
  lab|production) ;;
  -h|--help) sed -n '2,15p' "$0"; exit 0 ;;
  *) echo "usage: deploy/agentflick.sh [lab|production]" >&2; exit 2 ;;
esac

info() { printf '  %s\n' "$*"; }
ok() { printf '✓ %s\n' "$*"; }
fail() { printf '✗ %s\n' "$*" >&2; exit 1; }

command -v docker >/dev/null || fail "docker not found. Install: https://docs.docker.com/engine/install/"
docker compose version >/dev/null 2>&1 || fail "docker compose (v2) not found"
docker info >/dev/null 2>&1 || fail "Docker is not running, or this user has no access to Docker"
version="$(docker version --format '{{.Server.Version}}')"
[ "${version%%.*}" -ge 28 ] 2>/dev/null || fail "Docker Engine 28 or newer is needed, this is ${version:-unknown}: an older one leaves this machine open to the agents"

# --- .env -----------------------------------------------------------------------------------------------
umask 077
if [ ! -f .env ]; then
  cp .env.example .env
  ok ".env created (from .env.example)"
fi
chmod 600 .env

env_get() { sed -n "s/^$1=//p" .env | tail -n 1; }

# Writes the value to the file. printf is a shell builtin: the value never becomes another process's argument.
env_set() {
  local tmp
  tmp="$(mktemp .env.new.XXXXXX)"
  { grep -v "^$1=" .env || true; printf '%s=%s\n' "$1" "$2"; } > "$tmp"
  mv "$tmp" .env
}

env_unset() {
  local tmp
  tmp="$(mktemp .env.new.XXXXXX)"
  { grep -v "^$1=" .env || true; } > "$tmp"
  mv "$tmp" .env
}

generate_key() {  # generates only if empty
  if [ -z "$(env_get "$1")" ]; then
    env_set "$1" "$(openssl rand -hex 24)"
    ok "$1 generated"
  fi
}

generate_key PANEL_ADMIN_TOKEN

if [ "$profile" = production ]; then
  generate_key AGENT_A_TOKEN
  [ -n "$(env_get RELAY_AUTH_UNAUTHENTICATED)" ] || env_set RELAY_AUTH_UNAUTHENTICATED reject
  if [ -z "$(env_get RELAY_MODE)" ]; then
    [ -z "$(env_get COMPOSE_FILE)" ] || fail "up to version 0.0.3 the mode was shield if .env did not say otherwise, and now it is strict, which refuses. Choose: write RELAY_MODE=strict or RELAY_MODE=shield into .env (docs/install.md, section 5)"
    env_set RELAY_MODE strict
  fi
  env_set COMPOSE_FILE deploy/compose.yml
  mkdir -p deploy/production
  if [ ! -f deploy/production/zones.yaml ]; then
    cp deploy/zones.example.yaml deploy/production/zones.yaml
    ok "zone file created: deploy/production/zones.yaml (fill in your own addresses)"
  fi
  chmod a+r deploy/production/zones.yaml   # the relay reads it as another user, and the umask above made it private
  other=agentflick
else
  env_unset COMPOSE_FILE
  chmod a+r lab/zones.yaml
  other=agentflick-prod
fi

if [ -n "$(docker ps -q --filter "label=com.docker.compose.project=$other")" ]; then
  fail "the other installation ($other) is running; it uses the same ports. Stop it first: docker compose -p $other down"
fi

# --- start -----------------------------------------------------------------------------------------------
echo "Building and starting ($profile). The first run can take a few minutes..."
docker compose up --build -d --wait
ok "all services healthy"
docker compose ps --format '  {{.Service}}: {{.Status}}'

port="$(env_get PANEL_PORT)"; port="${port:-8000}"
echo
echo "Panel: http://127.0.0.1:$port"
info "The admin key is in .env (PANEL_ADMIN_TOKEN). To see it: grep PANEL_ADMIN_TOKEN .env"
info "If you are on a server, to connect from your own computer: deploy/connect.sh <user@server> $profile"
if [ "$profile" = production ]; then
  echo
  info "Connecting an agent: the agent container joins only the 'agentflick-agents' network and uses this proxy:"
  info "  HTTPS_PROXY=http://agent-a:<AGENT_A_TOKEN>@relay:8080"
  info "Test: docker compose --env-file .env -f deploy/example-agent.yml run --rm agent   (expected output: 200)"
  info "A second agent goes on the network 'agentflick-agents-b'. Details: docs/install.md"
else
  info "Shop: http://127.0.0.1:8081  ·  Attacker's screen: http://127.0.0.1:8082"
  info "Proof: python3 eval/proof.py"
fi
