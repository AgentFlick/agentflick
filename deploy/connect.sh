#!/usr/bin/env bash
# Connects from your own computer to AgentFlick on the server (SSH tunnel). No new port is opened on the server:
# the panel, shop and attacker's screen are published only on 127.0.0.1 on the server; the tunnel brings them here.
#
#   deploy/connect.sh user@server                 lab: panel, shop, attacker's screen
#   deploy/connect.sh user@server production      panel only
#
# If local ports are taken, change them with LOCAL_PANEL, LOCAL_SHOP, LOCAL_ATTACKER:
#   LOCAL_PANEL=18000 deploy/connect.sh server
# If the server's .env has another PANEL_PORT, give it here too:  PANEL_PORT=9000 deploy/connect.sh server
# Runs as long as the tunnel stays open; press Ctrl+C to close it.
set -euo pipefail

target="${1:-}"
profile="${2:-lab}"
if [ -z "$target" ] || [[ "$target" == -* ]]; then
  sed -n '2,11p' "$0"
  exit 2
fi
case "$profile" in lab|production) ;; *) echo "profile: lab or production" >&2; exit 2 ;; esac

remote="${PANEL_PORT:-8000}"
panel="${LOCAL_PANEL:-$remote}"
shop="${LOCAL_SHOP:-8081}"
attacker="${LOCAL_ATTACKER:-8082}"

forwards=(-L "$panel:127.0.0.1:$remote")
if [ "$profile" = lab ]; then
  forwards+=(-L "$shop:127.0.0.1:8081" -L "$attacker:127.0.0.1:8082")
fi

echo "Opening tunnel: $target"
echo "  Panel:              http://127.0.0.1:$panel"
if [ "$profile" = lab ]; then
  echo "  Shop:               http://127.0.0.1:$shop"
  echo "  Attacker's screen:  http://127.0.0.1:$attacker"
fi
echo "Press Ctrl+C to close."
exec ssh -N -o ExitOnForwardFailure=yes -o ServerAliveInterval=30 -o ServerAliveCountMax=3 "${forwards[@]}" "$target"
