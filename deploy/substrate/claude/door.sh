#!/bin/sh
# One connection. Substrate's router lets only HTTP into an actor, but does not touch what follows a WebSocket handshake: here that is SSH.
upgrade= cr=$(printf '\r')
while IFS= read -r line && [ "$line" != "$cr" ]; do
  case $line in [Uu]pgrade:*) upgrade=1 ;; esac
done
[ -n "$upgrade" ] || { printf 'HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n'; exit; }   # Substrate asks whether we are up
printf 'HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n'
exec /usr/sbin/sshd -i -e -f /etc/agentflick/sshd_config
