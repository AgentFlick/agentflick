#!/bin/sh
# One connection. Substrate's router lets only HTTP into an actor, but does not touch what follows a WebSocket handshake: here that is SSH.
upgrade= cr=$(printf '\r')
while IFS= read -r line && [ "$line" != "$cr" ]; do
  case $line in [Uu]pgrade:*) upgrade=1 ;; esac
done
[ -n "$upgrade" ] || { printf 'HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n'; exit; }   # Substrate asks whether we are up
printf 'HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n'
# The host key is made at the first login. Whatever exists before that is in the snapshot every actor of this template starts from: they would share it.
(
  umask 077; flock 9
  [ -f ~/.ssh/host_ed25519 ] || { rm -f ~/.ssh/new ~/.ssh/new.pub; ssh-keygen -q -t ed25519 -N '' -f ~/.ssh/new && mv ~/.ssh/new ~/.ssh/host_ed25519; }
) 9>~/.ssh/lock </dev/null >/dev/null
exec /usr/sbin/sshd -i -e -f /etc/agentflick/sshd_config
