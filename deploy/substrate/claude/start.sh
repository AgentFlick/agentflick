#!/bin/sh
# Opens the door for SSH. SSH_KEY: the public key that may log in. The variables named in PASS go on into the login sessions.
set -eu
: "${SSH_KEY:?the public key that may log in}"
umask 077
mkdir -p ~/.ssh ~/.tmp ~/work
printf '%s\n' "$SSH_KEY" > ~/.ssh/authorized_keys
# The gateway answers TLS with a certificate of its own CA; the bundle holds that one and the public ones. Dart, and what is built on libcurl, know only this file.
ln -sf /run/ate/trust-bundle.pem /etc/ssl/certs/ca-certificates.crt
{
  for name in NODE_EXTRA_CA_CERTS SSL_CERT_FILE GIT_SSL_CAINFO CURL_CA_BUNDLE REQUESTS_CA_BUNDLE PIP_CERT; do
    echo "$name=/run/ate/trust-bundle.pem"
  done
  # Nobody is at this address (RFC 5737), but the gateway takes every connection: a program that asks by name is told why a host is refused.
  for name in http_proxy https_proxy HTTPS_PROXY; do echo "$name=http://192.0.2.1:3128"; done
  for name in no_proxy NO_PROXY; do echo "$name=localhost,.localhost,127.0.0.1,0.0.0.0,::1"; done
  echo NODE_USE_ENV_PROXY=1
  echo LANG=C.UTF-8
  echo TMPDIR=/home/dev/.tmp   # what lies in /tmp counts as memory
  for name in ${PASS:-}; do eval "echo \"$name=\${$name-}\""; done
} > ~/.ssh/environment
[ -f ~/.tmux.conf ] || cp /etc/agentflick/tmux.conf ~/.tmux.conf
umask 022   # the login sessions inherit it
# Substrate ends the whole sandbox when its memory is full, and Claude with it. Before that, at a fifth left, this ends the command with the biggest
# program (-g: all of the command), and Claude last.
# shortcut: it looks ten times a second, and programs that fill the rest in less end the sandbox after all; a limit of their own would need cgroups in gVisor.
earlyoom -g -r 0 -m 20,10 --avoid '^(claude|tmux|sshd|socat)' &
exec socat TCP-LISTEN:8080,reuseaddr,fork EXEC:/usr/local/bin/door.sh
