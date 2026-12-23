#!/bin/sh
# Opens the door for SSH. SSH_KEY: the public key that may log in. The variables named in PASS go on into the login sessions.
set -eu
: "${SSH_KEY:?the public key that may log in}"
umask 077
mkdir -p ~/.ssh ~/work
[ -f ~/.ssh/host_ed25519 ] || ssh-keygen -q -t ed25519 -N '' -f ~/.ssh/host_ed25519
printf '%s\n' "$SSH_KEY" > ~/.ssh/authorized_keys
# The gateway answers TLS with a certificate of its own CA; the bundle holds that one and the public ones.
{
  for name in NODE_EXTRA_CA_CERTS SSL_CERT_FILE GIT_SSL_CAINFO CURL_CA_BUNDLE REQUESTS_CA_BUNDLE PIP_CERT; do
    echo "$name=/run/ate/trust-bundle.pem"
  done
  for name in ${PASS:-}; do eval "echo \"$name=\${$name-}\""; done
} > ~/.ssh/environment
[ -f ~/.tmux.conf ] || cp /etc/agentflick/tmux.conf ~/.tmux.conf
exec socat TCP-LISTEN:8080,reuseaddr,fork EXEC:/usr/local/bin/door.sh
