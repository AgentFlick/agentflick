# Claude Code in an Agent Substrate actor: a terminal (sshd, tmux) and the usual tools. No key is ever in here (README.md).
FROM node:24-trixie-slim
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends \
      openssh-server socat tmux earlyoom git curl ca-certificates jq ripgrep less procps python3 python3-venv g++ make patch unzip vim-tiny >/dev/null \
    && rm -rf /var/lib/apt/lists/* /etc/ssh/ssh_host_*
RUN npm install -g --no-fund --no-audit @anthropic-ai/claude-code@2.1.357
# `*` is no password; `!` would be a locked account, which sshd refuses even with a key. Without a group `tty` sshd leaves a terminal
# to the user it belongs to: giving it to that group needs root. /etc/ssl/certs: start.sh puts a link there.
RUN usermod --login dev --home /home/dev --move-home node && groupmod --new-name dev node && usermod --password '*' --shell /bin/bash dev && groupdel tty && chown dev /etc/ssl/certs
COPY sshd_config tmux.conf /etc/agentflick/
COPY start.sh door.sh /usr/local/bin/
USER dev
WORKDIR /home/dev
# Claude Code: no questions about a theme or about the key, which is a placeholder; no question to claude.ai before it reads a page (that host is not on the list).
# npm: its audit is a POST, which a `read_only` registry refuses.
RUN mkdir .claude && echo '{"skipWebFetchPreflight": true}' > .claude/settings.json \
    && echo '{"hasCompletedOnboarding": true, "customApiKeyResponses": {"approved": ["placeholder"]}}' > .claude.json \
    && printf 'audit=false\nfund=false\n' > .npmrc
# Where Claude is. Without it, it tells the user to do again by hand what has long arrived in their repository.
COPY --chown=dev sandbox.md .claude/CLAUDE.md
CMD ["/usr/local/bin/start.sh"]
