# Claude Code in an Agent Substrate actor: a terminal (sshd, tmux) and the usual tools. No key is ever in here (README.md).
FROM node:24-bookworm-slim
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends \
      openssh-server socat tmux git curl ca-certificates jq ripgrep less procps python3 python3-venv make patch unzip vim-tiny >/dev/null \
    && rm -rf /var/lib/apt/lists/* /etc/ssh/ssh_host_*
RUN npm install -g --no-fund --no-audit @anthropic-ai/claude-code@2.1.357
# `*` is no password; `!` would be a locked account, which sshd refuses even with a key. Without a group `tty` sshd leaves a terminal
# to the user it belongs to: giving it to that group needs root.
RUN usermod --login dev --home /home/dev --move-home node && groupmod --new-name dev node && usermod --password '*' --shell /bin/bash dev && groupdel tty
COPY sshd_config tmux.conf /etc/agentflick/
COPY start.sh door.sh /usr/local/bin/
USER dev
WORKDIR /home/dev
CMD ["/usr/local/bin/start.sh"]
