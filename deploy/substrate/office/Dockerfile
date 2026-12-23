FROM node:22-slim AS get
ARG TARGETARCH
RUN cd /tmp && npm pack --silent opencode-linux-$([ "$TARGETARCH" = amd64 ] && echo x64 || echo arm64)@1.19.6 && tar xzf *.tgz
FROM python:3.12-slim
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends git curl jq >/dev/null && rm -rf /var/lib/apt/lists/*
COPY --from=get /tmp/package/bin/opencode /usr/local/bin/opencode
# The sandbox cannot reach a package index; without this every job spends minutes in `pip install pytest`.
RUN pip install --no-cache-dir --break-system-packages pytest==9.0.2
COPY agent.py /app/agent.py
WORKDIR /work
CMD ["python", "/app/agent.py"]
