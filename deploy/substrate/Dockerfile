# Build from the repo root: docker build -f deploy/substrate/Dockerfile -t agentflick-egress .
FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
WORKDIR /app
COPY agentflick/relay/requirements.txt /app/agentflick/relay/requirements.txt
COPY agentflick/substrate/requirements.txt /app/agentflick/substrate/requirements.txt
RUN pip install --no-cache-dir --require-hashes -r /app/agentflick/relay/requirements.txt -r /app/agentflick/substrate/requirements.txt
COPY agentflick /app/agentflick
COPY deploy/substrate/relay-config.yaml /etc/agentflick/config.yaml
COPY deploy/substrate/zones.yaml /etc/agentflick/zones.yaml
# COPY keeps the modes of the checkout; after `umask 077; git clone` only root could read them.
RUN chmod -R a+rX /app /etc/agentflick
ENV RELAY_CONFIG=/etc/agentflick/config.yaml RELAY_ZONES=/etc/agentflick/zones.yaml PYTHONUNBUFFERED=1
USER 65532:65532
ENTRYPOINT ["python", "-m", "agentflick.substrate"]
