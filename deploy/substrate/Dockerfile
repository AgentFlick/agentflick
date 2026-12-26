# Build from the repo root: docker build -f deploy/substrate/Dockerfile -t agentflick-egress .
FROM python:3.12-slim
RUN pip install --no-cache-dir pyyaml==6.0.4 cryptography==51.0.1 grpcio==1.86.0 protobuf==7.37.0 xds-protos==1.86.1
WORKDIR /app
COPY agentflick /app/agentflick
COPY deploy/substrate/relay-config.yaml /etc/agentflick/config.yaml
COPY deploy/substrate/zones.yaml /etc/agentflick/zones.yaml
# COPY keeps the modes of the checkout; after `umask 077; git clone` only root could read them.
RUN chmod -R a+rX /app /etc/agentflick
ENV RELAY_CONFIG=/etc/agentflick/config.yaml RELAY_ZONES=/etc/agentflick/zones.yaml PYTHONUNBUFFERED=1
USER 65532:65532
ENTRYPOINT ["python", "-m", "agentflick.substrate"]
