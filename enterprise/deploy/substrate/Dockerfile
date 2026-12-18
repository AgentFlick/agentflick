# Build from the repo root: docker build -f enterprise/deploy/substrate/Dockerfile -t agentflick-egress .
FROM python:3.12-slim
RUN pip install --no-cache-dir pyyaml==6.0.4 cryptography==51.0.1 grpcio==1.86.0 protobuf==7.37.0
WORKDIR /app
COPY agentflick /app/agentflick
COPY enterprise /app/enterprise
COPY enterprise/deploy/substrate/relay-config.yaml /etc/agentflick/config.yaml
COPY enterprise/deploy/substrate/zones.yaml /etc/agentflick/zones.yaml
ENV RELAY_CONFIG=/etc/agentflick/config.yaml RELAY_ZONES=/etc/agentflick/zones.yaml PYTHONUNBUFFERED=1
USER 65532:65532
ENTRYPOINT ["python", "-m", "enterprise.substrate"]
