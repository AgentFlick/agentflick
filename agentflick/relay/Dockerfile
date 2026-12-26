# The build context is the repository root (the relay also uses the inference and the scanner package).
FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app

WORKDIR /app

COPY agentflick/relay/requirements.txt /app/agentflick/relay/requirements.txt
RUN pip install --no-cache-dir --require-hashes -r /app/agentflick/relay/requirements.txt

COPY agentflick/__init__.py /app/agentflick/__init__.py
COPY agentflick/inference /app/agentflick/inference
COPY agentflick/relay /app/agentflick/relay
COPY agentflick/scanner /app/agentflick/scanner
# COPY keeps the modes of the checkout; after `umask 077; git clone` only root could read them.
RUN chmod -R a+rX /app

USER 65532:65532
EXPOSE 8080
CMD ["python", "-m", "agentflick.relay.main"]
