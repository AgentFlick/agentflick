# The build context is the repository root (the relay also uses the inference package).
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app

WORKDIR /app

COPY agentflick/relay/requirements.txt /app/agentflick/relay/requirements.txt
RUN pip install --no-cache-dir -r /app/agentflick/relay/requirements.txt

COPY agentflick/__init__.py /app/agentflick/__init__.py
COPY agentflick/inference /app/agentflick/inference
COPY agentflick/relay /app/agentflick/relay

EXPOSE 8080
CMD ["python", "-m", "agentflick.relay.main"]
