# The build context is the repository root (the panel also uses the skill scanner and the lab's sample skills).
FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app

WORKDIR /app
COPY agentflick/panel/requirements.txt /app/agentflick/panel/requirements.txt
RUN pip install --no-cache-dir --require-hashes -r /app/agentflick/panel/requirements.txt
COPY agentflick/__init__.py /app/agentflick/__init__.py
COPY agentflick/panel /app/agentflick/panel
COPY agentflick/scanner /app/agentflick/scanner
COPY lab/external/skills /app/agentflick/panel/examples/
# COPY keeps the modes of the checkout; after `umask 077; git clone` only root could read them.
RUN chmod -R a+rX /app

USER 65532:65532
EXPOSE 8000
CMD ["uvicorn", "agentflick.panel.main:app", "--host", "0.0.0.0", "--port", "8000"]
