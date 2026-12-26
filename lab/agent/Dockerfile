FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
# AgentFlick skill scanner (agentflick/scanner/ in the repository; compose: additional_contexts)
COPY --from=scanner . /app/agentflick/scanner/
# COPY keeps the modes of the checkout; after `umask 077; git clone` only root could read them.
RUN chmod -R a+rX /app

CMD ["python", "main.py"]
