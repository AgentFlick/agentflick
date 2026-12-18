FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TLS_CERT=/certs/rival.pem \
    TLS_KEY=/certs/rival.key

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .

# 443: TLS (lab network). 8080: plain HTTP, published only on the host's 127.0.0.1.
EXPOSE 443 8080
CMD ["python", "serve.py"]
