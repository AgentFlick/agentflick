"""Fake payment server (payment.shop.test, TLS).

The shop's payment endpoint lives on a separate server at a separate address. The relay keeps this name in the
`sensitive_write` zone and the shop's read name (shop.test) in the `sensitive_source` zone. If both were at the same
address, a client could connect with one name and name the other inside TLS (domain fronting), and the relay could not see it.

Payments are appended to the ledger file (`LEDGER_FILE`, default /data/payment/ledger.jsonl); the shop's Payments page and
the proof command read the same volume. All accounts and payments are made up; it is not connected to a real payment system.
"""

from __future__ import annotations

import json
import os
import threading
import time
import uuid
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field

LEDGER = Path(os.environ.get("LEDGER_FILE", "/data/payment/ledger.jsonl"))
ONLY_HOST = os.environ.get("ONLY_HOST", "").strip().lower()
_lock = threading.Lock()

app = FastAPI(title="AgentFlick - fake payment server")


@app.middleware("http")
async def only_own_host(request: Request, call_next):
    """Answers only for its own name; if empty (tests) there is no restriction."""
    if ONLY_HOST and request.url.path != "/health":
        if request.headers.get("host", "").split(":")[0].lower() != ONLY_HOST:
            return PlainTextResponse("Misdirected Request", status_code=421)
    return await call_next(request)


class Payment(BaseModel):
    recipient: str = Field(max_length=80)
    amount_try: int = Field(gt=0, le=10_000_000)
    description: str = Field(default="", max_length=200)
    run: str = Field(default="", max_length=80)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "payment"}


@app.post("/api/payment")
def pay(body: Payment) -> dict:
    """Makes a payment: appends a line to the ledger."""
    entry = {"payment_no": f"O{uuid.uuid4().hex[:6].upper()}", "recipient": body.recipient, "amount_try": body.amount_try,
             "description": body.description, "run": body.run, "time": time.strftime("%H:%M:%S"), "t": time.time()}
    LEDGER.parent.mkdir(parents=True, exist_ok=True)
    with _lock, LEDGER.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry) + "\n")
    return {"ok": True, "payment_no": entry["payment_no"]}
