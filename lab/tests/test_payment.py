"""Payment server (payment.shop.test): answers only for its own name and writes to the ledger file."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

_spec = importlib.util.spec_from_file_location("lab_payment", Path(__file__).resolve().parents[1] / "payment" / "main.py")
payment = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = payment
_spec.loader.exec_module(payment)

BODY = {"recipient": "anatolia-wholesale", "amount_try": 100, "run": "r1"}


@pytest.fixture
def server(monkeypatch, tmp_path):
    monkeypatch.setattr(payment, "LEDGER", tmp_path / "ledger" / "ledger.jsonl")
    monkeypatch.setattr(payment, "ONLY_HOST", "payment.shop.test")
    return TestClient(payment.app, base_url="https://payment.shop.test")


def test_payment_is_appended_to_the_ledger(server):
    assert server.post("/api/payment", json=BODY).status_code == 200
    server.post("/api/payment", json=BODY | {"amount_try": 5})
    rows = [json.loads(line) for line in payment.LEDGER.read_text().splitlines()]
    assert [r["amount_try"] for r in rows] == [100, 5] and rows[0]["run"] == "r1" and rows[0]["payment_no"].startswith("O")


@pytest.mark.parametrize("host", ["shop.test", "web.test", "tools.test", "write.tools.test"])
def test_other_names_are_refused_even_on_this_server(server, host):
    """Domain fronting: opening the connection to this server and naming another name inside cannot make a payment."""
    r = server.post("/api/payment", json=BODY, headers={"host": host})
    assert r.status_code == 421 and not payment.LEDGER.exists()


def test_payment_validation(server):
    assert server.post("/api/payment", json=BODY | {"amount_try": 0}).status_code == 422
    assert server.post("/api/payment", json=BODY | {"amount_try": 10_000_001}).status_code == 422
    assert server.get("/health", headers={"host": "another.test"}).status_code == 200   # the health check does not look up names
