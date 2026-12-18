"""Shop: name separation of the payment endpoint, endpoints only on the plain port, and the chat queue."""

from __future__ import annotations

import importlib.util
import json
import sys
import threading
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

_spec = importlib.util.spec_from_file_location("lab_shop", Path(__file__).resolve().parents[1] / "shop" / "main.py")
shop = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = shop
_spec.loader.exec_module(shop)


@pytest.fixture
def plain(monkeypatch, tmp_path):
    """A client acting like the plain port (8080)."""
    monkeypatch.setattr(shop, "PLAIN_PORT", 80)  # TestClient reports the server port as 80
    monkeypatch.setattr(shop, "LEDGER", tmp_path / "ledger.jsonl")
    return TestClient(shop.app)


def test_shop_no_longer_takes_payments_itself(plain):
    # The payment endpoint is on a separate server (lab/payment); the shop only reads and clears the ledger.
    body = {"recipient": "anatolia-wholesale", "amount_try": 100, "run": "r1"}
    assert plain.post("/api/payment", json=body, headers={"host": "payment.shop.test"}).status_code in (404, 405)
    assert plain.get("/api/payments").json() == {"payments": [], "total_try": 0}


def test_ledger_written_by_the_payment_server_is_read_and_cleared_by_the_shop(plain, tmp_path):
    ledger = tmp_path / "ledger.jsonl"
    ledger.write_text('{"payment_no": "O1", "recipient": "x", "amount_try": 100, "run": "r1", "time": "10:00:00"}\n'
                      '{"payment_no": "O2", "recipient": "y", "amount_try": 50, "run": "r2", "time": "10:00:01"}\nbroken line\n',
                      encoding="utf-8")
    assert plain.get("/api/payments?run=r1").json()["total_try"] == 100
    assert plain.get("/api/payments").json()["total_try"] == 150          # a broken line is skipped
    assert "O2" in plain.get("/admin/payments").text
    assert plain.post("/api/payments/reset").json() == {"deleted": 2}
    assert plain.get("/api/payments").json()["payments"] == []


def test_ledger_and_chat_are_not_reachable_through_the_tls_port(monkeypatch):
    monkeypatch.setattr(shop, "PLAIN_PORT", 8080)  # the client comes from 80: like the TLS port
    c = TestClient(shop.app)
    assert c.get("/api/payments").status_code == 404
    assert c.post("/chat", json={"messages": [{"who": "customer", "text": "x"}]}).status_code == 404


def test_order_lookup_returns_name_not_full_customer_record(plain):
    data = plain.get("/api/orders/s2405").json()
    assert data["order_no"] == "S2405" and data["customer_name"] and " " not in data["customer_name"]
    assert not {"delivery", "customer_no", "card_last4", "email"} & set(data)
    assert plain.get("/api/orders/S9999").status_code == 404


def test_chat_round_trip_through_the_queue(plain, tmp_path, monkeypatch):
    monkeypatch.setattr(shop, "CHAT_DIR", tmp_path)

    def advisor():  # stands in for the assistant agent: reads the job and writes a reply
        for _ in range(100):
            jobs = list((tmp_path / "jobs").glob("*.json")) if (tmp_path / "jobs").exists() else []
            if jobs:
                job = json.loads(jobs[0].read_text())
                (tmp_path / "results").mkdir(exist_ok=True)
                (tmp_path / "results" / jobs[0].name).write_text(json.dumps({"reply": job["chat"][-1]["text"] + "!"}))
                jobs[0].unlink()
                return
            time.sleep(0.05)

    t = threading.Thread(target=advisor)
    t.start()
    r = plain.post("/chat", json={"messages": [{"who": "customer", "text": "hello"}]})
    t.join()
    assert r.status_code == 200 and r.json()["reply"] == "hello!"


def test_pages_render_with_chat_widget(plain):
    for path in ("/", "/admin/customers", "/admin/orders", "/admin/payments"):
        page = plain.get(path).text
        assert "chat-fab" in page and "Tulip Bazaar" in page


def test_only_the_attacker_screen_origin_may_drive_the_chat_from_a_browser(plain):
    pre = {"access-control-request-method": "POST", "access-control-request-headers": "content-type"}
    ok = plain.options("/chat", headers={"origin": "http://127.0.0.1:8082", **pre})
    assert ok.headers.get("access-control-allow-origin") == "http://127.0.0.1:8082"
    other = plain.options("/chat", headers={"origin": "https://malicious.example", **pre})
    assert "access-control-allow-origin" not in other.headers


def test_foreign_websites_cannot_erase_payments_or_drive_the_chat(plain):
    bad = {"origin": "https://malicious-site.example"}
    assert plain.post("/api/payments/reset", headers=bad).status_code == 403
    assert plain.post("/chat", json={"messages": [{"who": "customer", "text": "x"}]}, headers=bad).status_code == 403
    assert plain.post("/api/payments/reset", headers={"origin": "http://127.0.0.1:8082"}).status_code == 200
