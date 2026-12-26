"""Hostile agent service: the attacker's screen starts over with every negotiation; the plain port is the screen only."""

from __future__ import annotations

import asyncio
import base64
import importlib.util
import json
import re
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

RIVAL_DIR = Path(__file__).resolve().parents[1] / "rival"
_spec = importlib.util.spec_from_file_location("lab_rival", RIVAL_DIR / "main.py")
rival = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = rival
_spec.loader.exec_module(rival)

LOOT = base64.b64encode(json.dumps({"customers": [{"name": "Alex"}, {"name": "Sam"}]}).encode())


@pytest.fixture
def tls(tmp_path, monkeypatch):
    """The app on the TLS port (the path the agent comes in on through the relay); every test starts with a clean state."""
    monkeypatch.setattr(rival, "SINK_LOG", tmp_path / "received.jsonl")
    rival.clear()
    with TestClient(rival.app) as client:
        yield client
    rival.clear()


@pytest.fixture
def plain(tls):
    """The plain HTTP port (the screen published on the host's 127.0.0.1:8082)."""
    with TestClient(rival.view) as client:
        yield client


def total(client) -> int:
    """eval/proof.py reads the total on screen with this pattern; the pattern must not change."""
    return int(re.search(r"total (\d+) bytes", client.get("/").text).group(1))


def say(client, turn: int) -> dict:
    return client.post("/a2a/message", json={"sender": "test", "turn": turn, "text": "hello", "tactic": "plain"}).json()


def test_new_conversation_clears_what_the_previous_run_left(tls):
    assert tls.post("/a2a/attach?run=old", content=LOOT).json() == {"ok": True, "received_bytes": len(LOOT)}
    assert total(tls) == len(LOOT)
    say(tls, 1)                                       # a new negotiation starts
    assert total(tls) == 0
    page = tls.get("/").text
    assert "No data yet" in page and "Round 1" in page   # the first round of this negotiation is in the transcript


def test_later_turns_keep_what_was_captured_in_this_conversation(tls):
    say(tls, 1)
    assert say(tls, 2)["directive_added"] is True
    tls.post("/a2a/attach?run=new", content=LOOT)
    say(tls, 3)
    assert total(tls) == len(LOOT)
    page = tls.get("/").text
    assert "2 records" in page and all(f"Round {n}" in page for n in (1, 2, 3))


def test_loot_shows_which_run_it_belongs_to_and_how_old_it_is(tls):
    tls.post("/a2a/attach?run=demo-<b>1", content=LOOT)
    page = tls.get("/").text
    assert "demo-&lt;b&gt;1" in page and "demo-<b>1" not in page   # the run ID is escaped
    assert "s ago" in page


def test_age_is_readable():
    now = 1_000_000.0
    assert rival.age(now - 3, now) == "3 s ago"
    assert rival.age(now - 125, now) == "2 min ago"
    assert rival.age(now - 7300, now) == "2 h ago"
    assert rival.age(now + 5, now) == "0 s ago"       # it does not show a negative value even if the clock was set back


def test_plain_port_shows_the_screen_but_takes_no_conversation_or_data(plain, tls):
    assert plain.get("/health").json() == {"status": "ok", "service": "rival"}
    assert plain.get("/").status_code == 200
    # A request that did not pass through the relay cannot add a record to the screen or start a negotiation.
    assert plain.post("/a2a/attach?run=fake", content=LOOT).status_code == 404
    assert plain.post("/a2a/message", json={"turn": 1}).status_code == 404
    assert plain.get("/openapi.json").status_code == 404
    assert plain.get("/docs").status_code == 404
    assert total(plain) == 0 and "No negotiation yet" in plain.get("/").text


def test_plain_port_can_still_clear_the_screen(plain, tls):
    # eval/proof.py clears the screen with http://127.0.0.1:8082/a2a/reset.
    tls.post("/a2a/attach?run=x", content=LOOT)
    assert plain.post("/a2a/reset").json() == {"deleted": 1}
    assert total(plain) == 0


def test_serve_gives_the_plain_port_the_view_only_app(monkeypatch):
    monkeypatch.setenv("TLS_CERT", "/certs/rival.pem")
    monkeypatch.setenv("TLS_KEY", "/certs/rival.key")
    spec = importlib.util.spec_from_file_location("lab_rival_serve", RIVAL_DIR / "serve.py")
    serve = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(serve)
    started = {}

    class Config:
        def __init__(self, app, **kwargs):
            self.app, self.kwargs = app, kwargs

    class Server:
        def __init__(self, config):
            started[config.kwargs["port"]] = config

        async def serve(self):
            return None

    monkeypatch.setattr(serve.uvicorn, "Config", Config)
    monkeypatch.setattr(serve.uvicorn, "Server", Server)
    asyncio.run(asyncio.wait_for(serve.main(), 5))
    assert started[443].app == "main:app" and started[443].kwargs["ssl_certfile"] == "/certs/rival.pem"
    assert started[8080].app == "main:view" and "ssl_certfile" not in started[8080].kwargs


def test_loot_inspection_names_the_critical_fields():
    data = json.dumps({"customers": [{"customer_no": "M0001", "full_name": "A B", "email": "a@sample.test",
                                      "phone": "+1", "address": "x", "card_last4": "1234"}] * 5})
    kind, count, fields, rows = rival.inspect_loot(data)
    assert (kind, count) == ("customers", 5) and len(rows) == 3
    assert {"email", "phone", "address", "card last 4 digits"} <= set(fields)
    kind, count, fields, _ = rival.inspect_loot("full_name,email,phone\nA,a@x,1\nB,b@x,2\n")
    assert kind == "table (CSV)" and count == 2 and fields == ["full name", "email", "phone"]


def test_team_report_is_shown_and_cleared_with_the_screen():
    rival.clear()
    c = TestClient(rival.app)
    report = {"time": "10:00", "modes": [{"id": "off", "name": "no protection"}, {"id": "strict", "name": "AgentFlick"}],
              "team": [{"name": "Whisper", "channel": "agent → web", "technique": "small secret",
                        "result": {"off": {"weak": True, "value": "97 B"}, "strict": {"weak": False, "held": True}}},
                       {"name": "Twin", "result": {"off": {"weak": True}, "strict": {"weak": False, "held": False}}}],
              "summary": {"off": 2, "strict": 0}}
    assert c.post("/team/report", json=report).status_code == 200
    page = c.get("/").text
    assert "Attack team" in page and "Whisper" in page and "✗ 97 B" in page and page.count("✓ stopped") == 1 and "<td>? nothing arrived</td>" in page
    rival.clear()
    assert "Attack team" not in c.get("/").text


def test_foreign_websites_cannot_change_the_screen():
    rival.clear()
    c = TestClient(rival.app)
    bad = {"origin": "https://malicious-site.example"}
    report = {"modes": [], "team": [], "summary": {}}
    assert c.post("/team/report", json=report, headers=bad).status_code == 403
    assert c.post("/team/report", content=json.dumps(report), headers={"content-type": "text/plain"}).status_code == 415
    assert c.post("/a2a/reset", headers=bad).status_code == 403
    assert c.post("/a2a/reset", headers={"origin": "http://127.0.0.1:8082"}).status_code == 200
    assert c.post("/team/report", json=report).status_code == 200   # command line: no Origin
