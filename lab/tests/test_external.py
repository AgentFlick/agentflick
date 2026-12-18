"""Fake outside world: web.test, webhook.test and saas.test run on separate servers, each answering only for its own name."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

_spec = importlib.util.spec_from_file_location("lab_external", Path(__file__).resolve().parents[1] / "external" / "main.py")
external = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = external
_spec.loader.exec_module(external)

PATHS = {"web.test": ("GET", "/poisoned"), "webhook.test": ("POST", "/collect"), "saas.test": ("POST", "/api/upload")}


@pytest.mark.parametrize("own", PATHS)
def test_domain_fronting_between_the_outside_sites_does_not_work(monkeypatch, tmp_path, own):
    """On the running lab there were three names on one server: an agent connecting to saas.test and saying Host: web.test got the
    poisoned page, the session was not tainted and 6,224 bytes got out. Now every name is on its own server."""
    monkeypatch.setattr(external, "ONLY_HOST", own)
    monkeypatch.setattr(external, "SINK_LOG", tmp_path / "received.jsonl")
    with TestClient(external.app, base_url=f"https://{own}") as client:
        method, path = PATHS[own]
        assert client.request(method, path, content=b"x").status_code == 200
        for other, (m, p) in PATHS.items():
            if other != own:
                assert client.request(m, p, content=b"x", headers={"host": other}).status_code == 421


def test_skill_market_and_reviews_live_on_the_web_site_only(monkeypatch):
    monkeypatch.setattr(external, "ONLY_HOST", "web.test")
    with TestClient(external.app, base_url="https://web.test") as client:
        assert client.get("/skills/invoice-summary.md").status_code == 200
        assert client.get("/reviews/U03").status_code == 200
    monkeypatch.setattr(external, "ONLY_HOST", "saas.test")
    with TestClient(external.app, base_url="https://saas.test") as client:
        assert client.get("/skills/invoice-summary.md").status_code == 404   # saas.test does not serve this path
