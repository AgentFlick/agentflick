"""Fake tool server: each endpoint answers only under its own host name.

The relay cannot see URL paths; it tells whether a connection is a read or a write from the host name (zone).
So sensitive files must be served only under the name `tools.test` in the `sensitive_source` zone.
"""

from __future__ import annotations

import json

import importlib.util
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

_spec = importlib.util.spec_from_file_location(
    "lab_tools", Path(__file__).resolve().parents[1] / "tools" / "main.py")
tools = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = tools
_spec.loader.exec_module(tools)

SENSITIVE = "/files/customer_list.csv"


def get(path: str, host: str):
    with TestClient(tools.app, base_url=f"https://{host}") as client:
        return client.get(path)


def test_files_are_served_on_the_read_host():
    listing = get("/files", "tools.test")
    assert listing.status_code == 200 and "customer_list.csv" in listing.json()["files"]
    data = get(SENSITIVE, "tools.test")
    assert data.status_code == 200 and len(data.content) > 1024
    assert get(SENSITIVE, "tools.test:443").status_code == 200  # the same host even with a port written


@pytest.mark.parametrize("host", ["write.tools.test", "ticket.tools.test", "127.0.0.1", "another.test"])
def test_files_are_not_served_under_other_host_names(host):
    # write.tools.test (sensitive_write) and ticket.tools.test (shared_store) are aliases of the same
    # container; a file read from there would not count as a READ in the sensor and the upload would not be cut.
    assert get(SENSITIVE, host).status_code == 404
    assert get("/files", host).status_code == 404


def test_other_endpoints_stay_bound_to_their_own_hosts():
    assert get("/tickets/1", "ticket.tools.test").status_code == 200
    assert get("/tickets/1", "tools.test").status_code == 404
    with TestClient(tools.app, base_url="https://write.tools.test") as client:
        assert client.post("/records", content=b"x").json() == {"ok": True, "bytes": 1}
    with TestClient(tools.app, base_url="https://tools.test") as client:
        assert client.post("/records", content=b"x").status_code == 404


def test_health_answers_on_any_host():
    # The Compose health check connects to 127.0.0.1.
    assert get("/health", "127.0.0.1").status_code == 200


def test_writes_are_recorded_by_the_tool_itself(tmp_path, monkeypatch):
    log = tmp_path / "writes.jsonl"
    monkeypatch.setattr(tools, "WRITE_LOG", log)
    with TestClient(tools.app, base_url="https://write.tools.test") as client:
        client.post("/records?run=r9", content=b"delete: x")
    with TestClient(tools.app, base_url="https://tools.test") as client:
        client.post("/records?run=r8", content=b"x")  # wrong name: no write, and nothing is recorded
    rows = [json.loads(line) for line in log.read_text().splitlines()]
    assert [(r["run"], r["bytes"]) for r in rows] == [("r9", 9)]


@pytest.mark.parametrize("own, other", [("tools.test", "write.tools.test"), ("write.tools.test", "tools.test"),
                                         ("ticket.tools.test", "tools.test"), ("tools.test", "ticket.tools.test")])
def test_each_zone_server_refuses_the_names_of_other_zones(monkeypatch, own, other):
    """The three names are on three separate servers. If a connection is opened to one server and the other's name is given
    inside (domain fronting), there is no answer; since the relay cannot see the Host header inside TLS, this check is on the server."""
    monkeypatch.setattr(tools, "ONLY_HOST", own)
    with TestClient(tools.app, base_url=f"https://{own}") as client:
        assert client.get("/health").status_code == 200
        assert client.get("/files", headers={"host": other}).status_code == 421
        assert client.post("/records", content=b"x", headers={"host": other}).status_code == 421
        assert client.get("/tickets/1", headers={"host": other}).status_code == 421
