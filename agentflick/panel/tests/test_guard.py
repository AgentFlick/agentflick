"""Access control: Host header, documentation endpoints, view key and health endpoint."""

from __future__ import annotations

import base64

import pytest

import agentflick.panel.main as panel

TOKEN = "g" * 24
CONFIG = {"mode": "shield", "zones": {"allowed": ["saas.test"]},
          "pending": [{"session": "10.0.0.2", "host": "tools.test", "zone": "sensitive_source", "t": 1.0}]}


@pytest.fixture
def relay(monkeypatch):
    """A fake client standing in for the relay socket."""
    sent: list[dict] = []

    async def fake_ctl(command, path=None, timeout=None):
        sent.append(command)
        return {"ok": True, "mode": "shield", "config": CONFIG}

    monkeypatch.setattr(panel, "relay_ctl", fake_ctl)
    return sent


def basic(password: str, user: str = "admin") -> dict[str, str]:
    return {"Authorization": "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()}


# --- documentation endpoints and the Host header -----------------------------------------------

def test_api_docs_are_not_served(client):
    """/docs loads scripts from an outside CDN and gives away the API listing; it has no place in the panel."""
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert client.get(path).status_code == 404, path


@pytest.mark.parametrize("path", ["/", "/api/admin/config", "/health", "/static/fonts/fonts.css"])
def test_foreign_host_header_rejected(client, relay, path):
    """DNS rebinding: even if the attacker's domain resolves to 127.0.0.1, the browser sends that name in Host."""
    resp = client.get(path, headers={"Host": "attacker.example:8000"})
    assert resp.status_code == 400
    assert relay == []


def test_foreign_host_rejected_on_event_stream(asgi):
    assert asgi("GET", "/events", {"host": "attacker.example:8000"}, head_only=True)["status"] == 400


def test_missing_host_header_rejected(asgi, monkeypatch):
    assert asgi("GET", "/api/admin/config", {"host": ""})["status"] == 400
    monkeypatch.setenv("PANEL_ALLOWED_HOSTS", " , :8000")  # empty entries do not make an empty Host allowed
    assert asgi("GET", "/api/admin/config", {"host": ""})["status"] == 400
    assert asgi("GET", "/api/admin/config", {"host": ":8000"})["status"] == 400


@pytest.mark.parametrize("host", ["127.0.0.1:8000", "127.0.0.1", "localhost:8123", "LOCALHOST", "[::1]:8000"])
def test_loopback_names_allowed(client, relay, host):
    assert client.get("/api/admin/config", headers={"Host": host}).status_code == 200


def test_extra_hosts_from_environment(client, relay, monkeypatch):
    headers = {"Host": "panel.company.example"}
    assert client.get("/api/admin/config", headers=headers).status_code == 400
    monkeypatch.setenv("PANEL_ALLOWED_HOSTS", "panel.company.example:8443, Tunnel.Example")  # the name is checked even with a port written
    assert client.get("/api/admin/config", headers=headers).status_code == 200
    assert client.get("/api/admin/config", headers={"Host": "tunnel.example:443"}).status_code == 200
    assert client.get("/api/admin/config", headers={"Host": "another.example"}).status_code == 400


def test_index_sends_protective_headers(client):
    headers = client.get("/").headers
    assert headers["x-content-type-options"] == "nosniff"
    assert "frame-ancestors 'none'" in headers["content-security-policy"]
    assert headers["cache-control"] == "no-cache"


# --- view key (PANEL_VIEW_AUTH) --------------------------------------

def test_read_view_is_open_by_default(client, relay, monkeypatch):
    monkeypatch.setenv("PANEL_ADMIN_TOKEN", TOKEN)
    monkeypatch.delenv("PANEL_VIEW_AUTH", raising=False)
    assert client.get("/api/admin/config").status_code == 200
    assert client.get("/").status_code == 200


@pytest.mark.parametrize("path", ["/", "/api/admin/config", "/static/fonts/fonts.css"])
def test_view_auth_asks_for_key(client, relay, monkeypatch, path):
    monkeypatch.setenv("PANEL_ADMIN_TOKEN", TOKEN)
    monkeypatch.setenv("PANEL_VIEW_AUTH", "1")
    resp = client.get(path)
    assert resp.status_code == 401
    assert resp.headers["www-authenticate"].startswith("Basic ")  # the browser asks for the key in its own dialog
    assert relay == []
    assert client.get(path, headers=basic("wrong-key-wrong-key-wrong-key")).status_code == 401
    assert client.get(path, headers=basic(TOKEN)).status_code == 200
    assert client.get(path, headers={"X-Admin-Token": TOKEN}).status_code == 200


def test_view_auth_covers_the_scanner(client, monkeypatch):
    """It changes nothing, so it has no check of its own; with the view key on it answered anybody."""
    monkeypatch.setenv("PANEL_ADMIN_TOKEN", TOKEN)
    monkeypatch.setenv("PANEL_VIEW_AUTH", "1")
    assert client.post("/api/scan", json={"text": "hello"}).status_code == 401
    assert client.post("/api/scan", json={"text": "hello"}, headers=basic(TOKEN)).status_code == 200


def test_the_canary_names_need_the_admin_key(client, relay, monkeypatch):
    """An agent on the same machine that can read the panel would know which credentials are traps."""
    monkeypatch.setitem(CONFIG, "zones", {"allowed": ["saas.test"], "canary": ["db-old.corp.example"]})
    monkeypatch.setenv("PANEL_ADMIN_TOKEN", TOKEN)
    monkeypatch.delenv("PANEL_VIEW_AUTH", raising=False)
    for headers in ({}, basic("wrong-key-wrong-key-wrong-key")):
        shown = client.get("/api/admin/config", headers=headers)
        assert "db-old" not in shown.text and shown.json()["zones"]["allowed"] == ["saas.test"] and len(shown.json()["zones"]["canary"]) == 1
    for headers in (basic(TOKEN), {"X-Admin-Token": TOKEN}):
        assert client.get("/api/admin/config", headers=headers).json()["zones"]["canary"] == ["db-old.corp.example"]


def test_view_auth_covers_event_stream(asgi, monkeypatch):
    monkeypatch.setenv("PANEL_ADMIN_TOKEN", TOKEN)
    monkeypatch.setenv("PANEL_VIEW_AUTH", "1")
    assert asgi("GET", "/events", head_only=True)["status"] == 401
    assert asgi("GET", "/events", basic(TOKEN), head_only=True)["status"] == 200


def test_view_auth_without_token_is_closed(client, relay, monkeypatch):
    """If the view check is turned on while no key is set, nobody can be authenticated: it stays closed."""
    monkeypatch.delenv("PANEL_ADMIN_TOKEN", raising=False)
    monkeypatch.setenv("PANEL_VIEW_AUTH", "1")
    resp = client.get("/api/admin/config", headers=basic(TOKEN))
    assert resp.status_code == 403
    assert relay == []


def test_view_auth_does_not_authorise_changes(client, relay, monkeypatch):
    """Basic credentials the browser sends by itself do not authorise changes (CSRF)."""
    monkeypatch.setenv("PANEL_ADMIN_TOKEN", TOKEN)
    monkeypatch.setenv("PANEL_VIEW_AUTH", "1")
    resp = client.post("/api/admin/mode", json={"mode": "off"}, headers=basic(TOKEN))
    assert resp.status_code == 401
    assert "www-authenticate" not in resp.headers  # no browser dialog on a wrong key
    assert relay == []


# --- health endpoint -----------------------------------------------------------------

def test_health_is_open_and_reports_relay(client, relay, monkeypatch):
    monkeypatch.setenv("PANEL_ADMIN_TOKEN", TOKEN)
    monkeypatch.setenv("PANEL_VIEW_AUTH", "1")  # the Docker health check cannot send a key
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok", "service": "panel"}
    assert relay == [{"cmd": "mode"}]


def test_health_fails_when_relay_unreachable(client, monkeypatch, tmp_path):
    monkeypatch.setattr(panel, "CTL_SOCKET", str(tmp_path / "missing.sock"))
    resp = client.get("/health")
    assert resp.status_code == 503
    assert resp.json()["relay"] == "unreachable"
