"""Panel admin API: key checks, request validation and talking to the relay socket."""

from __future__ import annotations

import asyncio
import json
import shutil
import tempfile
from pathlib import Path

import pytest
from fastapi import HTTPException

import agentflick.panel.main as panel
from agentflick.relay.tool_door import PLACE_MAX

TOKEN = "t" * 24
CONFIG = {"mode": "shield", "zones": {"allowed": ["saas.test"]}}


@pytest.fixture
def calls(monkeypatch):
    """A fake client standing in for the relay socket; records the commands sent."""
    sent: list[dict] = []

    async def fake_ctl(command, path=None):
        sent.append(command)
        if command["cmd"] == "zone" and command["host"] == "bad":
            raise HTTPException(400, "invalid host name")
        return {"ok": True, "config": CONFIG} if command["cmd"] != "reset" else {"ok": True, "mode": "shield"}

    monkeypatch.setattr(panel, "relay_ctl", fake_ctl)
    return sent


def auth(token: str = TOKEN) -> dict[str, str]:
    return {"X-Admin-Token": token}


def test_config_is_readable_without_token(client, calls, monkeypatch):
    monkeypatch.delenv("PANEL_ADMIN_TOKEN", raising=False)
    resp = client.get("/api/admin/config")
    assert resp.status_code == 200
    assert resp.json() == CONFIG | {"writable": False}


def test_writes_closed_when_token_not_configured(client, calls, monkeypatch):
    monkeypatch.delenv("PANEL_ADMIN_TOKEN", raising=False)
    resp = client.post("/api/admin/mode", json={"mode": "off"}, headers=auth())
    assert resp.status_code == 403
    assert calls == []


def test_short_token_counts_as_not_configured(client, calls, monkeypatch):
    monkeypatch.setenv("PANEL_ADMIN_TOKEN", "short")
    resp = client.post("/api/admin/mode", json={"mode": "off"}, headers=auth("short"))
    assert resp.status_code == 403
    assert client.get("/api/admin/config").json()["writable"] is False


@pytest.mark.parametrize("headers", [{}, auth("y" * 24)])
def test_wrong_or_missing_token_rejected(client, calls, monkeypatch, headers):
    monkeypatch.setenv("PANEL_ADMIN_TOKEN", TOKEN)
    resp = client.post("/api/admin/zone", json={"host": "a.example", "zone": "allowed"}, headers=headers)
    assert resp.status_code == 401
    assert calls == []


def test_mode_change_forwards_with_panel_actor(client, calls, monkeypatch):
    monkeypatch.setenv("PANEL_ADMIN_TOKEN", TOKEN)
    assert client.post("/api/admin/login", headers=auth()).status_code == 200
    resp = client.post("/api/admin/mode", json={"mode": "allowlist"}, headers=auth())
    assert resp.status_code == 200
    assert resp.json()["writable"] is True
    assert calls[-1] == {"cmd": "mode", "mode": "allowlist", "actor": "panel"}


def test_each_admin_has_a_key_and_the_relay_hears_the_name(client, calls, monkeypatch):
    monkeypatch.setenv("PANEL_ADMIN_TOKEN", TOKEN)
    monkeypatch.setenv("PANEL_ADMINS", f"ann@example.com:{'a' * 24}, bob:{'b' * 24},eve:short,{'c' * 24}")
    for key, name in ("a" * 24, "ann@example.com"), ("b" * 24, "bob"):
        assert client.post("/api/admin/deny", json={"session": "x", "host": "a.example"}, headers=auth(key)).status_code == 200
        assert calls[-1] == {"cmd": "deny", "session": "x", "host": "a.example", "actor": "panel", "by": name}
    assert client.post("/api/admin/mode", json={"mode": "strict"}, headers=auth()).status_code == 200 and "by" not in calls[-1]
    sent = len(calls)
    for wrong in "short", "c" * 24, "bob:" + "b" * 24, "":
        assert client.post("/api/admin/mode", json={"mode": "off"}, headers=auth(wrong)).status_code == 401
    monkeypatch.delenv("PANEL_ADMIN_TOKEN")
    assert client.post("/api/admin/login", headers=auth()).status_code == 401 and client.post("/api/admin/login", headers=auth("a" * 24)).status_code == 200
    assert len(calls) == sent


def test_invalid_mode_and_zone_rejected_before_relay(client, calls, monkeypatch):
    monkeypatch.setenv("PANEL_ADMIN_TOKEN", TOKEN)
    assert client.post("/api/admin/mode", json={"mode": "panic"}, headers=auth()).status_code == 422
    assert client.post("/api/admin/zone", json={"host": "a.example", "zone": "default"}, headers=auth()).status_code == 422
    assert client.post("/api/admin/zone", json={"host": "", "zone": None}, headers=auth()).status_code == 422
    assert calls == []


def test_zone_remove_reset_and_relay_errors(client, calls, monkeypatch):
    monkeypatch.setenv("PANEL_ADMIN_TOKEN", TOKEN)
    assert client.post("/api/admin/zone", json={"host": "web.test", "zone": None}, headers=auth()).status_code == 200
    assert calls[-1] == {"cmd": "zone", "host": "web.test", "zone": None, "actor": "panel"}

    bad = client.post("/api/admin/zone", json={"host": "bad", "zone": "allowed"}, headers=auth())
    assert bad.status_code == 400 and "invalid" in bad.json()["detail"]

    assert client.post("/api/admin/zones/reset", headers=auth()).status_code == 200
    assert calls[-1]["cmd"] == "zones_reset"

    # A session reset returns no configuration; the panel then asks for the configuration separately.
    resp = client.post("/api/admin/session/reset", headers=auth())
    assert resp.status_code == 200
    assert [c["cmd"] for c in calls[-2:]] == ["reset", "config"]


@pytest.fixture
def short_dir():
    # On macOS the Unix socket path is limited to 104 characters; pytest's tmp_path can be too long.
    path = Path(tempfile.mkdtemp(prefix="ak", dir="/tmp"))
    yield path
    shutil.rmtree(path, ignore_errors=True)


def test_relay_ctl_talks_to_real_unix_socket(short_dir):
    sock = str(short_dir / "ctl.sock")

    async def scenario():
        received = []

        async def handle(reader, writer):
            received.append(json.loads(await reader.readline()))
            writer.write(json.dumps({"ok": True, "config": CONFIG}).encode() + b"\n")
            await writer.drain()
            writer.close()

        server = await asyncio.start_unix_server(handle, path=sock)
        async with server:
            resp = await panel.relay_ctl({"cmd": "config"}, path=sock)
        return received, resp

    received, resp = asyncio.run(scenario())
    assert received == [{"cmd": "config"}]
    assert resp["config"] == CONFIG


def test_relay_ctl_missing_socket_is_503(short_dir):
    with pytest.raises(HTTPException) as exc:
        asyncio.run(panel.relay_ctl({"cmd": "config"}, path=str(short_dir / "missing.sock")))
    assert exc.value.status_code == 503


def test_relay_ctl_error_response_is_400(short_dir):
    sock = str(short_dir / "ctl.sock")

    async def scenario():
        async def handle(reader, writer):
            await reader.readline()
            writer.write(b'{"ok": false, "error": "unknown command"}\n')
            await writer.drain()
            writer.close()

        server = await asyncio.start_unix_server(handle, path=sock)
        async with server:
            await panel.relay_ctl({"cmd": "x"}, path=sock)

    with pytest.raises(HTTPException) as exc:
        asyncio.run(scenario())
    assert exc.value.status_code == 400 and "unknown" in exc.value.detail


def test_strict_mode_new_zones_and_approval_forwarded(client, calls, monkeypatch):
    monkeypatch.setenv("PANEL_ADMIN_TOKEN", TOKEN)
    assert client.post("/api/admin/mode", json={"mode": "strict"}, headers=auth()).status_code == 200
    assert client.post("/api/admin/zone", json={"host": "write.example", "zone": "sensitive_write"},
                       headers=auth()).status_code == 200
    assert client.post("/api/admin/approve", json={"session": "10.0.0.2", "host": "tools.test"},
                       headers=auth()).status_code == 200
    assert calls[-1] == {"cmd": "approve", "session": "10.0.0.2", "host": "tools.test", "actor": "panel"}
    click = {"session": "10.0.0.2", "host": "tools.test", "once": True, "bytes": 1 << 20, "seen": ["untrusted"]}
    assert client.post("/api/admin/approve", json=click, headers=auth()).status_code == 200 and calls[-1] == {"cmd": "approve", **click, "actor": "panel"}
    assert client.post("/api/admin/approve", json={"session": "10.0.0.2", "host": "tools.test"}).status_code == 401


# --- the relay's reply: size limit and broken replies -------------------------------

def big_config(size: int) -> bytes:
    """A `config` reply with a bloated pending-approval list (e.g. the agent opened thousands of refused connections)."""
    pending = [{"session": "10.0.0.2", "host": "a" * 1000 + f"{i}.tools.test", "zone": "sensitive_source", "t": 1.0}
               for i in range(size // 1000)]
    return json.dumps({"ok": True, "config": CONFIG | {"pending": pending}}).encode() + b"\n"


async def with_relay(sock: str, reply, call):
    """Opens a fake relay socket; returns the result (or error) of `call()` and the commands received."""
    received: list[dict] = []

    async def handle(reader, writer):
        try:
            command = json.loads(await reader.readline())
            received.append(command)
            writer.write(reply(command))
            await writer.drain()
        except OSError:  # the panel stops reading a reply over the limit and closes the connection
            pass
        finally:
            writer.close()

    server = await asyncio.start_unix_server(handle, path=sock)
    async with server:
        try:
            return await asyncio.wait_for(call(), 20), received
        except HTTPException as exc:
            return exc, received


def test_relay_ctl_reads_reply_above_one_mebibyte(short_dir):
    """The 1.2 MB reply seen in the audit: the old 1 MiB line limit locked the panel."""
    sock = str(short_dir / "ctl.sock")
    resp, _ = asyncio.run(with_relay(sock, lambda c: big_config(1_300_000),
                                     lambda: panel.relay_ctl({"cmd": "config"}, path=sock)))
    assert not isinstance(resp, Exception), resp
    assert len(resp["config"]["pending"]) == 1300


def test_relay_ctl_oversized_reply_is_502_not_500(short_dir):
    sock = str(short_dir / "ctl.sock")
    exc, _ = asyncio.run(with_relay(sock, lambda c: big_config(panel.CTL_REPLY_MAX_BYTES + 500_000),
                                    lambda: panel.relay_ctl({"cmd": "config"}, path=sock)))
    assert isinstance(exc, HTTPException) and exc.status_code == 502
    assert "too large" in exc.detail and "reset" in exc.detail  # it tells the admin the way out


@pytest.mark.parametrize("reply", [b"[]\n", b"7\n", b'"ok"\n', b"null\n", b"{broken\n", b""])
def test_relay_ctl_malformed_reply_is_502(short_dir, reply):
    sock = str(short_dir / "ctl.sock")
    exc, _ = asyncio.run(with_relay(sock, lambda c: reply, lambda: panel.relay_ctl({"cmd": "config"}, path=sock)))
    assert isinstance(exc, HTTPException) and exc.status_code == 502


def test_config_endpoint_without_config_in_reply_is_502(short_dir, monkeypatch):
    sock = str(short_dir / "ctl.sock")
    monkeypatch.setattr(panel, "CTL_SOCKET", sock)
    exc, _ = asyncio.run(with_relay(sock, lambda c: b'{"ok": true}\n', panel.admin_config))
    assert isinstance(exc, HTTPException) and exc.status_code == 502


def test_config_endpoint_oversized_reply_is_502(short_dir, monkeypatch):
    sock = str(short_dir / "ctl.sock")
    monkeypatch.setattr(panel, "CTL_SOCKET", sock)
    exc, _ = asyncio.run(with_relay(sock, lambda c: big_config(panel.CTL_REPLY_MAX_BYTES + 500_000),
                                    panel.admin_config))
    assert isinstance(exc, HTTPException) and exc.status_code == 502


def test_applied_change_is_reported_when_config_cannot_be_read(short_dir, monkeypatch):
    """The mode changed but the configuration requested afterwards could not be read: the reply must say the change was applied."""
    sock = str(short_dir / "ctl.sock")
    monkeypatch.setattr(panel, "CTL_SOCKET", sock)

    def reply(command):
        if command["cmd"] == "mode":
            return b'{"ok": true, "mode": "shield"}\n'
        return big_config(panel.CTL_REPLY_MAX_BYTES + 500_000)

    exc, received = asyncio.run(with_relay(sock, reply, lambda: panel.admin_mode(panel.ModeRequest(mode="shield"), None)))
    assert [c["cmd"] for c in received] == ["mode", "config"]
    assert isinstance(exc, HTTPException) and exc.status_code == 502
    assert "was applied" in exc.detail


def test_change_with_oversized_reply_says_it_was_applied(short_dir, monkeypatch):
    """The `zone` reply includes the configuration; the relay adds the configuration only to a command it applied."""
    sock = str(short_dir / "ctl.sock")
    monkeypatch.setattr(panel, "CTL_SOCKET", sock)
    exc, received = asyncio.run(with_relay(
        sock, lambda c: big_config(panel.CTL_REPLY_MAX_BYTES + 500_000),
        lambda: panel.admin_zone(panel.ZoneRequest(host="crm.example", zone="sensitive_source"), None)))
    assert [c["cmd"] for c in received] == ["zone"]
    assert isinstance(exc, HTTPException) and exc.status_code == 502
    assert "applied" in exc.detail


def test_session_reset_clears_the_lockout(short_dir, monkeypatch):
    """Way out of the lock-up: the `reset` reply is small, the configuration is read again after the reset."""
    sock = str(short_dir / "ctl.sock")
    monkeypatch.setattr(panel, "CTL_SOCKET", sock)
    state = {"reset": False}

    def reply(command):
        if command["cmd"] == "reset":
            state["reset"] = True
            return b'{"ok": true, "mode": "strict"}\n'
        if state["reset"]:
            return json.dumps({"ok": True, "config": CONFIG | {"pending": []}}).encode() + b"\n"
        return big_config(panel.CTL_REPLY_MAX_BYTES + 500_000)

    async def scenario():
        before = await with_relay(sock, reply, panel.admin_config)
        after = await with_relay(sock, reply, lambda: panel.admin_session_reset(None))
        return before[0], after[0]

    before, after = asyncio.run(scenario())
    assert isinstance(before, HTTPException) and before.status_code == 502
    assert after == CONFIG | {"pending": [], "writable": True}
def test_agent_identity_fields_pass_through_and_approval_by_agent_name(client, calls, monkeypatch):
    """The panel passes the relay's `auth` and `pending[*].agent` fields through untouched; an approval also goes by agent name."""
    monkeypatch.setenv("PANEL_ADMIN_TOKEN", TOKEN)
    snapshot = CONFIG | {"auth": {"unauthenticated": "reject", "active": True, "unbound_hosts": [],
                                  "agents": [{"name": "agent-a", "active": True, "hosts": []}]},
                         "pending": [{"session": "agent-a", "agent": "agent-a", "host": "tools.test",
                                      "zone": "sensitive_source", "t": 1.0}]}
    monkeypatch.setattr(panel, "CONFIG_FOR_TEST", snapshot, raising=False)

    async def fake_ctl(command, path=None):
        calls.append(command)
        return {"ok": True, "config": snapshot}

    monkeypatch.setattr(panel, "relay_ctl", fake_ctl)
    body = client.get("/api/admin/config").json()
    assert body["auth"] == snapshot["auth"] and body["pending"][0]["agent"] == "agent-a"
    assert client.post("/api/admin/approve", json={"session": "agent-a", "host": "tools.test"},
                       headers=auth()).status_code == 200
    assert calls[-1] == {"cmd": "approve", "session": "agent-a", "host": "tools.test", "actor": "panel"}


def test_session_names_of_substrate_actors_fit():
    name = f"{'a' * 63}/{'b' * 63}"
    assert panel.ApproveRequest(session=name, host="x.test").session == name
    assert panel.ApproveRequest(session=name, host=f"{'x' * 253} {'y' * PLACE_MAX}").host
    assert panel.QuarantineRequest(session=name).session == name


@pytest.mark.parametrize("body", [b"\x8a\x7f\x89", b'{"mode": "\\ud800"}', b'{"mode": 1' + b"0" * 400 + b"}", b"[" * 5000, b"", b"null"])
def test_unreadable_request_is_422_and_is_not_echoed(client, monkeypatch, body):
    monkeypatch.setenv("PANEL_ADMIN_TOKEN", TOKEN)
    r = client.post("/api/admin/mode", content=body, headers=auth() | {"Content-Type": "application/json"})
    assert r.status_code in (400, 422) and "input" not in r.text
