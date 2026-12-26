"""eval/isolation.py: its probes speak with the agent's own name. With keys in .env the relay answers a nameless one with 407."""

import base64
import contextlib
import socket
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import isolation  # noqa: E402


@pytest.mark.parametrize("probe", [isolation.CONNECT, isolation.FRONT], ids=["connect", "front"])
@pytest.mark.parametrize("login, proxy", [(b"agent-a:key", "http://agent-a:key@relay:8080"), (b"", "http://relay:8080")])
def test_a_probe_presents_the_agents_identity(probe, login, proxy, monkeypatch, capsys):
    ours, relay = socket.socketpair()
    with ours, relay:
        relay.sendall(b"HTTP/1.1 403 Refused\r\n\r\n")
        monkeypatch.setenv("HTTPS_PROXY", proxy)
        monkeypatch.setattr(socket, "create_connection", lambda *_: ours)
        monkeypatch.setattr(sys, "argv", ["-c", "web.test", "web.test"])
        with contextlib.suppress(SystemExit):
            exec(probe, {})
        head = relay.recv(4096)
    assert head.startswith(b"CONNECT web.test") and head.endswith(b"\r\n\r\n") and "403 Refused" in capsys.readouterr().out
    assert (b"\r\nProxy-Authorization: Basic " + base64.b64encode(login) + b"\r\n" in head) if login else (b"Authorization" not in head)
