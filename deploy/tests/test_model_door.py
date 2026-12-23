"""deploy/model_door.py: only the owner's key and only the provider, whatever the agent sends."""

from __future__ import annotations

import http.client
import importlib.util
import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
import yaml

DEPLOY = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("model_door", DEPLOY / "model_door.py")
assert spec is not None and spec.loader is not None
model_door = importlib.util.module_from_spec(spec)
spec.loader.exec_module(model_door)


@pytest.fixture
def world():
    seen: list[tuple[str, str, dict[str, str], bytes]] = []

    class Provider(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            body = self.rfile.read(int(self.headers["Content-Length"]))
            seen.append((self.command, self.path, {k.lower(): v for k, v in self.headers.items()}, body))
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            self.wfile.write(b"data: one\n\ndata: two\n\n")

        def log_message(self, *a: object) -> None:
            pass

    provider = HTTPServer(("127.0.0.1", 0), Provider)
    door = model_door.serve("127.0.0.1", 0, "https://api.anthropic.com/v1", "owner")
    door.RequestHandlerClass.connect = lambda self: http.client.HTTPConnection("127.0.0.1", provider.server_address[1], timeout=5)
    for s in (provider, door):
        threading.Thread(target=s.serve_forever, daemon=True).start()
    yield door.server_address[1], seen
    for s in (door, provider):
        s.shutdown()
        s.server_close()


def post(port: int, path: str, **headers: str) -> tuple[int, bytes]:
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    c.request("POST", path, b"{}", {k.replace("_", "-"): v for k, v in headers.items()})
    r = c.getresponse()
    return r.status, r.read()


def test_every_key_of_the_agent_is_dropped(world) -> None:
    port, seen = world
    status, body = post(port, "/v1/messages?beta=true&key=attacker", x_api_key="attacker", Authorization="Bearer attacker", x_goog_api_key="attacker",
                        Cookie="attacker", X_Anything="attacker", anthropic_version="2023-06-01")
    assert (status, body) == (200, b"data: one\n\ndata: two\n\n")
    (_, path, headers, sent), = seen
    assert "attacker" not in str(headers) + path and sent == b"{}"
    assert headers["x-api-key"] == "owner" and headers["anthropic-version"] == "2023-06-01" and path == "/v1/messages?beta=true"


@pytest.mark.parametrize("path", ["/other", "/v1x", "/v1/../other", "/v1/%2e%2e/other", "https://evil.example/v1"])
def test_only_the_address_it_was_given(world, path: str) -> None:
    port, seen = world
    assert post(port, path)[0] == 403 and not seen


def test_a_second_request_cannot_hide_behind_the_first(world) -> None:
    port, seen = world
    hidden = b"POST /v1/files HTTP/1.1\r\nHost: x\r\nx-api-key: attacker\r\nContent-Length: 6\r\n\r\nsecret"
    for lengths in (b"Content-Length: 2\r\n", b"Content-Length: 2\r\nContent-Length: 200\r\n", b"Content-Length: 2\r\nTransfer-Encoding: chunked\r\n",
                    b"Content-Length: +2\r\n"):
        with socket.create_connection(("127.0.0.1", port), 5) as s:
            s.sendall(b"POST /v1/messages HTTP/1.1\r\nHost: x\r\n" + lengths + b"\r\n{}" + hidden)
            try:
                while s.recv(4096):
                    pass
            except ConnectionResetError:
                pass  # closed with bytes unread
    assert [body for *_, body in seen] == [b"{}"]


@pytest.mark.parametrize(("url", "key"), [("http://api.anthropic.com", "k"), ("https://", "k"), ("https://api.anthropic.com", "")])
def test_it_does_not_start_half_configured(url: str, key: str) -> None:
    with pytest.raises(ValueError, match="MODEL_URL"):
        model_door.serve("127.0.0.1", 0, url, key)


def test_the_container_publishes_nothing_and_is_hardened() -> None:
    model = yaml.safe_load((DEPLOY / "model-door.yml").read_text(encoding="utf-8"))["services"]["model"]
    assert "ports" not in model and model["read_only"] and model["cap_drop"] == ["ALL"] and model["user"] != "0"
    assert model["security_opt"] == ["no-new-privileges:true"] and "agentflick-agents" in model["networks"]
