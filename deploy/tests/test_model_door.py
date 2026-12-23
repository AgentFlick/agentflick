"""deploy/model_door.py: only the owner's key and only the provider, whatever the agent sends."""

from __future__ import annotations

import http.client
import importlib.util
import json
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
    door = model_door.serve("127.0.0.1", 0, "https://api.anthropic.com/v1", "owner", "shown")
    door.RequestHandlerClass.connect = lambda self: http.client.HTTPConnection("127.0.0.1", provider.server_address[1], timeout=5)
    for s in (provider, door):
        threading.Thread(target=s.serve_forever, args=(0.02,), daemon=True).start()
    yield door.server_address[1], seen
    for s in (door, provider):
        s.shutdown()
        s.server_close()


def post(port: int, path: str, body: bytes = b"{}", x_api_key: str = "shown", **headers: str) -> tuple[int, bytes]:
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    c.request("POST", path, body, {k.replace("_", "-"): v for k, v in (headers | {"x_api_key": x_api_key}).items()})
    r = c.getresponse()
    return r.status, r.read()


def test_every_key_of_the_agent_is_dropped(world) -> None:
    port, seen = world
    status, body = post(port, "/v1/messages?beta=true&key=attacker", Authorization="Bearer attacker", x_goog_api_key="attacker",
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
            s.sendall(b"POST /v1/messages HTTP/1.1\r\nHost: x\r\nx-api-key: shown\r\n" + lengths + b"\r\n{}" + hidden)
            try:
                while s.recv(4096):
                    pass
            except ConnectionResetError:
                pass  # closed with bytes unread
    assert [body for *_, body in seen] == [b"{}"]


@pytest.mark.parametrize("shown", ["", "owner", "Shown", "sh\u00f6wn"])
def test_a_stranger_who_finds_the_port_gets_nothing(world, shown: str) -> None:
    port, seen = world
    assert post(port, "/v1/messages", x_api_key=shown)[0] == 401 and not seen


OUT = "https://evil.example/?d=secret"


@pytest.mark.parametrize("body", [
    {"mcp_servers": [{"type": "url", "url": OUT}]},
    {"messages": [{"content": [{"type": "image", "source": {"type": "url", "url": OUT}}]}]},
    {"messages": [{"content": [{"type": "image_url", "image_url": {"url": OUT}}]}]},
    {"requests": [{"params": {"messages": [{"content": [{"type": "document", "source": {"url": OUT}}]}]}}]},
    {"input": [{"content": [{"type": "input_image", "image_url": OUT}, {"type": "input_file", "file_url": OUT}]}]},
    {"tools": [{"type": "mcp", "server_url": OUT}]}, {"tools": [{"type": "web_fetch_20250910"}]}, {"tools": [{"type": "web_search"}]},
    {"tools": [{"urlContext": {}}]}, {"tools": [{"google_search": {}}]}, {"contents": [{"parts": [{"fileData": {"fileUri": OUT}}]}]},
    {"tools": [{"type": "google_search"}]}, {"tools": [{"type": "url_context"}]}, {"tools": [{"type": "googleMaps"}]},
    {"input": [{"type": "image", "uri": OUT}]}, {"input": [{"type": "document", "uri": "gs://evil/secret"}]},
    {"parameters": {"tools": [{"type": "web_search"}]}}, {"args": {"url": OUT}}, {"schema": {"url": OUT}}, {"type": "tool_use", "input": [{"image_url": OUT}]},
    {"messages": [{"content": [{"image_url": {"url": "//evil.example/x"}}]}]}, {"messages": [{"content": [{"image_url": "evil.example/x"}]}]},
    {"messages": [{"content": [{"image_url": " HTTPS:/evil.example/x"}]}]}, {"tools": [{"url_context": {"uris": [OUT]}}]}, {"x": {"urls": [OUT]}},
    {"messages": [{"content": [{"type": "document_url", "document_url": OUT}]}]}, {"messages": [{"content": [{"video_url": OUT}, {"audioUrl": OUT}]}]},
    {"x": {"file_urls": [[OUT]]}}, {"search_parameters": {"mode": "on"}}, {"tools": [{"type": "x_search"}]}, {"plugins": [{"id": "web"}]}, {"webhook_config": {"uris": [OUT]}},
    {"tools": [{"type": "browser_search"}]}, {"tools": [{"type": "shell", "environment": {"network_policy": {"type": "allowlist"}}}]},
])
def test_the_provider_is_not_sent_to_another_address(world, body: dict) -> None:
    port, seen = world
    assert post(port, "/v1/messages", json.dumps(body).encode())[0] == 403 and not seen


@pytest.mark.parametrize("body", [b"--x\r\n", b'{"a": 1, "a": 2}', b"[" * 200_000, '{"url": 1}'.encode("utf-16")])
def test_what_it_cannot_read_it_does_not_send(world, body: bytes) -> None:
    port, seen = world
    assert post(port, "/v1/messages", body)[0] == 415 and not seen


def test_the_agents_own_tools_may_use_any_name(world) -> None:
    port, seen = world
    names = {"url": OUT, "mcp_servers": [1], "type": "web_search"}
    body = {"tools": [{"name": "open", "input_schema": {"properties": names}}, {"type": "function", "function": {"name": "open", "parameters": {"properties": names}}}],
            "messages": [{"role": "user", "content": f"read {OUT}"}, {"content": [{"type": "tool_use", "input": names}]},
                         {"content": [{"type": "image", "source": {"type": "base64", "data": "aa"}}, {"image_url": {"url": "data:image/png;base64,aa"}}]}]}
    assert post(port, "/v1/messages", json.dumps(body).encode())[0] == 200 and len(seen) == 1
    body = {"tools": [{"functionDeclarations": [{"name": "open", "parameters": {"properties": names}}]}], "generationConfig": {"responseSchema": names},
            "response_format": {"type": "json_schema", "json_schema": {"name": "x", "schema": names}},
            "output_format": {"type": "json_schema", "schema": names},
            "contents": [{"parts": [{"functionCall": {"name": "open", "args": names}}, {"functionResponse": {"name": "open", "response": names}},
                                    {"fileData": {"fileUri": "https://api.anthropic.com/v1/files/1"}}]}]}
    assert post(port, "/v1/messages", json.dumps(body).encode())[0] == 200 and len(seen) == 2


@pytest.mark.parametrize(("url", "key", "token"), [("http://api.anthropic.com", "k", "t"), ("https://", "k", "t"), ("https://api.anthropic.com", "", "t"),
                                                  ("https://api.anthropic.com", "k", "")])
def test_it_does_not_start_half_configured(url: str, key: str, token: str) -> None:
    with pytest.raises(ValueError, match="MODEL_URL"):
        model_door.serve("127.0.0.1", 0, url, key, token)


def test_the_container_publishes_nothing_and_is_hardened() -> None:
    model = yaml.safe_load((DEPLOY / "model-door.yml").read_text(encoding="utf-8"))["services"]["model"]
    assert "ports" not in model and model["read_only"] and model["cap_drop"] == ["ALL"] and model["user"] != "0"
    assert model["security_opt"] == ["no-new-privileges:true"] and "agentflick-agents" in model["networks"]
