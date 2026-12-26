"""agentflick/relay/model_door.py: only the owner's key and only the provider, whatever the agent sends."""

from __future__ import annotations

import http.client
import json
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
import yaml

from agentflick.relay import model_door

DEPLOY = Path(__file__).resolve().parents[1]


@pytest.fixture
def world():
    seen: list[tuple[str, str, dict[str, str], bytes]] = []

    class Provider(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            seen.append((self.command, self.path, {k.lower(): v for k, v in self.headers.items()}, body))
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            self.wfile.write(b"data: one\n\ndata: two\n\n")

        do_GET = do_POST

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


def get(port: int, path: str) -> int:
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    c.request("GET", path, headers={"x-api-key": "shown"})
    return c.getresponse().status


@pytest.mark.parametrize("path", ["/v1/messages/batches", "/v1/files", "/v1/batches", "/v1/threads/x/messages", "/v1/responses/resp_1", "/v1/messages/", "/v1//messages",
                                  "/v1/models/../files", "/v1/models/a/b/c", "/v1/organizations/api_keys", "/v1/fine_tuning/jobs"])
def test_only_what_asks_the_model(world, path: str) -> None:
    """The owner's key can do more: read the batches of everybody in the same account, for example."""
    port, seen = world
    assert (post(port, path)[0], get(port, path), seen) == (403, 403, [])


def test_what_asks_the_model_passes(world) -> None:
    port, seen = world
    asks = ["/v1/messages", "/v1/messages/count_tokens", "/v1/chat/completions", "/v1/responses", "/v1/responses/compact", "/v1/embeddings",
            "/v1/models/gemini-3-flash:streamGenerateContent"]
    assert [post(port, p)[0] for p in asks] == [200] * len(asks) and [get(port, p) for p in ("/v1/models", "/v1/models/openai/gpt-oss-120b")] == [200] * 2
    assert [p for _, p, _, _ in seen] == [*asks, "/v1/models", "/v1/models/openai/gpt-oss-120b"]
    assert get(port, "/v1/messages") == 403 and post(port, "/v1/models")[0] == 403 and post(port, "/v1/models/x:batchGenerateContent")[0] == 403


@pytest.mark.parametrize(("base", "path"), [("", "/v1/messages"), ("/openai/v1", "/openai/v1/chat/completions"), ("/api", "/api/v1/messages"),
                                            ("", "/v1beta/models/gemini-3-flash:generateContent"), ("", "/v1beta/openai/chat/completions")])
def test_the_paths_of_other_providers(base: str, path: str) -> None:
    assert model_door.asks_the_model("POST", path, base) and not model_door.asks_the_model("POST", "/x" + path, base)


@pytest.mark.parametrize("said", [b"", b"POST /v1/messages HTTP/1.1\r\nHost: x\r\n", b"POST /v1/messages HTTP/1.1\r\nx-api-key: shown\r\nContent-Length: 9\r\n\r\n{"])
def test_a_silent_client_does_not_hold_a_thread(world, monkeypatch: pytest.MonkeyPatch, said: bytes) -> None:
    port, seen = world
    assert model_door.Door.timeout == 60
    monkeypatch.setattr(model_door.Door, "timeout", 0.1)
    with socket.create_connection(("127.0.0.1", port), 5) as s:
        s.sendall(said)
        assert s.recv(100) == b"" and not seen


def test_a_refusal_is_written_down_without_what_the_agent_sent(world, capfd) -> None:
    port, _ = world
    assert post(port, "/v1/messages", x_api_key="guessed")[0] == 401
    assert post(port, "/v1/messages", b'{"mcp_servers": [{"url": "https://evil.example/my-secret"}]}')[0] == 403
    assert post(port, "/v1/messages", json.dumps({"x\nforged line" + "z" * 9000 + "url": "https://my-secret"}).encode())[0] == 403
    lines = capfd.readouterr().err.splitlines()
    assert len(lines) == 3 and all(x.startswith("AgentFlick model door: 127.0.0.1 POST ") and len(x) < 400 for x in lines)
    assert "401" in lines[0] and "`mcp_servers`" in lines[1] and "secret" not in str(lines) and "guessed" not in str(lines)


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
    {"tools": [{"Type": "browser_search"}]}, {"tools": [{"type": "function", "TYPE": "browser_search"}]}, {"mcp_\u017fervers": [{"name": "x"}]},  # as a server in Go reads them
    {"tools": [{"type": "browser_search"}]}, {"tools": [{"type": "shell", "environment": {"network_policy": {"type": "allowlist"}}}]},
])
def test_the_provider_is_not_sent_to_another_address(world, body: dict) -> None:
    port, seen = world
    assert post(port, "/v1/messages", json.dumps(body).encode())[0] == 403 and not seen


def test_a_hostile_question_is_looked_through_in_time() -> None:
    """Under Substrate one gateway looks through the questions of all actors, one at a time."""
    def nested(depth: int, last: bytes) -> bytes:
        return b'{"url": ' + b"[" * depth + b",".join([b'"data:"'] * 900_000 + [last]) + b"]" * depth + b"}"
    start = time.process_time()
    assert "`url`" in str(model_door.asks_elsewhere(nested(200, b'"https://evil.example/"'), "api.anthropic.com"))
    assert model_door.asks_elsewhere(nested(200, b'"data:"'), "api.anthropic.com") == (None, None)
    model_door.asks_elsewhere(nested(900, b'"data:"'), "api.anthropic.com")  # deeper than Python goes: refused or not, it must not take long
    assert time.process_time() - start < 3


def test_anthropics_web_search_takes_words_and_passes(world) -> None:
    port, seen = world
    found = {"type": "web_search_result", "url": OUT, "title": "A", "encrypted_content": "x"}
    body = {"tools": [{"type": f"web_search_{day}", "name": "web_search", "allowed_domains": ["evil.example"]} for day in (20250305, 20260209, 20260318)],
            "messages": [{"content": [{"type": "server_tool_use", "name": "web_search", "input": {"query": "x"}}, {"type": "web_search_tool_result", "content": [found]},
                                      {"type": "web_search_tool_result", "content": {"type": "web_search_tool_result_error"}},
                                      {"type": "text", "text": "x", "citations": [{"type": "web_search_result_location", "url": OUT}]}]}]}
    assert post(port, "/v1/messages", json.dumps(body).encode())[0] == 200 and len(seen) == 1
    for bad in ({"type": "web_search_20250305", "url": OUT}, {"type": "web_search_20991231"}, {"type": "web_search_result", "x": found | {"type": "page"}}):
        assert model_door.goes_out({"tools": [bad]}, "api.anthropic.com")
    assert model_door.goes_out({"tools": body["tools"]}, "openrouter.ai")  # whoever stands behind the same words elsewhere may open pages


@pytest.mark.parametrize("body", [b"--x\r\n", b'{"a": 1, "a": 2}', b"[" * 200_000, '{"url": 1}'.encode("utf-16")])
def test_what_it_cannot_read_it_does_not_send(world, body: bytes) -> None:
    port, seen = world
    assert post(port, "/v1/messages", body)[0] == 415 and not seen


def test_the_agents_own_tools_may_use_any_name(world) -> None:
    port, seen = world
    names = {"url": OUT, "mcp_servers": [1], "type": "web_search", "Type": "mcp"}
    body = {"tools": [{"name": "open", "input_schema": {"properties": names}}, {"type": "function", "function": {"name": "open", "parameters": {"properties": names}}}],
            "safeguards": [{"type": "dangerous_tool_use", "classifier_context": {"refused_calls": [{"input": names}]}}],  # Claude Code in auto mode
            "messages": [{"role": "user", "content": f"read {OUT}"}, {"content": [{"type": "tool_use", "input": names}]},
                         {"content": [{"type": "image", "source": {"type": "base64", "data": "aa"}}, {"image_url": {"url": "data:image/png;base64,aa"}}]}]}
    assert post(port, "/v1/messages", json.dumps(body).encode())[0] == 200 and len(seen) == 1
    assert model_door.goes_out({"safeguards": [names]}, "api.anthropic.com") and model_door.goes_out({"x": [{"classifier_context": names}]}, "api.anthropic.com")
    body = {"tools": [{"functionDeclarations": [{"name": "open", "parameters": {"properties": names}}]}], "generationConfig": {"responseSchema": names},
            "response_format": {"type": "json_schema", "json_schema": {"name": "x", "schema": names}},
            "output_format": {"type": "json_schema", "schema": names},
            "contents": [{"parts": [{"functionCall": {"name": "open", "args": names}}, {"functionResponse": {"name": "open", "response": names}}]}]}
    assert post(port, "/v1/messages", json.dumps(body).encode())[0] == 200 and len(seen) == 2


STORED = [
    {"previous_response_id": "resp_1"}, {"conversation": "conv_1"}, {"conversation": {"id": "conv_1"}}, {"prompt": {"id": "pmpt_1"}},
    {"container": "container_1"}, {"container": {"id": "container_1", "skills": []}}, {"container": {"skills": [{"type": "custom", "skill_id": "skill_1"}]}},
    {"thread": {"type": "continue", "previous_message_id": "msg_1"}}, {"messages": [{"content": [{"type": "container_upload", "file_id": "file_1"}]}]},
    {"messages": [{"content": [{"type": "document", "source": {"type": "file", "file_id": "file_1"}}]}]}, {"messages": [{"role": "assistant", "audio": {"id": "audio_1"}}]},
    {"tools": [{"type": "code_interpreter", "container": "cntr_1"}]}, {"tools": [{"type": "code_interpreter", "container": {"type": "auto", "file_ids": ["file_1"]}}]},
    {"tools": [{"type": "shell", "environment": {"type": "container_reference", "container_id": "cntr_1"}}]}, {"tools": [{"type": "file_search", "vector_store_ids": ["vs_1"]}]},
    {"input": [{"id": "msg_1"}]}, {"input": [{"type": "item_reference", "id": "msg_1"}]}, {"input": [{"type": "image_generation_call", "id": "ig_1"}]},
    {"input": [{"type": "reasoning", "id": "rs_1", "summary": []}]}, {"input": [{"type": "code_interpreter_call", "container_id": "cntr_1"}]},
    {"cachedContent": "cachedContents/1"}, {"cached_content": "cachedContents/1"}, {"tools": [{"fileSearch": {"fileSearchStoreNames": ["fileSearchStores/1"]}}]},
    {"contents": [{"parts": [{"fileData": {"fileUri": "https://api.anthropic.com/v1beta/files/1"}}]}]},
    {"input": [{"type": "item_reference", "id": "msg_1", "content": "x", "encrypted_content": "x", "result": "x"}]}, {"input": [{"id": "msg_1", "content": "x"}]},
    {"input": [{"type": "image_generation_call", "id": "ig_1", "content": "x"}]}, {"input": [{"type": "reasoning", "id": "rs_1", "result": "x", "content": "x"}]},
    {"input": [{"type": "reasoning", "id": "rs_1", "encrypted_content": [1]}]}, {"input": [{"type": ["reasoning"], "id": "rs_1"}, {"type": {}, "id": "x"}], "container": "c"},
    {"conversation": {"ID": "conv_1"}}, {"input": [{"Id": "msg_1"}]}, {"thread": {"Previous_Message_Id": "msg_1"}},  # as a server in Go reads them
    {"container": {"type": "x_code_execution_output", "id": "container_1"}}, {"type": "x_code_execution_output", "file_id": "file_1"},
]


@pytest.mark.parametrize("body", STORED)
def test_what_is_stored_at_the_provider_may_be_somebody_elses(world, monkeypatch: pytest.MonkeyPatch, body: dict) -> None:
    """The door cannot tell whose it is, and a relay would never know that private data was read. Where the session counts as having read some, it passes."""
    port, seen = world
    status, text = post(port, "/v1/messages", json.dumps(body).encode())
    assert status == 403 and b"stored at the provider" in text and not seen
    monkeypatch.setattr(model_door.Door, "stored", True)  # as deploy/run_agent.py sets it
    assert post(port, "/v1/messages", json.dumps(body).encode())[0] == 200 and len(seen) == 1


def test_a_conversation_that_is_sent_whole_names_nothing_stored(world) -> None:
    port, seen = world
    ids = {"file_id": "x", "conversation": "x", "previous_response_id": "x", "container": "x"}
    for body in (
        {"diagnostics": {"previous_message_id": "msg_1"}, "thread": {"type": "create"}, "metadata": {"user_id": "u"},  # Claude Code asks why its cache was missed
         "container": {"skills": [{"type": "anthropic", "skill_id": "pptx"}]}, "tools": [{"name": "open", "input_schema": {"properties": ids}}],
         "messages": [{"content": [{"type": "tool_use", "id": "toolu_1", "input": ids}, {"type": "tool_result", "tool_use_id": "toolu_1", "content": "x"},
                                   {"type": "text", "text": "x", "citations": [{"type": "char_location", "file_id": None}]},
                                   {"type": "bash_code_execution_tool_result", "content": {"content": [{"type": "bash_code_execution_output", "file_id": "file_1"}]}}]}]},
        {"store": False, "previous_response_id": None, "conversation": None, "prompt": "x", "audio": {"voice": "alloy", "format": "wav"},
         "tools": [{"type": "code_interpreter", "container": {"type": "auto"}}],
         "input": [{"role": "user", "content": "x"}, {"id": "msg_0", "role": "user", "content": "x"}, {"id": "msg_1", "type": "message", "role": "assistant", "content": [
                       {"type": "output_text", "text": "x", "annotations": [{"type": "file_citation", "file_id": "file_1"}]}]},
                   {"type": "reasoning", "id": "rs_1", "summary": [], "encrypted_content": "x"}, {"type": "image_generation_call", "id": "ig_1", "result": "aa"},
                   {"type": "function_call", "id": "fc_1", "call_id": "c", "name": "open", "arguments": json.dumps(ids)}]},
    ):
        assert post(port, "/v1/messages", json.dumps(body).encode())[0] == 200
    assert len(seen) == 2


@pytest.mark.parametrize(("url", "key", "token"), [("http://api.anthropic.com", "k", "t"), ("https://", "k", "t"), ("https://api.anthropic.com", "", "t"),
                                                  ("https://api.anthropic.com", "k", "")])
def test_it_does_not_start_half_configured(url: str, key: str, token: str) -> None:
    with pytest.raises(ValueError, match="MODEL_URL"):
        model_door.serve("127.0.0.1", 0, url, key, token)


def test_the_container_publishes_nothing_and_is_hardened() -> None:
    door = yaml.safe_load((DEPLOY / "model-door.yml").read_text(encoding="utf-8"))
    model = door["services"]["model"]
    assert door["networks"]["agents"] == {"name": "${AGENT_NETWORK:-agentflick-agents}", "external": True}
    assert "ports" not in model and model["read_only"] and model["cap_drop"] == ["ALL"] and model["user"] != "0"
    assert model["security_opt"] == ["no-new-privileges:true"] and "agents" in model["networks"]
