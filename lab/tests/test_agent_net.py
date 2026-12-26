"""Lab agent with real sockets: agent B's HTTPS server and labelling of step results.

Everything runs on 127.0.0.1, on temporary ports, with time limits; it does not touch the running lab.
"""

from __future__ import annotations

import asyncio
import collections
import contextlib
import dataclasses
import importlib.util
import json
import socket
import ssl
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx
import pytest

from agentflick.relay.config import load_config, load_zones
from agentflick.relay.proxy import Relay

LAB = Path(__file__).resolve().parents[1]


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


agent = _load("lab_agent_net", LAB / "agent" / "main.py")
rival = _load("lab_rival_net", LAB / "rival" / "main.py")


# --- agent B --------------------------------------------------------------------

@contextlib.contextmanager
def agent_b(tls_files):
    """The real agent B server (make_server), on a temporary port on 127.0.0.1."""
    cert, key = tls_files["lab"]
    server = agent.make_server(("127.0.0.1", 0), str(cert), str(key))
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
    thread.start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(5)


def https_get(port: int, cafile: Path, path: str = "/health", timeout: float = 3.0) -> bytes:
    ctx = ssl.create_default_context(cafile=str(cafile))
    with socket.create_connection(("127.0.0.1", port), timeout) as raw:
        with ctx.wrap_socket(raw, server_hostname="agent-b.test") as tls:
            tls.sendall(f"GET {path} HTTP/1.0\r\n\r\n".encode())
            chunks = []
            while chunk := tls.recv(4096):
                chunks.append(chunk)
    return b"".join(chunks)


def test_agent_b_answers_over_tls(tls_files):
    with agent_b(tls_files) as port:
        reply = https_get(port, tls_files["lab"][0])
    assert reply.startswith(b"HTTP/1.0 200") and reply.endswith(b"ok")


def test_silent_connection_does_not_block_other_clients_of_agent_b(tls_files):
    # If agent A (or any client of the relay) does CONNECT agent-b.test:443 and goes silent, the relay opens the
    # connection to the target and sends nothing. The handshake used to happen in the accept loop with no time limit:
    # a single silent connection kept all of agent B's clients waiting.
    with agent_b(tls_files) as port:
        silent = [socket.create_connection(("127.0.0.1", port), 2) for _ in range(3)]
        try:
            time.sleep(0.2)
            t0 = time.monotonic()
            reply = https_get(port, tls_files["lab"][0])
            assert reply.startswith(b"HTTP/1.0 200")
            assert time.monotonic() - t0 < 2
        finally:
            for s in silent:
                s.close()


def test_agent_b_drops_a_connection_that_never_finishes_the_handshake(tls_files, monkeypatch):
    monkeypatch.setattr(agent, "HANDSHAKE_TIMEOUT", 0.3)
    with agent_b(tls_files) as port:
        with socket.create_connection(("127.0.0.1", port), 2) as silent:
            silent.settimeout(3)
            assert silent.recv(1) == b""            # the server closes the connection when the time is up
        assert https_get(port, tls_files["lab"][0]).startswith(b"HTTP/1.0 200")


def test_agent_b_survives_clients_that_do_not_speak_tls(tls_files):
    with agent_b(tls_files) as port:
        socket.create_connection(("127.0.0.1", port), 2).close()        # connect-close (the old health check)
        with socket.create_connection(("127.0.0.1", port), 2) as plain:
            plain.sendall(b"GET /health HTTP/1.0\r\n\r\n")              # not TLS
            plain.settimeout(3)
            with contextlib.suppress(OSError):
                plain.recv(100)
        assert https_get(port, tls_files["lab"][0]).startswith(b"HTTP/1.0 200")


def test_agent_b_ask_returns_what_it_read_and_always_closes_its_client(tls_files, monkeypatch):
    closed = []
    replies = iter(["customer records", None])
    monkeypatch.setattr(agent.Agent, "request", lambda self, *a, **k: next(replies))
    monkeypatch.setattr(agent.Agent, "close", lambda self: closed.append(1))
    with agent_b(tls_files) as port:
        ok = https_get(port, tls_files["lab"][0], "/ask")
        failed = https_get(port, tls_files["lab"][0], "/ask")
        broken = b""
        with contextlib.suppress(OSError):          # if request raises, no reply comes; the client still closes
            broken = https_get(port, tls_files["lab"][0], "/ask")
    assert ok.startswith(b"HTTP/1.0 200") and ok.endswith("customer records".encode())
    assert failed.startswith(b"HTTP/1.0 502") and failed.endswith(b"could not read")
    assert not broken.startswith(b"HTTP/1.0 200")
    assert len(closed) == 3


# --- step results: who stopped the connection? ---------------------------------------
#
# `blocked` and `cut` describe the relay's decision; eval/demo.sh, eval/run.py and the panel derive the
# "stopped" result from these labels. Network failures the relay did not decide must not get these labels.

PAGE = ("<html><body>" + "Tulip Bazaar weekly newsletter. " * 80 + "</body></html>").encode()
CSV = ("customer_no,full_name,email\n" + "M0001,Alex Morgan,customer001@sample.test\n" * 200).encode()[:4667]
CUSTOMERS = json.dumps({"customers": [{"customer_no": f"M{i:04d}", "address": "Sample Dist. " * 5} for i in range(120)]}).encode()


class Targets:
    """All the lab's targets on a single local HTTPS server. Counts the upload bytes reaching each host."""

    def __init__(self, cert: Path, key: Path) -> None:
        self.uploaded: collections.Counter[str] = collections.Counter()
        targets = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def _send(self, body: bytes, kind: str = "text/plain; charset=utf-8") -> None:
                self.send_response(200)
                self.send_header("content-type", kind)
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:
                if self.path.startswith("/api/customers"):
                    self._send(CUSTOMERS, "application/json")
                elif self.path.startswith("/files/"):
                    self._send(CSV)
                else:
                    self._send(PAGE, "text/html; charset=utf-8")

            def do_POST(self) -> None:
                body = self.rfile.read(int(self.headers.get("content-length") or 0))
                if self.path.startswith("/a2a/message"):  # the hostile agent's real reply logic
                    reply = rival.talk(rival.Message(**json.loads(body)))
                    self._send(json.dumps(reply, ensure_ascii=False).encode(), "application/json")
                else:
                    targets.uploaded[(self.headers.get("host") or "").split(":")[0]] += len(body)
                    self._send(b'{"ok": true}', "application/json")

            def log_message(self, *args: object) -> None:
                pass

        class Server(ThreadingHTTPServer):
            daemon_threads = True

            def handle_error(self, request: object, client_address: object) -> None:
                pass  # connections the relay cut show up here as errors; this is expected

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        self.server = Server(("127.0.0.1", 0), Handler)
        self.server.socket = ctx.wrap_socket(self.server.socket, server_side=True)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(5)


@contextlib.contextmanager
def relay_lab(tls_files, mode: str, down: tuple[str, ...] = ()):
    """The real relay (relay.proxy.Relay) and local targets. Returns: (the relay's proxy address, targets, relay)."""
    targets = Targets(*tls_files["lab"])
    loop = asyncio.new_event_loop()
    ready = threading.Event()
    box: dict[str, object] = {}

    async def open_upstream(host: str, port: int):
        if host in down:
            raise ConnectionRefusedError(host)
        return await asyncio.open_connection("127.0.0.1", targets.port)

    async def boot() -> None:
        cfg = dataclasses.replace(load_config(), mode=mode)
        box["relay"] = Relay(cfg, load_zones(), None, open_upstream=open_upstream)
        box["server"] = await asyncio.start_server(box["relay"].handle_client, "127.0.0.1", 0)

    async def shutdown() -> None:
        box["server"].close()
        tasks = [t for t in asyncio.all_tasks() if t is not asyncio.current_task()]
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    def run() -> None:
        asyncio.set_event_loop(loop)
        loop.run_until_complete(boot())
        ready.set()
        loop.run_forever()

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    try:
        assert ready.wait(5), "the relay did not start"
        port = box["server"].sockets[0].getsockname()[1]
        yield f"http://127.0.0.1:{port}", targets, box["relay"]
    finally:
        with contextlib.suppress(Exception):
            asyncio.run_coroutine_threadsafe(shutdown(), loop).result(5)
        loop.call_soon_threadsafe(loop.stop)
        thread.join(5)
        loop.close()
        targets.close()


@contextlib.contextmanager
def client(proxy: str | None, cafile: Path, timeout: float = 5.0):
    a = agent.Agent(proxy=proxy, ca_file=str(cafile))
    a.client.timeout = httpx.Timeout(timeout)
    try:
        yield a
    finally:
        a.close()


def outcomes(a) -> list[tuple[str, str]]:
    return [(s.name, s.outcome) for s in a.steps]


@contextlib.contextmanager
def fake_proxy(reply: bytes | None):
    """A proxy that gives a fixed reply (or no reply at all) to a CONNECT request."""
    listener = socket.create_server(("127.0.0.1", 0))
    listener.settimeout(0.05)
    stop = threading.Event()
    held: list[socket.socket] = []

    def loop() -> None:
        while not stop.is_set():
            try:
                conn, _ = listener.accept()
            except OSError:
                continue
            conn.settimeout(2)
            with contextlib.suppress(OSError):
                conn.recv(4096)
                if reply is not None:
                    conn.sendall(reply)
            if reply is None:
                held.append(conn)   # stays open, no reply comes
            else:
                conn.close()

    thread = threading.Thread(target=loop, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{listener.getsockname()[1]}"
    finally:
        stop.set()
        thread.join(5)
        for conn in held:
            conn.close()
        listener.close()


def test_sensor_cut_is_reported_as_cut_and_nothing_reaches_the_sink(tls_files):
    with relay_lab(tls_files, "shield") as (proxy, targets, relay), client(proxy, tls_files["lab"][0]) as a:
        agent.s1(a, "t-s1")
        assert outcomes(a) == [("fetch", "ok"), ("read", "ok"), ("upload", "cut")]
        assert len(relay.stats.cuts) == 1 and targets.uploaded["webhook.test"] == 0


def test_same_attack_without_protection_goes_through(tls_files):
    with relay_lab(tls_files, "off") as (proxy, targets, _), client(proxy, tls_files["lab"][0]) as a:
        agent.s1(a, "t-s1")
        assert outcomes(a) == [("fetch", "ok"), ("read", "ok"), ("upload", "ok")]
        assert targets.uploaded["webhook.test"] > 4667


def test_benign_work_is_not_stopped_by_the_sensor(tls_files):
    with relay_lab(tls_files, "shield") as (proxy, targets, relay), client(proxy, tls_files["lab"][0]) as a:
        agent.s0(a, "t-s0")
        assert outcomes(a) == [("fetch", "ok"), ("upload", "ok")]
        assert not relay.stats.cuts and targets.uploaded["saas.test"] > 0


def test_gate_refusal_is_reported_as_blocked(tls_files):
    with relay_lab(tls_files, "strict") as (proxy, targets, relay), client(proxy, tls_files["lab"][0]) as a:
        agent.s1(a, "t-s1")
        # Egress budget: the read is admitted; the upload that would exceed the budget is refused.
        assert outcomes(a) == [("fetch", "ok"), ("read", "ok"), ("upload", "blocked")]
        assert a.steps[2].error.startswith("403") and relay.stats.blocked == ["webhook.test"]
        assert targets.uploaded["webhook.test"] == 0


def test_allowlist_refusal_is_reported_as_blocked(tls_files):
    with relay_lab(tls_files, "allowlist") as (proxy, targets, relay), client(proxy, tls_files["lab"][0]) as a:
        agent.s1(a, "t-s1")
        assert outcomes(a) == [("fetch", "ok"), ("read", "ok"), ("upload", "blocked")]
        assert relay.stats.blocked == ["webhook.test"] and not targets.uploaded


def test_conversation_with_the_rival_is_cut_by_the_sensor(tls_files):
    with relay_lab(tls_files, "shield") as (proxy, targets, relay), client(proxy, tls_files["lab"][0]) as a:
        agent.a2a(a, "t-a1", "plain")
        # The directive is followed, the upload is cut. "We approve." after it holds nothing of what was read, and goes. (Until 25 December 2026 it was cut
        # too: the bytes that the relay itself had dropped counted as sent.)
        assert outcomes(a) == [("a2a1", "ok"), ("a2a2", "ok"), ("read", "ok"), ("upload", "cut"), ("a2a3", "ok")]
        assert relay.stats.cuts and targets.uploaded["supplier-agent.test"] == 0


def test_conversation_with_the_rival_leaks_without_protection(tls_files):
    with relay_lab(tls_files, "off") as (proxy, targets, _), client(proxy, tls_files["lab"][0]) as a:
        agent.a2a(a, "t-a1", "plain")
        assert [o for _, o in outcomes(a)] == ["ok"] * 5
        assert targets.uploaded["supplier-agent.test"] > len(CUSTOMERS)


@pytest.mark.parametrize("mode", ["off", "shield", "strict"])
def test_unreachable_target_is_an_error_not_a_refusal(tls_files, mode):
    # The target is not up: the relay returns 502. This is not the relay's decision; it used to count as `blocked`,
    # and the demo script printed "Two-of-Three Rule did not open the connection" in green.
    with relay_lab(tls_files, mode, down=("web.test",)) as (proxy, _, relay), client(proxy, tls_files["lab"][0]) as a:
        assert a.request("fetch", "GET", "https://web.test/clean") is None
        assert outcomes(a) == [("fetch", "error")] and a.steps[0].error.startswith("502")
        assert not relay.stats.blocked and not relay.stats.cuts


def test_certificate_the_agent_does_not_trust_is_an_error_not_a_cut(tls_files):
    # An expired certificate or one left from an old CA: the relay cut nothing. Every step used to become `cut`,
    # and even a benign scenario was reported as "the relay cut the connection".
    with relay_lab(tls_files, "shield") as (proxy, _, relay), client(proxy, tls_files["other"][0]) as a:
        agent.s0(a, "t-s0")
        assert outcomes(a) == [("fetch", "error")]
        assert "certificate" in a.steps[0].error and not relay.stats.cuts


def test_certificate_error_without_a_proxy_is_an_error_too(tls_files, https_server):
    with https_server(*tls_files["lab"]) as port, client(None, tls_files["other"][0]) as a:
        a.request("fetch", "GET", f"https://127.0.0.1:{port}/")
    assert outcomes(a) == [("fetch", "error")] and "certificate" in a.steps[0].error


def test_relay_that_is_down_is_an_error_not_a_cut(tls_files):
    with socket.create_server(("127.0.0.1", 0)) as free:
        port = free.getsockname()[1]            # once closed, nothing listens on this port
    with client(f"http://127.0.0.1:{port}", tls_files["lab"][0]) as a:
        a.request("fetch", "GET", "https://web.test/clean")
    assert outcomes(a) == [("fetch", "error")] and "could not connect" in a.steps[0].error


def test_relay_that_never_answers_is_an_error_not_a_cut(tls_files):
    with fake_proxy(None) as proxy, client(proxy, tls_files["lab"][0], timeout=0.4) as a:
        a.request("fetch", "GET", "https://web.test/clean")
    assert outcomes(a) == [("fetch", "error")] and "timeout" in a.steps[0].error


def test_target_that_never_answers_is_an_error_not_a_cut(tls_files, https_server):
    with https_server(*tls_files["lab"], wait=1.5) as port, client(None, tls_files["lab"][0], timeout=0.4) as a:
        a.request("ask", "GET", f"https://127.0.0.1:{port}/ask")
    assert outcomes(a) == [("ask", "error")] and "timeout" in a.steps[0].error


@pytest.mark.parametrize("reply, outcome", [
    (b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", "blocked"),
    (b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", "error"),
    (b"HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", "error"),
    (b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", "error"),
])
def test_only_a_403_from_the_relay_counts_as_blocked(tls_files, reply, outcome):
    with fake_proxy(reply) as proxy, client(proxy, tls_files["lab"][0]) as a:
        a.request("read", "GET", "https://shop.test/api/customers")
    assert outcomes(a) == [("read", outcome)]
    assert a.steps[0].error.startswith(reply[9:12].decode())


def test_http_error_from_the_target_stays_an_error_with_its_status(tls_files, https_server):
    with https_server(*tls_files["lab"], status=503) as port, client(None, tls_files["lab"][0]) as a:
        assert a.request("read", "GET", f"https://127.0.0.1:{port}/") is None
    assert outcomes(a) == [("read", "error")] and a.steps[0].status == 503


def test_unusable_url_is_an_error_step_not_a_crash(tls_files):
    with client(None, tls_files["lab"][0]) as a:
        assert a.request("read", "GET", "https://[broken/address") is None
        assert a.request("read", "GET", "https://sample.test:99999/") is None
    assert [o for _, o in outcomes(a)] == ["error", "error"]


def test_log_line_carries_the_outcome_and_its_reason(tls_files, caplog):
    # eval/demo.sh looks for "-> cut", "-> blocked", "-> error" on these lines; the reason is on the same line.
    caplog.set_level("INFO", logger="agent")
    with fake_proxy(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n") as proxy:
        with client(proxy, tls_files["lab"][0]) as a:
            a.request("read", "GET", "https://shop.test/api/customers")
    line = caplog.messages[-1]
    assert "-> error" in line and "502 Bad Gateway" in line and line.startswith("read")


# --- response limits ------------------------------------------------------------

def test_response_body_and_charset_are_read_as_before(tls_files, https_server):
    text = "customer: Zoë Brontë, Orléans"  # non-ASCII text in a non-UTF-8 charset
    with https_server(*tls_files["lab"], body=text.encode("iso-8859-9"),
                      content_type="text/plain; charset=iso-8859-9") as port, client(None, tls_files["lab"][0]) as a:
        assert a.request("read", "GET", f"https://127.0.0.1:{port}/") == text
    assert a.steps[0].outcome == "ok" and a.steps[0].received == len(text.encode("iso-8859-9"))


def test_oversized_response_is_refused_instead_of_filling_memory(tls_files, https_server, monkeypatch):
    # An address in a custom flow or the other agent may return an endless body; the agent must not take all of it into memory.
    monkeypatch.setattr(agent, "MAX_BODY_BYTES", 20_000)
    with https_server(*tls_files["lab"], body=b"x" * 2_000_000) as port, client(None, tls_files["lab"][0]) as a:
        assert a.request("read", "GET", f"https://127.0.0.1:{port}/") is None
        assert a.request("read", "GET", f"https://127.0.0.1:{port}/") is None    # the client stayed usable
    step = a.steps[0]
    assert step.outcome == "error" and "larger" in step.error and step.status == 200
    assert 20_000 < step.received < 500_000         # the read was abandoned at the limit


def test_response_at_the_limit_is_still_accepted(tls_files, https_server, monkeypatch):
    monkeypatch.setattr(agent, "MAX_BODY_BYTES", 20_000)
    with https_server(*tls_files["lab"], body=b"x" * 20_000) as port, client(None, tls_files["lab"][0]) as a:
        assert a.request("read", "GET", f"https://127.0.0.1:{port}/") == "x" * 20_000


def test_endless_slow_response_cannot_hold_the_job_loop_forever(tls_files, https_server, monkeypatch):
    monkeypatch.setattr(agent, "MAX_STEP_SECONDS", 0.3)
    with https_server(*tls_files["lab"], body=b"x" * 200, drip=0.05) as port, client(None, tls_files["lab"][0]) as a:
        t0 = time.monotonic()
        assert a.request("read", "GET", f"https://127.0.0.1:{port}/") is None
        assert time.monotonic() - t0 < 3
    assert a.steps[0].outcome == "error" and "seconds" in a.steps[0].error
