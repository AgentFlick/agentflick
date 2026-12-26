"""SEARCH_PAGES: a page that the model provider's own web search returned can be read, at exactly that address, wherever it is, and the folders above it."""

from __future__ import annotations

import asyncio
import json
import ssl
import time
from types import SimpleNamespace

import pytest
from cryptography.x509.oid import ExtendedKeyUsageOID

from agentflick.relay import proxy
from agentflick.substrate import mitm
from agentflick.substrate.mitm import Mitm, found_pages
from agentflick.substrate.tests.simulator import _pem
from agentflick.substrate.tests.test_mitm import Env, guard
from agentflick.substrate.tests.test_request_zones import asked, req

SITE = "docs.found.test"  # in no policy and on no list
GUIDE, OLD, DEEP = f"https://{SITE}/guide?v=2", f"https://{SITE}/old", f"https://{SITE}/en/stable/api.html"
WRITTEN = f"https://{SITE}/written-by-the-model"


def event(**fields) -> bytes:
    return f"event: {fields['type']}\ndata: {json.dumps(fields)}\n\n".encode()


def results(*urls: str) -> dict:
    return {"type": "web_search_tool_result", "tool_use_id": "srvtoolu_1",
            "content": [{"type": "web_search_result", "url": u, "title": "A page", "encrypted_content": "x" * 3000} for u in urls]}


ANSWER = b"".join([
    event(type="message_start", message={"content": []}),
    event(type="content_block_start", index=0, content_block=results(GUIDE + "#part", OLD, DEEP, "http://plain.test/", "https://ü.test/")),
    # What the model writes, and what the agent wrote and the model repeats, is a string in an event: it cannot be an event.
    event(type="content_block_delta", index=1, delta={"type": "text_delta", "text": "\n\ndata: " + json.dumps({"content_block": results(WRITTEN)}) + "\n\n"}),
    event(type="content_block_start", index=2, content_block={"type": "text", "text": json.dumps(results(WRITTEN)), "web_search_tool_result": results(WRITTEN)["content"]}),
    event(type="content_block_start", index=3, content_block={"type": "web_search_tool_result", "content": {"type": "web_search_tool_result_error", "error_code": "max_uses_exceeded"}}),
    event(type="message_stop")])


def chunked(body: bytes, size: int) -> bytes:
    pieces = [body[i:i + size] for i in range(0, len(body), size)]
    return b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + b"".join(b"%x\r\n%s\r\n" % (len(p), p) for p in pieces) + b"0\r\n\r\n"


def run(tmp_path, *heads: bytes, on: bool = True, mode: str = "strict", host: str = SITE):
    """A fooled actor asks the model something, the provider searches, and then the actor sends these to `host`, each on its own connection:
    (the first line of each answer, the heads that the site got, env, session)."""
    async def go():
        env = await Env(tmp_path).start()
        cert, key = env.origin.ca.issue("site", server_name=SITE, eku=ExtendedKeyUsageOID.SERVER_AUTH)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(_pem(env.pki.root / "site.pem", cert), _pem(env.pki.root / "site.key", key))
        got = []

        async def provider(reader, writer):
            head = await reader.readuntil(b"\r\n\r\n")
            await reader.readexactly(int(head.lower().split(b"content-length: ")[1].split(b"\r\n")[0]))
            for at in range(0, len(whole := chunked(ANSWER, 700)), 333):  # cut anywhere, also between the size of a chunk and the chunk
                writer.write(whole[at:at + 333])
                await writer.drain()

        async def site(reader, writer):
            got.append(await reader.readuntil(b"\r\n\r\n"))
            writer.write(b"HTTP/1.1 301 Moved\r\nlocation: /guide/new\r\nContent-Length: 0\r\n\r\n" if b"/old" in got[-1] else b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            await writer.drain()
            writer.close()

        servers = {"webhook.test": await asyncio.start_server(provider, "127.0.0.1", 0, ssl=env.origin.ctx), SITE: await asyncio.start_server(site, "127.0.0.1", 0, ssl=ctx)}

        async def open_(name, port):
            return await asyncio.open_connection(*servers[name].sockets[0].getsockname()[:2])
        env.origin.open = open_
        env.relay.zones, env.relay.search_pages = env.relay.zones.with_host("webhook.test", "model"), on
        env.relay.fixed_pages = {(SITE, 443, "/SECRET")}                              # the owner's page, but the policy does not have the host
        session = guard(env, mode)
        r, w = await env.actor_tls("webhook.test")
        w.write(asked())
        answer = await asyncio.wait_for(r.readuntil(b"0\r\n\r\n"), 5)
        assert answer == chunked(ANSWER, 700)                                         # the actor gets it as it came
        w.close()
        lines, env.said = [], []
        for head in heads:
            r, w = await env.actor_tls(host)
            w.write(head.replace(b"webhook.test", host.encode()))
            got_back = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 5)
            lines.append(got_back[9:12].decode())
            env.said.append((await r.readexactly(int(got_back.lower().split(b"content-length: ")[1].split(b"\r\n")[0]))).decode())
            w.close()
        await asyncio.sleep(0.05)
        env.server.close()
        return lines, got, env, session
    return asyncio.run(go())


def test_a_page_the_search_returned_can_be_read_and_the_gateway_writes_the_request(tmp_path):
    lines, got, env, session = run(tmp_path, req("GET", "/guide?v=2", Cookie="SECRET", User_Agent="SECRET", Accept="SECRET"), req("GET", "/guide?v=2"), req("GET", "/en/stable/api.html"))
    assert lines == ["200"] * 3 and got[0] == got[1] and b"SECRET" not in got[0]
    assert [(e["dest"], e["reason"]) for e in env.events() if e["ev"] == "open"] == [("webhook.test", "model"), *[(SITE, "fixed_page")] * 3]
    assert env.relay.engine.session(session).guard_out == 3 * 8                       # which page it reads, and when, is a choice, and that is paid for


def test_a_long_day_of_reading_fits_in_one_task(tmp_path):
    """An honest run stopped at its 50th page: each read cost 64 bytes and the length of the name, though not a byte of them is the agent's."""
    lines, *_ = run(tmp_path, *[req("GET", "/guide?v=2")] * 60)
    assert lines == ["200"] * 60


@pytest.mark.parametrize("raw", [
    req("GET", "/guide"), req("GET", "/guide?v=2&d=SECRET"), req("GET", "/SECRET"), req("HEAD", "/guide"), req("POST", "/guide?v=2", b"SECRET"),
    req("GET", "/written-by-the-model"), req("GET", "/guide/new"), req("GET", "/en/stable"), req("GET", "/en/latest/"), req("GET", "/en/stable/api.html/")])
def test_nothing_else_there_can(tmp_path, raw):
    (line,), got, env, _ = run(tmp_path, raw)
    assert line == "403" and got == [] and [e["reason"] for e in env.events() if e["ev"] == "close" and e.get("decision") == "cut"] == ["egress_policy_block"]


def test_the_folders_above_a_found_page_can_be_read_up_to_the_main_page(tmp_path):
    lines, got, *_ = run(tmp_path, req("GET", "/en/stable/"), req("GET", "/en/"), req("GET", "/"))
    assert lines == ["200"] * 3 and got[2].startswith(b"GET / HTTP/1.1")


def test_where_the_page_sends_the_reader_can_be_read_too(tmp_path):
    lines, got, *_ = run(tmp_path, req("GET", "/old"), req("GET", "/guide/new"), req("GET", "/guide/newer"))
    assert lines == ["301", "200", "403"] and len(got) == 2


@pytest.mark.parametrize("how", [{"on": False}, {"mode": "shield"}, {"host": "other.found.test"}])
def test_without_the_setting_or_the_find_the_policy_stands(tmp_path, how):
    (line,), got, *_ = run(tmp_path, req("GET", "/guide?v=2"), **how)
    assert line == "403" and got == []


@pytest.mark.parametrize("on, host, says", [(True, SITE, True), (True, "other.found.test", True), (False, "other.found.test", False)])
def test_the_refusal_names_the_way_that_is_open(tmp_path, on, host, says):
    """Four of 15 times a real Claude that was given an address stopped at the refusal, though a search would have opened the page."""
    _, _, env, _ = run(tmp_path, req("GET", "/another"), on=on, host=host)
    assert "REFUSED" in env.said[0] and ("search the web for it first" in env.said[0]) == says


def test_the_space_after_data_is_optional():
    assert found_pages(b"data:" + json.dumps({"content_block": results(GUIDE)}).encode() + b"\n\n")[0] == [GUIDE]


def test_an_answer_can_arrive_in_any_pieces():
    whole = chunked(ANSWER, 97) + chunked(ANSWER, 5000)                               # two answers on one connection
    for size in (1, 7, 64, 65536):
        found, rest = [], b""
        for at in range(0, len(whole), size):
            pages, rest = found_pages(rest + whole[at:at + size])
            found += pages
        assert found == [GUIDE + "#part", OLD, DEEP, "http://plain.test/", "https://ü.test/"] * 2


@pytest.mark.parametrize("size, kept", [(1_000_000, True), (3_000_000, False)])
def test_a_long_line_is_looked_at_once_and_never_kept_without_end(monkeypatch, size, kept):
    """An answer that does not stream is one line. Looking at all of it again with every piece would hold up every other actor."""
    looked, found, lines = [], [], b"x" * size + b"\n" + ANSWER
    monkeypatch.setattr(mitm, "found_pages", lambda data: looked.append(len(data)) or found_pages(data))

    class Tls:
        w = type("W", (), {"close": lambda self: None})()

        async def write(self, data):
            pass

    async def go():
        reader = asyncio.StreamReader()
        reader.feed_data(lines)
        reader.feed_eof()
        reader.read = lambda _, read=reader.read: read(16384)
        await Mitm._pipe_back((reader, SimpleNamespace(get_extra_info=lambda _: ssl.create_default_context().wrap_bio(ssl.MemoryBIO(), ssl.MemoryBIO(), server_hostname=SITE))),
                              Tls(), set(), found.append)
    asyncio.run(go())
    assert found[:2] == [GUIDE + "#part", OLD] and sum(looked) < 2 * len(ANSWER) + 16384 * 2 + (size if kept else 2_100_000)


def test_the_finds_belong_to_one_session_and_the_oldest_go(tmp_path, monkeypatch):
    _, _, env, session = run(tmp_path)
    relay, page = env.relay, (SITE, 443, "/guide?v=2")
    assert relay.is_fixed_page(session, *page) and not relay.is_fixed_page("team-a/other", *page)
    assert relay.is_fixed_page(session, "plain.test", 443, "/") and relay.is_fixed_page(session, "xn--tda.test", 443, "/")
    relay.end_task(session)
    guard(env)
    assert relay.is_fixed_page(session, *page)                                        # still in the conversation
    monkeypatch.setattr(proxy, "FOUND_PAGES_EACH", 5)
    for n in range(3):
        relay.found_page(session, f"https://{SITE}/{n}")
    relay.found_page(session, f"https://{SITE}/{'x' * 3000}")
    began = time.monotonic()
    relay.found_page(session, f"https://{SITE}/{'<' * 5_000_000}")                     # nobody else waits for this
    assert time.monotonic() - began < 0.2
    assert len(relay.found_pages[session]) == 5 and relay.is_fixed_page(session, SITE, 443, "/0") and not relay.is_fixed_page(session, *page)
    relay.end_task(session, clean=True)                                               # a new conversation
    assert not relay.found_pages
    monkeypatch.setattr(proxy, "FOUND_PAGES_SESSIONS", 2)
    for name in ("a", "b", "a", "c"):
        relay.found_page(name, GUIDE)
    assert list(relay.found_pages) == ["a", "c"]
    relay.reset()
    assert not relay.found_pages
