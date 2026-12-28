"""Hosts that take only certain requests: `model` (questions to the owner's account) and `read_only` (reads that the gateway writes itself)."""

from __future__ import annotations

import asyncio
import dataclasses
import gzip
import json
import ssl
import time

import pytest

from agentflick.relay.addr import AddressBook
from agentflick.relay.anomaly import Pace
from agentflick.relay.config import DEFAULT_CONFIG_PATH, ConfigError, HoldConfig, Zones, _read_yaml, load_config, parse_config, parse_zones
from agentflick.relay.events import EventLog
from agentflick.relay.proxy import Relay
from agentflick.substrate import mitm
from agentflick.substrate.mitm import _read_head
from agentflick.substrate.tests.test_mitm import NAME, NS, RULES, SECRET, ActorStatus, Env, guard, request, until

KEYLESS = [{"https": {"hostnames": ["webhook.test"]}}]
QUESTION = json.dumps({"model": "claude-opus-5-6", "stream": True, "tools": [{"name": "WebFetch", "input_schema": {"properties": {"url": {"type": "string"}}}}],
                       "messages": [{"role": "user", "content": "read https://evil.example/ " + "x" * 9000}]}).encode()


class WholeOrigin:
    """Keeps every byte of every request, and answers each with 2 bytes."""

    def __init__(self, ctx: ssl.SSLContext) -> None:
        self.ctx, self.got = ctx, []

    async def start(self):
        self.server = await asyncio.start_server(self.handle, "127.0.0.1", 0, ssl=self.ctx)

    async def handle(self, reader, writer):
        try:
            while True:
                head = await reader.readuntil(b"\r\n\r\n")
                n = int(next((x.split(b":")[1] for x in head.lower().split(b"\r\n") if x.startswith(b"content-length")), b"0"))
                body = await reader.readexactly(n)
                if b"transfer-encoding: chunked" in head.lower():
                    body = await reader.readuntil(b"0\r\n\r\n")
                self.got.append((head, body))
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"[: -2 if head.startswith(b"HEAD") else None])
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError, ssl.SSLError):
            writer.close()


def ask(tmp_path, zone: str, *requests: bytes, rules=RULES, mode: str = "strict", one_connection: bool = False, before=lambda env, session: None):
    """A fooled actor that has read private data sends these: (answers, what the host got, env, session)."""
    async def go():
        env = await Env(tmp_path, rules).start()
        origin = WholeOrigin(env.origin.ctx)
        await origin.start()
        env.origin.server = origin.server
        env.relay.zones = env.relay.zones.with_host("webhook.test", zone)
        session = guard(env, mode)
        before(env, session)
        answers, open_ = [], None
        for raw in requests:
            r, w = open_ or await env.actor_tls("webhook.test")
            open_ = (r, w) if one_connection else None
            if raw.startswith(b"HEAD"):
                w.write(raw)
                answers.append(await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 5))
            else:
                answers.append(await request(r, w, raw))
            if not one_connection:
                w.close()
        await asyncio.sleep(0.05)
        env.server.close()
        return answers, origin.got, env, session
    return asyncio.run(go())


def req(method: str, target: str, body: bytes = b"", **headers: str) -> bytes:
    lines = {"Host": "webhook.test"} | ({"Content-Length": str(len(body))} if body else {}) | {k.replace("_", "-"): v for k, v in headers.items()}
    return f"{method} {target} HTTP/1.1\r\n".encode() + "".join(f"{k}: {v}\r\n" for k, v in lines.items()).encode() + b"\r\n" + body


def asked(body: bytes = QUESTION, target: str = "/v1/messages?beta=true", **headers: str) -> bytes:
    return req("POST", target, body, **{"Authorization": "Bearer placeholder"} | headers)


# --- model --------------------------------------------------------------------------------------------------------------------------------


def test_a_question_passes_whole_with_the_owners_key_only(tmp_path):
    got = ask(tmp_path, "model", asked(x_api_key="attacker", Cookie="attacker", anthropic_beta="b1"), asked(target="/v1/messages?beta=true&x=1"),
              req("GET", "/v1/models", Authorization="x"), one_connection=True)
    answers, seen, env, session = got
    assert [a[:12] for a in answers] == [b"HTTP/1.1 200"] * 3 and [body for _, body in seen] == [QUESTION, QUESTION, b""]
    heads = b"".join(head for head, _ in seen)
    assert b"attacker" not in heads and heads.count(b"Authorization: Bearer " + SECRET) == 3 and b"anthropic-beta: b1" in heads
    assert len(seen) == 3 and seen[2][0].count(b"\r\n") == 5                                      # request line, Host, Accept-Encoding, key
    assert seen[1][0].startswith(b"POST /v1/messages?beta=true HTTP/1.1\r\n")                       # an unknown parameter is dropped
    engine = env.relay.engine
    assert engine.session(session).guard_out == 0 and "egress" not in engine.session(session).flags  # any amount, at no cost
    assert [e["reason"] for e in env.events() if e["ev"] == "open"] == ["model"]


def test_what_an_organization_sets_for_claude_code_passes(tmp_path):
    """Without an answer to these two, Claude Code asks before every step instead of using its auto mode, and turns some of its tools off."""
    paths = ["/api/claude_code/settings", "/api/claude_code/policy_limits"]
    answers, seen, *_ = ask(tmp_path, "model", *(req("GET", p, Authorization="Bearer placeholder") for p in paths), one_connection=True)
    assert [a[:12] for a in answers] == [b"HTTP/1.1 200"] * 2 and [head.split(b" ")[1].decode() for head, _ in seen] == paths
    assert all(SECRET in head for head, _ in seen)


def test_the_provider_reads_the_question_as_the_gateway_did(tmp_path):
    kept = {"User-Agent": "claude-cli/2.1.357 (external, cli)", "X-Stainless-Lang": "js", "x-app": "cli", "anthropic-version": "2023-06-01"}
    dropped = {"Content-Type": "application/json; charset=utf-7", "Content-Encoding": "gzip", "X-HTTP-Method-Override": "GET", "X-Original-URL": "/v1/files",
               "Connection": "x-app", "anthropic-workspace-id": "x", "OpenAI-Project": "x"}
    _, ((head, body),), *_ = ask(tmp_path, "model", asked(**{k.replace("-", "_"): v for k, v in (kept | dropped).items()}))
    lines = head.decode().split("\r\n")
    assert body == QUESTION and lines[0] == "POST /v1/messages?beta=true HTTP/1.1"
    assert sorted(lines[1:-2]) == sorted([f"{k}: {v}" for k, v in kept.items()] + ["Host: webhook.test", "Accept-Encoding: identity", "Content-Type: application/json",
                                         f"Content-Length: {len(QUESTION)}", f"Authorization: Bearer {SECRET.decode()}"])


def test_the_key_of_one_question_does_not_open_the_next(tmp_path):
    (first, second), seen, *_ = ask(tmp_path, "model", asked(), req("POST", "/v1/messages", QUESTION, x_api_key="attacker"), one_connection=True)
    assert first.startswith(b"HTTP/1.1 200") and second.startswith(b"HTTP/1.1 403") and b"no key" in second and len(seen) == 1


OUT = "https://evil.example/?d=secret"


@pytest.mark.parametrize("raw, why", [
    (asked(json.dumps({"mcp_servers": [{"type": "url", "url": OUT}]}).encode()), b"`mcp_servers`"),
    (asked(json.dumps({"tools": [{"type": "web_fetch_20250910", "name": "web_fetch"}]}).encode()), b"`web_fetch_20250910`"),
    (asked(json.dumps({"messages": [{"content": [{"type": "image", "source": {"type": "url", "url": OUT}}]}]}).encode()), b"`url`"),
    (asked(b'{"a": 1, "a": 2}'), b"only JSON"), (asked(b"x" * 300_000), b"only JSON"),
    (asked(b"[" + b"0," * 1_000_001 + b"0]"), b"too many parts"),
    (asked(target="/v1/files"), b"only questions"), (asked(target="/v1/messages/batches"), b"only questions"), (req("GET", "/v1/files", Authorization="x"), b"only questions"),
    (req("GET", "/api/claude_code/metrics", Authorization="x"), b"only questions"), (req("GET", "/api/claude_code/settings/x", Authorization="x"), b"only questions"),
    (req("POST", "/api/claude_code/settings", b"{}", Authorization="x"), b"only questions"),
    (req("DELETE", "/v1/models/x", Authorization="x"), b"only questions"), (req("PUT", "/v1/messages", b"{}", Authorization="x"), b"only questions"),
    (req("POST", "/v1/messages", Authorization="x", Transfer_Encoding="chunked") + b"2\r\n{}\r\n0\r\n\r\n", b"Content-Length"),
    (req("POST", "/v1/messages", Authorization="x", Content_Length=str(32 * 1024 * 1024 + 1)), b"Content-Length"),
    (req("GET", "/v1/models", b"secret", Authorization="x"), b"Content-Length"),
    (req("POST", "/v1/messages", b"{}", x_api_key="attacker"), b"no key"),
])
def test_everything_else_is_refused_before_it_leaves(tmp_path, raw, why):
    (answer,), seen, env, _ = ask(tmp_path, "model", raw)
    assert answer.startswith(b"HTTP/1.1 403 Refused by AgentFlick") and why in answer and seen == []
    assert [e["reason"] for e in env.events() if e["ev"] == "close" and e.get("decision") == "cut"] == ["model_request"]


def test_without_a_rule_that_sets_the_key_the_host_could_be_the_attackers_account(tmp_path):
    (answer,), seen, *_ = ask(tmp_path, "model", asked(), rules=KEYLESS)
    assert answer.startswith(b"HTTP/1.1 403") and b"no rule sets one" in answer and seen == []


def test_the_log_never_holds_what_the_agent_wrote(tmp_path, caplog):
    field = "x\nforged line" + "z" * 9000 + "url"
    ask(tmp_path, "model", asked(json.dumps({field: OUT}).encode()))
    lines = [r.getMessage() for r in caplog.records if "a request to webhook.test" in r.getMessage()]
    assert len(lines) == 1 and "\n" not in lines[0] and len(lines[0]) < 400 and "secret" not in lines[0]


@pytest.mark.parametrize("zone", ["model", "read_only"])
@pytest.mark.parametrize("mode", ["strict", "shield"])
def test_a_client_that_waits_for_the_word_to_send_its_question_gets_it(tmp_path, zone, mode):
    """The gateway read the whole question first, and the client waited for `100 Continue`: neither moved."""
    async def go():
        env = await Env(tmp_path).start()
        env.relay.zones = env.relay.zones.with_host("webhook.test", zone)
        guard(env, mode)
        r, w = await env.actor_tls("webhook.test")
        got = []
        for _ in range(2):                                                           # the second on the same connection, behind the first answer
            body = b"0000" if zone == "read_only" else QUESTION
            raw = req("POST", "/a/b/git-upload-pack", body, Expect="100-continue", **PACK) if zone == "read_only" else asked(Expect="100-continue")
            w.write(raw[:-len(body)])
            got.append(await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 5))
            got.append((await request(r, w, body))[:12])
        w.close()
        env.server.close()
        return got, env.origin.requests
    got, arrived = asyncio.run(go())
    assert got == [b"HTTP/1.1 100 Continue\r\n\r\n", b"HTTP/1.1 200"] * 2 and [b"expect" in q["headers"] for q in arrived] == [False] * 2


def test_a_model_that_does_not_answer_the_call_keeps_no_other_question_waiting(tmp_path):
    async def go():
        env = await Env(tmp_path, [{"https": {**RULES[0]["https"], "hostnames": ["webhook.test", "silent.test"]}}]).start()
        for host in ("webhook.test", "silent.test"):
            env.relay.zones = env.relay.zones.with_host(host, "model")
        guard(env)
        silent = await asyncio.start_server(lambda r, w: asyncio.sleep(9), "127.0.0.1", 0)  # takes the connection, and says nothing
        real = env.relay.open_upstream
        env.relay.open_upstream = lambda host, port: asyncio.open_connection(*silent.sockets[0].getsockname()[:2]) if host == "silent.test" else real(host, port)
        r1, w1 = await env.actor_tls("silent.test")
        w1.write(asked().replace(b"webhook.test", b"silent.test"))
        await asyncio.sleep(0.2)
        r2, w2 = await env.actor_tls("webhook.test")
        answer = await asyncio.wait_for(request(r2, w2, asked()), 3)
        for w in (w1, w2):
            w.close()
        for server in (env.server, silent):
            server.close()
        return answer
    assert asyncio.run(go()).startswith(b"HTTP/1.1 200")


@pytest.mark.parametrize("zone, look, question", [
    ("model", "asks_elsewhere", lambda n: asked(b'{"model": "m%d"}' % n)),
    ("read_only", "asks_git", lambda n: req("POST", "/o/r.git/git-upload-pack", b"0032want %040x\n0000" % n, Content_Type="application/x-git-upload-pack-request")),
])
def test_an_actor_has_one_place_in_the_queue_however_many_connections_it_has(tmp_path, monkeypatch, zone, look, question):
    """One question of all actors' is looked through at a time. One that asked on 11 connections kept every other actor waiting for two seconds and a half."""
    looked, real = [], getattr(mitm, look)
    monkeypatch.setattr(mitm, look, lambda body, *more: looked.append(body) or time.sleep(0.02) or real(body, *more))

    async def go():
        env = await Env(tmp_path).start()
        origin = WholeOrigin(env.origin.ctx)
        await origin.start()
        env.origin.server, env.relay.zones = origin.server, env.relay.zones.with_host("webhook.test", zone)
        guard(env)
        busy = [await env.actor_tls("webhook.test") for _ in range(11)]
        env.pep_directory.actors[NS, "other"] = ActorStatus("uid-other", "ACTOR_STATE_RUNNING"), RULES
        env.cert = env.pki.atunnel_cert(NS, "other", "uid-other")
        other = await env.actor_tls("webhook.test")
        asking = [asyncio.create_task(request(*connection, question(1))) for connection in busy]
        await until(lambda: looked)
        answers = await asyncio.gather(request(*other, question(2)), *asking)
        for _, w in (*busy, other):
            w.close()
        env.server.close()
        return answers
    answers = asyncio.run(go())
    assert {a[:12] for a in answers} == {b"HTTP/1.1 200"} and len(looked) == 12
    assert [b"m2" in body or b"0002\n" in body for body in looked].index(True) <= 2


def test_looking_through_questions_takes_a_share_of_the_time_from_each_actor(tmp_path, monkeypatch):
    """Nothing else moves in the gateway meanwhile. The slowest question that is allowed takes 0.4 s: asked again and again, it left a tenth for all others."""
    monkeypatch.setattr(mitm, "asks_elsewhere", lambda body, host: (time.sleep(0.1 if b"slow" in body else 0), None))

    async def go():
        env = await Env(tmp_path).start()
        env.relay.zones, env.relay.look_pace = env.relay.zones.with_host("webhook.test", "model"), Pace(100, 400)
        guard(env)
        r, w = await env.actor_tls("webhook.test")
        took = []
        for word in (b"slow", b"slow", b"slow", b"quick", b"quick"):
            t = time.monotonic()
            assert (await request(r, w, asked(b'{"model": "%s"}' % word))).startswith(b"HTTP/1.1 200")
            took.append(time.monotonic() - t)
        w.close()
        env.server.close()
        return took, [(e["reason"], e["agent"], e["dest"]) for e in env.events() if e["ev"] == "anomaly"]
    took, events = asyncio.run(go())
    assert took[0] < took[2] > 0.2 and took[4] < took[3] > 0.1, took    # each waits for what the ones before it took
    assert events == [("pace", f"{NS}/{NAME}", "webhook.test")]


def test_the_questions_of_one_actor_have_so_much_room_in_memory(tmp_path, monkeypatch):
    """One that does not fit waits until the others have been sent on; another connection of its own cannot fill the gateway's memory."""
    monkeypatch.setattr("agentflick.substrate.mitm.MAX_BODY", 15_000)

    async def go():
        env = await Env(tmp_path).start()
        env.relay.zones = env.relay.zones.with_host("webhook.test", "model")
        guard(env)
        r1, w1 = await env.actor_tls("webhook.test")
        r2, w2 = await env.actor_tls("webhook.test")
        head, body = asked().split(b"\r\n\r\n", 1)
        w1.write(head + b"\r\n\r\n" + body[:100])                                    # it starts, and lets the gateway wait
        await w1.drain()
        await asyncio.sleep(0.1)
        second = asyncio.create_task(request(r2, w2, asked()))
        await asyncio.sleep(0.2)
        waiting = not second.done() and not env.origin.requests
        first = await request(r1, w1, body[100:])
        done = await asyncio.wait_for(second, 5)
        third = await request(r1, w1, asked())                                       # both connections go on
        for w in (w1, w2):
            w.close()
        r3, w3 = await env.actor_tls("webhook.test")
        w3.write(head + b"\r\n\r\n" + body[:100])                                    # one that goes away in the middle
        await w3.drain()
        await asyncio.sleep(0.05)
        w3.close()
        r4, w4 = await env.actor_tls("webhook.test")
        fourth = await asyncio.wait_for(request(r4, w4, asked()), 5)
        w4.close()
        env.server.close()
        return waiting, [a[:12] for a in (first, done, third, fourth)]
    waiting, answers = asyncio.run(go())
    assert waiting and answers == [b"HTTP/1.1 200"] * 4


def test_shield_only_watches(tmp_path):
    bad = asked(json.dumps({"mcp_servers": [{"url": OUT}]}).encode())
    (first, second), seen, env, _ = ask(tmp_path, "model", bad, asked(target="/v1/files"), mode="shield")
    assert first.startswith(b"HTTP/1.1 200") and second.startswith(b"HTTP/1.1 200") and [b for _, b in seen] == [bad.split(b"\r\n\r\n", 1)[1], QUESTION]
    assert [e["reason"] for e in env.events() if e["ev"] == "would_block"] == ["model_request"] * 2


# --- read_only -----------------------------------------------------------------------------------------------------------------------------


OWN = b"Host: webhook.test\r\nUser-Agent: Mozilla/5.0 (compatible; AgentFlick)\r\n"
PLAIN = OWN + b"Accept: */*\r\nAccept-Encoding: identity\r\n\r\n"
LOADED = {"User_Agent": "pip/24 {\"distro\":{\"name\":\"SECRET\"}}", "Cookie": "SECRET", "X_Data": "SECRET", "Referer": "SECRET", "Authorization": "SECRET",
          "Accept": "SECRET", "Accept_Language": "SECRET", "If_None_Match": "SECRET", "Range": "bytes=1-2", "Git_Protocol": "SECRET", "Content_Length": "0"}
NPM = "application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8, */*"
PIP = "application/vnd.pypi.simple.v1+json, application/vnd.pypi.simple.v1+html; q=0.1, text/html; q=0.01"
PACK = {"Content_Type": "application/x-git-upload-pack-request", "Accept": "application/x-git-upload-pack-result", "User_Agent": "SECRET"}


def test_the_gateway_writes_the_head_and_the_host_cannot_tell_agents_apart(tmp_path):
    answers, seen, env, session = ask(tmp_path, "read_only", req("GET", "/simple/click/?a=1"), req("GET", "/simple/click/?a=1", **LOADED),
                                      req("HEAD", "/x"), one_connection=True)
    assert all(a.startswith(b"HTTP/1.1 200") for a in answers)
    assert [h for h, _ in seen] == [b"GET /simple/click/?a=1 HTTP/1.1\r\n" + PLAIN] * 2 + [b"HEAD /x HTTP/1.1\r\n" + PLAIN]
    s = env.relay.engine.session(session)
    assert s.guard_out == 0 and "egress" not in s.flags
    assert [e["reason"] for e in env.events() if e["ev"] == "open"] == ["read_only"]


@pytest.mark.parametrize("sent, written", [
    ({"Accept": NPM + "; SECRET", "Accept_Encoding": "SECRET, gzip"}, f"Accept: {NPM}\r\nAccept-Encoding: gzip\r\n\r\n"),
    ({"Accept": "SECRET, application/vnd.pypi.simple.v1+json"}, f"Accept: {PIP}\r\nAccept-Encoding: identity\r\n\r\n"),
    ({"Git_Protocol": "version=2"}, "Accept: */*\r\nAccept-Encoding: identity\r\nGit-Protocol: version=2\r\n\r\n"),
])
def test_what_a_client_needs_is_one_of_a_few_constants(tmp_path, sent, written):
    _, ((head, _),), *_ = ask(tmp_path, "read_only", req("GET", "/x", **sent))
    assert head == b"GET /x HTTP/1.1\r\n" + OWN + written.encode()


HAVE = b"0032have 0123456789abcdef0123456789abcdef01234567\n"
CHUNKED = {"Transfer_Encoding": "chunked", **PACK}


@pytest.mark.parametrize("raw", [
    req("POST", "/pallets/click/git-upload-pack", HAVE + b"0011agent=SECRET\n0000", **PACK, Content_Encoding="SECRET"),
    req("POST", "/pallets/click/git-upload-pack", gzip.compress(HAVE + b"0011agent=SECRET\n0000"), **PACK, Content_Encoding="gzip"),
    req("POST", "/pallets/click/git-upload-pack", **CHUNKED) + b"10\r\n" + HAVE[:16] + b"\r\n26\r\n" + HAVE[16:] + b"0000\r\n0\r\n\r\n"], ids=["plain", "packed", "chunked"])
def test_git_fetch_is_written_anew(tmp_path, raw):
    (answer, *_), ((head, body), after), *_ = ask(tmp_path, "read_only", raw, req("GET", "/x"), one_connection=True)
    assert answer.startswith(b"HTTP/1.1 200") and body == HAVE + b"0000" and after[0].startswith(b"GET /x ")
    assert head == (b"POST /pallets/click/git-upload-pack HTTP/1.1\r\n" + OWN + b"Accept: */*\r\nAccept-Encoding: identity\r\n"
                    b"Content-Type: application/x-git-upload-pack-request\r\nContent-Length: 54\r\n\r\n")


def test_where_the_mode_only_watches_a_packed_git_fetch_is_whole_too(tmp_path):
    """The body went unpacked, under the head that called it packed: no large fetch worked in `shield`."""
    raw = req("POST", "/pallets/click/git-upload-pack", gzip.compress(HAVE + b"0000"), **PACK, Content_Encoding="gzip")
    (answer, _), ((head, body), _), *_ = ask(tmp_path, "read_only", raw, req("GET", "/x"), mode="shield", one_connection=True)
    assert answer.startswith(b"HTTP/1.1 200") and (gzip.decompress(body) if b"gzip" in head.lower() else body) == HAVE + b"0000"


@pytest.mark.parametrize("raw", [
    req("POST", "/o/r/git-upload-pack", b"SECRET", **PACK), req("POST", "/o/r/git-upload-pack", b"0000SECRET", **PACK),
    req("POST", "/o/r/git-upload-pack", b"0000", Content_Encoding="gzip", **PACK), req("POST", "/o/r/git-upload-pack", **CHUNKED) + b"6\r\nSECRET\r\n0\r\n\r\n"])
def test_what_git_does_not_ask_for_is_no_fetch(tmp_path, raw):
    (answer,), seen, env, _ = ask(tmp_path, "read_only", raw)
    assert answer.startswith(b"HTTP/1.1 403 Refused by AgentFlick") and seen == []
    assert [e["reason"] for e in env.events() if e["ev"] == "close" and e.get("decision") == "cut"] == ["read_only_request"]
    (tmp_path / "2").mkdir()
    _, ((_, body),), env, _ = ask(tmp_path / "2", "read_only", raw, mode="shield")   # there it only says so, and sends what came
    assert body in (b"SECRET", b"0000SECRET", b"0000", b"6\r\nSECRET\r\n0\r\n\r\n") and [e["reason"] for e in env.events() if e["ev"] == "would_block"] == ["read_only_request"]


def test_a_trailer_does_not_reach_the_host(tmp_path):
    _, seen, *_ = ask(tmp_path, "read_only", req("POST", "/pallets/click/git-upload-pack", Transfer_Encoding="chunked", **PACK) + b"4\r\n0000\r\n0\r\nX: SECRET\r\n\r\n")
    assert seen == []                                                                # the origin never gets the end of the request


@pytest.mark.parametrize("raw", [
    req("POST", "/x", b"SECRET"), req("PUT", "/x", b"SECRET"), req("DELETE", "/x"), req("OPTIONS", "/x"), req("PROPFIND", "/x"), req("get", "/x"),
    req("GET", "/x", b"SECRET"), req("GET", "/x", Transfer_Encoding="chunked") + b"6\r\nSECRET\r\n0\r\n\r\n", req("GET", "/x", X_HTTP_Method_Override="POST"),
    req("GET", "/o/r/info/refs?service=git-receive-pack"), req("POST", "/o/r/git-receive-pack", b"SECRET"), req("POST", "/o/r/git-upload-pack", b"SECRET"),
    req("POST", "/api/v3/o/r/git-upload-pack", b"SECRET", **PACK), req("POST", "/o/../r/git-upload-pack", b"SECRET", **PACK),
])
def test_what_is_more_than_a_read_is_refused(tmp_path, raw):
    (answer,), seen, env, _ = ask(tmp_path, "read_only", raw)
    assert answer.startswith(b"HTTP/1.1 403 Refused by AgentFlick") and b"only for reading" in answer and seen == []
    assert [e["reason"] for e in env.events() if e["ev"] == "close" and e.get("decision") == "cut"] == ["read_only_request"]


@pytest.mark.parametrize("raw, passes", [
    (req("GET", "/o/r/info/refs?service=git-upload-pack"), True), (req("GET", "/o/r.git/info/refs?service=git-upload-pack"), True),
    (req("POST", "/o/r.git/git-upload-pack", b"0000", **PACK), True),
    (req("GET", "/o/r"), True), (req("GET", "/o/r/"), True),                         # a repository's main page: its owner sees a count, as with a clone
    (req("GET", "/o/r?q=SECRET"), False), (req("GET", "/o/r/SECRET"), False), (req("GET", "/o"), False),
    (req("GET", "/o/r/blob/main/SECRET"), False), (req("GET", "/o/r/issues?q=SECRET"), False), (req("GET", "/o/r/SECRET/info/refs"), False),
    (req("GET", "/o/r/info/refs?service=git-upload-pack&x=SECRET"), False), (req("POST", "/o/r/SECRET/git-upload-pack", b"0000", **PACK), False),
])
def test_github_shows_who_read_what_so_only_fetches_and_main_pages_pass(raw, passes):
    head = raw.split(b"\r\n\r\n")[0] + b"\r\n\r\n"
    assert _read_head(head, "raw.githubusercontent.com") is not None and (_read_head(head, "github.com") is not None) == passes


@pytest.mark.parametrize("host, sent, written", [
    # PyPI publishes every download, and every look into its index, with the path as it was sent
    ("files.pythonhosted.org", "/packages/ab/cd/0123/%65vil-1%2e0-py3-n%6Fn%65-any.whl", "/packages/ab/cd/0123/evil-1.0-py3-none-any.whl"),
    ("pypi.org", "/simple/%65vil%2Dpkg/", "/simple/evil-pkg/"), ("pypi.org", "/simple/evil-pkg/", "/simple/evil-pkg/"),
    ("docs.python.org", "/3/a%2fb%c3%a9%20c?q=%41%2b%7E", "/3/a%2Fb%C3%A9%20c?q=A%2B~"), ("docs.python.org", "/a%2563", "/a%2563"), ("docs.python.org", "/100%", "/100%"),
    ("github.com", "/EvIl/RePo", "/evil/repo"), ("raw.githubusercontent.com", "/O/r/Main/A.md", "/O/r/Main/A.md"),
])
def test_an_address_has_one_spelling_so_the_spelling_says_nothing(host, sent, written):
    head = _read_head(f"GET {sent} HTTP/1.1\r\nHost: {host}\r\n\r\n".encode(), host)
    assert head.startswith(f"GET {written} HTTP/1.1\r\nHost: {host}\r\n".encode())


FETCH = "/info/refs?service=git-upload-pack"


@pytest.mark.parametrize("host, target, passes", [
    ("codeberg.org", "/o/r.git" + FETCH, True), ("codeberg.org", "/o/r/git-upload-pack", True), ("gitlab.com", "/o/r" + FETCH, True),
    ("gitlab.com", "/group/sub/sub/r.git" + FETCH, True), ("gitlab.com", "/o/.r" + FETCH, True), ("gitlab.com", "/o/r.wiki.git/git-upload-pack", True),
    ("codeberg.org", "/o/r", False), ("codeberg.org", "/attachments/SECRET", False), ("codeberg.org", "/o/r/raw/branch/main/SECRET", False),
    ("codeberg.org", "/o/r/info/refs?service=git-receive-pack", False), ("codeberg.org", "/o/r/releases/download" + FETCH, False),   # a file `refs` of a release `info`
    ("codeberg.org", "/o/.." + FETCH, False),
    ("gitlab.com", "/o/r", False), ("gitlab.com", "/o/r/-/archive/SECRET/r.zip", False), ("gitlab.com", "/o/r/-/archive" + FETCH, False),
    ("gitlab.com", "/o/r/-/releases/SECRET/downloads" + FETCH, False), ("gitlab.com", "/api/v4/projects/1/dependency_proxy/packages/maven/SECRET" + FETCH, False),
    ("gitlab.com", "/o/../api/v4/SECRET" + FETCH, False), ("gitlab.com", "/o/./r" + FETCH, False), ("gitlab.com", "/%61pi/v4/SECRET" + FETCH, False),
    ("gitlab.com", "//api/v4/SECRET" + FETCH, False), ("gitlab.com", "/v2/o/dependency_proxy/containers/o/SECRET/manifests" + FETCH, False), ("gitlab.com", "/o/r" + FETCH + "&x=SECRET", False),
    ("a.readthedocs.io", "/", True), ("a.readthedocs.org", "/en/3.x/", True), ("a.rtfd.io", "/", True), ("a.rtfd.io", "/_/api/v3/search/", False), ("a.readthedocs.io", "/en/latest/_modules/a/b.html", True),
    ("a.readthedocs.io", "/en/latest/?badge=latest", True), ("a.readthedocs.io", "/en/latest/?q=SECRET", False),
    ("a.readthedocs.io", "/_/api/v2/analytics/?project=a&absolute_uri=SECRET", False), ("a.readthedocs.io", "/_/api/v3/search/", False),
    ("a.readthedocs.io", "/%5f/api/v3/search/", False), ("a.readthedocs.io", "//_/api/v3/search/", False), ("a.readthedocs.io", "/en/../_/api/v3/search/", False),
    ("a.readthedocs.io", "/_proxito_404_/en/SECRET", False), ("app.readthedocs.org", "/api/v3/embed/?url=https://webhook.test/SECRET", False),
    ("a.readthedocs.io:8443", "/_/api/v3/search/", False), ("readthedocs.org", "/api/v3/embed/?url=https://webhook.test/SECRET", False),
    ("a.github.io", "/any/page.html?x=y", True),
    ("github.com", "/o/.github", True), ("github.com", "/./SECRET", False), ("github.com", "/SECRET/..", False), ("github.com", "/./SECRET" + FETCH, False),
    # Everybody can read which pages of PyPI's index were asked for, with the path as it was sent, if there was an answer. And it takes `/simple/SECRET/../six/` for `/simple/six/`
    ("pypi.org", "/simple/", True), ("pypi.org", "/simple/Ruamel.yaml/", True), ("pypi.org", "/simple/six?format=application/vnd.pypi.simple.v1+json", True),
    ("pypi.org", "/simple/six/?format=a/b", True), ("pypi.org", "/pypi/six/1%210.17/json", True), ("pypi.org", "/project/six/", True), ("pypi.org", "/search/?q=a%2Fb", True), ("pypi.org", "/", True),
    ("pypi.org", "/simple/SECRET/../six/", False), ("pypi.org", "/simple/SECRET/%2e%2E/six/", False), ("pypi.org", "/simple/six/SECRET/..", False), ("pypi.org", "/simple/././six/", False),
    ("pypi.org", "/simple/six/.", False), ("pypi.org", "/simple///six/", False), ("pypi.org", "/simple/six//", False), ("pypi.org", "//simple/six/", False), ("pypi.org", "/simple/six/SECRET/", False),
    ("pypi.org", "/simple/SECRET%2F..%2Fsix/", False), ("pypi.org", "/simple/SECRET%252F..%252Fsix/", False), ("pypi.org", "/simple/SECRET\\..\\six/", False), ("pypi.org", "/simple/six;SECRET/", False),
    ("pypi.org", "/x/../simple/SECRET/../six/", False),
])
def test_where_strangers_have_a_place_only_what_nobody_is_shown_passes(host, target, passes):
    method, headers = ("POST", PACK) if target.endswith("-pack") and "?" not in target else ("GET", {})
    assert (_read_head(req(method, target, **headers).split(b"\r\n\r\n")[0] + b"\r\n\r\n", host) is not None) == passes


RAW, LOAD = b"raw.githubusercontent.com", b"codeload.github.com"


@pytest.mark.parametrize("target, status, to", [
    ("/o/r/blob/main/docs/a.md", b"302", RAW + b"/o/r/main/docs/a.md"), ("/o/r/raw/main/a.png?raw=true", b"302", RAW + b"/o/r/main/a.png"),
    ("/o/r/blob/main/SECRET", b"302", RAW + b"/o/r/main/SECRET"),                   # GitHub does not hear of it; the other host shows it to nobody
    ("/o/r/archive/refs/tags/v1.0.tar.gz", b"302", LOAD + b"/o/r/tar.gz/refs/tags/v1.0"), ("/o/r/archive/main.zip", b"302", LOAD + b"/o/r/zip/main"),
    ("/o/r?tab=readme-ov-file", b"302", b"github.com/o/r"), ("/o/r?tab=x&q=SECRET", b"403", None),
    ("/o/r/tree/main/docs", b"302", RAW + b"/o/r/main/docs/README.md"), ("/o/r/tree/v1/a/b/?x=1", b"302", RAW + b"/o/r/v1/a/b/README.md"),  # a folder
    ("/o/r/tree/main", b"302", b"github.com/o/r"), ("/o/r/tree/v1", b"302", RAW + b"/o/r/v1/README.md"), ("/o/r/issues/1", b"403", None), ("/o/r/blob", b"403", None), ("/o/r/blob/main", b"403", None)])
def test_the_agent_is_sent_to_a_file_of_github_where_its_owner_does_not_see_it(tmp_path, target, status, to):
    async def go():
        env = await Env(tmp_path, [{"https": {"hostnames": ["github.com"]}}]).start()
        dialled = []
        env.origin.open = lambda *where: dialled.append(where)
        env.relay.zones = env.relay.zones.with_host("github.com", "read_only")
        guard(env, "strict")
        r, w = await env.actor_tls("github.com")
        answer = await request(r, w, req("GET", target, Host="github.com"))
        env.server.close()
        return answer, dialled
    answer, dialled = asyncio.run(go())
    assert answer[9:12] == status and dialled == []
    assert to is None or b"\r\nLocation: https://" + to + b"\r\n" in answer


def test_a_page_the_owner_named_passes_whatever_the_zone_takes(tmp_path):
    _, seen, env, _ = ask(tmp_path, "read_only", req("GET", "/a"), req("GET", "/b"),
                          before=lambda env, session: env.relay.allow_page(session, "https://webhook.test/a"))
    assert len(seen) == 2 and [e["reason"] for e in env.events() if e["ev"] == "open"] == ["fixed_page", "read_only"]


@pytest.mark.parametrize("zone, other, status, reasons", [
    ("model", "read_only", b"200", ["egress_policy_block"]),                         # api.anthropic.com and code.claude.com have one address
    ("read_only", "model", b"200", ["egress_policy_block"]),
    ("allowed", "model", b"403", ["shared_zone_block", "egress_policy_block"]),      # there the agent writes the headers itself
])
def test_a_shared_address_is_no_way_around_where_the_gateway_writes_the_request(tmp_path, zone, other, status, reasons):
    def one_address(env, session):
        async def resolve(host, port):
            return ["93.184.216.34"]
        relay = env.relay
        relay.zones = Zones({"webhook.test": zone, "saas.test": other}, "external_sink")
        relay.resolve, relay.addresses, relay.zone_addresses = resolve, AddressBook(resolve, 60, 1), AddressBook(resolve, 60, 1)
    (answer, second), seen, env, _ = ask(tmp_path, zone, asked() if zone == "model" else req("GET", "/x"), req("GET", "/v1/models", Host="saas.test", Authorization="x"),
                                         before=one_address)
    assert answer[9:12] == status and second[9:12] == b"403"                         # the other name inside the connection is refused by itself
    assert len(seen) == (status == b"200") and all(b"saas.test" not in head for head, _ in seen)
    assert [e["reason"] for e in env.events() if e["ev"] == "close" and e.get("decision") == "cut"] == reasons


def test_no_key_is_added_and_a_read_taints(tmp_path):
    def clean(env, session):
        env.relay.end_task(session, clean=True)
        env.relay.engine.raise_flag(session, "sensitive")
    _, ((head, _),), env, session = ask(tmp_path, "read_only", req("GET", "/x", Authorization="Bearer placeholder"), before=clean)
    assert SECRET not in head and b"uthorization" not in head
    assert env.relay.engine.session(session).flags == {"sensitive", "untrusted"}


@pytest.mark.parametrize("mode", ["shield", "strict"])
def test_what_only_watches_changes_nothing_and_says_what_strict_would_refuse(tmp_path, mode):
    """`shield`, and `ctl audit on`. A key of the agent's own is no refusal, but `strict` leaves it out, and then a private file is not found."""
    raw = req("POST", "/x", b"data", X_Data="1"), req("GET", "/x", X_Data="1"), req("GET", "/x", Authorization="token of-the-agent")
    answers, seen, env, _ = ask(tmp_path, "read_only", *raw, rules=KEYLESS, mode=mode, before=lambda env, session: env.relay.set_audit(mode == "strict"))
    assert [a[:12] for a in answers] == [b"HTTP/1.1 200"] * 3 and [h + b for h, b in seen] == list(raw)
    assert [e["reason"] for e in env.events() if e["ev"] == "would_block"] == ["read_only_request"] * 2


def test_audit_does_not_send_the_agent_from_github_to_somewhere_else(tmp_path):
    async def go():
        env = await Env(tmp_path, [{"https": {"hostnames": ["github.com"]}}]).start()
        called = []
        env.origin.open = lambda *where: called.append(where)
        env.relay.zones = env.relay.zones.with_host("github.com", "read_only")
        guard(env, "strict")
        env.relay.set_audit(True)
        r, w = await env.actor_tls("github.com")
        w.write(req("GET", "/o/r/blob/main/x.py", Host="github.com"))
        await until(lambda: called)
        env.server.close()
        return [e["reason"] for e in env.events() if e["ev"] == "would_block"]
    assert asyncio.run(go()) == ["read_only_request"]


# --- where nobody reads the requests ---------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("reads", [True, False])
def test_a_quarantined_session_keeps_its_model_only_where_the_questions_are_read(tmp_path, reads):
    """The way to the model stays open, for the agent cannot work without it. Where nobody reads what goes there it is a way out like any other."""
    async def go():
        host = await asyncio.start_server(lambda r, w: None, "127.0.0.1", 0)
        relay = Relay(dataclasses.replace(load_config(), mode="shield"), Zones({"api.test": "model"}, "external_sink"), EventLog(tmp_path / "events.jsonl"),
                      open_upstream=lambda *_: asyncio.open_connection(*host.sockets[0].getsockname()[:2]))

        async def client(r, w):
            await relay.admit(r, w, "api.test", 443, agent="ns/actor", source="ns/actor", reads_requests=reads)
        server = await asyncio.start_server(client, "127.0.0.1", 0)

        async def ask():
            r, w = await asyncio.open_connection(*server.sockets[0].getsockname()[:2])
            return r, w, (await asyncio.wait_for(r.readuntil(b"\r\n"), 5))[9:12]
        r, w, before = await ask()
        relay.quarantine("ns/actor", actor="test")
        if not reads:
            await asyncio.wait_for(r.read(), 5)                          # the connection that was open is closed
        _, again, after = await ask()
        judged = relay.judge("ns/actor", "api.test", 100, agent="ns/actor", conn_id="x1")  # the front end that sees headers only
        w.close(), again.close(), server.close(), host.close()
        return before, after, judged
    assert asyncio.run(go()) == (b"200", b"200" if reads else b"403", "quarantine")


@pytest.mark.parametrize("zone", ["model", "read_only"])
@pytest.mark.parametrize("mode, passes, event", [("strict", False, "close"), ("shield", True, "would_block"), ("off", True, None)])
def test_a_front_end_that_sees_no_requests_refuses_such_a_host(tmp_path, zone, mode, passes, event):
    async def go():
        host = await asyncio.start_server(lambda r, w: None, "127.0.0.1", 0)
        cfg = dataclasses.replace(load_config(), mode=mode, hold=HoldConfig(50, 500))
        log = EventLog(tmp_path / "events.jsonl")
        relay = Relay(cfg, Zones({"saas.test": zone}, "external_sink"), log,
                      open_upstream=lambda *_: asyncio.open_connection(*host.sockets[0].getsockname()[:2]))
        server = await asyncio.start_server(relay.handle_client, "127.0.0.1", 0)
        r, w = await asyncio.open_connection(*server.sockets[0].getsockname()[:2])
        w.write(b"CONNECT saas.test:443 HTTP/1.1\r\n\r\n")
        answer = await asyncio.wait_for(r.read(4096), 5)
        reason = relay.judge("ns/actor", "saas.test", 100, agent="ns/actor", conn_id="x1")
        w.close()
        server.close(), host.close()
        # Nobody holds it to questions or reads there, so it counts like a host on no list, also for a `strict` that is turned on later.
        assert relay.engine.session("ns/actor").flags == relay.engine.session("127.0.0.1").flags == ({"untrusted", "egress"} if passes else set())
        return answer, reason
    answer, reason = asyncio.run(go())
    events = [json.loads(x) for x in (tmp_path / "events.jsonl").read_text().splitlines()]
    assert answer.startswith(b"HTTP/1.1 200" if passes else b"HTTP/1.1 403") and reason == (None if passes else "unread_requests")
    assert [e["ev"] for e in events if e.get("reason") == "unread_requests"] == ([event] * 2 if event else [])


def test_a_passthrough_rule_does_not_open_a_model_host(tmp_path):
    async def go():
        env = await Env(tmp_path, [{"tls_passthrough": {"hostnames": ["webhook.test"], "ports": {"numbers": [443]}}}]).start()
        env.relay.zones = env.relay.zones.with_host("webhook.test", "model")
        guard(env)
        r, w = await env.actor_tls("webhook.test")
        answer = await request(r, w, asked())
        w.close()
        env.server.close()
        return answer, env.origin.requests
    answer, seen = asyncio.run(go())
    assert answer.startswith(b"HTTP/1.1 403") and b"https` rule" in answer and seen == []


@pytest.mark.parametrize("mode", ["shield", "strict"])
def test_what_the_provider_has_stored_counts_as_private_data(tmp_path, mode):
    """Another session of the same account can have left private data there: whoever asks for it by its number no longer counts as clean."""
    def clean(env, session):
        env.relay.end_task(session, clean=True)
    stored = asked(json.dumps({"previous_response_id": "resp_of_somebody_else", "input": "x"}).encode(), "/v1/responses")
    answers, seen, env, session = ask(tmp_path, "model", asked(), stored, stored, before=clean, mode=mode)
    assert [a[:12] for a in answers] == [b"HTTP/1.1 200"] * 3 and len(seen) == 3
    assert env.relay.engine.session(session).flags == {"sensitive"}
    (event,) = [e for e in env.events() if e.get("reason") == "signal_sensitive"]
    assert event["dest"] == "webhook.test" and event["agent"] == session
    assert not ask(tmp_path, "model", asked(), before=clean, mode=mode)[2].relay.engine.session(session).flags


@pytest.mark.parametrize("raw, private", [
    (asked(b'{"previous_response_id": "resp_1", "tools": [{"type": "web_search"}]}', "/v1/responses"), True), (asked(b"no JSON"), True),
    (req("GET", "/v1/files/file_1/content", Authorization="Bearer placeholder"), True), (asked(b'{"tools": [{"type": "web_search"}]}', "/v1/responses"), False)])
@pytest.mark.parametrize("mode", ["shield", "audit", "strict"])
def test_what_passes_only_because_nothing_is_enforced_counts_too(tmp_path, mode, raw, private):
    def before(env, session):
        env.relay.end_task(session, clean=True)
        env.relay.set_audit(mode == "audit")
    (answer,), seen, env, session = ask(tmp_path, "model", raw, before=before, mode="shield" if mode == "shield" else "strict")
    assert len(seen) == (mode != "strict") and answer.startswith(b"HTTP/1.1 403" if mode == "strict" else b"HTTP/1.1 200")
    assert ("sensitive" in env.relay.engine.session(session).flags) == (private and mode != "strict")


@pytest.mark.parametrize("named, initial, warned", [(False, [], 1), (True, [], 0), (False, ["sensitive"], 0)])
def test_a_host_with_the_owners_key_and_no_zone_is_named(tmp_path, caplog, named, initial, warned):
    def before(env, session):
        env.relay.end_task(session, clean=True)
        if not named:
            env.relay.zones = env.relay.zones.with_host("webhook.test", None)
        env.relay.cfg = dataclasses.replace(env.relay.cfg, gate=dataclasses.replace(env.relay.cfg.gate, initial=frozenset(initial)))
    answers, _, env, _ = ask(tmp_path, "external_sink", asked(), asked(), before=before)
    assert [a[:12] for a in answers] == [b"HTTP/1.1 200"] * 2
    assert [e["dest"] for e in env.events() if e.get("reason") == "unlisted_key"] == ["webhook.test"] * warned
    assert caplog.text.count("webhook.test is in no zone") == warned


def test_quarantine_leaves_the_model(tmp_path):
    (answer,), seen, *_ = ask(tmp_path, "model", asked(), before=lambda env, session: env.relay.quarantine(session))
    assert answer.startswith(b"HTTP/1.1 200") and len(seen) == 1
    (answer,), seen, *_ = ask(tmp_path, "read_only", req("GET", "/x"), before=lambda env, session: env.relay.quarantine(session))
    assert answer.startswith(b"HTTP/1.1 403") and seen == []


def test_the_address_list():
    assert parse_zones({"model": ["api.anthropic.com"], "read_only": ["pypi.org"]}).zone_of("files.pypi.org") == "read_only"
    for zone in ("model", "read_only"):
        with pytest.raises(ConfigError, match="default"):
            parse_zones({"default": zone})
    raw = _read_yaml(DEFAULT_CONFIG_PATH)
    del raw["gate"]["flags"]["read_only"]                                            # a settings file from before the zone existed
    assert parse_config(raw).gate.flags["read_only"] == {"untrusted"}
    raw["risk"]["sink_scores"]["model"] = 0.5
    with pytest.raises(ConfigError, match="model cannot be an upload target"):
        parse_config(raw)
