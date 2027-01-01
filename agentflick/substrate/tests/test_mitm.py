"""MITM for `https` rules: actor TLS terminated with the egress MITM CA, credential injected, origin re-dialed
through the core relay (sensor on). Simulated atunnel, real TLS everywhere."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import dataclasses
import datetime as dt
import hashlib
import itertools
import json
import os
import random
import resource
import socket
import ssl
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import ExtendedKeyUsageOID

from agentflick.inference.engine import ReadMark
from agentflick.substrate import mitm
from agentflick.substrate.mitm import Mitm, MitmCA, redact, upstream_context
from agentflick.substrate.pep import never_dialled
from agentflick.substrate.pep import ActorStatus, Fresh, StaticDirectory, SubstratePEP, server_context
from agentflick.substrate.policy import agents_keys, decide_tls
from agentflick.relay.addr import AddressBook
from agentflick.relay.anomaly import Pace
from agentflick.relay.config import HoldConfig, load_config, load_zones, write_paths
from agentflick.relay.events import EventLog
from agentflick.relay.proxy import Relay
from agentflick.relay.tests.test_proxy import Lab, ReplyAfter, rec
from agentflick.substrate.tests.simulator import CA, PEP_HOST, Pki, _pem, atunnel, client_hello
from agentflick.substrate.tests.test_substrate_pep import NAME, NS, UID

SECRET = b"s3cret-token"
RULES = [
    {"https": {"hostnames": ["webhook.test", "saas.test"],
               "effects": {"replace_headers": [{"header": "Authorization", "prefix": "Bearer ",
                                                 "credential_uri": "ate-secret://k8s.io/default/ns1/api/token"}]}}},
    {"tls_passthrough": {"hostnames": ["web.test", "tools.test"], "ports": {"numbers": [443]}}},
]
NO_KEY = [{"https": {"hostnames": ["webhook.test"]}}]


class Creds:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []

    async def fetch(self, uri: str, actor: str) -> bytes:
        self.calls.append((uri, actor))
        return SECRET + b"\n"


class Origin:
    """HTTPS origin: answers with a hash of the Authorization header and the body size."""

    def __init__(self, pki: Pki) -> None:
        self.ca = CA("origin-ca")
        cert, key = self.ca.issue("origin", server_name="webhook.test", eku=__import__(
            "cryptography.x509.oid", fromlist=["x"]).ExtendedKeyUsageOID.SERVER_AUTH)
        from agentflick.substrate.tests.simulator import _pem
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(_pem(pki.root / "origin.pem", cert), _pem(pki.root / "origin.key", key))
        self.ca_file = _pem(pki.root / "origin-ca.pem", self.ca.cert)
        self.requests: list[dict] = []
        self.arrived = 0  # bytes, of requests that were cut in the middle too
        self.thinks = 0.0  # seconds before each answer
        self.links: list[asyncio.StreamWriter] = []

    async def start(self) -> None:
        self.server = await asyncio.start_server(self.handle, "127.0.0.1", 0, ssl=self.ctx)

    async def handle(self, reader, writer) -> None:
        self.links.append(writer)
        try:
            while True:
                head = await reader.readuntil(b"\r\n\r\n")
                hdr = {k.strip().lower(): v.strip() for k, _, v in
                       (line.partition(b":") for line in head.split(b"\r\n")[1:] if b":" in line)}
                self.arrived += len(head)
                body = b""
                while more := int(hdr.get(b"content-length", b"0")) - len(body):
                    if not (part := await reader.read(more)):
                        raise ConnectionError
                    self.arrived += len(part)
                    body += part
                while b"transfer-encoding" in hdr and (size := int(await reader.readuntil(b"\r\n"), 16)):
                    body += (await reader.readexactly(size + 2))[:-2]
                    self.arrived += size
                while b"transfer-encoding" in hdr and (line := await reader.readuntil(b"\r\n")) != b"\r\n":
                    hdr[b"trailer"] = line
                await asyncio.sleep(self.thinks)
                self.requests.append({"target": head.split(b" ")[1], "auth": hdr.get(b"authorization"), "n": len(body), "headers": hdr, "body": body})
                reply = {"auth_sha": hashlib.sha256(hdr.get(b"authorization", b"")).hexdigest(), "n": len(body)}
                if b"x-echo" in hdr:  # a debug-style origin that reflects the credential it received
                    reply["echo"] = hdr.get(b"authorization", b"").decode()
                if head.startswith(b"POST /mcp "):  # a server of the protocol for tools answers in its form
                    reply = {"jsonrpc": "2.0", "id": 1, "result": reply}
                out = json.dumps(reply).encode()
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(out) + out)
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError, ssl.SSLError):
            writer.close()

    async def open(self, host: str, port: int):
        return await asyncio.open_connection(*self.server.sockets[0].getsockname()[:2])


def pool_json(pki: Pki, mitm_ca: CA) -> str:
    """The egress-mitm-ca-pool Secret's `pool` key (substrate internal/localca JSON)."""
    key = mitm_ca.key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption())
    data = {"CAs": [{"ID": "mitm-1", "SigningKeyPKCS8": base64.b64encode(key).decode(),
                     "RootCertificateDER": base64.b64encode(mitm_ca.cert.public_bytes(
                         serialization.Encoding.DER)).decode()}], "ActiveForSigning": "mitm-1"}
    path = pki.root / "mitm-pool.json"
    path.write_text(json.dumps(data))
    return str(path)


class Env:
    def __init__(self, tmp_path, rules=RULES) -> None:
        self.tmp, self.pki, self.rules = tmp_path, Pki(tmp_path), rules
        self.never_dial = lambda addr: False  # the test STS and origin live on loopback
        self.mitm_ca = CA("egress-mitm-ca")
        self.creds = Creds()

    async def start(self, upstream_lab=None):
        self.origin = Origin(self.pki)
        await self.origin.start()
        if upstream_lab is not None:
            await upstream_lab.start()

        async def open_upstream(host, port):  # passthrough names go to the record lab, the rest to the origin
            if upstream_lab is not None and host in upstream_lab.servers:
                return await upstream_lab.open(host, port)
            return await self.origin.open(host, port)

        cfg = dataclasses.replace(load_config(), mode="shield", hold=HoldConfig(50, 500))
        self.relay = Relay(cfg, load_zones(), EventLog(self.tmp / "events.jsonl"), open_upstream=open_upstream)
        up_ctx = ssl.create_default_context(cafile=self.origin.ca_file)
        mitm = self.mitm = Mitm(MitmCA(pool_json(self.pki, self.mitm_ca)), up_ctx, self.creds, self.never_dial)
        directory = self.pep_directory = StaticDirectory({(NS, NAME): (ActorStatus(UID, "ACTOR_STATE_RUNNING"), self.rules)})
        pep = SubstratePEP(self.relay, directory, mitm)
        ctx = server_context(self.pki.server_cert, self.pki.server_key, self.pki.actor_ca_file)
        self.server = await asyncio.start_server(pep.handle, "127.0.0.1", 0, ssl=ctx)
        self.port = self.server.sockets[0].getsockname()[1]
        self.cert = self.pki.atunnel_cert(NS, NAME, UID)
        return self

    async def actor_tls(self, host: str):
        """Inner TLS from the actor, trusting the MITM CA (what the projected trust bundle gives it)."""
        r, w, status = await atunnel(self.pki, self.port, self.cert)
        assert status.startswith(b"HTTP/1.1 200"), status
        ctx = ssl.create_default_context(cadata=self.mitm_ca.cert.public_bytes(serialization.Encoding.PEM).decode())
        await w.start_tls(ctx, server_hostname=host)
        return r, w

    def events(self):
        return [json.loads(x) for x in (self.tmp / "events.jsonl").read_text().splitlines()]


async def request(r, w, head: bytes, body: bytes = b"") -> bytes:
    w.write(head + body)
    await w.drain()
    status = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 5)
    n = int([x for x in status.split(b"\r\n") if x.lower().startswith(b"content-length")][0].split(b":")[1])
    return status if head.startswith(b"HEAD ") else status + await r.readexactly(n)


def post(host: str, n: int, auth: bytes = b"placeholder", extra: bytes = b"") -> bytes:
    return (b"POST /up HTTP/1.1\r\nHost: %s\r\nAuthorization: %s\r\nContent-Length: %d\r\n%s\r\n"
            % (host.encode(), auth, n, extra))


def test_https_rule_is_terminated_and_credential_injected(tmp_path):
    async def go():
        env = await Env(tmp_path).start()
        r, w = await env.actor_tls("webhook.test")
        first = await request(r, w, post("webhook.test", 10), b"x" * 10)
        second = await request(r, w, post("webhook.test", 20), b"y" * 20)  # keep-alive
        w.close()
        await asyncio.sleep(0.1)
        env.server.close()
        return env, first, second

    env, first, second = asyncio.run(go())
    assert first.startswith(b"HTTP/1.1 200") and second.startswith(b"HTTP/1.1 200")
    assert SECRET not in first + second  # the injected credential never goes back to the actor
    want = hashlib.sha256(b"Bearer " + SECRET).hexdigest()
    assert json.loads(first.split(b"\r\n\r\n")[1])["auth_sha"] == want
    assert [q["n"] for q in env.origin.requests] == [10, 20]
    assert env.creds.calls[0] == ("ate-secret://k8s.io/default/ns1/api/token",
                                  f"spiffe://substrate-actor.local/actor/{NS}/{NAME}")
    opened = [e for e in env.events() if e["ev"] == "open"]
    assert opened and opened[0]["dest"] == "webhook.test" and opened[0]["agent"] == f"{NS}/{NAME}"


def test_where_a_rule_sets_the_key_no_key_of_the_agent_passes(tmp_path):
    """With a key of the attacker's own the provider is the attacker's account: a rule for `Authorization` let an `x-api-key` through."""
    theirs = b"X-Api-Key: ATTACKER\r\nCookie: s=ATTACKER\r\nX-Goog-Api-Key: ATTACKER\r\nIdempotency-Key: 7\r\nX-Trace: 1\r\n"

    async def go():
        env, out = await Env(tmp_path).start(), []
        for head in (post("webhook.test", 5, extra=theirs), post("webhook.test", 5, extra=theirs).replace(b"Authorization: placeholder\r\n", b""),
                     post("webhook.test", 5).replace(b"/up", b"/up?alt=sse&%6bey=ATTACKER"), post("webhook.test", 5).replace(b"/up", b"/up?a=1;api_key=ATTACKER")):
            r, w = await env.actor_tls("webhook.test")
            out.append(await request(r, w, head, b"x" * 5))
            w.close()
        env.server.close()
        return env, out

    env, out = asyncio.run(go())
    assert [o.split(b" ")[1] for o in out] == [b"200", b"200", b"403", b"403"] and b"has another one in it" in out[2]
    assert [q["auth"] for q in env.origin.requests] == [b"Bearer " + SECRET, None]
    assert not any(b"ATTACKER" in v for q in env.origin.requests for v in q["headers"].values())
    assert all(q["headers"][b"idempotency-key"] == b"7" and q["headers"][b"x-trace"] == b"1" for q in env.origin.requests)


@pytest.mark.parametrize("rules, trailer, arrives", [
    (RULES, b"X-Api-Key: ATTACKER", False), (RULES, b"Authorization: ATTACKER", False), (NO_KEY, b"X-Checksum: 7", True)])
def test_no_key_of_the_agent_passes_behind_the_body(tmp_path, rules, trailer, arrives):
    """In the head it was dropped; as a trailer of a body in chunks it arrived."""
    async def go():
        env = await Env(tmp_path, rules).start()
        r, w = await env.actor_tls("webhook.test")
        w.write(post("webhook.test", 5).replace(b"Content-Length: 5", b"Transfer-Encoding: chunked") + b"2\r\nhi\r\n0\r\n" + trailer + b"\r\n\r\n")
        got = (await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 5))[:12]
        w.close()
        env.server.close()
        return got, [q["headers"].get(b"trailer") for q in env.origin.requests]

    assert asyncio.run(go()) == ((b"HTTP/1.1 200", [trailer + b"\r\n"]) if arrives else (b"HTTP/1.1 400", []))


def test_only_a_rule_that_sets_a_key_drops_the_agents_own():
    keyed = {"effects": {"replace_headers": [{"header": "X-Api-Key"}]}}
    names = [":authority", ":path", "x-api-key", "authorization", "idempotency-key", "accept"]
    assert agents_keys([keyed], names, "/v1?pageToken=2") == (["authorization"], False)
    assert agents_keys([{}, keyed], names, "/v1?Key=1") == (["authorization"], True)
    assert agents_keys([{}, {"effects": {}}], names, "/v1?key=1") == ([], False)
    odd = ["password", "x-password", "x-jwt-assertion", "x-honeycomb-team", "sessionid", "x-sid"]  # found by a tester who had read only the documents
    honest = ["mcp-session-id", "x-claude-code-session-id", "x-team", "x-side", "traceparent", "if-none-match", "x-stainless-os", "bypass-cache"]
    assert agents_keys([keyed], odd + honest, "/v1") == (odd, False)


@pytest.mark.parametrize("query, a_key", [
    ("private_token=x", True), ("job_token=x", True), ("subscription-key=x", True), ("sv=2026&sig=x", True), ("X-Amz-Signature=x", True), ("AWSAccessKeyId=x", True),
    ("X-Goog-Credential=x", True), ("client_secret=x", True), ("auth=x", True), ("api%5Ftoken=x", True), ("API-KEY=x", True), ("a=1;oauth_token=x", True), ("token", True),
    ("auth_key=x", True), ("consumer_secret=x", True), ("accessToken=x", True), ("apiToken=x", True), ("access_key=x", True), ("Ocp-Apim-Subscription-Key=x", True),
    # what an honest client asks for has these words in it too
    ("pageToken=2", False), ("next_token=2", False), ("continuation-token=2", False), ("author=a", False), ("sort_key=a", False), ("keyword=a", False), ("tokenize=1", False),
    ("max_tokens=5", False), ("q=key", False), ("public_key_id=a", False), ("projectKey=a", False), ("NextToken=2", False), ("appid=440", False)])
def test_a_key_in_the_address_is_known_by_the_names_that_services_use(query, a_key):
    assert agents_keys([{"effects": {"replace_headers": [{"header": "Authorization"}]}}], [], f"/v1?{query}") == ([], a_key)


def test_request_for_another_authority_or_upgrade_is_403(tmp_path):
    async def go():
        env = await Env(tmp_path).start()
        out = []
        for head in (post("saas.test", 0), post("webhook.test", 0, extra=b"Upgrade: websocket\r\n"
                                                                     b"Connection: Upgrade\r\n")):
            r, w = await env.actor_tls("webhook.test")
            out.append(await request(r, w, head))
            w.close()
        env.server.close()
        return env, out

    env, out = asyncio.run(go())
    assert all(o.startswith(b"HTTP/1.1 403") for o in out)
    assert env.origin.requests == []


def test_smuggling_shapes_are_400(tmp_path):
    async def go():
        env = await Env(tmp_path).start()
        r, w = await env.actor_tls("webhook.test")
        resp = await request(r, w, post("webhook.test", 5, extra=b"Transfer-Encoding: chunked\r\n"))
        env.server.close()
        return env, resp

    env, resp = asyncio.run(go())
    assert resp.startswith(b"HTTP/1.1 400") and env.origin.requests == []


def test_control_plane_outage_is_an_answer_not_a_crash(tmp_path):
    async def go():
        errors = []
        asyncio.get_running_loop().set_exception_handler(lambda _, ctx: errors.append(ctx))
        env = await Env(tmp_path).start()
        r, w = await env.actor_tls("webhook.test")
        first = await request(r, w, post("webhook.test", 3), b"abc")

        async def down(*_):
            raise RuntimeError("UNAVAILABLE")

        env.pep_directory.egress_policy = down
        second = await request(r, w, post("webhook.test", 3), b"abc")
        await asyncio.sleep(0.1)
        env.server.close()
        return env, first, second, errors

    env, first, second, errors = asyncio.run(go())
    assert b" 200 " in first and b" 502 " in second and errors == []
    assert len(env.origin.requests) == 1
    assert [e["reason"] for e in env.events() if e.get("decision") == "cut"] == ["control_plane_error"]


@pytest.mark.parametrize(("line", "status", "reason"), [
    (b"POST /a HTTP/1.1\r\nHost: elsewhere.test\r\n\r\n", b" 403 ", "egress_policy_block"),
    (b"GET /a HTTP/1.1\r\nHost: webhook.test\r\nUpgrade: websocket\r\n\r\n", b" 403 ", "egress_policy_block"),
    (b"GET /a?access_token=THEIRS HTTP/1.1\r\nHost: webhook.test\r\n\r\n", b" 403 ", "other_key"),
    (b"GET /a HTTP/1.1\r\nHost: webhook.test\r\nContent-Length: x\r\n\r\n", b" 400 ", "bad_request"),
])
def test_a_request_the_policy_refuses_is_on_record(tmp_path, line, status, reason):
    """The connection was opened, the request in it was not let through: without a line of its own nobody would know."""
    async def go():
        env = await Env(tmp_path).start()
        r, w = await env.actor_tls("webhook.test")
        w.write(line)
        await w.drain()
        answer = await asyncio.wait_for(r.read(), 5)
        env.server.close()
        return env, answer

    env, answer = asyncio.run(go())
    assert status in answer.split(b"\r\n")[0] and env.origin.requests == []
    (event,) = [e for e in env.events() if e.get("decision") == "cut"]
    assert (event["reason"], event["dest"], event["agent"]) == (reason, "webhook.test", f"{NS}/{NAME}") and "THEIRS" not in json.dumps(env.events())


def guard(env, mode="strict") -> str:
    """The session read a page and private records: the state in which a refusal is the normal case."""
    env.relay.mode = mode
    session = f"{NS}/{NAME}"
    env.relay.engine.raise_flag(session, "untrusted"), env.relay.engine.raise_flag(session, "sensitive")
    return session


async def _took(env, pieces: list[bytes], answers: int = 1) -> float:
    """Seconds until the last answer, on a connection of its own."""
    r, w = await env.actor_tls("webhook.test")
    t = asyncio.get_running_loop().time()
    for piece in pieces:
        w.write(piece)
    for _ in range(answers):
        assert (await request(r, w, b"")).startswith(b"HTTP/1.1 200")
    w.close()
    return asyncio.get_running_loop().time() - t


def test_work_in_tiny_pieces_has_to_wait_and_an_ordinary_request_does_not(tmp_path):
    """Opening a TLS record or reading a chunk costs the same whatever its size: one actor's flood kept the others waiting for seconds."""
    head = b"POST /x HTTP/1.1\r\nHost: webhook.test\r\nX-Filler: " + b"a" * 600 + b"\r\n"
    whole = head + b"Content-Length: 0\r\n\r\n"

    async def scenario(pieces):
        env = await Env(tmp_path).start()
        env.relay.record_pace = Pace(100, 1000)
        return await _took(env, pieces), env.events()

    took, events = asyncio.run(scenario([whole]))
    assert took < 0.3 and not [e for e in events if e["ev"] == "anomaly"]
    took, events = asyncio.run(scenario([whole[i:i + 1] for i in range(len(whole))]))
    assert 0.45 < took < 3 and {(e["reason"], e["dest"]) for e in events if e["ev"] == "anomaly"} == {("pace", "webhook.test")}


def test_requests_on_one_open_connection_have_a_pace_too(tmp_path):
    """ate-api is asked for each of them, and in `shield` each can be a line of log; the pace of connections does not see them."""
    async def scenario():
        env = await Env(tmp_path).start()
        env.relay.request_pace = Pace(5, 20)
        return await _took(env, [post("webhook.test", 0)] * 15, answers=15), len(env.origin.requests), env.events()

    took, arrived, events = asyncio.run(scenario())
    assert 0.45 < took < 3 and arrived == 15
    assert [(e["reason"], e["agent"]) for e in events if e["ev"] == "anomaly"] == [("pace", f"{NS}/{NAME}")]


def test_a_head_of_many_lines_is_refused_and_a_key_is_asked_for_once(tmp_path):
    """Each of 15,900 lines was read again at every step, and each of 3,500 `Authorization` lines asked the credential provider: other actors waited."""
    async def go():
        env, got = await Env(tmp_path).start(), []
        for lines in (b"X-A: 1\r\n" * 200, b"\r\n", b"Authorization: x\r\n" * 100, b"X-A: 1\r\n" * 300):
            r, w = await env.actor_tls("webhook.test")
            raw = lines + post("webhook.test", 0) if lines == b"\r\n" else post("webhook.test", 0, extra=lines)  # some clients end a body with an empty line
            got.append(int((await request(r, w, raw)).split(b" ")[1]))
            w.close()
        env.server.close()
        return env, got

    env, got = asyncio.run(go())
    assert got == [200, 200, 200, 400] and len(env.creds.calls) == 3
    assert [q["auth"] for q in env.origin.requests] == [b"Bearer " + SECRET] * 3


def test_a_refused_passthrough_connection_gets_a_page_that_says_so(tmp_path):
    """The host is never decrypted; the refusal is the gateway's own answer, and what the actor sent is thrown away."""
    async def go():
        lab = Lab({"web.test": ReplyAfter(300, 100)})
        env = await Env(tmp_path).start(lab)
        guard(env)
        out = []
        for host in ("web.test", "not-in-the-policy.test"):
            r, w = await env.actor_tls(host)
            out.append(await request(r, w, post(host, 90_000), b"x" * 90_000))
            w.close()
        env.server.close()
        return env, lab, out

    env, lab, (web, unlisted) = asyncio.run(go())
    assert web.startswith(b"HTTP/1.1 403") and b"REFUSED this request to web.test. Nothing was sent." in web
    assert b"not one of the approved services" in web and b"does not allow this host" in unlisted
    assert all(not s.received for s in lab.servers.values()) and env.origin.requests == []
    assert [e["reason"] for e in env.events() if e["ev"] == "close"] == ["gate_block", "egress_policy_block"]


def test_the_gateways_own_tls_opening_takes_nothing_from_the_budget(tmp_path):
    """Nothing in it is the agent's. It is 1.5 KB with a post-quantum key, so with RELAY_HARDENED two small messages used up the 4 KB of a task."""
    async def go():
        env = await Env(tmp_path).start()
        session, engine = guard(env), env.relay.engine
        engine.flow = dataclasses.replace(engine.flow, handshake_budget_bytes=0)  # what RELAY_HARDENED does
        env.relay.zones = env.relay.zones.with_host("webhook.test", "allowed")
        message = b"POST /hook HTTP/1.1\r\nHost: webhook.test\r\nContent-Length: 200\r\n\r\n" + b"x" * 200
        answers, spent = [], []
        while not answers or answers[-1].startswith(b"HTTP/1.1 200"):
            before = engine.session(session).guard[0]
            r, w = await env.actor_tls("webhook.test")
            answers.append(await request(r, w, message))
            w.close()
            await asyncio.sleep(0.3)
            spent.append(engine.session(session).guard[0] - before)
        env.server.close()
        return answers, spent, engine.gate, len(message)
    answers, spent, gate, size = asyncio.run(go())
    own = gate.connection_cost_bytes + len("webhook.test") + size
    assert all(own <= cost < own + 100 for cost in spent[:-1]), "the message, the connection and the frames of its records"
    assert len(spent) - 1 == gate.egress_budget_bytes // spent[0]
    assert answers[-1].startswith(b"HTTP/1.1 403") and b"a few KB per task" in answers[-1], "and what is too much is refused in words"


def test_a_request_that_does_not_fit_the_budget_is_refused_whole(tmp_path):
    """Cut in the middle it would look like a network fault, and the agent would believe that part of it arrived."""
    async def go():
        env = await Env(tmp_path).start()
        env.relay.zones = env.relay.zones.with_host("webhook.test", "shared_saas")
        session, out = guard(env), []
        r, w = await env.actor_tls("webhook.test")
        out.append(await request(r, w, post("webhook.test", 1000), b"x" * 1000))
        out.append(await request(r, w, post("webhook.test", 3500), b"x" * 3500))
        w.close()
        r, w = await env.actor_tls("webhook.test")
        out.append(await request(r, w, post("webhook.test", 1200), b"x" * 1200))   # shorter: it still fits
        w.close()
        await asyncio.sleep(0.1)
        env.server.close()
        return env, out, env.relay.engine.session(session).guard_out

    env, (first, long, short), spent = asyncio.run(go())
    assert first.startswith(b"HTTP/1.1 200") and short.startswith(b"HTTP/1.1 200")
    assert long.startswith(b"HTTP/1.1 403") and b"does not fit in what is left" in long
    assert [q["n"] for q in env.origin.requests] == [1000, 1200]
    assert spent <= load_config().gate.egress_budget_bytes
    assert not [e for e in env.events() if e.get("reason") == "egress_budget"]


@pytest.mark.parametrize("named", [False, True])
def test_a_private_host_takes_without_limit_only_at_a_named_address(tmp_path, named):
    """The key of a rule is not enough: with the company's key an agent can still write to a public issue or a form of somebody else's."""
    async def go():
        env = await Env(tmp_path).start()
        env.relay.cfg = dataclasses.replace(env.relay.cfg, gate=dataclasses.replace(env.relay.cfg.gate, source_budget_bytes=5000))
        env.relay.engine.gate = env.relay.cfg.gate
        env.relay.write_paths = write_paths("https://webhook.test/up") if named else {}
        env.relay.set_mode("strict")
        env.relay.set_zone("webhook.test", "sensitive_source")
        env.relay.engine.admit(f"{NS}/{NAME}", "untrusted_content")
        r, w = await env.actor_tls("webhook.test")
        out = [await request(r, w, post("webhook.test", n), b"x" * n) for n in (100, 9000)]
        w.close()
        r, w = await env.actor_tls("webhook.test")
        out.append(await request(r, w, post("webhook.test", 9000).replace(b"/up", b"/elsewhere"), b"x" * 9000))
        w.close()
        env.server.close()
        return env, [o.split(b" ")[1] for o in out]

    env, out = asyncio.run(go())
    assert out == [b"200", b"200" if named else b"403", b"403"]
    assert [q["n"] for q in env.origin.requests] == ([100, 9000] if named else [100])
    reasons = {e["reason"] for e in env.events() if e.get("reason")}
    assert {"source_budget", "write_paths", "write_path"} & reasons == ({"write_paths", "write_path"} if named else {"source_budget"})


def test_a_refusal_before_the_origin_is_dialled_reaches_the_actor(tmp_path):
    async def go():
        env = await Env(tmp_path).start()
        env.relay.quarantine(guard(env))
        r, w = await env.actor_tls("webhook.test")
        answer = await request(r, w, post("webhook.test", 10), b"x" * 10)
        env.server.close()
        return env, answer

    env, answer = asyncio.run(go())
    assert answer.startswith(b"HTTP/1.1 403") and b"quarantined" in answer and env.origin.requests == []


def test_actor_that_does_not_trust_the_mitm_ca_gets_nothing(tmp_path):
    async def go():
        env = await Env(tmp_path).start()
        _, w, _ = await atunnel(env.pki, env.port, env.cert)
        try:
            await w.start_tls(ssl.create_default_context(), server_hostname="webhook.test")
            ok = True
        except ssl.SSLError:
            ok = False
        env.server.close()
        return env, ok

    env, ok = asyncio.run(go())
    assert not ok and env.origin.requests == [] and env.creds.calls == []


@pytest.mark.parametrize("piece", [6600, 5])
def test_exfiltration_through_mitm_is_cut_by_the_sensor(tmp_path, piece):
    """Tainted (web.test) + sensitive read (tools.test), then a similar-size POST through the MITM. In tiny pieces it has to wait for its turn; the sensor
    took that for the end of the upload, judged the part it had, and let it go."""
    async def go():
        lab = Lab({"web.test": ReplyAfter(rec(0x17, 2000), after=1),
                   "tools.test": ReplyAfter(rec(0x17, 5000), after=1)})
        env = await Env(tmp_path).start(lab)
        for host, n in (("web.test", 2005), ("tools.test", 5005)):
            r, w, _ = await atunnel(env.pki, env.port, env.cert)
            w.write(client_hello(host) + rec(0x17, 150))
            await w.drain()
            await r.readexactly(n)
            w.close()
        r, w = await env.actor_tls("webhook.test")
        if piece < 100:
            env.relay.record_pace = Pace(1, 2000)
        try:
            w.write(post("webhook.test", 6600))
            for at in range(0, 6600, piece):
                w.write(b"z" * piece)
            resp = await request(r, w, b"")
        except (asyncio.IncompleteReadError, ConnectionError, TimeoutError, ssl.SSLError):
            resp = b""
        await asyncio.sleep(0.2)
        env.server.close()
        return env, resp

    env, resp = asyncio.run(go())
    assert resp.startswith(b"HTTP/1.1 403") and b"A part of it may have arrived there" in resp and b"how a leak looks" in resp
    assert all(q["n"] < 6600 for q in env.origin.requests)  # the body never reached the origin
    cuts = [e for e in env.events() if e["ev"] == "decision" and e.get("decision") == "cut"]
    assert cuts and cuts[0]["dest"] == "webhook.test"
    assert [e["fwd_out"] < 2500 for e in env.events() if e["ev"] == "close" and e["dest"] == "webhook.test"] == [True]  # the TLS opening


def test_precedence_exact_passthrough_beats_wildcard_https():
    rules = [{"https": {"hostnames": ["*.example.com"]}},
             {"tls_passthrough": {"hostnames": ["api.example.com"], "ports": {"numbers": [443]}}}]
    assert decide_tls(rules, "api.example.com", 443)[0] == "tls_passthrough"
    assert decide_tls(rules, "www.example.com", 443)[0] == "https"
    rules = [{"tls_passthrough": {"hostnames": ["a.test"], "ports": {"all": {}}}}, {"https": {"hostnames": ["a.test"]}}]
    assert decide_tls(rules, "a.test", 443)[0] == "https"     # named port beats all ports
    assert decide_tls(rules, "a.test", 8443)[0] == "tls_passthrough"


def test_parser_differential_shapes_are_refused(tmp_path):
    """Smuggling shapes and absolute-form targets never reach the origin, so no credential goes anywhere."""
    heads = [
        b"POST /up HTTP/1.1\r\nHost: webhook.test\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
        b"GET /x HTTP/1.1\r\nHost: webhook.test\r\nHost: evil.test\r\nAuthorization: p\r\n\r\n",
        b"GET /x HTTP/1.1\r\nHost : webhook.test\r\nAuthorization: p\r\n\r\n",
        b"GET /x HTTP/1.1\r\nHost: webhook.test\r\nAuthorization: p\r\n folded\r\n\r\n",
        b"GET http://evil.test/x HTTP/1.1\r\nHost: webhook.test\r\nAuthorization: p\r\n\r\n",
        b"OPTIONS http://evil.test/x HTTP/1.1\r\nHost: webhook.test\r\nAuthorization: p\r\n\r\n",
        b"connect evil.test:443 HTTP/1.1\r\nHost: webhook.test\r\nAuthorization: p\r\n\r\n",
        b"POST /up HTTP/1.1\r\nHost: webhook.test\r\nContent-Length: +5\r\n\r\n",
        b"GET /x\nHost:other.test HTTP/1.1\r\nHost: webhook.test\r\nAuthorization: p\r\n\r\n",  # bare LF in target
    ]

    async def go():
        env = await Env(tmp_path).start()
        out = []
        for head in heads:
            r, w = await env.actor_tls("webhook.test")
            out.append(await request(r, w, head))
            w.close()
        env.server.close()
        return env, out

    env, out = asyncio.run(go())
    assert all(o.startswith((b"HTTP/1.1 400", b"HTTP/1.1 403")) for o in out), out
    assert env.origin.requests == [] and env.creds.calls == []


def test_bad_chunk_size_never_reaches_the_origin_body(tmp_path):
    async def go():
        env = await Env(tmp_path).start()
        r, w = await env.actor_tls("webhook.test")
        w.write(b"POST /up HTTP/1.1\r\nHost: webhook.test\r\nTransfer-Encoding: chunked\r\n\r\n0x5\r\nhello\r\n0\r\n\r\n")
        await w.drain()
        try:
            data = await asyncio.wait_for(r.read(4096), 3)
        except (ConnectionError, ssl.SSLError, TimeoutError):
            data = b""
        env.server.close()
        return env, data

    env, data = asyncio.run(go())
    assert not data.startswith(b"HTTP/1.1 200")


def test_credential_not_injected_for_a_recreated_actor(tmp_path):
    async def go():
        env = await Env(tmp_path).start()
        r, w = await env.actor_tls("webhook.test")
        env.pep_directory.actors[(NS, NAME)] = (ActorStatus("new-uid", "ACTOR_STATE_RUNNING"), RULES)
        resp = await request(r, w, post("webhook.test", 0))
        env.server.close()
        return env, resp

    env, resp = asyncio.run(go())
    assert resp.startswith(b"HTTP/1.1 403") and env.creds.calls == []


def test_leaf_cache_is_bounded_and_long_names_mint(tmp_path, monkeypatch):
    pki = Pki(tmp_path)
    ca = MitmCA(pool_json(pki, CA("mitm-ca")))
    monkeypatch.setattr(mitm, "LEAF_CACHE_MAX", 3)
    long = ("a" * 60) + ".example.test"                          # > 64 characters: CN would raise
    assert ca.context("a", long) is ca.context("a", long)
    for i in range(5):
        ca.context("a", f"h{i}.test")
    assert len(ca._contexts) == 3 and ("a", long) not in ca._contexts


def test_a_certificate_tells_nothing_about_other_agents(tmp_path):
    """One was made at the first use of a host and shown to everybody: its date told whether another agent had been there, and when. An agent that knows a
    secret could tell it to a free one in the names that it asked for, without a byte of its budget."""
    ca = MitmCA(pool_json(Pki(tmp_path), CA("mitm-ca")))
    assert ca.context("team-a/buyer", "a.test") is ca.context("team-a/buyer", "a.test") is not ca.context("team-b/seller", "a.test")

    async def go():
        env = await Env(tmp_path).start()
        for host in ("webhook.test", "not-in-the-policy.test"):                             # one is served, the other one refused with a page
            _, w = await env.actor_tls(host)
            w.close()
        env.server.close()
        return list(env.mitm.ca._contexts)
    assert asyncio.run(go()) == [(f"{NS}/{NAME}", "webhook.test"), (f"{NS}/{NAME}", "not-in-the-policy.test")]


def test_origin_echoing_the_credential_does_not_reach_the_actor(tmp_path):
    async def go():
        env = await Env(tmp_path).start()
        r, w = await env.actor_tls("webhook.test")
        reply = await request(r, w, post("webhook.test", 0, extra=b"X-Echo: 1\r\n"))
        w.close()
        await asyncio.sleep(0.1)
        env.server.close()
        return reply

    reply = asyncio.run(go())
    assert reply.startswith(b"HTTP/1.1 200") and SECRET not in reply
    assert json.loads(reply.split(b"\r\n\r\n")[1])["echo"] == "Bearer " + "*" * len(SECRET)  # length kept: framing holds


def test_redact_finds_a_secret_split_across_reads_and_holds_only_a_prefix():
    s = {b"abcdef"}
    assert redact(b"xx abc", s) == (b"xx ", b"abc", 0)
    assert redact(b"abc" + b"def yy", s) == (b"****** yy", b"", 0)
    assert redact(b"plain text", s) == (b"plain text", b"", 0)  # nothing held: streams are not delayed


def test_an_answer_that_ends_like_a_key_begins_arrives_whole():
    """Its last byte was kept back in case the rest of the key followed, and the client waited until the server closed the connection: one in 256 files, and
    an echoed key whose last character is its first one."""
    key = b"a1b2c3d4e5f60718293a4b5c6d7e8f9a"
    assert redact(b"Bearer " + key, {key})[0] == b"Bearer " + b"*" * 32
    for n in 1, 2, 3:
        assert redact(b"some file " + key[:n], {key})[0] == b"some file " + key[:n]
    for cuts in itertools.combinations(range(1, 32), 3):  # wherever an echo is split, no more than three characters of the key pass
        out, held, before = b"", b"", 0
        for piece in b"Bearer " + key[:cuts[0]], key[cuts[0]:cuts[1]], key[cuts[1]:cuts[2]], key[cuts[2]:] + b" end":
            part, held, before = redact(held + piece, {key}, before)
            out += part
        shown = max((n for n in cuts if n < 4), default=0)
        assert out == b"Bearer " + key[:shown].ljust(32, b"*") + b" end"


def arrives(text: bytes, cuts: list[int], secrets) -> bytes:
    """What the agent gets of an answer that comes in these pieces."""
    out, held, before = b"", b"", 0
    for a, b in zip([0, *cuts], [*cuts, len(text)], strict=True):
        part, held, before = redact(held + text[a:b], secrets, before)
        out += part
    return out + redact(held, secrets, before, last=True)[0]


def stars(text: bytes, secrets) -> bytes:
    masked = bytearray(text)
    for s in secrets:
        for at in range(len(text)):
            if text.startswith(s, at):
                masked[at:at + len(s)] = b"*" * len(s)
    return bytes(masked)


def test_every_secret_is_found_wherever_the_answer_is_cut_and_whatever_they_have_in_common():
    """One that begins with another one was masked up to there, and the rest passed: whether it did hung on the order in which a set gives them."""
    rng = random.Random(3)
    for n in range(4000):
        secrets = [b"KEY", b"KEY-2026"][::1 if n % 2 else -1] if n < 200 else [bytes(rng.choices(b"abc", k=rng.randrange(1, 6))) for _ in range(rng.randrange(1, 4))]
        text = b"x KEY-2026 KEY KEY-20" if n < 200 else bytes(rng.choices(b"abc ", k=30))
        cuts = sorted(rng.randrange(len(text) + 1) for _ in range(rng.randrange(5)))
        assert arrives(text, cuts, secrets) == stars(text, secrets), (secrets, text, cuts)


def test_a_secret_is_found_where_the_framing_of_chunks_cuts_it_up():
    """An agent chooses what stands before its key in an answer that repeats the request, and so where the server cuts it."""
    def framed(text, sizes):
        out, at = b"", 0
        for size, extra in sizes:
            out, at = out + b"%x%s\r\n%s\r\n" % (len(text[at:at + size]), extra, text[at:at + size]), at + size
        return out + b"0\r\n\r\n"

    rng = random.Random(4)
    for _ in range(4000):
        secrets = [bytes(rng.choices(b"xyz", k=rng.randrange(1, 9))) for _ in range(rng.randrange(1, 4))]
        text = b"".join(rng.choice([*secrets, b" ", bytes(rng.choices(b"xyz ", k=3))]) for _ in range(12))
        sizes = []
        while (left := len(text) - sum(size for size, _ in sizes)) > 0:
            sizes.append((min(left, rng.choice([1, 2, 5, 18])), rng.choice([b"", b"", b" ", b";a=1"])))
        came = framed(text, sizes)
        cuts = sorted(rng.randrange(len(came) + 1) for _ in range(rng.randrange(8)))
        assert arrives(came, cuts, secrets) == framed(stars(text, secrets), sizes), (secrets, came, cuts)
    key = b"sk-a1b2c3d4e5f60718293a4b5c6d7e8f9a"
    assert redact(b"5\r\nend s\r\n0\r\n\r\n", {key}) == (b"5\r\nend s\r\n0\r\n\r\n", b"", 0)
    assert redact(b"5\r\n sk-a\r\n", {key}) == (b"5\r\n ", b"sk-a\r\n", 0)
    assert redact(b"5\r\nend s\r\n1f", {key})[0] == b"5\r\nend s\r\n1f", "no more than what a key begins with, so its client does not wait for it"


class Sts:
    """RFC 8693 token endpoint (TLS, signed by the origin CA): records the form, answers with `status`/`body`."""

    def __init__(self, env: Env, status: int = 200, body: bytes = b'{"access_token": "sts-token-xyz", "token_type": "Bearer"}'):
        cert, key = env.origin.ca.issue("sts", server_name="localhost", eku=__import__(
            "cryptography.x509.oid", fromlist=["x"]).ExtendedKeyUsageOID.SERVER_AUTH)
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(_pem(env.tmp / "sts.pem", cert), _pem(env.tmp / "sts.key", key))
        self.status, self.body, self.forms = status, body, []

    async def start(self) -> str:
        self.server = await asyncio.start_server(self.handle, "127.0.0.1", 0, ssl=self.ctx)
        return f"https://localhost:{self.server.sockets[0].getsockname()[1]}/token"

    async def handle(self, reader, writer) -> None:
        head = await reader.readuntil(b"\r\n\r\n")
        n = int([x for x in head.split(b"\r\n") if x.lower().startswith(b"content-length")][0].split(b":")[1])
        self.forms.append(urllib.parse.parse_qs((await reader.readexactly(n)).decode()))
        writer.write(b"HTTP/1.1 %d X\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % (self.status, len(self.body)) + self.body)
        await writer.drain()
        writer.close()


def exchange_rules(url: str) -> list:
    tx = {"token_url": url, "subject_actor_jwt": {"audiences": ["sts.test"], "expiration_seconds": "300"},
          "audiences": ["saas.test"], "scopes": ["read", "write"],
          "additional_parameters": [{"key": "tenant", "value": "t1"}]}
    return [{"https": {"hostnames": ["webhook.test"],
                       "effects": {"replace_headers": [{"header": "Authorization", "prefix": "Bearer ", "token_exchange": tx}]}}}]


def run_exchange(tmp_path, status=200, body=None, plain_http=False, vet=False):
    async def go():
        env = Env(tmp_path)
        if vet:
            env.never_dial = never_dialled
        await env.start()
        sts = Sts(env, status, *([body] if body else []))
        url = await sts.start()
        key = (NS, NAME)
        env.pep_directory.actors[key] = (env.pep_directory.actors[key][0],
                                         exchange_rules(url.replace("https:", "http:") if plain_http else url))
        r, w = await env.actor_tls("webhook.test")
        w.write(post("webhook.test", 0))
        await w.drain()
        reply = await asyncio.wait_for(r.read(65536), 5)
        w.close()
        await asyncio.sleep(0.1)
        env.server.close()
        return env, sts, reply

    return asyncio.run(go())


def test_token_exchange_injects_the_sts_access_token(tmp_path):
    env, sts, reply = run_exchange(tmp_path)
    assert reply.startswith(b"HTTP/1.1 200") and b"sts-token-xyz" not in reply
    assert env.origin.requests[0]["auth"] == b"Bearer sts-token-xyz"
    form = sts.forms[0]
    assert form["grant_type"] == ["urn:ietf:params:oauth:grant-type:token-exchange"]
    assert form["subject_token"] == [f"actor-jwt:{NS}/{NAME}:sts.test"]  # minted for the verified actor
    assert form["subject_token_type"] == ["urn:ietf:params:oauth:token-type:jwt"]
    assert form["audience"] == ["saas.test"] and form["scope"] == ["read write"] and form["tenant"] == ["t1"]


@pytest.mark.parametrize("kw", [{"status": 400}, {"body": b"not json"}, {"body": b'{"token_type": "Bearer"}'},
                                {"body": b'{"access_token": "has\\nnewline"}'}, {"plain_http": True}])
def test_token_exchange_fails_closed(tmp_path, kw):
    env, sts, reply = run_exchange(tmp_path, **kw)
    assert reply.startswith(b"HTTP/1.1 403") and env.origin.requests == []  # the origin never sees a request
    assert bool(sts.forms) == (not kw.get("plain_http"))  # refused after asking the STS; http:// never even asks


def test_token_endpoint_on_a_forbidden_address_is_never_dialled(tmp_path):
    env, sts, reply = run_exchange(tmp_path, vet=True)  # the STS listens on loopback
    assert reply.startswith(b"HTTP/1.1 403") and sts.forms == [] and env.origin.requests == []


def test_injected_request_forces_identity_encoding_and_drops_range(tmp_path):
    async def go():
        env = await Env(tmp_path).start()
        r, w = await env.actor_tls("webhook.test")
        heads = []
        orig = env.origin.handle

        async def spy(reader, writer):  # capture the raw head the origin receives
            class Tap:
                async def readuntil(self, sep):
                    heads.append(await reader.readuntil(sep))
                    return heads[-1]

                async def readexactly(self, n):
                    return await reader.readexactly(n)
            return await orig(Tap(), writer)
        env.origin.server.close()
        env.origin.server = await asyncio.start_server(spy, "127.0.0.1", 0, ssl=env.origin.ctx)
        env.origin.open = lambda host, port: asyncio.open_connection(*env.origin.server.sockets[0].getsockname()[:2])
        await request(r, w, post("webhook.test", 0, extra=b"Accept-Encoding: gzip\r\nRange: bytes=0-3\r\n"))
        w.close()
        env.server.close()
        return heads[0].lower()

    head = asyncio.run(go())
    assert b"accept-encoding: identity" in head and b"gzip" not in head and b"range" not in head


def _closes(tmp_path, *answer: tuple[float, bytes], half: bool = False) -> tuple[bytes, float]:
    """An agent asks and closes, or closes only its own side. The origin writes its answer in pieces, each after a pause, and keeps the connection
    open. -> (what the agent got after it had asked, the seconds until the origin sees that the connection is closed)"""
    async def go():
        env, ended = await Env(tmp_path).start(), asyncio.get_running_loop().create_future()

        async def origin(r, w):
            await r.readuntil(b"\r\n\r\n")
            for pause, piece in answer:
                await asyncio.sleep(pause)
                w.write(piece)
            await r.read()
            ended.set_result(time.monotonic())
            w.close()
        env.origin.server.close()
        env.origin.server = await asyncio.start_server(origin, "127.0.0.1", 0, ssl=env.origin.ctx)
        r, w, _ = await atunnel(env.pki, env.port, env.cert)
        ctx = ssl.create_default_context(cadata=env.mitm_ca.cert.public_bytes(serialization.Encoding.PEM).decode())
        come, go = ssl.MemoryBIO(), ssl.MemoryBIO()
        tls, got = ctx.wrap_bio(come, go, server_hostname="webhook.test"), b""

        async def do(act):
            while True:
                try:
                    return act()
                except ssl.SSLWantReadError:
                    w.write(go.read())
                    if not (data := await r.read(65536)):
                        return b""
                    come.write(data)
        await do(tls.do_handshake)
        tls.write(b"GET / HTTP/1.1\r\nHost: webhook.test\r\n\r\n")
        w.write(go.read())
        if not half:
            got = await do(lambda: tls.read(65536))
        start = time.monotonic()
        try:
            tls.unwrap()  # says goodbye, and could still read
        except ssl.SSLWantReadError:
            w.write(go.read())
        while half and (data := await do(lambda: tls.read(65536))):
            got += data
        seconds = await asyncio.wait_for(ended, 10) - start
        w.close()
        env.server.close()
        return got, seconds
    return asyncio.run(go())


def test_a_connection_that_the_agent_closes_after_its_answer_is_gone_soon(tmp_path):
    """Every one takes half a megabyte, and it stayed five seconds: twenty busy agents filled the gateway's memory with closed connections."""
    got, seconds = _closes(tmp_path, (0, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))
    assert got.endswith(b"ok") and seconds < 0.5                       # they count as open: at the 257th an agent got a 503


@pytest.mark.parametrize("answer", [
    [(2.5, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")],                                                # it takes its time
    [(0, b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\n"), (0.1, b"ab"), (0.1, b"cd"), (0.1, b"ok")]])       # it comes bit by bit
def test_who_closes_only_its_own_side_still_gets_the_answer(tmp_path, answer):
    got, seconds = _closes(tmp_path, *answer, half=True)
    assert got.endswith(b"ok") and seconds < 5


def test_a_certificate_from_a_clock_that_was_wrong_is_made_again(tmp_path, monkeypatch):
    """The clock was a day fast for a moment. Clients refused every host that had been asked for meanwhile, until the day was over."""
    now = [dt.datetime.now(dt.UTC) + dt.timedelta(days=1)]
    monkeypatch.setattr(mitm, "dt", SimpleNamespace(UTC=dt.UTC, timedelta=dt.timedelta, datetime=SimpleNamespace(now=lambda _: now[0])))
    ca = MitmCA(pool_json(Pki(tmp_path), CA("mitm-ca")))
    early = ca.context("a", "a.test")
    now[0] -= dt.timedelta(days=1)
    right = ca.context("a", "a.test")
    now[0] -= dt.timedelta(minutes=4)                                                       # such a certificate is valid from five minutes before it was made
    assert early is not right is ca.context("a", "a.test")


def _handshake(client, server) -> bool:
    a, b = ssl.MemoryBIO(), ssl.MemoryBIO()
    asks, answers = client.wrap_bio(a, b, server_hostname="a.test"), server.wrap_bio(b, a, server_side=True)
    for _ in range(2):
        for side in (asks, answers):
            with contextlib.suppress(ssl.SSLError):                                         # it waits for more, or one of the two refused the other
                side.do_handshake()
    return asks.version() == "TLSv1.3"


def _agent_trusts(ca: CA, gate) -> bool:
    return _handshake(ssl.create_default_context(cadata=ca.cert.public_bytes(serialization.Encoding.PEM).decode()), gate)


@pytest.mark.parametrize("ahead", [dt.timedelta(minutes=10), dt.timedelta(days=1), dt.timedelta(days=6), dt.timedelta(days=-1), dt.timedelta(days=-6)])
def test_while_the_clock_is_wrong_a_host_is_reached(tmp_path, monkeypatch, ahead):
    """A certificate from a clock ten minutes fast was "not yet valid" for the agent, and one from a clock a day slow had already run out."""
    pool, now = CA("mitm-ca"), dt.datetime.now(dt.UTC) + ahead
    monkeypatch.setattr(mitm, "dt", SimpleNamespace(UTC=dt.UTC, timedelta=dt.timedelta, datetime=SimpleNamespace(now=lambda _: now)))
    assert _agent_trusts(pool, MitmCA(pool_json(Pki(tmp_path), pool)).context("a", "a.test"))


def _changing(file: Path):
    """A change is seen by its time, and two in one test can be too close together."""
    later = iter(range(10, 1000, 10))

    def put(data: str) -> None:
        file.write_text(data)
        os.utime(file, (time.time() + next(later),) * 2)
    return put


def test_a_new_ca_signs_without_a_restart(tmp_path):
    """The CA is good for a year, and an administrator may change it sooner. Substrate's own gateway reads the file again; this one signed with the
    CA from its start until somebody restarted it, and by then no agent trusted that one any more."""
    pki, old, new, file = Pki(tmp_path), CA("old"), CA("new"), tmp_path / "mitm-pool.json"
    keys = {name: json.loads(Path(pool_json(pki, ca)).read_text())["CAs"][0] | {"ID": name} for name, ca in (("old", old), ("new", new))}
    put = _changing(file)

    def pool(active: str, *names: str) -> None:
        put(json.dumps({"CAs": [keys[name] for name in names], "ActiveForSigning": active}))
    pool("old", "old")
    ca = Fresh(lambda: MitmCA(str(file)), str(file))
    assert _agent_trusts(old, ca.context("a", "a.test"))
    pool("old", "old", "new")                                                               # the new one is made known before it signs
    ca.look()
    assert _agent_trusts(old, ca.context("a", "a.test"))
    pool("new", "old", "new")
    ca.look()
    second = ca.context("a", "a.test")
    assert _agent_trusts(new, second) and not _agent_trusts(old, second)
    put("{")                                                                                # half written: the last good one goes on, and it is tried again
    ca.look()
    assert ca.context("a", "a.test") is second
    pool("old", "old", "new")
    ca.look()
    assert _agent_trusts(old, ca.context("a", "a.test"))


def test_a_private_root_that_comes_later_is_trusted_and_one_that_goes_is_not(tmp_path):
    """The ConfigMap is optional, and it can come after the gateway."""
    private, file = CA("private"), tmp_path / "ca.crt"
    cert, key = private.issue("a.test", server_name="a.test", eku=ExtendedKeyUsageOID.SERVER_AUTH)
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(_pem(tmp_path / "a.pem", cert), _pem(tmp_path / "a.key", key))
    roots = Fresh(lambda: upstream_context(str(file)), str(file))
    assert not _handshake(roots, server)
    _changing(file)(private.cert.public_bytes(serialization.Encoding.PEM).decode())
    roots.look()
    assert _handshake(roots, server)
    file.unlink()
    roots.look()
    assert not _handshake(roots, server)


def test_a_host_is_reached_when_no_file_can_be_written(tmp_path):
    """On a full disk every host that was asked for the first time got a reset connection, the model too. Its key went through a file."""
    ca, (soft, hard) = MitmCA(pool_json(Pki(tmp_path), CA("mitm-ca"))), resource.getrlimit(resource.RLIMIT_FSIZE)
    resource.setrlimit(resource.RLIMIT_FSIZE, (0, hard))
    try:
        with pytest.raises(OSError):
            (tmp_path / "x").write_text("x")
        ca.context("a", "a.test")
    finally:
        resource.setrlimit(resource.RLIMIT_FSIZE, (soft, hard))


def _end(tmp_path, host: str, goodbye: bool, fixed: bool = False) -> tuple[int, bool]:
    """An answer that ends with its connection. The origin closes it with TLS's goodbye, or dies. -> (bytes of the body, whether the agent got a goodbye)"""
    async def go():
        env = await Env(tmp_path).start()

        async def origin(r, w):
            await r.readuntil(b"\r\n\r\n")
            w.write(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n" + bytes(20_000))
            await w.drain()
            await asyncio.sleep(0.1)
            w.close() if goodbye else w.transport.abort()
        env.origin.server.close()
        env.origin.server = await asyncio.start_server(origin, "127.0.0.1", 0, ssl=env.origin.ctx)
        if fixed:
            env.relay.mode = "strict"
            env.relay.allow_page(f"{NS}/{NAME}", f"https://{host}/")
        r, w, _ = await atunnel(env.pki, env.port, env.cert)
        ctx = ssl.create_default_context(cadata=env.mitm_ca.cert.public_bytes(serialization.Encoding.PEM).decode())
        ctx.load_verify_locations(env.origin.ca_file)
        ctx.check_hostname = False                                                          # the origin has one certificate for all its names
        await w.start_tls(ctx, server_hostname=host)
        w.write(b"GET / HTTP/1.1\r\nHost: %s\r\n\r\n" % host.encode())
        await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 5)
        size = len(await asyncio.wait_for(r.read(-1), 5))
        try:
            w.get_extra_info("ssl_object").read(1)
        except ssl.SSLZeroReturnError:
            return size, True
        except ssl.SSLWantReadError:
            return size, False
        finally:
            env.server.close()
    return asyncio.run(go())


@pytest.mark.parametrize("goodbye", [True, False])
@pytest.mark.parametrize("host, fixed", [("webhook.test", False), ("webhook.test", True), ("web.test", False)], ids=["https rule", "fixed page", "tls_passthrough"])
def test_a_connection_ends_for_the_agent_as_it_ended_at_the_server(tmp_path, host, fixed, goodbye):
    """Without the goodbye OpenSSL's clients call a whole answer broken, and with one that the server never sent nobody notices half an answer. Under
    `tls_passthrough` nothing came at all when a server died, and the agent waited for ever."""
    assert _end(tmp_path, host, goodbye, fixed) == (20_000, goodbye)


def slow_client(env, inner: ssl.SSLContext, host: str, size: int, sends: bool) -> int:
    """TLS in TLS without asyncio, whose own client throws away what it has not read yet. -> how many bytes of the body are missing"""
    outer = ssl.create_default_context(cafile=env.pki.serving_ca_file)
    outer.load_cert_chain(*env.cert)
    with outer.wrap_socket(socket.create_connection(("127.0.0.1", env.port)), server_hostname=PEP_HOST) as s:
        s.settimeout(8)
        s.sendall(b"CONNECT 203.0.113.7:443 HTTP/1.1\r\nHost: 203.0.113.7:443\r\n\r\n")
        head = b""
        while b"\r\n\r\n" not in head:
            head += s.recv(1)
        come, go = ssl.MemoryBIO(), ssl.MemoryBIO()
        tls = inner.wrap_bio(come, go, server_hostname=host)

        def until_done(what, *args):
            while True:
                try:
                    return what(*args)
                except ssl.SSLWantReadError:
                    s.sendall(go.read())
                    come.write(data) if (data := s.recv(65536)) else come.write_eof()
        until_done(tls.do_handshake)
        tls.write(b"GET /%d HTTP/1.1\r\nHost: %s\r\n\r\n" % (size, host.encode()))
        s.sendall(go.read())
        time.sleep(1)
        got = b""
        with contextlib.suppress(OSError):
            while data := until_done(tls.read, 65536):
                got += data
                if sends:
                    tls.write(b"x")
                    s.sendall(go.read())
        return size - len(got.partition(b"\r\n\r\n")[2])


@pytest.mark.parametrize("sends", [False, True], ids=["pauses", "sends"])
@pytest.mark.parametrize("host", ["webhook.test", "web.test"], ids=["https rule", "tls_passthrough"])
def test_the_end_of_an_answer_waits_until_the_agent_takes_it(tmp_path, monkeypatch, host, sends):
    """The server has sent everything and closed. What the agent had not taken half a minute later was lost, and at once if it sent something in the
    meantime, as a client of HTTP/2 does all the time."""
    if not sends:
        monkeypatch.setattr(asyncio.constants, "SSL_SHUTDOWN_TIMEOUT", 0.3)                 # the half minute

    async def origin(r, w):
        size = int((await r.readuntil(b"\r\n\r\n")).split()[1][1:])
        w.write(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n" + bytes(size))
        await w.drain()
        w.close()

    async def go():
        env = await Env(tmp_path).start()
        env.origin.server.close()
        env.origin.server = await asyncio.start_server(origin, "127.0.0.1", 0, ssl=env.origin.ctx)
        inner = ssl.create_default_context(cadata=env.mitm_ca.cert.public_bytes(serialization.Encoding.PEM).decode())
        inner.load_verify_locations(env.origin.ca_file)
        inner.check_hostname = False                                                        # the origin has one certificate for all its names
        with ThreadPoolExecutor(30) as pool:
            asked = [asyncio.get_running_loop().run_in_executor(pool, slow_client, env, inner, host, 80_000 * n, sends) for n in range(1, 31)]
            missing = await asyncio.gather(*asked)
        env.server.close()
        return missing
    assert [n for n in asyncio.run(go()) if n] == []


def test_an_agent_that_hangs_up_between_answers_is_no_fault_of_the_gateway(tmp_path):
    async def go():
        env, faults = await Env(tmp_path).start(), []
        asyncio.get_running_loop().set_exception_handler(lambda loop, context: faults.append(context))
        for _ in range(5):
            r, w = await env.actor_tls("webhook.test")
            w.write(b"GET / HTTP/1.1\r\nHost: webhook.test\r\n\r\n" * 40)
            await r.readuntil(b"\r\n\r\n")
            w.transport.abort()
        await asyncio.sleep(1.5)
        env.server.close()
        return faults
    assert asyncio.run(go()) == []


def test_letters_outside_ascii_in_an_address_are_written_as_clients_write_them(tmp_path):
    """curl sends them as they are typed. The answer was a 400 without a word."""
    async def go():
        env = await Env(tmp_path).start()
        r, w = await env.actor_tls("webhook.test")
        answer = await request(r, w, "GET /K\u00f6ln?q=\u00df HTTP/1.1\r\nHost: webhook.test\r\n\r\n".encode())
        w.close()
        env.server.close()
        return answer, env.origin.requests[0]["target"]
    answer, target = asyncio.run(go())
    assert answer.startswith(b"HTTP/1.1 200") and target == b"/K%C3%B6ln?q=%C3%9F"


def strict_env(env) -> str:
    """RELAY_HARDENED with an approved service: every small message counts."""
    session, engine = guard(env), env.relay.engine
    engine.flow = dataclasses.replace(engine.flow, handshake_budget_bytes=0)
    env.relay.zones = env.relay.zones.with_host("webhook.test", "allowed")
    return session


def message(n: int, extra: bytes = b"") -> bytes:
    return b"POST /hook HTTP/1.1\r\nHost: webhook.test\r\nContent-Length: %d\r\n%s\r\n" % (n, extra) + b"x" * n


async def answer(r, w, raw: bytes) -> str:
    """The status, or `broken`: what a cut in the middle looks like."""
    try:
        return (await request(r, w, raw)).split(b" ", 2)[1].decode()
    except (asyncio.IncompleteReadError, ConnectionError, ssl.SSLError):
        return "broken"


@pytest.mark.parametrize("n, curve", [(5, None), (12, None), (12, "secp384r1"), (40, None)])
def test_requests_at_the_same_time_pass_or_are_refused_in_words(tmp_path, n, curve):
    """Each was compared with what was left, and all of them counted on the same room: of 12 at once 3 were cut in the middle, of 40 nearly all.
    What was cut had not arrived, and yet it was taken from the budget of the sandbox's whole life."""
    async def go():
        env = await Env(tmp_path, NO_KEY).start()
        if curve:
            env.origin.ctx.set_ecdh_curve(curve)              # the server asks for a second opening, and that has its own records
        session = strict_env(env)
        conns = [await env.actor_tls("webhook.test") for _ in range(n)]
        answers = await asyncio.gather(*(answer(r, w, message(200)) for r, w in conns))
        for _, w in conns:
            w.close()
        await asyncio.sleep(0.5)
        env.server.close()
        return env, answers, env.relay.engine.session(session), env.relay.engine.gate

    env, answers, state, gate = asyncio.run(go())
    assert set(answers) <= {"200", "403"} and answers.count("200") == len(env.origin.requests)
    each = len(message(200)) + 22 + gate.connection_cost_bytes + len("webhook.test")
    assert answers.count("200") == min(n, gate.egress_budget_bytes // each), "as many as one after the other"
    assert state.guard_out == state.life_out <= gate.egress_budget_bytes and not env.relay.engine.holds
    assert not [e for e in env.events() if e["ev"] == "close" and e.get("decision") == "cut" and not e["conn"].endswith("r")]


def test_the_key_that_the_gateway_puts_in_is_not_the_agents_to_pay(tmp_path):
    """The key of a cloud provider has some 2 KB. Counted, one message used up what a task may send."""
    async def go(size: int):
        root = tmp_path / str(size)
        root.mkdir()
        env = await Env(root).start()
        session = strict_env(env)

        async def fetch(uri, actor):
            return b"k" * size
        env.creds.fetch = fetch
        answers, spent = [], []
        while not answers or answers[-1] == "200":
            before = env.relay.engine.session(session).guard_out
            r, w = await env.actor_tls("webhook.test")
            answers.append(await answer(r, w, message(50, b"Authorization: x\r\n")))
            w.close()
            await asyncio.sleep(0.3)
            spent.append(env.relay.engine.session(session).guard_out - before)
        env.server.close()
        return answers, spent

    (short, one), (long, other) = asyncio.run(go(12)), asyncio.run(go(1800))
    assert len(short) == len(long) > 10 and one == other
    assert short[-1] == long[-1] == "403"


@pytest.mark.parametrize("pieces", [1, 40, 400])
def test_a_body_that_comes_in_pieces_takes_no_more_than_one_that_comes_whole(tmp_path, pieces):
    """Each piece was a record of its own with 22 bytes around it: a request that fitted when it was judged was cut in the middle."""
    async def go():
        env = await Env(tmp_path, NO_KEY).start()
        session = strict_env(env)
        r, w = await env.actor_tls("webhook.test")
        raw = message(3600)
        head, body = raw[:-3600], raw[-3600:]
        w.write(head)
        for i in range(pieces):
            w.write(body[i::pieces])
            await w.drain()
            await asyncio.sleep(0.001)
        got = await answer(r, w, b"")
        w.close()
        await asyncio.sleep(0.3)
        env.server.close()
        return env, got, env.relay.engine.session(session).guard_out - len(raw)

    env, got, around = asyncio.run(go())
    assert got == "200" and [q["n"] for q in env.origin.requests] == [3600] and around < 150


async def until(true) -> None:
    async with asyncio.timeout(5):
        while not true():
            await asyncio.sleep(0.01)


def test_a_client_that_waits_for_the_servers_word_before_the_body_is_not_kept_waiting(tmp_path):
    """The gateway says it itself. The server's word was taken for its answer: what was held for the body was given back, another request took it,
    and the upload was cut in the middle."""
    async def go():
        env = await Env(tmp_path, NO_KEY).start()
        strict_env(env)
        r, w = await env.actor_tls("webhook.test")
        raw = message(2500, b"Expect: 100-continue\r\n")
        w.write(raw[:-2500])
        word = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 5)
        before = env.origin.arrived, len(env.relay.engine.conns)
        got = [await answer(*(await env.actor_tls("webhook.test")), message(2500)), await answer(r, w, raw[-2500:])]
        w.close()
        env.server.close()
        return env, word, before, got

    env, word, before, got = asyncio.run(go())
    assert word == b"HTTP/1.1 100 Continue\r\n\r\n" and before == (0, 0)
    assert got == ["403", "200"] and [(q["n"], b"expect" in q["headers"]) for q in env.origin.requests] == [(2500, False)]


@pytest.mark.parametrize("what", ["the task ends", "the host has another zone", "the session is quarantined"])
def test_a_request_that_waits_for_its_body_leaves_by_the_rules_of_now(tmp_path, what):
    """It had been paid for by a task that is over, or by the rules of another zone: seven tasks' worth left in the last one, with what only that one
    had read, and 200 KB went to a host that may have 4."""
    async def go():
        env = await Env(tmp_path, NO_KEY).start()
        session = strict_env(env)
        if what == "the host has another zone":
            env.relay.set_zone("webhook.test", "sensitive_source")
        r, w = await env.actor_tls("webhook.test")
        raw = message(3000)
        w.write(raw[:-3000])
        await until(lambda: env.relay.engine.holds)
        if what == "the task ends":
            env.relay.end_task(session)
        elif what == "the host has another zone":
            env.relay.set_zone("webhook.test", "allowed")
        else:
            env.relay.quarantine(session)
        first = await request(r, w, raw[-3000:])
        state = env.relay.engine.session(session)
        counted = [*state.guard, state.life_out]
        again = await answer(*(await env.actor_tls("webhook.test")), raw)
        env.server.close()
        return env, first, counted, again

    env, first, counted, again = asyncio.run(go())
    assert counted == [0, 0, 0, 0] and not env.relay.engine.holds
    if what == "the session is quarantined":
        assert first.startswith(b"HTTP/1.1 403") and again == "403" and env.origin.arrived == 0
    else:
        assert first.startswith(b"HTTP/1.1 503") and b"Retry-After: 0" in first and again == "200" and [q["n"] for q in env.origin.requests] == [3000]


OTHER = json.loads(json.dumps(RULES).replace("ns1/api/token", "ns1/api/other"))


@pytest.mark.parametrize("zone", ["model", "allowed"])
@pytest.mark.parametrize("now, status", [(RULES, b"200"), (RULES[1:], b"403"), (OTHER, b"503"), (None, b"502")])
def test_a_request_that_waits_for_its_body_leaves_by_the_policy_of_now(tmp_path, zone, now, status):
    """It left with the owner's key, minutes after the owner had taken the host out of the policy. None: ate-api does not answer."""
    async def go():
        env = await Env(tmp_path).start()
        strict_env(env)
        env.relay.zones = env.relay.zones.with_host("webhook.test", zone)
        r, w = await env.actor_tls("webhook.test")
        body = b'{"messages":[]}'
        raw = post("webhook.test", len(body)).replace(b"/up", b"/v1/messages")
        w.write(raw + body[:-1])
        await until(lambda: env.creds.calls)
        await asyncio.sleep(0.05)

        async def policy(*_):
            if now is None:
                raise RuntimeError("ate-api is down")
            return now
        env.pep_directory.egress_policy = policy
        first = await request(r, w, body[-1:])
        w.close()
        env.server.close()
        return first[9:12], len(env.origin.requests)

    assert asyncio.run(go()) == (status, int(status == b"200"))


def test_a_task_that_ends_while_the_server_is_called_is_told_to_ask_again(tmp_path):
    """It got `502`, as if the server were not there."""
    async def go():
        env = await Env(tmp_path, NO_KEY).start()
        session, dial = strict_env(env), env.relay.open_upstream

        async def slow(host, port):
            env.relay.end_task(session)
            return await dial(host, port)
        env.relay.open_upstream = slow
        r, w = await env.actor_tls("webhook.test")
        first = await request(r, w, message(300))
        env.relay.open_upstream = dial
        again = await answer(*(await env.actor_tls("webhook.test")), message(300))
        env.server.close()
        return env, first, again

    env, first, again = asyncio.run(go())
    assert first.startswith(b"HTTP/1.1 503") and b"Retry-After: 0" in first and again == "200" and len(env.origin.requests) == 1


@pytest.mark.parametrize("thinks", [0, 0.6])
def test_who_asks_again_before_the_answer_gets_both_in_their_order_and_pays_for_both(tmp_path, thinks):
    """The key that the gateway puts into the second request is not the agent's to pay, and that allowance paid for the data of the first: ten times
    the budget left in one task."""
    async def go(second: bytes):
        root = tmp_path / str(len(second))
        root.mkdir()
        env = await Env(root).start()
        session = strict_env(env)
        env.origin.thinks = thinks
        r, w = await env.actor_tls("webhook.test")
        got = [await answer(r, w, message(3400) + second)]
        spent = env.relay.engine.session(session).guard_out
        got.append(await answer(r, w, b"") if second else "")
        w.close()
        env.server.close()
        return env, got, spent

    env, alone, spent = asyncio.run(go(b""))
    assert alone[0] == "200" and spent > 3400
    env, both, with_second = asyncio.run(go(message(600, b"Authorization: x\r\n" * 80)))
    assert both == ["200", "403"] and with_second == spent and [q["n"] for q in env.origin.requests] == [3400]


def test_an_approval_that_is_used_up_meanwhile_is_told_in_words(tmp_path):
    async def go():
        env = await Env(tmp_path, NO_KEY).start()
        session = strict_env(env)
        got = [await answer(*(await env.actor_tls("webhook.test")), message(n)) for n in (3000, 1500)]
        env.relay.approve(session, "webhook.test")
        conns = [await env.actor_tls("webhook.test") for _ in range(3)]
        at_once = await asyncio.gather(*(answer(r, w, message(1500)) for r, w in conns))
        env.server.close()
        return env, got, at_once

    env, got, at_once = asyncio.run(go())
    assert got == ["200", "403"] and sorted(at_once) == ["200", "403", "403"] and [q["n"] for q in env.origin.requests] == [3000, 1500]


def test_an_approval_is_good_for_a_connection_that_was_open_already(tmp_path):
    """Clients keep connections open. The request was judged as an approved one, but the connection was not: the start left, and then it broke."""
    async def go():
        env = await Env(tmp_path, NO_KEY).start()
        session = strict_env(env)
        kept = await env.actor_tls("webhook.test")
        got = [await answer(*kept, message(100)), await answer(*(await env.actor_tls("webhook.test")), message(10_000))]
        env.relay.approve(session, "webhook.test")
        got += [await answer(*kept, message(10_000)), await answer(*(await env.actor_tls("webhook.test")), message(10_000))]
        env.server.close()
        return env, got

    env, got = asyncio.run(go())
    assert got == ["200", "403", "200", "403"] and [q["n"] for q in env.origin.requests] == [100, 10_000]


def test_an_approval_covers_only_what_its_approver_knew(tmp_path):
    """On a connection that was approved, and on one that would have taken the approval: the session reads private data that nobody knew about."""
    async def go():
        env = await Env(tmp_path, NO_KEY).start()
        session, got = strict_env(env), []
        for minutes in 5, None:
            env.relay.engine.session(session).flags.discard("sensitive")
            env.relay._remember_refusal(session, "webhook.test", "allowed", session, 1)
            env.relay.approve(session, "webhook.test", minutes=minutes)
            kept = await env.actor_tls("webhook.test")
            got.append(await answer(*kept, message(10_000)))
            env.relay.engine.raise_flag(session, "sensitive")
            got.append(await answer(*kept, message(10_000)))
        env.server.close()
        return env, got

    env, got = asyncio.run(go())
    assert got == ["200", "403", "200", "403"] and [q["n"] for q in env.origin.requests] == [10_000, 10_000]


def test_a_request_that_fits_leaves_the_approval_to_the_one_that_needs_it(tmp_path):
    async def go():
        env = await Env(tmp_path, NO_KEY).start()
        session = strict_env(env)
        got = [await answer(*(await env.actor_tls("webhook.test")), message(10_000))]
        env.relay.approve(session, "webhook.test")
        for n in 100, 10_000, 10_000:
            got.append(await answer(*(await env.actor_tls("webhook.test")), message(n)))
        env.server.close()
        return env, got

    env, got = asyncio.run(go())
    assert got == ["403", "200", "200", "403"] and [q["n"] for q in env.origin.requests] == [100, 10_000]


@pytest.mark.parametrize("n", [10_000, 30_000])
def test_who_approves_as_many_bytes_as_the_queue_asks_for_gets_the_request_through(tmp_path, n):
    """The gateway's own TLS opening was taken from the approval, so the end of the request was missing. And what an approval does not cover is refused
    in words, before any of it leaves."""
    async def go():
        env = await Env(tmp_path, NO_KEY).start()
        session = strict_env(env)
        got = [await answer(*(await env.actor_tls("webhook.test")), message(n))]
        asked = env.relay.pending[session, "webhook.test"]["bytes"]
        env.relay.approve(session, "webhook.test", max_bytes=asked)
        conn = await env.actor_tls("webhook.test")
        got += [await answer(*conn, message(n)), await answer(*conn, message(5000)), await answer(*(await env.actor_tls("webhook.test")), message(5000))]
        arrived = env.origin.arrived
        env.relay.approve(session, "webhook.test", max_bytes=4000)
        got.append(await answer(*(await env.actor_tls("webhook.test")), message(5000)))
        env.server.close()
        return env, got, arrived

    env, got, arrived = asyncio.run(go())
    assert got == ["403", "200", "403", "403", "403"] and [q["n"] for q in env.origin.requests] == [n] and env.origin.arrived == arrived


@pytest.mark.parametrize("mode", ["shield", "strict"])
def test_an_upload_as_big_as_what_was_read_can_be_approved(tmp_path, mode):
    """The gate has no question about it, it fits the budget: so nobody but the sensor can take the approval."""
    async def go():
        env = await Env(tmp_path, NO_KEY).start()
        session = strict_env(env)
        env.relay.set_mode(mode)
        env.relay.set_zone("webhook.test", "allowed")
        state = env.relay.engine.session(session)
        state.raise_flags(["untrusted", "sensitive", "egress"])
        state.tainted_until = time.time() + 600
        state.reads.append(ReadMark("read", "crm.test", time.time(), 3000))
        got = [await answer(*(await env.actor_tls("webhook.test")), message(3000))]
        env.relay.approve(session, "webhook.test", seen=[*state.flags, "sensor_cut"])
        got += [await answer(*(await env.actor_tls("webhook.test")), message(3000)) for _ in range(2)]
        env.server.close()
        return env, got

    env, got = asyncio.run(go())
    assert got == ["403", "200", "403"] and [q["n"] for q in env.origin.requests] == [3000]
    assert next(e["reason"] for e in env.events() if e["ev"] == "decision" and e["decision"] == "cut") == "flow_rule"


def test_audit_refuses_nothing_that_an_older_approval_would(tmp_path):
    async def go():
        env = await Env(tmp_path, NO_KEY).start()
        session = strict_env(env)
        got = [await answer(*(await env.actor_tls("webhook.test")), message(9000))]
        env.relay.approve(session, "webhook.test", max_bytes=20_000)
        conn = await env.actor_tls("webhook.test")
        got.append(await answer(*conn, message(9000)))
        env.relay.set_audit(True)
        got += [await answer(*conn, message(9000)) for _ in range(3)]
        env.server.close()
        return env, got

    env, got = asyncio.run(go())
    assert got == ["403", "200", "200", "200", "200"]
    assert [e["reason"] for e in env.events() if e["ev"] == "would_block"] == ["approval_limit"]


def test_what_no_budget_limits_is_not_kept_in_memory(tmp_path):
    """A body in chunks, and a person approves the host while it comes: from then on all of it was collected here, however long it was."""
    async def go():
        env = await Env(tmp_path, NO_KEY).start()
        session = strict_env(env)
        await answer(*(await env.actor_tls("webhook.test")), message(10_000))  # what the person is asked about
        r, w = await env.actor_tls("webhook.test")
        chunk = b"3e8\r\n" + b"x" * 1000 + b"\r\n"
        w.write(b"POST /hook HTTP/1.1\r\nHost: webhook.test\r\nTransfer-Encoding: chunked\r\n\r\n" + chunk)
        await until(lambda: env.relay.engine.holds)
        env.relay.approve(session, "webhook.test")
        w.write(chunk * 99)
        with contextlib.suppress(TimeoutError):
            await until(lambda: env.origin.arrived >= 100_000)
        before = env.origin.arrived
        got = await answer(r, w, b"0\r\n\r\n")
        env.server.close()
        return env, before, got

    env, before, got = asyncio.run(go())
    assert before >= 100_000 and got == "200" and [q["n"] for q in env.origin.requests] == [100_000] and not env.relay.engine.holds


def test_the_word_to_send_the_body_does_not_come_into_an_answer(tmp_path):
    async def go():
        env = await Env(tmp_path, NO_KEY).start()
        strict_env(env)
        env.origin.thinks = 0.4
        r, w = await env.actor_tls("webhook.test")
        raw = message(300, b"Expect: 100-continue\r\n")
        first = await request(r, w, message(100) + raw[:-300])
        word = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 5)
        got = await answer(r, w, raw[-300:])
        env.server.close()
        return first, word, got

    first, word, got = asyncio.run(go())
    assert first.startswith(b"HTTP/1.1 200") and word == b"HTTP/1.1 100 Continue\r\n\r\n" and got == "200"


def test_a_page_that_was_let_through_as_the_first_one_is_not_refused_when_its_server_is_there(tmp_path):
    """The session reads private data while the name of the page is looked up: that is still the first page after it."""
    async def go():
        env = await Env(tmp_path, NO_KEY).start()
        session, env.relay.mode = f"{NS}/{NAME}", "strict"
        env.relay.zones = env.relay.zones.with_host("webhook.test", "untrusted_content")

        async def lookup(host, port):
            env.relay.engine.raise_flag(session, "sensitive")
            return ["93.184.216.34" if host == "webhook.test" else "93.184.216.35"]
        relay = env.relay
        relay.resolve, relay.addresses, relay.zone_addresses = lookup, AddressBook(lookup, 60, 1), AddressBook(lookup, 60, 1)
        got = [await answer(*(await env.actor_tls("webhook.test")), b"GET /%d HTTP/1.1\r\nHost: webhook.test\r\n\r\n" % i) for i in range(2)]
        env.server.close()
        return env, got

    env, got = asyncio.run(go())
    assert got == ["200", "403"] and [q["target"] for q in env.origin.requests] == [b"/0"]


def test_a_body_in_chunks_is_whole_before_any_of_it_leaves(tmp_path):
    """How long it is, is known at its end. The part that still fitted had left, and then the connection broke."""
    async def go():
        env = await Env(tmp_path, NO_KEY).start()
        strict_env(env)
        head = b"POST /hook HTTP/1.1\r\nHost: webhook.test\r\nTransfer-Encoding: chunked\r\n\r\n"
        got = []
        for n in (8, 2):                                      # chunks of 1,000 bytes
            r, w = await env.actor_tls("webhook.test")
            got.append(await answer(r, w, head + (b"3e8\r\n" + b"x" * 1000 + b"\r\n") * n + b"0\r\n\r\n"))
            w.close()
        env.server.close()
        return env, got

    env, got = asyncio.run(go())
    assert got == ["403", "200"] and env.origin.arrived < 2200


def test_a_body_on_its_way_when_the_session_has_read_both_is_cut_at_the_budget(tmp_path):
    """The start of it has left already, and the answer says so."""
    async def go():
        env = await Env(tmp_path, NO_KEY).start()
        env.relay.zones = env.relay.zones.with_host("webhook.test", "allowed")
        session, env.relay.mode = f"{NS}/{NAME}", "strict"
        env.relay.engine.raise_flag(session, "untrusted")
        r, w = await env.actor_tls("webhook.test")
        raw = message(60_000)
        w.write(raw[:20_000])
        await until(lambda: env.origin.arrived >= 19_000)
        env.relay.engine.raise_flag(session, "sensitive")
        before = env.origin.arrived
        with contextlib.suppress(ConnectionError, ssl.SSLError):
            for i in range(20_000, 60_000, 500):
                w.write(raw[i:i + 500])
                await w.drain()
                await asyncio.sleep(0.002)
        got = await answer(r, w, b"")
        env.server.close()
        return env, got, env.origin.arrived - before

    env, got, after = asyncio.run(go())
    assert got == "403" and 0 < after <= env.relay.engine.gate.egress_budget_bytes and env.origin.requests == []
    assert [e["reason"] for e in env.events() if e["ev"] == "decision" and e["decision"] == "cut"] == ["egress_budget"]


def test_a_server_that_stays_silent_keeps_nothing_when_the_agent_has_gone(tmp_path, monkeypatch):
    """The place among the open connections, and what was held for the request, stayed taken for a quarter of an hour."""
    async def at_once(*_):
        """Not the five seconds that a server may think."""

    monkeypatch.setattr(Mitm, "_answered", at_once)

    async def go():
        env = await Env(tmp_path, NO_KEY).start()
        strict_env(env)
        env.origin.thinks = 3600
        _, w = await env.actor_tls("webhook.test")
        w.write(message(100))
        await until(lambda: env.origin.arrived > 100)
        w.close()
        await until(lambda: not env.relay.open_now)
        env.server.close()
        return env.relay.engine

    engine = asyncio.run(go())
    assert not engine.holds and not engine.conns


def test_the_first_web_page_after_private_data_may_have_a_long_address(tmp_path):
    """The gateway's own TLS opening, 1.5 KB of it, was taken from what this one request may carry: a long one was cut in the middle."""
    async def go(size: int):
        root = tmp_path / str(size)
        root.mkdir()
        env = await Env(root, NO_KEY).start()
        env.relay.mode = "strict"
        env.relay.engine.raise_flag(f"{NS}/{NAME}", "sensitive")
        env.relay.zones = env.relay.zones.with_host("webhook.test", "untrusted_content")
        r, w = await env.actor_tls("webhook.test")
        got = await answer(r, w, b"GET /%s HTTP/1.1\r\nHost: webhook.test\r\n\r\n" % (b"a" * size))
        w.close()
        await asyncio.sleep(0.2)
        env.server.close()
        return got

    assert [asyncio.run(go(size)) for size in (100, 2000, 3000, 3700, 4100)] == ["200", "200", "200", "200", "403"]


def test_the_end_of_a_connection_that_used_up_the_budget_is_no_leak(tmp_path):
    """The gateway's own goodbye, 24 bytes, was logged as a cut and put before the owner for approval."""
    async def go():
        env = await Env(tmp_path, NO_KEY).start()
        session = strict_env(env)
        r, w = await env.actor_tls("webhook.test")
        got = [await answer(r, w, message(100))]
        got.append(await answer(r, w, message(env.relay.engine.gate.egress_budget_bytes - env.relay.engine.session(session).guard_out - 22 - 72 - 4)))
        left = env.relay.engine.gate.egress_budget_bytes - env.relay.engine.session(session).guard_out
        w.close()
        await asyncio.sleep(1)
        env.server.close()
        return env, got, left

    env, got, left = asyncio.run(go())
    assert got == ["200", "200"] and 0 <= left < 24
    assert not [e for e in env.events() if e.get("decision") == "cut"] and not env.relay.pending


@pytest.mark.parametrize("how", ["half", "bye"])
def test_a_connection_counts_as_open_until_it_is_gone(tmp_path, monkeypatch, how):
    """The agent asks for something long, takes nothing of it, and says that it is done. What waits for it here is an open connection as before."""
    monkeypatch.setattr("agentflick.relay.proxy.MAX_OPEN", 2)
    clients, pieces = [], []

    async def endless(reader, writer):
        with contextlib.suppress(ConnectionError, ssl.SSLError):
            await reader.readuntil(b"\r\n\r\n")
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 100000000\r\n\r\n")
            while True:
                writer.write(bytes(65536))
                await writer.drain()
                pieces.append(1)

    async def leave(env):
        pieces.clear()
        _, w = await env.actor_tls("webhook.test")
        clients.append(w)                                     # since Python 3.13 a connection closes with the last one who knows its writer
        w.write(b"GET /long HTTP/1.1\r\nHost: webhook.test\r\n\r\n")
        full = 0
        while full < 5:                                       # until every buffer on the way is full; one look is not enough on a machine that stands still at times
            before = len(pieces)
            await asyncio.sleep(0.05)
            full = full + 1 if pieces and len(pieces) == before else 0
        outer = w.transport._ssl_protocol._transport._ssl_protocol
        if how == "bye":
            with contextlib.suppress(ssl.SSLError):           # it has not heard the other side's goodbye: its own is written all the same
                outer._sslobj.unwrap()
            outer._transport.write(outer._outgoing.read())
        else:
            w.get_extra_info("socket").shutdown(socket.SHUT_WR)
        return outer._transport

    async def go():
        env = Env(tmp_path)
        monkeypatch.setattr(Origin, "handle", lambda _, r, w: endless(r, w))
        await env.start()
        left = [await leave(env) for _ in range(2)]
        await asyncio.sleep(0.5)
        _, w, third = await atunnel(env.pki, env.port, env.cert)
        for t in (*left, w.transport):
            t.abort()
        async with asyncio.timeout(5):
            while env.relay.open_now:
                await asyncio.sleep(0.01)
        _, w, after = await atunnel(env.pki, env.port, env.cert)
        w.close()
        env.server.close()
        return third, after

    third, after = asyncio.run(go())
    assert third.startswith(b"HTTP/1.1 503") and after.startswith(b"HTTP/1.1 200")


def test_a_client_that_is_still_reading_when_the_goodbye_is_over_is_no_fault(tmp_path, monkeypatch):
    """The site has hung up after its answer, and the agent needs longer than the half minute that Python waits for the other side's goodbye."""
    monkeypatch.setattr("asyncio.constants.SSL_SHUTDOWN_TIMEOUT", 0.3)
    faults = []

    async def once(_, reader, writer):
        await reader.readuntil(b"\r\n\r\n")
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 300000\r\nConnection: close\r\n\r\n" + bytes(300_000))
        writer.close()

    async def go():
        asyncio.get_running_loop().set_exception_handler(lambda _, ctx: faults.append(ctx))
        monkeypatch.setattr(Origin, "handle", once)
        env = await Env(tmp_path).start()
        r, w = await env.actor_tls("webhook.test")
        w.write(b"GET /file HTTP/1.1\r\nHost: webhook.test\r\n\r\n")
        await r.readuntil(b"\r\n\r\n")
        await asyncio.sleep(1)
        got = 0
        with contextlib.suppress(ConnectionError, ssl.SSLError, TimeoutError):
            while data := await r.read(65536):
                got += len(data)
        w.transport.abort()
        await asyncio.sleep(0.1)
        env.server.close()
        return got, dict(env.relay.open_now)

    assert asyncio.run(go())[1] == {} and faults == []
