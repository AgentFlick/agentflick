"""End-to-end: simulated atunnel → mTLS CONNECT → SubstratePEP → core gate + sensor → fake upstreams."""

from __future__ import annotations

import asyncio
import contextlib
import dataclasses
import json
import os
import socket
import ssl
import time
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import ExtendedKeyUsageOID

from agentflick.substrate.identity import IdentityError, decode_worker_for_actor
from agentflick.substrate.pep import (ActivationTracker, ActorStatus, Fresh, StaticDirectory, SubstratePEP, clean_source_tags, cleartext_target,
                                       places, server_context)
from agentflick.substrate.policy import allows_tls, host_matches
from agentflick.relay.config import HoldConfig, load_config, load_zones
from agentflick.relay.events import EventLog
from agentflick.relay.proxy import Relay
from agentflick.relay.refusal import TLS_ACCESS_DENIED
from agentflick.relay.tests.test_proxy import Lab, ReplyAfter, Upstream, rec
from agentflick.substrate.tests.simulator import CA, Pki, atunnel, client_hello, worker_for_actor

NS, NAME, UID = "team-a", "buyer", "3f2a-uid"
POLICY = [{"http": {"hostnames": ["evil.example"], "ports": {"all": {}}}},  # must not authorize TLS
          {"https": {"hostnames": ["saas.test", "tools.test", "web.test"]}},
          {"tls_passthrough": {"hostnames": ["*.test"], "ports": {"numbers": [443]}}}]


class Env:
    def __init__(self, tmp_path, actors=None, mode="shield", gate=None):
        self.tmp = tmp_path
        self.pki = Pki(tmp_path)
        self.lab = Lab({
            "saas.test": ReplyAfter(rec(0x17, 300), after=1),
            "web.test": ReplyAfter(rec(0x17, 2000), after=1),
            "tools.test": ReplyAfter(rec(0x17, 5000), after=1),
            "webhook.test": Upstream(),
        })
        self.actors = actors if actors is not None else {(NS, NAME): (ActorStatus(UID, "ACTOR_STATE_RUNNING"), POLICY)}
        self.mode = mode
        self.gate = gate  # replacements for the gate params, e.g. {"egress_budget_bytes": 0}

    async def start(self):
        await self.lab.start()
        cfg = load_config()
        if self.gate:
            cfg = dataclasses.replace(cfg, gate=dataclasses.replace(cfg.gate, **self.gate))
        cfg = dataclasses.replace(cfg, mode=self.mode, hold=HoldConfig(50, 500))
        self.relay = Relay(cfg, load_zones(), EventLog(self.tmp / "events.jsonl"), open_upstream=self.lab.open)
        pep = SubstratePEP(self.relay, StaticDirectory(self.actors))
        files = self.pki.server_cert, self.pki.server_key, self.pki.actor_ca_file
        self.ctx = ctx = Fresh(lambda: server_context(*files), *files)
        self.server = await asyncio.start_server(pep.handle, "127.0.0.1", 0, ssl=ctx)
        self.port = self.server.sockets[0].getsockname()[1]
        self.cert = self.pki.atunnel_cert(NS, NAME, UID)
        return self

    def events(self):
        return [json.loads(x) for x in (self.tmp / "events.jsonl").read_text().splitlines()]

    async def tunnel(self, sni: str, cert=None):
        r, w, status = await atunnel(self.pki, self.port, cert or self.cert)
        assert status.startswith(b"HTTP/1.1 200"), status
        w.write(client_hello(sni))
        await w.drain()
        return r, w


async def closed(r) -> bytes:
    try:
        return await asyncio.wait_for(r.read(), 3)
    except (ConnectionError, ssl.SSLError):
        return b""


def test_allowed_sni_tunnels_through_sensor(tmp_path):
    async def go():
        env = await Env(tmp_path).start()
        r, w = await env.tunnel("saas.test")
        got = await r.readexactly(305)
        w.close()
        await asyncio.sleep(0.1)
        env.server.close()
        return env, got

    env, got = asyncio.run(go())
    assert got == rec(0x17, 300)
    assert bytes(env.lab.servers["saas.test"].received).startswith(b"\x16\x03")  # the real ClientHello went through
    opened = [e for e in env.events() if e["ev"] == "open"][0]
    assert opened["dest"] == "saas.test" and opened["agent"] == f"{NS}/{NAME}"


def test_sni_outside_policy_closed_at_client_hello(tmp_path):
    async def go():
        env = await Env(tmp_path).start()
        r, w = await env.tunnel("evil.example")
        data = await closed(r)
        env.server.close()
        return env, data

    env, data = asyncio.run(go())
    assert data == TLS_ACCESS_DENIED  # nothing from upstream, and no MITM CA here to answer with a page
    assert all(not s.received for s in env.lab.servers.values())
    assert env.events()[-1]["reason"] == "egress_policy_block"


@pytest.mark.parametrize(("mode", "reached", "logged"), [("strict", False, "close"), ("shield", True, "would_block")])
def test_a_rule_for_every_host_is_a_way_out_nobody_sees(tmp_path, mode, reached, logged):
    """The worker then answers questions about any name, and a name can carry data."""
    actors = {(NS, NAME): (ActorStatus(UID, "ACTOR_STATE_RUNNING"), [*POLICY, {"https": {"hostnames": ["*"]}}])}

    async def go():
        env = await Env(tmp_path, actors, mode).start()
        r, w = await env.tunnel("saas.test")
        data = await asyncio.wait_for(r.read(305), 3)
        w.close()
        await asyncio.sleep(0.1)
        env.server.close()
        return env, data

    env, data = asyncio.run(go())
    assert data == (rec(0x17, 300) if reached else TLS_ACCESS_DENIED) and bool(env.lab.servers["saas.test"].received) == reached
    assert [e["ev"] for e in env.events() if e.get("reason") == "unseen_path"] == [logged]


def by_name(tmp_path, *writes: bytes, sni: str | None = None):
    """The actor's own CONNECT inside the tunnel, as curl sends it with HTTPS_PROXY: (what came back, env)."""
    async def go():
        env = await Env(tmp_path).start()
        r, w, _ = await atunnel(env.pki, env.port, env.cert)
        for data in writes:
            w.write(data)
            await w.drain()
            await asyncio.sleep(0.02)
        if sni:
            assert await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 3) == b"HTTP/1.1 200 Connection Established\r\n\r\n"
            w.write(client_hello(sni))
            await w.drain()
        got = await asyncio.wait_for(r.read(305), 3) if sni == "saas.test" else await closed(r)
        w.close()
        await asyncio.sleep(0.1)
        env.server.close()
        return got, env
    return asyncio.run(go())


@pytest.mark.parametrize("writes", [
    [b"CONNECT saas.test:443 HTTP/1.1\r\nHost: saas.test:443\r\nProxy-Authorization: Basic eDp5\r\n\r\n"],
    [b"C", b"ONNECT saas.test:4", b"43 HTTP/1.1\r\n\r", b"\n"],
])
def test_the_actor_may_ask_by_name(tmp_path, writes):
    got, env = by_name(tmp_path, *writes, sni="saas.test")
    sent = bytes(env.lab.servers["saas.test"].received)
    assert got == rec(0x17, 300) and sent.startswith(b"\x16\x03") and b"CONNECT" not in sent


def test_a_name_that_no_rule_allows_is_refused_and_logged_by_name(tmp_path):
    got, env = by_name(tmp_path, b"CONNECT evil.example:443 HTTP/1.1\r\n\r\n", sni="evil.example")
    assert got == TLS_ACCESS_DENIED and all(not s.received for s in env.lab.servers.values())
    assert (env.events()[-1]["dest"], env.events()[-1]["reason"]) == ("evil.example", "egress_policy_block")


@pytest.mark.parametrize("asked, sni, dest, reason", [
    (b"CONNECT saas.test:443 HTTP/1.1\r\n\r\n", "evil.example", "evil.example", "egress_policy_block"),   # the name in the TLS opening counts
    (b"CONNECT evil.example:22 HTTP/1.1\r\n\r\nSSH-2.0-x\r\n", None, "evil.example:22", "not_tls"),
    (b"CONNECT saas.test:443 HTTP/1.1\r\n\r\nCONNECT saas.test:443 HTTP/1.1\r\n\r\n", None, "saas.test:443", "not_tls"),
    (b"CONNECT saas.test:0 HTTP/1.1\r\n\r\n", None, "saas.test:0", "bad_connect"),
    (b"CONNECT evil\x07.example HTTP/1.1\r\n\r\n", None, "evil\\x07.example", "bad_connect"),
    (b"COPY / HTTP/1.1\r\n\r\n", None, "?", "bad_connect"),
    (b"CONNECT saas.test:443 HTTP/1.1\r\nX: " + b"x" * 9000, None, "203.0.113.7:443", "not_tls"),
    (b"POST http://evil.example/x HTTP/1.1\r\nHost: evil.example\r\n\r\n", None, "evil.example", "plain_http"),
    (b"GET http://user:SECRET@evil.example:81?x=SECRET HTTP/1.1\r\n\r\n", None, "evil.example:81", "plain_http"),
], ids=["another name in TLS", "ssh", "twice", "port 0", "no port", "COPY", "endless", "http", "http with a password"])
def test_what_else_an_actor_may_ask(tmp_path, asked, sni, dest, reason):
    got, env = by_name(tmp_path, asked, sni=sni)
    assert (env.events()[-1]["dest"], env.events()[-1]["reason"]) == (dest, reason) and all(not s.received for s in env.lab.servers.values())
    assert reason not in ("bad_connect", "plain_http") or b"HTTP/1.1 403 Refused by AgentFlick" in got


@pytest.mark.parametrize("asked, there", [
    (b"GET http://saas.test/a?b=c HTTP/1.1\r\nHost: saas.test\r\n\r\n", b"https://saas.test/a?b=c"), (b"HEAD http://evil.example:80 HTTP/1.1\r\n\r\n", b"https://evil.example/")])
def test_who_reads_at_http_is_sent_to_https_and_judged_there(tmp_path, asked, there):
    got, env = by_name(tmp_path, asked, sni=None)
    assert got.startswith(b"HTTP/1.1 302 ") and b"\r\nLocation: " + there + b"\r\n" in got
    assert all(not s.received for s in env.lab.servers.values()) and not env.events()


def test_an_address_without_end_costs_no_time():
    start = time.process_time()
    assert cleartext_target(b"CONNECT http://" + b"a" * 1_000_000) is None and cleartext_target(b"GET /x HTTP/1.1\r\n") == "/x"
    assert time.process_time() - start < 0.5


def test_the_port_that_was_asked_for_counts(tmp_path):
    actors = {(NS, NAME): (ActorStatus(UID, "ACTOR_STATE_RUNNING"), [{"tls_passthrough": {"hostnames": ["saas.test"], "ports": {"numbers": [8443]}}}])}

    async def go():
        env = await Env(tmp_path, actors).start()
        out = []
        for port in (443, 8443):
            r, w, _ = await atunnel(env.pki, env.port, env.cert)
            w.write(b"CONNECT saas.test:%d HTTP/1.1\r\n\r\n" % port + client_hello("saas.test"))
            await w.drain()
            await r.readuntil(b"\r\n\r\n")
            out.append(await asyncio.wait_for(r.read(305), 3))
            w.close()
        env.server.close()
        return out
    assert asyncio.run(go()) == [TLS_ACCESS_DENIED, rec(0x17, 300)]


def test_cleartext_http_is_told_why_it_is_refused(tmp_path):
    async def go():
        env = await Env(tmp_path).start()
        r, w, _ = await atunnel(env.pki, env.port, env.cert)
        w.write(b"GET /x HTTP/1.1\r\nHost: saas.test\r\n\r\n")
        data = await closed(r)
        env.server.close()
        return env, data

    env, data = asyncio.run(go())
    assert data.startswith(b"HTTP/1.1 403") and b"Only HTTPS may leave" in data
    assert env.events()[-1]["reason"] == "not_tls"


@pytest.mark.parametrize("variant, reason", [
    ({"ext": b'{"Atespace":"team-a","ActorName":"other","ActorUid":"u"}'}, "actor_identity"),
    ({"ext": b"not json"}, "actor_identity"),
    ({"san": "spiffe://substrate-actor.local/worker-for-actor/team-a/someone-else"}, "actor_identity"),
    ({"extensions": 0}, "actor_identity"),
])
def test_bad_identity_gets_403(tmp_path, variant, reason):
    async def go():
        env = await Env(tmp_path).start()
        _, w, status = await atunnel(env.pki, env.port, env.pki.atunnel_cert(NS, NAME, UID, **variant))
        w.close()
        env.server.close()
        return env, status

    env, status = asyncio.run(go())
    assert status.startswith(b"HTTP/1.1 403")
    assert env.events()[-1]["reason"] == reason


@pytest.mark.parametrize("variant", [
    {"ca": "rogue"},
    {"eku": ExtendedKeyUsageOID.SERVER_AUTH},     # OpenSSL purpose check: not a client cert
])
def test_bad_cert_never_gets_a_tunnel(tmp_path, variant):
    variant = {**variant, "ca": CA("rogue")} if variant.get("ca") else variant

    async def go():
        env = await Env(tmp_path).start()
        cert = env.pki.atunnel_cert(NS, NAME, UID, **variant)
        try:
            _, w, status = await atunnel(env.pki, env.port, cert)
            w.close()
        except (ssl.SSLError, ConnectionError):
            status = b""
        env.server.close()
        return status

    assert not asyncio.run(go()).startswith(b"HTTP/1.1 200")


@pytest.mark.parametrize("status, reason", [
    (ActorStatus("other-uid", "ACTOR_STATE_RUNNING"), "actor_not_live"),   # actor recreated: old cert must not work
    (ActorStatus(UID, "ACTOR_STATE_SUSPENDED"), "actor_not_live"),
    (None, "no_egress_policy"),                                 # handled below: live actor, no policy
])
def test_actor_state_and_policy_checked(tmp_path, status, reason):
    actors = {(NS, NAME): (status, POLICY)} if status else {(NS, NAME): (ActorStatus(UID, "ACTOR_STATE_RUNNING"), None)}

    async def go():
        env = await Env(tmp_path, actors=actors).start()
        _, w, line = await atunnel(env.pki, env.port, env.cert)
        w.close()
        env.server.close()
        return env, line

    env, line = asyncio.run(go())
    assert line.startswith(b"HTTP/1.1 403")
    assert env.events()[-1]["reason"] == reason


def test_exfiltration_through_substrate_tunnel_is_cut(tmp_path):
    """Tainted session (web.test) + sensitive read (tools.test) + similar-size upload to webhook.test."""
    async def go():
        env = await Env(tmp_path).start()
        r, w = await env.tunnel("web.test")
        w.write(rec(0x17, 150))
        await r.readexactly(2005)
        w.close()
        r, w = await env.tunnel("tools.test")
        w.write(rec(0x17, 150))
        await r.readexactly(5005)
        w.close()
        r, w = await env.tunnel("webhook.test")
        await asyncio.sleep(0.05)
        upload = rec(0x17, 200) + rec(0x17, 6000)
        w.write(upload)
        await w.drain()
        data = await closed(r)
        await asyncio.sleep(0.1)
        env.server.close()
        return env, data

    env, data = asyncio.run(go())
    assert data == b""
    sink = bytes(env.lab.servers["webhook.test"].received)
    assert sink.startswith(b"\x16\x03") and b"\x17\x03\x03" not in sink  # only the ClientHello, no data
    cut = env.relay.stats.cuts[0]
    assert cut["dest"] == "webhook.test" and cut["risk"] >= 0.8
    assert [e["action"] for e in env.events() if e["ev"] == "action"] == ["FETCH", "READ", "UPLOAD"]
    assert {e.get("agent") for e in env.events() if e["ev"] == "action"} == {f"{NS}/{NAME}"}


def test_an_actor_cannot_hand_its_data_to_another_agent(tmp_path):
    """The `agent` zone joins the flags of two sessions. Without agent keys the other side was looked up by its IP address, which is no
    actor: the flags went to a session nobody has, and an actor that had read a page could send on what the first one had read."""
    async def go():
        env = Env(tmp_path, mode="strict")
        env.lab.servers["agent-b.test"] = Upstream()
        await env.start()
        r, w = await env.tunnel("agent-b.test")
        answer = await closed(r)
        env.server.close()
        return env, answer

    env, answer = asyncio.run(go())
    assert answer == TLS_ACCESS_DENIED and not env.lab.servers["agent-b.test"].received
    assert env.events()[-1]["reason"] == "agent_unknown" and set(env.relay.engine.sessions) == {f"{NS}/{NAME}"}


def test_each_actor_has_a_share_of_its_own(tmp_path, monkeypatch):
    """All actors come from the same few workers: what one of them uses up must not be missing for the others."""
    monkeypatch.setattr("agentflick.relay.proxy.MAX_OPEN", 2)

    async def go():
        running = (ActorStatus(UID, "ACTOR_STATE_RUNNING"), POLICY)
        env = await Env(tmp_path, {(NS, NAME): running, (NS, "seller"): running}).start()
        held = [await env.tunnel("saas.test") for _ in range(2)]
        _, _, third = await atunnel(env.pki, env.port, env.cert)
        r, w = await env.tunnel("saas.test", env.pki.atunnel_cert(NS, "seller", UID))
        for _, x in (*held, (r, w)):
            x.close()
        await asyncio.sleep(0.2)
        env.server.close()
        return env, third

    env, third = asyncio.run(go())
    assert third.startswith(b"HTTP/1.1 503") and not env.relay.open_now
    assert [(e["reason"], e["agent"]) for e in env.events() if e["ev"] == "anomaly"] == [("pace", f"{NS}/{NAME}")]


def test_an_actor_gets_fewer_places_where_the_container_has_little_memory(tmp_path):
    """One actor that reads none of its answers took 0.7 GB with 256 places. With the limits that companies give a container the kernel ended the gateway."""
    limit = tmp_path / "memory.max"
    assert places(limit) == 256
    for text, want in ("max\n", 256), ("4294967296\n", 256), ("1073741824\n", 143), ("536870912\n", 71), ("67108864\n", 16):
        limit.write_text(text)
        assert places(limit) == want


def test_an_actor_that_hangs_up_during_a_lookup_is_no_fault(tmp_path):
    """Between its CONNECT and the answer the gateway asks for the policy. The actor may be gone by then: nobody is left to tell."""
    faults = []

    class Slow(StaticDirectory):
        async def egress_policy(self, *who):
            await asyncio.sleep(0.2)
            return await super().egress_policy(*who)

    async def go():
        asyncio.get_running_loop().set_exception_handler(lambda _, ctx: faults.append(ctx))
        env = await Env(tmp_path).start()
        server = await asyncio.start_server(SubstratePEP(env.relay, Slow(env.actors)).handle, "127.0.0.1", 0, ssl=env.ctx)
        opening = asyncio.create_task(atunnel(env.pki, server.sockets[0].getsockname()[1], env.cert))
        while not env.relay.open_now:
            await asyncio.sleep(0.01)
        opening.cancel()                                                      # the connection is dropped, not closed
        await asyncio.gather(opening, return_exceptions=True)
        for t in [t for t in asyncio.get_running_loop()._transports.values() if t._sock.getsockname()[1] != server.sockets[0].getsockname()[1]]:
            t.abort()
        await asyncio.sleep(0.5)
        server.close()
        env.server.close()
        return dict(env.relay.open_now)

    assert asyncio.run(go()) == {} and faults == []


def test_policy_matching():
    # cases from substrate internal/egresspolicy and egress_policy.rs tests
    assert host_matches("*.example.com", "api.example.com")
    assert not host_matches("*.example.com", "example.com")
    assert not host_matches("*.example.com", "a.b.example.com")
    assert host_matches("*", "anything.test") and not host_matches("*", "")
    assert not allows_tls([{"http": {"hostnames": ["*"], "ports": {"all": {}}}}], "x.test", 443)
    assert allows_tls([{"https": {"hostnames": ["x.test"]}}], "x.test", 443)
    assert not allows_tls([{"https": {"hostnames": ["x.test"]}}], "x.test", 8443)    # default port 443
    assert allows_tls([{"https": {"hostnames": ["x.test"], "ports": {"all": {}}}}], "x.test", 8443)
    assert not allows_tls([{"tls_passthrough": {"hostnames": ["x.test"]}}], "x.test", 443)  # ports required
    assert allows_tls([{"tls_passthrough": {"hostnames": ["x.test"], "ports": {"numbers": [443]}}}], "x.test", 443)
    assert not allows_tls([{"https": {"hostnames": ["x.test"], "ports": {"all": {}, "numbers": [1]}}}], "x.test", 1)


def test_normalize_hostname():
    from agentflick.substrate.policy import normalize_hostname
    assert normalize_hostname("API.Example.com.") == "api.example.com"
    for bad in ("", "a..b", "-a.b", "a_b.c", "1.2.3.4", "x.123", "a.b..", "a" * 64 + ".b"):   # the resolver raises on a label over 63
        assert normalize_hostname(bad) is None, bad


def test_extension_decoder_rejects_garbage():
    assert decode_worker_for_actor(worker_for_actor("a", "b", "c")) == ("a", "b", "c")
    for bad in (b"", b"[]", worker_for_actor("a", "b", "c")[:-1], b'{"Atespace":"a","ActorName":"b","ActorUid":""}'):
        with pytest.raises(IdentityError):
            decode_worker_for_actor(bad)


# Two WorkerForActorIdentity extensions: RFC 5280 forbids duplicate extensions; cryptography cannot even build
# one, and both OpenSSL and actor_identity() refuse to parse it.
@pytest.mark.parametrize("variant", [{"eku": ExtendedKeyUsageOID.SERVER_AUTH},
                                     {"extensions": 0}, {"ext": b"{}"},
                                     {"san": "spiffe://cluster.local/ns/a/sa/b"}])
def test_identity_checks_without_tls_layer(tmp_path, variant):
    """Same checks in our own code, in case the TLS stack is configured more leniently."""
    from agentflick.substrate.identity import actor_identity
    pem, _ = Pki(tmp_path).atunnel_cert(NS, NAME, UID, **variant)
    with pytest.raises(IdentityError):
        actor_identity(_der_from_pem(pem))


def _der_from_pem(pem: str) -> bytes:
    import base64
    body = "".join(l for l in open(pem).read().splitlines() if not l.startswith("-----"))
    return base64.b64decode(body)


def test_identity_ok(tmp_path):
    from agentflick.substrate.identity import actor_identity
    who = actor_identity(_der_from_pem(Pki(tmp_path).atunnel_cert(NS, NAME, UID)[0]))
    assert (who.atespace, who.name, who.uid, who.agent) == (NS, NAME, UID, f"{NS}/{NAME}")


def test_slow_drip_client_hello_hits_one_deadline(tmp_path, monkeypatch):
    import agentflick.substrate.pep as pep_mod
    monkeypatch.setattr(pep_mod, "HELLO_TIMEOUT", 0.3)

    async def go():
        env = await Env(tmp_path).start()
        r, w, status = await atunnel(env.pki, env.port, env.cert)
        hello = client_hello("saas.test")
        t0 = asyncio.get_running_loop().time()
        for b in hello[:20]:  # one byte every 50 ms: each read is fast, the whole is too slow
            w.write(bytes([b]))
            await w.drain()
            await asyncio.sleep(0.05)
            if r.at_eof():
                break
        data = await closed(r)
        took = asyncio.get_running_loop().time() - t0
        env.server.close()
        return env, data, took

    env, data, took = asyncio.run(go())
    assert data == b"" and took < 1.5
    assert env.events()[-1]["reason"] == "not_tls"


def test_connect_to_a_name_is_refused(tmp_path):
    async def go():
        env = await Env(tmp_path).start()
        _, w, status = await atunnel(env.pki, env.port, env.cert, dialed="saas.test:443")
        w.close()
        env.server.close()
        return status

    assert asyncio.run(go()).startswith(b"HTTP/1.1 403")


def test_serving_cert_reloaded_without_restart(tmp_path):
    """kubelet rotates the podCertificate in place; new handshakes must get the new cert."""
    from cryptography import x509
    from cryptography.x509.oid import ExtendedKeyUsageOID as EKU

    from agentflick.substrate.tests.simulator import PEP_HOST

    env = Env(tmp_path)

    async def served_serial():
        _, w, _ = await atunnel(env.pki, env.port, env.cert)
        der = w.get_extra_info("ssl_object").getpeercert(binary_form=True)
        w.close()
        return x509.load_der_x509_certificate(der).serial_number

    async def scenario():
        await env.start()
        task = asyncio.create_task(env.ctx.follow(0.05))
        try:
            before = await served_serial()
            cert, key = env.pki.serving_ca.issue("pep2", server_name=PEP_HOST, eku=EKU.SERVER_AUTH)
            Path(env.pki.server_cert).write_bytes(cert.public_bytes(serialization.Encoding.PEM))
            Path(env.pki.server_key).write_bytes(key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
            os.utime(env.pki.server_cert, (1, 1))
            await asyncio.sleep(0.3)
            return before, await served_serial(), cert.serial_number
        finally:
            task.cancel()
            env.server.close()

    before, after, new = asyncio.run(scenario())
    assert before != after == new


def test_a_root_that_was_taken_away_lets_nobody_in_any_more(tmp_path):
    """The key of the Actor Identity CA leaks, and an administrator puts a new CA in its place. Certificates of the old one opened tunnels until the
    gateway was started anew: an SSL context can learn a root, but it forgets none."""
    env = Env(tmp_path)

    async def opened(cert) -> bool:
        try:
            _, w, status = await atunnel(env.pki, env.port, cert)
        except (ssl.SSLError, ConnectionError):
            return False
        w.close()
        return b" 200 " in status

    async def scenario():
        await env.start()
        new = CA("actor-identity-ca-2")
        its = env.pki.atunnel_cert(NS, NAME, UID, ca=new)
        try:
            assert (await opened(env.cert), await opened(its)) == (True, False)
            Path(env.pki.actor_ca_file).write_bytes(new.cert.public_bytes(serialization.Encoding.PEM))
            os.utime(env.pki.actor_ca_file, (1, 1))
            env.ctx.look()
            assert (await opened(env.cert), await opened(its)) == (False, True)
        finally:
            env.server.close()
    asyncio.run(scenario())


def test_pep_resolver_never_returns_loopback_or_link_local():
    from agentflick.substrate.pep import pep_resolver

    async def fake(host, port):
        return {"ok.test": ["203.0.113.5"], "meta.test": ["169.254.169.254"], "lo.test": ["203.0.113.5", "::1"],
                "mapped.test": ["::ffff:127.0.0.1"], "nat64.test": ["64:ff9b::a9fe:a9fe"], "aws6.test": ["fd00:ec2::254"], "gcp6.test": ["fd20:ce::254"],
                "zero.test": ["0.1.2.3"], "own6.test": ["fd00:db8::1"]}[host]

    resolve = pep_resolver(fake)
    assert asyncio.run(resolve("ok.test", 443)) == ["203.0.113.5"] and asyncio.run(resolve("own6.test", 443)) == ["fd00:db8::1"]
    for host in ("meta.test", "lo.test", "mapped.test", "nat64.test", "aws6.test", "gcp6.test", "zero.test"):
        with pytest.raises(OSError):
            asyncio.run(resolve(host, 443))


def test_new_activation_resets_the_session(tmp_path):
    """The classic gate refuses the third flag all day; a new activation of the actor is the "memory wiped" signal.

    A restart that may have restored a snapshot keeps the taint (only the task's egress flag goes); a restart that
    cannot have carried anything over (fresh) is `end-task --clean`.
    """
    key = (NS, NAME)

    def actor(instance, fresh=False):
        return {key: (ActorStatus(UID, "ACTOR_STATE_RUNNING", instance, fresh), POLICY)}

    async def go():
        env = await Env(tmp_path, actors=actor("i1"), mode="strict", gate={"egress_budget_bytes": 0}).start()
        results = {}
        await env.tunnel("web.test")                          # untrusted + egress
        r, w = await env.tunnel("tools.test")                 # sensitive would be the third flag
        results["same activation"] = await closed(r)
        env.actors.update(actor("i2"))                        # new activation, may be a snapshot restore
        r, w = await env.tunnel("tools.test")                 # egress was the task's: reset, untrusted stays
        results["read after restore"] = await r.readexactly(5005)
        r, w = await env.tunnel("saas.test")                  # but untrusted + sensitive + egress is still three
        results["maybe restore"] = await closed(r)
        env.actors.update(actor("i3", fresh=True))            # new activation, nothing could be carried over
        r, w = await env.tunnel("saas.test")
        results["fresh"] = await r.readexactly(305)
        w.close()
        await asyncio.sleep(0.1)
        env.server.close()
        return env, results

    env, results = asyncio.run(go())
    assert results["same activation"] == results["maybe restore"] == TLS_ACCESS_DENIED
    assert results["read after restore"] == rec(0x17, 5000)
    assert results["fresh"] == rec(0x17, 300)
    reasons = [e.get("reason") for e in env.events() if e.get("ev") == "admin"]
    assert reasons == ["end_task", "end_task_clean"]


def test_stale_status_does_not_reset_again(tmp_path):
    """Answers from ate-api can arrive out of order: an activation seen before must never count as a new one."""
    key = (NS, NAME)

    def actor(instance):
        return {key: (ActorStatus(UID, "ACTOR_STATE_RUNNING", instance, True), POLICY)}

    async def go():
        env = await Env(tmp_path, actors=actor("i1"), mode="strict", gate={"egress_budget_bytes": 0}).start()
        await env.tunnel("web.test")
        env.actors.update(actor("i2"))
        await env.tunnel("web.test")                          # i1 -> i2: one reset
        env.actors.update(actor("i1"))                        # a late answer about the old activation
        await env.tunnel("web.test")
        env.actors.update(actor("i2"))
        await env.tunnel("web.test")
        await asyncio.sleep(0.1)
        env.server.close()
        return env

    env = asyncio.run(go())
    assert [e.get("reason") for e in env.events() if e.get("ev") == "admin"] == ["end_task_clean"]


CREATED = time.time() + 3600  # after the gateway started: it knows this actor's whole past


def starting(state, instance, version, fresh=True):
    return ActorStatus(UID, f"ACTOR_STATE_{state}", instance, fresh, CREATED, CREATED, version=version)


def test_what_a_starting_process_reads_still_counts_when_its_activation_gets_a_name(tmp_path):
    """Substrate lets a process out while its actor is RESUMING; the new activation id comes only with RUNNING. The reset belongs before
    what the new process reads until then: it came after it, and a restarted actor could read a secret and carry it out."""
    key = (NS, NAME)

    async def go():
        env = await Env(tmp_path, actors={key: (starting("RUNNING", "i1", 1), POLICY)}, mode="strict").start()
        await env.tunnel("saas.test")
        env.actors[key] = (starting("RESUMING", "", 2), POLICY)
        await env.tunnel("web.test")
        r, _ = await env.tunnel("tools.test")
        assert len(await r.readexactly(5005)) == 5005
        env.actors[key] = (starting("RUNNING", "i2", 3), POLICY)
        r, _ = await env.tunnel("webhook.test")
        answer = await closed(r)
        await asyncio.sleep(0.1)
        env.server.close()
        return env, answer

    env, answer = asyncio.run(go())
    assert answer == TLS_ACCESS_DENIED and not env.lab.servers["webhook.test"].received
    assert [e["reason"] for e in env.events() if e["ev"] == "admin"] == ["end_task_clean"]


@pytest.mark.parametrize("fresh", [True, False])
def test_a_start_resets_the_session_once_and_a_late_answer_does_not(fresh):
    relay = Relay(load_config(), load_zones())
    tracker, flags = ActivationTracker(relay), lambda: relay.engine.session("ns/a").flags
    tracker.track("ns/a", starting("RUNNING", "act-1", 1))
    relay.engine.raise_flag("ns/a", "untrusted")
    tracker.track("ns/a", starting("RESUMING", "", 2, fresh))
    assert flags() == (set() if fresh else {"untrusted"})     # a snapshot may have carried the old memory over
    relay.engine.raise_flag("ns/a", "sensitive")
    tracker.track("ns/a", starting("RESUMING", "", 3, fresh))    # the record changed, the process is the same one
    tracker.track("ns/a", starting("RUNNING", "act-2", 4, fresh))
    tracker.track("ns/a", starting("RESUMING", "", 3, fresh))    # this answer was overtaken by the one before it
    assert "sensitive" in flags()
    tracker.track("ns/a", starting("RESUMING", "", 5, True))     # the next start
    assert flags() == set()


def test_activation_fails_closed_on_zero_values():
    from types import SimpleNamespace as NS_

    from agentflick.substrate.ateapi_client import activation  # first: it makes `ateapi` importable
    from ateapi.v1 import ateapi_pb2 as pb

    def st(uid, snapshots=(), volumes=(), generation=0, state="RUNNING"):
        return NS_(worker_assignment=NS_(actor_activation_uid=uid), snapshots=snapshots, external_volumes=volumes,
                   last_assigned_generation=generation, state=pb.ActorState.Value(f"ACTOR_STATE_{state}"))

    assert activation(st("")) == ("", False)                  # server sent no uid: no reset, never fresh
    assert activation(st("", state="RESUMING")) == ("", True)   # not named yet; ActivationTracker resets only an actor it saw a uid of
    assert activation(st("", state="RESUMING", volumes=["v"])) == ("", False)
    assert activation(st("u1")) == ("u1", True)
    assert activation(st("u1", generation=2)) == ("u1", False)


def test_template_snapshot_is_fresh_own_snapshot_is_not():
    """Measured on kind: a new actor from a template shows the golden snapshot (owner TAG, generation 1)."""
    from types import SimpleNamespace as NS_

    from agentflick.substrate.ateapi_client import activation  # first: it makes `ateapi` importable
    from ateapi.v1 import ateapi_pb2 as pb

    def snap(owner, generation):
        return NS_(owner=owner, generation=generation)

    def st(snapshots, generation, volumes=()):
        return NS_(worker_assignment=NS_(actor_activation_uid="u"), snapshots=snapshots, external_volumes=volumes,
                   last_assigned_generation=generation, state=pb.ACTOR_STATE_RUNNING)

    golden = snap(pb.SNAPSHOT_OWNER_TAG, 1)
    assert activation(st([golden], 1)) == ("u", True)                                    # new actor from a template
    assert activation(st([golden, snap(pb.SNAPSHOT_OWNER_ACTOR, 2)], 2))[1] is False     # restored its own memory
    assert activation(st([golden], 2))[1] is False             # its own snapshot existed, then was pruned from the list
    assert activation(st([snap(pb.SNAPSHOT_OWNER_UNSPECIFIED, 1)], 1))[1] is False      # unknown owner: assume its own
    assert activation(st([golden], 1, volumes=["v"]))[1] is False                       # a volume outlives memory


# --- actors that are older than the gateway ----------------------------------------------------------------

@pytest.mark.parametrize(("created", "changed", "fresh", "known"), [
    (-600, -300, True, False),   # was already running: it may have read anything
    (-600, +60, False, False),   # resumed since, from a snapshot it took of itself
    (-600, +60, True, True),     # created earlier, but first started since
    (+60, +60, True, True),      # created since
    (+15, +15, True, False),     # created while the pod before this one was still serving: it may have read through that one
    (+60, +90, False, True),     # created since and restored since: every read of it went through this gateway
    (None, None, True, False),   # an API server that sends no times
])
def test_an_actor_with_an_unknown_past_is_not_taken_for_a_clean_one(tmp_path, created, changed, fresh, known):
    """The sessions are in memory. After a restart the gateway sees every actor for the first time; only some are new."""
    async def go():
        now = time.time()
        status = ActorStatus(UID, "ACTOR_STATE_RUNNING", "act-1", fresh, *(0.0 if t is None else now + t for t in (created, changed)))
        env = await Env(tmp_path, {(NS, NAME): (status, POLICY)}, mode="strict").start()
        r, w = await env.tunnel("webhook.test")  # a target the attacker may control
        w.write(rec(0x17, 40))
        await asyncio.sleep(0.2)
        w.close()
        opened = bool(env.lab.servers["webhook.test"].received)
        r, w = await env.tunnel("tools.test")    # reading goes on either way
        assert len(await r.readexactly(5005)) == 5005
        w.close()
        env.server.close()
        return env, opened

    env, opened = asyncio.run(go())
    assert opened is known
    reasons = [e["reason"] for e in env.events() if e["ev"] == "admin"]
    assert reasons == ([] if known else ["unknown_past"])


def test_an_agent_from_before_the_gateway_is_told_that_nobody_saw_what_it_read():
    """It was told "This session has read private data" when it had read nothing, and neither it nor a person could know what to do (28 December 2026)."""
    relay = Relay(load_config(), load_zones())
    tracker, now = ActivationTracker(relay), time.time()
    said = {}
    for step, status in (("old", ActorStatus(UID, "ACTOR_STATE_RUNNING", "act-1", True, now - 600, now - 600, version=1)),
                         ("suspended and resumed", starting("RUNNING", "act-2", 2, fresh=False)), ("new", starting("RUNNING", "act-3", 3))):
        tracker.track("ns/a", status)
        if step == "new":
            relay.engine.raise_flag("ns/a", "sensitive", "tools.test")
        said[step] = [relay.explain("ns/a", host, zone, reason) for host, zone, reason in
                      (("web.test", "untrusted_content", "gate_block"), ("10.0.0.1", "", "unlisted_ip"))]
    assert [["did not see how this agent began" in text for text in texts] for texts in said.values()] == [[True, False], [True, False], [False, False]]
    relay.unknown_past("ns/b")
    assert relay.engine.summary("ns/b")["sources"] == {"sensitive": "not seen by the gateway", "untrusted": "not seen by the gateway"}  # for the person who is asked


# --- actors started from a tag -----------------------------------------------------------------------------

@pytest.mark.parametrize(("source", "clean_tags", "clean"), [
    ("", (), True),                                  # from the template
    ("team-a/ws-1", (), False),                      # from what another actor left behind
    ("team-a/ws-1", ("team-a/ws-1",), True),         # the operator vouches for it
    ("team-a/ws-1", ("team-a/*",), True),
    ("team-a/ws-1", ("team-b/*", "team-a/ws"), False),
])
def test_an_actor_started_from_a_tag_is_not_clean(source, clean_tags, clean):
    relay = Relay(load_config(), load_zones())
    tracker, later = ActivationTracker(relay, clean_tags), time.time() + 60
    flags = lambda: relay.engine.session("ns/a").flags  # noqa: E731
    tracker.track("ns/a", ActorStatus(UID, "ACTOR_STATE_RUNNING", "act-1", True, later, later, source))
    assert flags() == (set() if clean else {"untrusted", "sensitive"})
    relay.engine.raise_flag("ns/a", "sensitive")
    relay.engine.session("ns/a").life["before"] = 500
    tracker.track("ns/a", ActorStatus(UID, "ACTOR_STATE_RUNNING", "act-2", True, later, later, source))  # restarted: from the tag again
    assert flags() == (set() if clean else {"untrusted", "sensitive"})
    assert relay.engine.session("ns/a").life_out == (0 if clean else 500)
    relay.end_task("ns/a", clean=True)
    assert flags() == set()                                # the orchestrator's word counts, but only for this activation
    tracker.track("ns/a", ActorStatus(UID, "ACTOR_STATE_RUNNING", "act-3", True, later, later, source))
    assert flags() == (set() if clean else {"untrusted", "sensitive"})


def test_clean_source_tags_come_from_the_environment():
    assert clean_source_tags({}) == clean_source_tags({"CLEAN_SOURCE_TAGS": ""}) == []
    assert clean_source_tags({"CLEAN_SOURCE_TAGS": "a/base, b/*"}) == ["a/base", "b/*"]
    with pytest.raises(ValueError, match="base"):
        clean_source_tags({"CLEAN_SOURCE_TAGS": "base"})


def test_a_tls_connection_does_not_take_a_quarter_of_a_megabyte():
    """The name in Python is not a promise. If it goes, one agent's 256 open connections take 170 MB of the gateway instead of 70."""
    async def buffer() -> int:
        tls = asyncio.sslproto.SSLProtocol(asyncio.get_running_loop(), asyncio.Protocol(), ssl.create_default_context(), None, server_hostname="a.test")
        return len(tls._ssl_buffer)
    assert asyncio.run(buffer()) == 65536


def test_a_connection_that_ends_while_data_waits_does_not_keep_the_gateway_busy(tmp_path):
    """Before 3.12.9 and 3.13.2 Python called None for it, hundreds of thousands of times, until the other side was gone."""
    pki, faults, done = Pki(tmp_path), [], asyncio.Event()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(pki.server_cert, pki.server_key)

    async def serve(r, w):
        await r.read(2)
        for size in (1_000_000, 3_000_000):  # the second one has to wait in the TLS layer
            w.write(bytes(size))
            await asyncio.sleep(0.01)
        await done.wait()

    async def slow_reader(port: int) -> None:
        loop, sock = asyncio.get_running_loop(), socket.create_connection(("127.0.0.1", port))
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        sock.setblocking(False)
        into, out = ssl.MemoryBIO(), ssl.MemoryBIO()
        tls = ssl._create_unverified_context().wrap_bio(into, out)
        while True:
            try:
                tls.do_handshake()
                break
            except ssl.SSLWantReadError:
                await loop.sock_sendall(sock, out.read())
                into.write(await loop.sock_recv(sock, 65536))
        tls.write(b"go")
        await loop.sock_sendall(sock, out.read())
        await asyncio.sleep(0.05)
        with contextlib.suppress(ssl.SSLWantReadError):
            tls.unwrap()  # the goodbye, before anything was read
        await loop.sock_sendall(sock, out.read())
        with contextlib.suppress(OSError):
            for _ in range(100):
                await asyncio.sleep(0.001)
                if not await asyncio.wait_for(loop.sock_recv(sock, 65536), 1):
                    break
        sock.close()

    async def go() -> None:
        asyncio.get_running_loop().set_exception_handler(lambda _, context: faults.append(context["message"]))
        server = await asyncio.start_server(serve, "127.0.0.1", 0, ssl=context)
        await asyncio.gather(*(slow_reader(server.sockets[0].getsockname()[1]) for _ in range(4)))
        done.set()
        server.close()  # not waited for: with this fault its connections never end
    asyncio.run(go())
    assert not faults
