"""A client that does not play by the rules: malformed CONNECT lines, a TLS name that differs from the CONNECT name, floods."""

from __future__ import annotations

import asyncio
import dataclasses
import json
import os
import random
import time

import pytest

from agentflick.inference.engine import ReadMark
from agentflick.relay import tunnel
from agentflick.relay.config import load_config, load_zones
from agentflick.relay.events import Event, EventLog
from agentflick.relay.proxy import Recent, Relay, _split_target
from agentflick.relay.sni import ECH, SERVER_NAME
from agentflick.relay.tests.test_admit import client_hello, with_extension
from agentflick.relay.tests.test_proxy import Upstream, connect, read_events, rec, start_relay


@pytest.mark.parametrize("target", ["h:\xb2", "h:" + "9" * 5000, "a..b:443", "a" * 64 + ".x:443", "t\xe9st:443", "\x1b[31mx:443",
                                    "x" * 300 + ":443", ".:443", ":443", "h", "h:0", "h:65536", "h:-1", "[::1:443x", "[]:443",
                                    "[fe80::1%eth0]:443", "[2001:db8::1%" + "a." * 30000 + "a]:443", "[2001:db8::1%\x1b[2J]:443"])
def test_malformed_targets_are_rejected(target):
    """The last three: the scope of an IPv6 address had no limit. Forty such lines, without a key, stopped the relay for half a minute, and each was a
    line of 61 KB in the log."""
    assert _split_target(target) is None


@pytest.mark.parametrize(("target", "want"), [
    ("Web.Test.:443", ("web.test", 443)), ("[::1]:443", ("::1", 443)), ("10.0.0.1:8443", ("10.0.0.1", 8443)),
    ("my_service:80", ("my_service", 80)), ("xn--mnchen-3ya.example:443", ("xn--mnchen-3ya.example", 443)),
    ("1572864003:443", ("93.192.0.3", 443)), ("0x5dc00003:443", ("93.192.0.3", 443)), ("93.192.3:443", ("93.192.0.3", 443))])
def test_valid_targets_still_parse(target, want):
    """The last three are names for us and addresses for the C library, which looks them up: they came past the rule for addresses that nobody listed."""
    assert _split_target(target) == want


def test_random_bytes_never_raise_and_always_get_an_answer(tmp_path):
    async def scenario():
        errors = []
        asyncio.get_running_loop().set_exception_handler(lambda _, ctx: errors.append(ctx))
        cfg = dataclasses.replace(load_config(), mode="strict")

        async def resolve(host, port):
            raise OSError("no DNS in this test")

        relay = Relay(cfg, load_zones(), None, resolve=resolve)
        server = await asyncio.start_server(relay.handle_client, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        rng = random.Random(7)

        async def one(line: bytes) -> bytes:
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            writer.write(line + b"\r\n\r\n")
            writer.write_eof()
            try:
                return await asyncio.wait_for(reader.read(), 5)
            finally:
                writer.close()

        lines = []
        for _ in range(400):
            junk = bytes(rng.choice(b"\x00\x1b\xb2\xff:.[]%@/-_aZ09 ") for _ in range(rng.randrange(1, 40)))
            lines.append(rng.choice([b"CONNECT %s HTTP/1.1", b"CONNECT a.test:%s HTTP/1.1", b"POST /agentflick/signal%s HTTP/1.1",
                                     b"%s"]) % junk)
        lines.append(b"POST http://[::1 HTTP/1.1")           # urlsplit raises on it
        for i in range(0, len(lines), 50):
            for line, answer in zip(lines[i:i + 50], await asyncio.gather(*(one(x) for x in lines[i:i + 50])), strict=True):
                assert answer.startswith(b"HTTP/1.1 4") or answer.startswith(b"HTTP/1.1 502"), (line, answer)
        server.close()
        assert errors == [] and not relay.tunnels
    asyncio.run(scenario())


def run_hello(tmp_path, target: str, *chunks: bytes):
    async def scenario():
        up = Upstream()
        await up.start()
        relay, server, port = await start_relay(tmp_path, up, mode="shield")
        reader, writer, status = await connect(port, target)
        assert b"200" in status
        try:
            for chunk in chunks:
                writer.write(chunk)
                await writer.drain()
                await asyncio.sleep(0.02)
            writer.write_eof()
        except (ConnectionError, OSError):
            pass
        for _ in range(100):  # a busy machine takes longer than an idle one
            await asyncio.sleep(0.05)
            if any(e["ev"] == "close" for e in read_events(tmp_path)):
                break
        server.close()
        return bytes(up.received)
    received = asyncio.run(scenario())
    return received, [e for e in read_events(tmp_path) if e["ev"] == "close"][-1]


def test_tls_name_other_than_the_connect_name_is_cut(tmp_path):
    """Domain fronting with a visible SNI: the gate authorised saas.test, the client asks the server for someone else."""
    received, close = run_hello(tmp_path, "saas.test:443", client_hello("attacker.test"))
    assert received == b"" and close["reason"] == "sni_mismatch" and close["decision"] == "cut"


@pytest.mark.parametrize(("target", "name"), [("saas.test:443", "SaaS.test"), ("saas.test.:443", "saas.test"),
                                              ("saas.test:443", None), ("10.1.2.3:443", "saas.test")])
def test_matching_missing_or_ip_target_names_pass(tmp_path, target, name):
    hello = client_hello(name)
    received, close = run_hello(tmp_path, target, hello)
    assert received == hello and close.get("reason") is None


def names(*hosts: bytes) -> bytes:
    entries = b"".join(b"\0" + len(host).to_bytes(2) + host for host in hosts)
    return len(entries).to_bytes(2) + entries


@pytest.mark.parametrize(("hello", "reason"), [
    (with_extension(client_hello(None), SERVER_NAME, names(b"saas.test")), None),
    (with_extension(client_hello("saas.test"), SERVER_NAME, names(b"attacker.test")), "ech_block"),
    (with_extension(client_hello(None), SERVER_NAME, names(b"saas.test", b"attacker.test")), "sni_mismatch"),
    (with_extension(client_hello(None), SERVER_NAME, names(b"saas.test") + names(b"attacker.test")[2:]), "sni_mismatch")],
                         ids=["once", "two extensions", "two names", "a second name after the end of the list"])
def test_a_name_given_twice_is_cut(tmp_path, hello, reason):
    """TLS forbids both forms. A server that reads the last name would answer for a host the gate knows nothing of."""
    received, close = run_hello(tmp_path, "saas.test:443", hello)
    assert received == (b"" if reason else hello) and close.get("reason") == reason


def test_second_client_hello_is_checked_too(tmp_path):
    """After a HelloRetryRequest the client sends a second ClientHello; it must not name another host or hide one."""
    good = client_hello("saas.test")
    for n, (second, reason) in enumerate([(client_hello("attacker.test"), "sni_mismatch"),
                                          (with_extension(good, ECH, b"\x00" * 8), "ech_block")]):
        (path := tmp_path / str(n)).mkdir()
        received, close = run_hello(path, "saas.test:443", good, rec(0x14, 1) + second)
        assert second not in received and close["reason"] == reason


def one_record(*messages: bytes) -> bytes:
    body = b"".join(messages)
    return bytes([0x16, 3, 1]) + len(body).to_bytes(2) + body


@pytest.mark.parametrize("record", [
    one_record(b"\x00\x00\x00\x00", client_hello("attacker.test")[5:]),
    one_record(client_hello("saas.test")[5:], client_hello("attacker.test")[5:]),
    one_record(client_hello("saas.test")[5:], b"\x00"),
], ids=["a HelloRequest in front", "two in one record", "a byte behind it"])
def test_a_first_message_that_is_not_one_client_hello_is_cut(tmp_path, record):
    """No client sends these, and OpenSSL refuses them. A server that does not would answer for a host the gate knows nothing of."""
    received, close = run_hello(tmp_path, "saas.test:443", record)
    assert received == b"" and close["reason"] == "ech_block"


def fragments(hello: bytes, first: int) -> bytes:
    """The same ClientHello split over two records, `first` bytes in the first one."""
    body = hello[5:]
    return b"".join(bytes([0x16, 3, 1]) + len(part).to_bytes(2, "big") + part for part in (body[:first], body[first:]))


def old_version(hello: bytes) -> bytes:
    return hello[:9] + b"\x03\x01" + hello[11:]


@pytest.mark.parametrize("before", [rec(0x14, 1), rec(0x15, 2), rec(0x16, 0), client_hello("saas.test") + rec(0x14, 1)],
                         ids=["ccs", "alert", "empty", "second hello"])
@pytest.mark.parametrize("shape", [lambda h: h, old_version, lambda h: fragments(h, 1), lambda h: fragments(h, 5),
                                   lambda h: fragments(h, 60)], ids=["whole", "old version", "split 1", "split 5", "split 60"])
def test_a_hello_for_another_host_cannot_be_smuggled_past_the_check(tmp_path, before, shape):
    received, close = run_hello(tmp_path, "saas.test:443", before, shape(client_hello("attacker.test")))
    assert b"attacker.test" not in received and close["reason"] in ("sni_mismatch", "ech_block")


def test_encrypted_handshake_record_is_not_mistaken_for_a_client_hello(tmp_path):
    """TLS 1.2: the encrypted Finished is a handshake record with random bytes; one in 256 starts like a ClientHello."""
    finished = bytes([0x16, 3, 3, 0, 40, 1]) + b"\x9c" * 39
    received, close = run_hello(tmp_path, "saas.test:443", client_hello("saas.test"), rec(0x14, 1) + finished)
    assert received.endswith(finished) and close.get("reason") is None


def test_held_data_is_bounded(tmp_path, monkeypatch):
    """The sender decides how fast held data piles up: reading pauses at the limit, nothing is lost, nothing is reordered."""
    monkeypatch.setattr(tunnel, "HOLD_MAX_BYTES", 200_000)

    async def scenario():
        up = Upstream()
        await up.start()
        relay, server, port = await start_relay(tmp_path, up, mode="shield")
        session = relay.engine.session("127.0.0.1")
        session.tainted_until = time.time() + 300
        session.reads.append(ReadMark("r", "tools.test", time.time(), 10**9))  # so big that no upload here comes close to it
        _, writer, _ = await connect(port, "webhook.test:443")
        sent = client_hello("webhook.test") + b"".join(rec(0x17, 10_000 + i) for i in range(100))
        writer.write(sent)
        peak = 0
        for _ in range(400):
            peak = max([peak, *(t.hold_bytes for t in relay.tunnels)])
            if len(up.received) == len(sent):
                break
            await asyncio.sleep(0.01)
        server.close()
        writer.close()
        assert bytes(up.received) == sent
        assert 0 < peak <= 200_000 + tunnel.READ_CHUNK + 20_000
    asyncio.run(scenario())


def test_statistics_do_not_grow_without_end():
    recent = Recent()
    for i in range(Recent.LIMIT * 2 + 1):
        recent.append(i)
    assert len(recent) <= Recent.LIMIT and recent[-1] == Recent.LIMIT * 2
    assert json.loads(json.dumps(recent)) == list(recent)


def test_log_can_be_truncated_while_the_relay_writes(tmp_path):
    """docs/install.md recommends logrotate with copytruncate: the open file must keep working, with no hole at the start."""
    path = tmp_path / "events.jsonl"
    log = EventLog(path)
    for _ in range(100):
        log.write(Event(t=1.0, conn="c1", dest="x.test", ev="open"))
    os.truncate(path, 0)
    log.write(Event(t=2.0, conn="c2", dest="x.test", ev="open"))
    log.close()
    assert [json.loads(line)["conn"] for line in path.read_text().splitlines()] == ["c2"]
