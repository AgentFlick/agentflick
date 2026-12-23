"""The Relay.admit hook (for front ends that verify identity themselves) and the SNI reader."""

from __future__ import annotations

import asyncio
import ssl

from agentflick.relay.refusal import TLS_ACCESS_DENIED
from agentflick.relay.sni import client_hello_sni
from agentflick.relay.tests.test_proxy import Upstream, read_events, rec, settle, start_relay


def client_hello(server_name: str | None) -> bytes:
    ctx = ssl.create_default_context()
    ctx.check_hostname = server_name is not None
    if server_name is None:
        ctx.verify_mode = ssl.CERT_NONE
    out = ssl.MemoryBIO()
    obj = ctx.wrap_bio(ssl.MemoryBIO(), out, server_hostname=server_name)
    try:
        obj.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return out.read()


def test_sni_from_real_client_hello():
    assert client_hello_sni(client_hello("WebHook.test")) == "webhook.test"
    assert client_hello_sni(client_hello(None)) is None


def test_sni_rejects_garbage_and_truncation():
    hello = client_hello("webhook.test")
    assert client_hello_sni(rec(0x17, 100)) is None
    assert client_hello_sni(b"") is None
    for cut in (6, 50, len(hello) // 2, len(hello) - 1):
        assert client_hello_sni(hello[:cut]) is None


async def front_end(relay, prefix: bytes, host: str, agent: str):
    """A front end that verifies identity itself: returns the 200 itself, reads the first record, then admit."""
    async def handle(reader, writer):
        await relay.admit(reader, writer, host, 443, agent=agent, source="10.0.0.9",
                          prefix=prefix, established=True)
    return await asyncio.start_server(handle, "127.0.0.1", 0)


def test_admit_forwards_prefix_and_writes_no_http(tmp_path):
    hello = client_hello("saas.test")

    async def scenario():
        up = Upstream()
        up.reply = rec(0x16, 90)
        await up.start()
        relay, _, _ = await start_relay(tmp_path, up, mode="shield")
        srv = await front_end(relay, hello, "saas.test", "ns1/actor-a")
        reader, writer = await asyncio.open_connection("127.0.0.1", srv.sockets[0].getsockname()[1])
        got = await reader.readexactly(len(up.reply))  # no HTTP line, the target's bytes directly
        writer.write(rec(0x17, 40))
        await writer.drain()
        await settle()
        writer.close()
        await settle()
        srv.close()
        return up, got

    up, got = asyncio.run(scenario())
    assert got == rec(0x16, 90)
    assert bytes(up.received) == hello + rec(0x17, 40)
    events = read_events(tmp_path)
    assert events[0]["ev"] == "open" and events[0]["agent"] == "ns1/actor-a"
    assert any(e["ev"] == "record" and e["dir"] == "out" and e["rec_type"] == 0x16 for e in events)


def test_admit_refusal_after_the_200_is_a_tls_alert(tmp_path):
    """No HTTP inside the tunnel; "access denied" instead of a dropped connection, which agents take for a network fault."""
    async def scenario():
        up = Upstream()
        await up.start()
        relay, _, _ = await start_relay(tmp_path, up, mode="allowlist")
        srv = await front_end(relay, client_hello("webhook.test"), "unknown.example", "ns1/actor-a")
        reader, writer = await asyncio.open_connection("127.0.0.1", srv.sockets[0].getsockname()[1])
        data = await reader.read()
        srv.close()
        return up, data

    up, data = asyncio.run(scenario())
    assert data == TLS_ACCESS_DENIED and bytes(up.received) == b""
    assert read_events(tmp_path)[-1]["reason"] == "allowlist_block"


# --- ECH: the outer SNI is a CDN name, the real target is encrypted; the relay would authorize the wrong name ---

def with_extension(hello: bytes, ext_type: int, body: bytes) -> bytes:
    """Appends an extension to the end of a real ClientHello's extension list and fixes the three lengths."""
    ext = ext_type.to_bytes(2) + len(body).to_bytes(2) + body
    i = 5 + 4 + 2 + 32
    i += 1 + hello[i]
    i += 2 + int.from_bytes(hello[i:i + 2])
    i += 1 + hello[i]
    ext_len = int.from_bytes(hello[i:i + 2]) + len(ext)
    msg = hello[5:i] + ext_len.to_bytes(2) + hello[i + 2:] + ext
    msg = msg[:1] + (len(msg) - 4).to_bytes(3) + msg[4:]
    return hello[:3] + len(msg).to_bytes(2) + msg


def split_records(hello: bytes) -> bytes:
    """Splits the same ClientHello into two handshake records (valid TLS, but not complete in the first record)."""
    body = hello[5:]
    half = len(body) // 2
    return b"".join(hello[:3] + len(part).to_bytes(2) + part for part in (body[:half], body[half:]))


def test_extension_reader():
    from agentflick.relay.sni import ECH, client_hello_extensions

    hello = client_hello("saas.test")
    assert ECH not in client_hello_extensions(hello)
    ech = with_extension(hello, ECH, b"\x00" * 40)
    assert ECH in client_hello_extensions(ech)
    assert client_hello_sni(ech) == "saas.test"                    # the outer name is still read
    assert client_hello_extensions(split_records(hello)) is None


def _send_first_record(tmp_path, data: bytes):
    async def scenario():
        up = Upstream()
        await up.start()
        relay, server, port = await start_relay(tmp_path, up, mode="shield")
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(b"CONNECT saas.test:443 HTTP/1.1\r\nHost: saas.test:443\r\n\r\n")
        await reader.readuntil(b"\r\n\r\n")
        writer.write(data)
        await writer.drain()
        await settle()
        server.close()
        return up

    up = asyncio.run(scenario())
    closes = [e for e in read_events(tmp_path) if e["ev"] == "close"]
    return bytes(up.received), closes[-1] if closes else None


def test_plain_client_hello_passes(tmp_path):
    hello = client_hello("saas.test")
    received, close = _send_first_record(tmp_path, hello)
    assert received == hello and close is None


def test_early_data_in_a_real_client_hello_is_noted(tmp_path):
    """With 0-RTT the first 0x17 record may be a request, so it must not pass as the TLS 1.3 Finished message."""
    from agentflick.relay.sni import EARLY_DATA

    async def noted(path, hello):
        up = Upstream()
        await up.start()
        relay, server, port = await start_relay(path, up, mode="shield")
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(b"CONNECT saas.test:443 HTTP/1.1\r\nHost: saas.test:443\r\n\r\n" + hello)
        await reader.readuntil(b"\r\n\r\n")
        await settle()
        flags = [c.first_is_data for c in relay.engine.conns.values()]
        writer.close()
        server.close()
        return flags

    hello = client_hello("saas.test")
    (tmp_path / "a").mkdir(), (tmp_path / "b").mkdir()
    assert asyncio.run(noted(tmp_path / "a", hello)) == [False]
    assert asyncio.run(noted(tmp_path / "b", with_extension(hello, EARLY_DATA, b""))) == [True]


def test_ech_client_hello_is_cut_before_upstream(tmp_path):
    from agentflick.relay.sni import ECH

    for data in (with_extension(client_hello("saas.test"), ECH, b"\x00" * 40), split_records(client_hello("saas.test"))):
        received, close = _send_first_record(tmp_path, data)
        assert received == b""
        assert close["reason"] == "ech_block" and close["decision"] == "cut"
