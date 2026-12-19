"""The relay with real OpenSSL on both ends: the other relay tests use hand-made records, these use what clients really send."""

from __future__ import annotations

import asyncio
import dataclasses
import os
import ssl

import pytest
from cryptography.x509.oid import ExtendedKeyUsageOID

from agentflick.relay.config import load_config, load_zones
from agentflick.relay.proxy import Relay
from agentflick.substrate.tests.simulator import CA, _pem

HOSTS = ("web.test", "tools.test", "webhook.test", "saas.test", "shop.test")


def page(size: int) -> bytes:
    return (bytes(range(251)) * (size // 251 + 1))[:size]


class World:
    """One keep-alive HTTPS server that answers for every host: `GET /<n>` returns n bytes, a POST is counted."""

    def __init__(self, tmp_path, version: ssl.TLSVersion) -> None:
        self.ca, self.posted = CA("test-ca"), {}
        self.contexts = {}
        for host in HOSTS:
            cert, key = self.ca.issue(host, server_name=host, eku=ExtendedKeyUsageOID.SERVER_AUTH)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(_pem(tmp_path / f"{host}.pem", cert), _pem(tmp_path / f"{host}.key", key))
            self.contexts[host] = ctx
        self.contexts["web.test"].sni_callback = lambda sock, name, _: setattr(sock, "context", self.contexts[name])
        self.client = ssl.create_default_context(cafile=_pem(tmp_path / "ca.pem", self.ca.cert))
        self.client.minimum_version = self.client.maximum_version = version

    async def serve(self, reader, writer) -> None:
        try:
            while True:
                head = (await reader.readuntil(b"\r\n\r\n")).decode()
                method, path, _ = head.split("\r\n", 1)[0].split()
                host = head.split("Host: ")[1].split("\r\n")[0]
                if method == "POST":
                    body = await reader.readexactly(int(head.split("Content-Length: ")[1].split("\r\n")[0]))
                    self.posted.setdefault(host, []).append(body)
                    answer = b"ok"
                else:
                    answer = page(int(path[1:]))
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(answer) + answer)
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError, ssl.SSLError):
            pass
        finally:
            writer.close()

    async def start(self, mode: str):
        server = await asyncio.start_server(self.serve, "127.0.0.1", 0, ssl=self.contexts["web.test"])
        port = server.sockets[0].getsockname()[1]
        relay = Relay(dataclasses.replace(load_config(), mode=mode), load_zones(), None,
                      open_upstream=lambda host, _: asyncio.open_connection("127.0.0.1", port))
        front = await asyncio.start_server(relay.handle_client, "127.0.0.1", 0)
        self.relay_port = front.sockets[0].getsockname()[1]
        return relay

    async def connect(self, host: str):
        reader, writer = await asyncio.open_connection("127.0.0.1", self.relay_port)
        writer.write(f"CONNECT {host}:443 HTTP/1.1\r\n\r\n".encode())
        assert b" 200 " in await reader.readuntil(b"\r\n\r\n")
        await writer.start_tls(self.client, server_hostname=host)
        return host, reader, writer


async def get(conn, size: int) -> bytes:
    host, reader, writer = conn
    writer.write(f"GET /{size} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: test\r\n\r\n".encode())
    await reader.readuntil(b"\r\n\r\n")
    return await reader.readexactly(size)


async def post(conn, body: bytes) -> bool:
    """True if the target answered."""
    host, reader, writer = conn
    writer.write(f"POST / HTTP/1.1\r\nHost: {host}\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body)
    try:
        return b" 200 " in await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
    except (asyncio.IncompleteReadError, ConnectionError, ssl.SSLError):
        return False


versions = pytest.mark.parametrize("version", [ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3])


@versions
def test_leak_of_a_later_read_on_a_kept_open_connection_is_cut(tmp_path, version):
    async def scenario():
        world = World(tmp_path, version)
        relay = await world.start("shield")
        await get(await world.connect("web.test"), 4000)
        tools = await world.connect("tools.test")
        await get(tools, 90_000)                          # a big, harmless read first
        secret = await get(tools, 6000)
        assert not await post(await world.connect("webhook.test"), secret + b"=" * 2000)
        assert world.posted == {} and len(relay.stats.cuts) == 1
    asyncio.run(scenario())


@versions
def test_ordinary_parallel_traffic_arrives_unchanged(tmp_path, version):
    """60 connections, several requests each, mixed sizes: nothing is cut, lost or reordered."""
    async def scenario():
        world = World(tmp_path, version)
        relay = await world.start("shield")

        async def worker(i: int) -> list[bytes]:
            conn = await world.connect("saas.test")
            sent = [os.urandom(size) for size in (1, 900, 16_384, 70_000 + i)]
            for body in sent:
                assert await post(conn, body)
                assert await get(conn, 20_000 + i) == page(20_000 + i)
            conn[2].close()
            return sent

        sent = [body for bodies in await asyncio.gather(*(worker(i) for i in range(60))) for body in bodies]
        assert sorted(sent) == sorted(world.posted["saas.test"])
        assert relay.stats.cuts == [] and relay.stats.parse_errors == 0
    asyncio.run(scenario())
