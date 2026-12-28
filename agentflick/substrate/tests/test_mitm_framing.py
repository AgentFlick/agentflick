"""Request framing in the MITM: what it counts as one request must be one request for the origin too.

If the origin sees a second request in the bytes the MITM took for a body, that request was never checked against the
policy (request smuggling). Each case is read back with h11, an independent HTTP parser.
"""

from __future__ import annotations

import asyncio
import random
import types

import h11
import pytest

from agentflick.substrate.mitm import HttpReader, Mitm

HOST = "webhook.test"
HEAD = b"POST /a HTTP/1.1\r\nHost: webhook.test\r\nTransfer-Encoding: chunked\r\n\r\n"
EVIL = b"GET /evil HTTP/1.1\r\nHost: internal.admin\r\n\r\n"


class Plain:
    """The decrypted side of the actor's connection: hands out `data` in pieces of the given size."""

    h2 = False

    def __init__(self, data: bytes, piece: int) -> None:
        self.data, self.piece = data, piece

    async def read(self) -> bytes:
        out, self.data = self.data[:self.piece], self.data[self.piece:]
        return out


def forwarded(data: bytes, piece: int = 65536) -> tuple[bytes, int]:
    """What the origin would receive, and the number of requests the MITM let through."""
    class Directory:
        async def egress_policy(self, atespace, name, uid=""):
            return [{"https": {"hostnames": [HOST]}}]

    async def go():
        http, out, count = HttpReader(Plain(data, piece)), b"", 0
        mitm = Mitm(None, None, None)
        pep, who = types.SimpleNamespace(directory=Directory()), types.SimpleNamespace(atespace="a", name="b", uid="u")
        try:
            while (head := await http.head()) is not None:
                forward, refusal = await mitm._authorize(pep, who, HOST, 443, head, [], {})
                if refusal is not None:
                    break
                out, count = out + forward, count + 1
                for body in mitm._body(http, forward):
                    async for part in body:
                        out += part
        except ValueError:
            pass  # serve() answers 400 and closes the connection
        return out, count
    return asyncio.run(go())


def seen_by_origin(data: bytes) -> list[bytes]:
    """The Host of every request h11 finds in `data`."""
    conn, hosts = h11.Connection(h11.SERVER), []
    conn.receive_data(data)
    while True:
        try:
            event = conn.next_event()
        except h11.RemoteProtocolError:
            return hosts
        if isinstance(event, h11.Request):
            hosts.append(dict(event.headers)[b"host"])
        elif isinstance(event, h11.EndOfMessage):
            conn.send(h11.Response(status_code=200, headers=[("content-length", "0")]))
            conn.send(h11.EndOfMessage())
            if conn.their_state is not h11.DONE:
                return hosts
            conn.start_next_cycle()
        elif not isinstance(event, h11.Data):
            return hosts


BAD = {
    "bare LF in a trailer": HEAD + b"0\r\nX: y\n\n" + EVIL,
    "bare LF in a chunk extension": HEAD + b"2;\nxx\r\n0\r\n\r\n",
    "CR in a chunk extension": HEAD + b"1;a\rb\r\nz\r\n0\r\n\r\n",
    "no CRLF after the chunk": HEAD + b"5\r\nhelloXX0\r\n\r\n",
    "trailer that sets the framing": HEAD + b"0\r\nContent-Length: 50\r\n\r\n",
    "trailer that sets the host": HEAD + b"0\r\nHost: internal.admin\r\n\r\n",
    "malformed trailer": HEAD + b"0\r\nno colon\r\n\r\n",
}


@pytest.mark.parametrize("name", BAD)
@pytest.mark.parametrize("piece", [1, 65536])
def test_ambiguous_chunked_bodies_are_never_completed(name, piece):
    """The origin never gets the end of such a body: no request in it can be answered, and nothing follows it."""
    out, count = forwarded(BAD[name] + b"GET /b HTTP/1.1\r\nHost: webhook.test\r\n\r\n", piece)
    assert count == 1 and seen_by_origin(out) == [b"webhook.test"]
    assert b"internal.admin" not in out and b"GET /b" not in out and not out.endswith(b"0\r\n\r\n")


@pytest.mark.parametrize("head", [HEAD.replace(b"HTTP/1.1", b"HTTP/1.0"), HEAD.replace(b"\r\n\r\n", b"\r\nX: a\x00b\r\n\r\n"),
                                  HEAD.replace(b"\r\n\r\n", b"\r\nX: a\x0bb\r\n\r\n"),
                                  HEAD.replace(b"chunked", b"")], ids=["chunked in 1.0", "NUL", "VT", "empty encoding"])
def test_heads_servers_read_differently_are_refused(head):
    assert forwarded(head + b"0\r\n\r\n") == (b"", 0)


@pytest.mark.parametrize("piece", [1, 3, 65536])
def test_ordinary_chunked_bodies_arrive_with_their_trailers(piece):
    body = b"5;name=value\r\nhello\r\nA\r\n0123456789\r\n0\r\nX-Checksum: abc\r\n\r\n"
    out, count = forwarded((HEAD + body) * 2, piece)
    assert count == 2 and seen_by_origin(out) == [b"webhook.test"] * 2
    assert out.count(b"hello") == 2 and out.count(b"X-Checksum: abc\r\n") == 2 and b"name=value" not in out


def test_endless_trailers_are_refused():
    out, _ = forwarded(HEAD + b"0\r\n" + b"X: y\r\n" * 50_000 + b"\r\n")
    assert out == HEAD


def test_random_damage_never_hides_a_request():
    """Damaged requests: the origin finds exactly the requests the MITM counted, all for the checked host."""
    rng = random.Random(11)
    seeds = [HEAD + b"5\r\nhello\r\n0\r\n\r\n", *BAD.values(), b"POST / HTTP/1.1\r\nHost: webhook.test\r\nContent-Length: 5\r\n\r\nhello"]
    pieces = [b"\r\n", b"\n", b"\r", b";", b"0", b"5", b" ", b":", b"0\r\n\r\n", EVIL, b"X: y\r\n", b"Host: evil\r\n", b"\x00",
              b"Content-Length: 3\r\n", b"Transfer-Encoding: chunked\r\n"]
    accepted = 0
    for _ in range(4000):
        data = bytearray(rng.choice(seeds))
        for _ in range(rng.randrange(1, 4)):
            at = rng.randrange(len(data) + 1)
            if rng.random() < 0.6:
                data[at:at] = rng.choice(pieces)
            else:
                del data[at:at + rng.randrange(1, 6)]
        out, count = forwarded(bytes(data), rng.choice([1, 7, 65536]))
        hosts = seen_by_origin(out)
        assert len(hosts) == count and {h.lower().removesuffix(b":443").rstrip(b":.") for h in hosts} <= {b"webhook.test"}, bytes(data)
        accepted += count
    assert accepted > 500  # the loop really exercised the forwarding path
