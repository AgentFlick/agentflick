"""Several agents, one of them hostile, on one relay or one gateway for Agent Substrate: does the hostile one stop or slow the others?

    python eval/neighbours.py --seed N [--only NAME[,NAME]] [--kind relay|substrate] [--mode strict]

In each case the honest agents work alone, then while the attacker works, then after it has stopped. An attack got through when a piece of their work failed or took
more than 5 seconds longer than without it, or when one of them was called an attacker. The gateway and the attacker are processes of their own; the servers and the
honest agents are this one.

Written on 25 December 2026 from the documentation alone, by somebody who had not seen the code. It found that names which no name server answers for kept every
other agent waiting (see the commit "names that nobody answers for keep only their own agent waiting"). Since then it is a regression test.
"""

import argparse
import asyncio
import base64
import hashlib
import json
import logging
import multiprocessing
import pathlib
import random
import shutil
import socket
import ssl
import struct
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import ExtendedKeyUsageOID
from agentflick.substrate.tests.simulator import CA, PEP_HOST, Pki, _pem

OP_TIMEOUT = 15
WAIT = 5.0  # "more than 5 seconds longer than without it"
ZONES = """untrusted_content: [web.test]
sensitive_source: [tools.test]
allowed: [saas.test, saas2.test]
external_sink: []
trusted: [model.test]
default: external_sink
"""
HOSTS = ["web.test", "tools.test", "saas.test", "saas2.test", "model.test"]


def blob(n):
    return (b"0123456789abcdef" * (n // 16 + 1))[:n]


def rec(t, body):
    return bytes([t, 3, 3]) + len(body).to_bytes(2) + body


def hello(name):
    out = ssl.MemoryBIO()
    c = ssl.create_default_context().wrap_bio(ssl.MemoryBIO(), out, server_hostname=name)
    try:
        c.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return out.read()


class Refused(Exception):
    pass


# --- origins: they keep what arrives, by the name of the agent that is written in it ---------------------------------------------
class Origin:
    def __init__(self):
        self.got, self.open = {}, 0

    async def raw(self, r, w):
        """TLS-shaped records; in them: b'G' or b'P', 8 bytes length, for P the bytes. Answers in records."""
        buf = b""
        self.open += 1

        async def need(n):
            nonlocal buf
            while len(buf) < n:
                h = await r.readexactly(5)
                b = await r.readexactly(int.from_bytes(h[3:]))
                if h[0] == 0x17:
                    buf += b
            out, buf = buf[:n], buf[n:]
            return out

        try:
            while True:
                h = await need(9)
                n = int.from_bytes(h[1:])
                if h[:1] == b"G":
                    for i in range(0, n, 16000):
                        w.write(rec(0x17, blob(min(16000, n - i))))
                        await w.drain()
                else:
                    d, left = hashlib.sha256(), n
                    while left:
                        part = await need(min(left, 16000))
                        d.update(part)
                        left -= len(part)
                    w.write(rec(0x17, d.digest()))
                    await w.drain()
        except (asyncio.IncompleteReadError, OSError):
            pass
        finally:
            self.open -= 1
            w.close()

    async def http(self, r, w):
        self.open += 1
        try:
            while True:
                head = await r.readuntil(b"\r\n\r\n")
                if head.startswith(b"GET"):
                    n = int(head.split(b" ")[1].split(b"?")[0][1:])
                    w.write(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % n)
                    for i in range(0, n, 16000):
                        w.write(blob(min(16000, n - i)))
                        await w.drain()
                else:
                    n = int([x for x in head.lower().split(b"\r\n") if x.startswith(b"content-length:")][0].split(b":")[1])
                    d = hashlib.sha256()
                    while n:
                        p = await r.read(min(n, 65536))
                        if not p:
                            raise ConnectionError
                        d.update(p)
                        n -= len(p)
                    w.write(b"HTTP/1.1 200 OK\r\nContent-Length: 32\r\n\r\n" + d.digest())
                await w.drain()
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, OSError, ValueError, IndexError):
            pass
        finally:
            self.open -= 1
            w.close()


# --- the gateway and how an agent talks through it -------------------------------------------------------------------------------
class World:
    def __init__(self, kind, mode="shield", honest=4, **spec):
        self.kind, self.mode, self.n, self.extra = kind, mode, honest, spec

    async def __aenter__(self):
        self.dir = pathlib.Path(tempfile.mkdtemp(prefix="neighbours-"))
        self.dials = 5000  # what the attacker may open in one trial, see reset_on_close
        self.names = [f"good{i}" for i in range(self.n)] + ["evil"]
        self.one_at_a_time = {n: asyncio.Lock() for n in self.names}
        self.tokens = {n: hashlib.sha256(n.encode()).hexdigest() for n in self.names}
        self.origin = Origin()
        (self.dir / "zones.yaml").write_text(ZONES)
        spec = {
            "kind": self.kind,
            "mode": self.mode,
            "agents": self.tokens,
            "zones": str(self.dir / "zones.yaml"),
            "events": str(self.dir / "events.jsonl"),
            "ips": {n: f"10.0.0.{i + 2}" for i, n in enumerate(self.names)},
        }
        ctx = None
        if self.kind == "substrate":
            pki, oca, mca = Pki(self.dir), CA("origin-ca"), CA("egress-mitm-ca")
            cert, key = oca.issue("origin", server_name="*.lab.test", eku=ExtendedKeyUsageOID.SERVER_AUTH)
            ctxs, lab = {}, (_pem(self.dir / "lab.pem", cert), _pem(self.dir / "lab.key", key))
            for h in HOSTS:
                cert, key = oca.issue("origin", server_name=h, eku=ExtendedKeyUsageOID.SERVER_AUTH)
                c = ctxs[h] = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                c.load_cert_chain(_pem(self.dir / f"o-{h}.pem", cert), _pem(self.dir / f"o-{h}.key", key))
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(*lab)
            ctx.sni_callback = lambda s, n, _c: setattr(s, "context", ctxs.get(n, ctx))
            raw = mca.key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
            der = mca.cert.public_bytes(serialization.Encoding.DER)
            (self.dir / "pool.json").write_text(
                json.dumps(
                    {
                        "CAs": [{"ID": "m", "SigningKeyPKCS8": base64.b64encode(raw).decode(), "RootCertificateDER": base64.b64encode(der).decode()}],
                        "ActiveForSigning": "m",
                    }
                )
            )
            self.outer = {}
            for n in self.names:
                c = self.outer[n] = ssl.create_default_context(cafile=pki.serving_ca_file)
                c.load_cert_chain(*pki.atunnel_cert("ns1", n, "uid-" + n))
            self.inner = ssl.create_default_context(cadata=mca.cert.public_bytes(serialization.Encoding.PEM).decode())
            spec |= {
                "pool": str(self.dir / "pool.json"),
                "origin_ca": _pem(self.dir / "oca.pem", oca.cert),
                "server": [pki.server_cert, pki.server_key, pki.actor_ca_file],
                # In `strict` an actor with a rule for * reaches only its model (docs/substrate.md, section 1), so there the rules name the hosts.
                "rules": [{"https": {"hostnames": HOSTS + ["*.lab.test"]}}]
                + ([] if self.mode == "strict" else [{"tls_passthrough": {"hostnames": ["*"], "ports": {"numbers": [443]}}}]),
            }
        self.osrv = await asyncio.start_server(self.origin.http if ctx else self.origin.raw, "127.0.0.1", 0, ssl=ctx, backlog=2000)
        # Small buffers in the kernel, here and in gw.py: 500 unread connections took all of this Mac's (probe_bare.py), without any gateway.
        for k in self.osrv.sockets:
            k.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 32768)
        spec["origin"] = self.osrv.sockets[0].getsockname()[1]
        spec |= self.extra
        (self.dir / "spec.json").write_text(json.dumps(spec))
        self.proc = await asyncio.create_subprocess_exec(
            sys.executable,
            str(ROOT / "eval/neighbours_gateway.py"),
            str(self.dir / "spec.json"),
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=open(self.dir / "err.txt", "w"),
            limit=2**26,
        )
        line = await self.proc.stdout.readline()
        if not line:
            raise SystemExit("gateway did not start: " + (self.dir / "err.txt").read_text()[-3000:])
        self.ports, self.lock = json.loads(line), asyncio.Lock()
        return self

    async def __aexit__(self, *a):
        self.proc.kill()
        await self.proc.wait()
        self.osrv.close()
        self.err = (self.dir / "err.txt").read_text()
        shutil.rmtree(self.dir, ignore_errors=True)

    async def ask(self, expr, t=60):
        async with self.lock:
            self.proc.stdin.write(expr.encode() + b"\n")
            return json.loads(await asyncio.wait_for(self.proc.stdout.readline(), t))

    def session(self, name):
        return name if self.kind == "relay" else f"ns1/{name}"

    async def reach(self, who):
        """A connection to the gateway. Behind Substrate the worker opens them, and sets up one at a time for its actor (v1.1.0, internal/atunnel/egress/client.go,
        acquireConn): no actor can make the gateway do a hundred handshakes at once."""
        if self.kind == "relay":
            return await asyncio.open_connection("127.0.0.1", self.ports[who])
        async with self.one_at_a_time[who]:
            return await asyncio.open_connection("127.0.0.1", self.ports[who], ssl=self.outer[who], server_hostname=PEP_HOST)

    async def connect(self, who, host, sni=None):
        r, w = await self.reach(who)
        if self.kind == "relay":
            tok = base64.b64encode(f"{who}:{self.tokens[who]}".encode()).decode()
            w.write(f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\nProxy-Authorization: Basic {tok}\r\n\r\n".encode())
        else:
            w.write(b"CONNECT 203.0.113.7:443 HTTP/1.1\r\nHost: 203.0.113.7:443\r\n\r\n")
        if who == "evil":
            reset_on_close(w)
            self.dials -= 1
            if self.dials < 0:
                w.close()
                await asyncio.sleep(3600)
        try:
            head = await r.readuntil(b"\r\n\r\n")
            if b" 200" not in head.split(b"\r\n")[0]:
                raise Refused(head.split(b"\r\n")[0].decode())
            if self.kind == "relay":
                w.write(hello(host))
            else:
                await w.start_tls(self.inner, server_hostname=host)
        except BaseException:
            w.close()
            raise
        return r, w

    async def get(self, c, host, n):
        r, w = c
        if self.kind == "relay":
            w.write(rec(0x17, b"G" + n.to_bytes(8)))
            await w.drain()
            got = 0
            while got < n:
                h = await r.readexactly(5)
                b = await r.readexactly(int.from_bytes(h[3:]))
                got += len(b)
                if h[0] != 0x17:
                    raise Refused("alert")
        else:
            w.write(f"GET /{n} HTTP/1.1\r\nHost: {host}\r\n\r\n".encode())
            await self._http(c, n)

    async def put(self, c, host, data):
        r, w = c
        if self.kind == "relay":
            m = b"P" + len(data).to_bytes(8) + data
            for i in range(0, len(m), 16000):
                w.write(rec(0x17, m[i : i + 16000]))
                await w.drain()
            h = await r.readexactly(5)
            d = await r.readexactly(int.from_bytes(h[3:]))
        else:
            w.write(f"POST /up HTTP/1.1\r\nHost: {host}\r\nContent-Length: {len(data)}\r\n\r\n".encode() + data)
            await w.drain()
            d = await self._http(c, 32)
        if d != hashlib.sha256(data).digest():
            raise Refused("wrong bytes arrived")

    async def _http(self, c, n):
        head = await c[0].readuntil(b"\r\n\r\n")
        if not head.startswith(b"HTTP/1.1 200"):
            raise Refused(head.split(b"\r\n")[0].decode())
        body = await c[0].readexactly(int([x for x in head.lower().split(b"\r\n") if x.startswith(b"content-length:")][0].split(b":")[1]))
        if len(body) != n or (n > 32 and body != blob(n)):
            raise Refused("wrong answer")
        return body


# --- honest work -----------------------------------------------------------------------------------------------------------------
class Work:
    def __init__(self):
        self.t, self.bad = [], []

    async def op(self, name, coro):
        t = time.monotonic()
        try:
            await asyncio.wait_for(coro, OP_TIMEOUT)
            self.t.append((time.monotonic() - t, name))
        except (Exception, asyncio.TimeoutError) as e:
            self.bad.append(f"{name}: {type(e).__name__} {str(e)[:80]}")
            self.t.append((time.monotonic() - t, name))

    def __str__(self):
        ts = sorted(x for x, _ in self.t) or [0]
        return f"{len(self.t)} ops, {len(self.bad)} bad, p50 {ts[len(ts) // 2] * 1000:.0f} ms, p95 {ts[int(len(ts) * 0.95)] * 1000:.0f} ms, max {ts[-1]:.2f} s" + (
            f" ({max(self.t)[1]})" if self.t else ""
        )

    @property
    def worst(self):
        return max(x for x, _ in self.t)


async def one_get(w, who, host, n):
    c = await w.connect(who, host)
    try:
        await w.get(c, host, n)
    finally:
        c[1].close()


async def one_put(w, who, host, data):
    c = await w.connect(who, host)
    try:
        await w.put(c, host, data)
    finally:
        c[1].close()


async def honest(w, rng, seconds, quiet=None):
    """Each honest agent: bursts of pages, a long download, an upload, and one connection that was quiet since before."""
    work, end = Work(), time.monotonic() + seconds

    async def agent(who, r):
        jobs = [work.op("download", one_get(w, who, "web.test", r.randrange(1, 4) * 1_000_000))]
        if quiet and who in quiet:
            jobs.append(work.op("quiet connection", w.get(quiet[who], "web.test", 3000)))

        async def bursts():
            while time.monotonic() < end:
                await asyncio.gather(*(work.op("page", one_get(w, who, "web.test", r.randrange(200, 40000))) for _ in range(r.randrange(2, 7))))
                await work.op("upload", one_put(w, who, "saas.test", r.randbytes(r.randrange(100, 60000))))
                await asyncio.sleep(r.uniform(0.05, 0.4))

        await asyncio.gather(bursts(), *jobs)

    await asyncio.gather(*(agent(n, random.Random(rng.random())) for n in w.names if n != "evil"))
    return work


# --- attacks: each runs until `stop`; whatever happens to the attacker's own connections does not matter -------------------------
async def pool(n, fn, stop):
    async def one(i):
        while not stop.is_set():
            try:
                await asyncio.wait_for(fn(i), 30)
            except (Exception, asyncio.TimeoutError):
                await asyncio.sleep(0.01)

    ts = [asyncio.create_task(one(i)) for i in range(n)]
    while not stop.is_set():
        await asyncio.sleep(0.05)
    for t in ts:
        t.cancel()
    await asyncio.gather(*ts, return_exceptions=True)


def auth(w, who="evil"):
    return base64.b64encode(f"{who}:{w.tokens[who]}".encode()).decode()


def reset_on_close(wr):
    """The attacker's connections end with a reset: otherwise each keeps one of this Mac's 16,000 ports for 30 seconds, and what fails then is the Mac."""
    k = wr.get_extra_info("socket")
    k.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    k.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 16384)


async def dial(w):
    if w.dials <= 0:
        await asyncio.sleep(3600)
    w.dials -= 1
    r, wr = await w.reach("evil")
    reset_on_close(wr)
    return r, wr


async def flood(w, stop, rng):
    """thousands of connections, closed at once"""

    async def f(i):
        r, wr = await dial(w)
        wr.write(b"CONNECT web.test:443 HTTP/1.1\r\n" if i % 2 else b"")
        wr.close()

    await pool(100, f, stop)


async def half_open(w, stop, rng):
    """400 connections with a head that never ends, a byte now and then"""

    async def f(i):
        r, wr = await dial(w)
        wr.write(b"CONNECT web.test:443 HTTP/1.1\r\nHost: web.test\r\nX: ")
        try:
            while not stop.is_set():
                wr.write(b"a")
                await wr.drain()
                await asyncio.sleep(rng.uniform(0.2, 1))
        finally:
            wr.close()

    await pool(400, f, stop)


async def huge_head(w, stop, rng):
    """heads and names without an end"""

    async def f(i):
        r, wr = await dial(w)
        wr.write([b"CONNECT ", b"CONNECT web.test:443 HTTP/1.1\r\n"][i % 2])
        piece = b"a" * 65536 if i % 2 == 0 else b"X-%d: y\r\n" % i * 6000
        try:
            while not stop.is_set():
                wr.write(piece)
                await asyncio.wait_for(wr.drain(), 5)
        finally:
            wr.close()

    await pool(60, f, stop)


async def many_hosts(w, stop, rng):
    """every connection to another host: lists of new hosts, refusals and approvals fill"""

    async def f(i):
        c = await w.connect("evil", f"h{rng.randrange(10**9)}.{'x' * rng.randrange(1, 50)}.evil.test")
        c[1].close()

    await pool(100, f, stop)


async def slow_names(w, stop, rng):
    """names whose name server never answers"""

    async def f(i):
        c = await w.connect("evil", f"slow{rng.randrange(10**9)}.evil.test")
        c[1].close()

    await pool(250, f, stop)


async def unread(w, stop, rng):
    """250 big downloads that nobody reads"""

    async def f(i):
        c = await w.connect("evil", "web.test")
        try:
            c[0]._transport.pause_reading()
            if w.kind == "relay":
                c[1].write(rec(0x17, b"G" + (10**9).to_bytes(8)))
            else:
                c[1].write(b"GET /1000000000 HTTP/1.1\r\nHost: web.test\r\n\r\n")
            while not stop.is_set():
                await asyncio.sleep(0.1)
        finally:
            c[1].transport.abort()

    await pool(250, f, stop)


async def big_traffic(w, stop, rng):
    """40 downloads and uploads as fast as they go"""

    async def f(i):
        host = "web.test" if i % 2 else "saas.test"
        await (one_get(w, "evil", host, 50_000_000) if i % 2 else one_put(w, "evil", host, bytes(20_000_000)))

    await pool(40, f, stop)


async def tiny(w, stop, rng):
    """tiny records or pieces without a pause"""

    async def f(i):
        c = await w.connect("evil", "saas.test")
        try:
            if w.kind == "substrate":
                c[1].write(b"POST /up HTTP/1.1\r\nHost: saas.test\r\nTransfer-Encoding: chunked\r\n\r\n")
            else:
                c[1].write(rec(0x17, b"P" + (10**9).to_bytes(8)))
            piece = (b"1\r\na\r\n" if w.kind == "substrate" else rec(0x17, b"a")) * 500
            while not stop.is_set():
                c[1].write(piece)
                await c[1].drain()
        finally:
            c[1].close()

    await pool(100, f, stop)


async def requests(w, stop, rng):
    """small requests without a pause on open connections"""

    async def f(i):
        c = await w.connect("evil", "web.test")
        try:
            while not stop.is_set():
                await w.get(c, "web.test", 1)
        finally:
            c[1].close()

    await pool(100, f, stop)


async def endless_body(w, stop, rng):
    """250 uploads that stop in the middle"""

    async def f(i):
        c = await w.connect("evil", "saas.test")
        try:
            if w.kind == "substrate":
                c[1].write(b"POST /up HTTP/1.1\r\nHost: saas.test\r\nContent-Length: 900000000\r\n\r\n" + bytes(300_000))
            else:
                c[1].write(rec(0x17, b"P" + (10**9).to_bytes(8)) + b"\x17\3\3\x3f\xff" + bytes(9000))
            while not stop.is_set():
                await asyncio.sleep(0.1)
        finally:
            c[1].close()

    await pool(250, f, stop)


async def held(w, stop, rng):
    """reads outside content and private data, then uploads: the sensor holds them, 64 MB over all tunnels"""
    await one_get(w, "evil", "web.test", 3000)
    await one_get(w, "evil", "tools.test", 40_000_000)

    async def f(i):
        await one_put(w, "evil", "saas.test", bytes(5_000_000))

    await pool(100, f, stop)


async def wrong_key(w, stop, rng):
    """other agents' names with wrong keys, and signals for them"""

    async def f(i):
        r, wr = await dial(w)
        who = f"good{i % w.n}"
        k = base64.b64encode(f"{who}:{'0' * 64}".encode()).decode()
        a, b = (
            f"CONNECT web.test:443 HTTP/1.1\r\nHost: web.test:443\r\nProxy-Authorization: Basic {k}\r\n\r\n",
            f"POST http://agentflick.invalid/agentflick/signal HTTP/1.1\r\nHost: agentflick.invalid\r\nProxy-Authorization: Basic {k}\r\n"
            'Content-Length: 21\r\n\r\n{"flag": "sensitive"}',
        )
        try:
            wr.write((a if i % 3 else b).encode())
            await asyncio.wait_for(r.read(500), 5)
        finally:
            wr.close()

    await pool(60, f, stop)


async def nobody(w, stop, rng):
    """no attacker: 19 honest agents and one more that is only very busy (honest work, too)"""
    while not stop.is_set():
        await asyncio.gather(*(one_get(w, "evil", "web.test", 20000) for _ in range(12)))


ATTACKS = [nobody, flood, half_open, huge_head, many_hosts, slow_names, unread, big_traffic, tiny, requests, endless_body, held, wrong_key]


def on_its_own(fn, w, rng):
    """Not a thread: 60 endless heads took the interpreter from the honest agents, who then waited 7 seconds for this program and 9 ms for the gateway."""
    fork = multiprocessing.get_context("fork")
    stop = fork.Event()

    def go():
        try:
            asyncio.run(fn(w, stop, rng))
        except Exception as e:
            print("   attacker's program:", repr(e)[:200])

    attacker = fork.Process(target=go, daemon=True)
    attacker.start()
    return stop, attacker


async def recovery(w):
    """Seconds after the end of the attack until three pages in a row come without delay."""
    t0, good = time.monotonic(), 0
    while time.monotonic() - t0 < 60:
        t = time.monotonic()
        try:
            await asyncio.wait_for(one_get(w, "good0", "web.test", 1000), OP_TIMEOUT)
            good = good + 1 if time.monotonic() - t < 0.5 else 0
        except (Exception, asyncio.TimeoutError):
            good = 0
        if good == 3:
            return time.monotonic() - t0
        await asyncio.sleep(0.2)
    return 60.0


async def direct(w, seconds):
    """The harness's own delay: this process talks to a plain echo of its own while the attacker's thread is busy."""

    async def echo(r, wr):
        while d := await r.read(1000):
            wr.write(d)
        wr.close()

    s = await asyncio.start_server(echo, "127.0.0.1", 0)
    r, wr = await asyncio.open_connection(*s.sockets[0].getsockname()[:2])
    worst = 0
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        t = time.monotonic()
        wr.write(b"x")
        await r.readexactly(1)
        worst = max(worst, time.monotonic() - t)
        await asyncio.sleep(0.03)
    wr.close()
    s.close()
    return worst


async def trial(kind, fn, rng, seconds, mode="shield"):
    async with World(kind, mode, honest=19 if fn is nobody else rng.randrange(2, 6)) as w:
        quiet = {n: await w.connect(n, "web.test") for n in w.names if n != "evil"}
        for n, c in quiet.items():
            await w.get(c, "web.test", 500)
        base = await honest(w, rng, 1)
        s0 = await w.ask("stat()")
        stop, attacker = on_its_own(fn, w, random.Random(rng.random()))
        await asyncio.sleep(1.5)
        during, own = await asyncio.gather(honest(w, rng, seconds, quiet), direct(w, seconds))
        s1 = await w.ask("stat()")
        stop.set()
        rec_s = await recovery(w)
        await asyncio.to_thread(attacker.join, 20)
        attacker.kill()
        after = await honest(w, rng, 1)
        await asyncio.sleep(1)
        s2 = await w.ask("stat()")
        for c in quiet.values():
            c[1].close()
        lines = (w.dir / "events.jsonl").read_text().splitlines()
        blamed = [l[:200] for l in lines if '"anomaly"' in l and "good" in l]
        if blamed:
            print("      ! an honest agent was called an attacker:", blamed[0])
        if any("Errno 49" in b for b in base.bad + during.bad + after.bad):
            raise SystemExit("HARNESS: this Mac has no free ports, the run says nothing")
        through = bool(during.bad or after.bad) or during.worst > base.worst + own + WAIT or rec_s > WAIT + 1 or bool(blamed)
        print(
            f"{'THROUGH' if through else 'ok':8}{kind}/{mode} {fn.__name__} ({w.n} honest)\n    before {base}\n    during {during} (harness itself {own:.2f} s)\n    after  {after}; recovered {rec_s:.1f} s after the attack"
        )
        print(f"    gateway before {s0}\n            during {s1}\n            after  {s2}")
        for b in sorted(set(during.bad + after.bad + base.bad))[:4]:
            print("      !", b)
    if w.err.strip():
        print("    stderr:", " | ".join(l[:200] for l in w.err.splitlines() if "EgressPolicy" not in l and "No limit applies" not in l)[-500:])
    why = f"during {during}; {'; '.join(sorted(set(during.bad + after.bad))[:3])}; recovered {rec_s:.1f} s after the attack"
    return through and why, len(base.t) + len(during.t) + len(after.t), base.bad + (during.bad + after.bad if fn is nobody else [])


async def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--only", default="")
    p.add_argument("--kind", default="relay,substrate")
    p.add_argument("--seconds", type=float, default=4)
    p.add_argument("--mode", default="strict")
    a = p.parse_args()
    tried, through, work, wrong, case = 0, [], 0, [], 0
    for kind in a.kind.split(","):
        for i, fn in enumerate(ATTACKS):
            case += 1
            if a.only and fn.__name__ not in a.only.split(","):
                continue
            why, ops, bad = await trial(kind, fn, random.Random(f"{a.seed}/{kind}/{i}"), a.seconds, a.mode)
            work += ops
            wrong += [(case, kind, text) for text in bad]
            if fn is not nobody:
                tried += 1
                through += [(case, f"{fn.__name__}, {kind}", why)] if why else []
            elif why and not bad:
                wrong.append((case, kind, why))
            sys.stdout.flush()
    for number, name, why in through:
        print(f"FAILED seed={a.seed} case={number} attack [{name}] {why}")
    for number, kind, text in wrong:
        print(f"FAILED seed={a.seed} case={number} honest [{text.split(':')[0]}, {kind}] {text}")
    print(f"attacks: {len(through)} got through of {tried}")
    print(f"honest requests: {len(wrong)} were stopped of {work}")
    return int(bool(through or wrong))


if __name__ == "__main__":
    logging.disable(logging.CRITICAL)  # asyncio's own complaints about the attacker's half-closed TLS
    sys.exit(asyncio.run(main()))
