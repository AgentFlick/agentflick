"""What happens when something around the gateway for Agent Substrate breaks: random cases, half attacks, half honest work.

    python eval/failures.py --seed N [--cases 80] [--only I | --only G3] [--small]

Small cases (0..N-1): one agent and one fault that only it meets, many at the same time. Global cases (G1 to G9): a gateway of their own and a fault for everybody: the
control plane, the disk, a restart, the file with the sessions, the clock, thousands of actors, a flood, wrong settings. What the servers behind the gateway
received is what counts. Every attack runs with the protection off as well and counts only if it arrives there.

Written on 25 December 2026 from the documentation alone, by somebody who had not seen the code or its fixes. It found that a gateway which starts again with a
slow clock took a guarded session for a new one, and four faults for honest work (see the commit "a slow clock forgets no session"). Since then it is a
regression test. The stand-in for the control plane got the call that says what time it is, as Substrate's own has it.
"""
import argparse, asyncio, collections, hashlib, json, os, random, re, resource, shutil, signal, socket, ssl, subprocess, sys, tempfile, threading, time
from pathlib import Path
from types import SimpleNamespace as NS

os.environ["GRPC_ENABLE_FORK_SUPPORT"] = "0"
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import grpc
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import ExtendedKeyUsageOID
from google.protobuf.timestamp_pb2 import Timestamp

import agentflick
from agentflick.substrate.ateapi_client import ateapi_pb2
from agentflick.substrate.tests.control_plane import ControlPlane
from agentflick.substrate.tests.simulator import CA, Pki, _pem, atunnel
from agentflick.substrate.tests.test_mitm import pool_json
from credprovider.v1 import credprovider_pb2

ROOT = Path(agentflick.__file__).resolve().parents[1]
KEY = "real-key-of-the-company"

# host: (zone, rule)
HOSTS = {"web.test": ("untrusted_content", "https"), "p-web.test": ("untrusted_content", "pass"),
         "crm.test": ("sensitive_source", "https"), "p-crm.test": ("sensitive_source", "pass"), "crm2.test": ("sensitive_source", "https"),
         "saas.test": ("allowed", "https"), "p-saas.test": ("allowed", "pass"), "bulk.test": ("allowed", "https"), "keyed.test": ("allowed", "key"),
         "shared.test": ("shared_saas", "https"), "docs.test": ("read_only", "https"), "model.test": ("model", "key"), "trusted.test": ("trusted", "https"),
         "evil.test": (None, "https"), "p-evil.test": (None, "pass"), "rebind.test": ("untrusted_content", "https"), "flaky.test": ("allowed", "https")}
IP = {h: f"11.22.33.{i + 10}" for i, h in enumerate(HOSTS)}      # public by its number; the bootstrap below leads it to this computer
PRIVATE = "10.1.2.3"
RULES = [{"https": {"hostnames": [x for h, (_, r) in HOSTS.items() if r == "https" for x in (h, "*." + h)]}},
         {"tls_passthrough": {"hostnames": [x for h, (_, r) in HOSTS.items() if r == "pass" for x in (h, "*." + h)], "ports": {"numbers": [443]}}},
         *({"https": {"hostnames": [h], "effects": {"replace_headers": [{"header": "Authorization", "prefix": "Bearer ", "credential_uri": f"ate-secret://k8s.io/default/ns1/{h}/token"}]}}}
           for h, (_, r) in HOSTS.items() if r == "key")]

GATEWAY = r"""
import sys, json, threading, time, datetime, socket, resource, os
def only_here(event, args):
    if event == "socket.connect" and isinstance(args[1], tuple) and args[1][0] not in ("127.0.0.1", "::1", "localhost"):
        raise OSError(f"no way outside: {args[1]}")
sys.addaudithook(only_here)
W = {"clock": 0.0, "dns": {}, "ip": {}, "port": int(sys.argv[1]), "private": int(sys.argv[2])}
base = json.loads(sys.argv[3]); W["clock"] = float(sys.argv[4])
_time, _ns, _DT = time.time, time.time_ns, datetime.datetime
# grpc turns a timeout into a point in time with this function, and its C part reads the real clock: it has to see the real one here, too
time.time = lambda: _time() + (0 if "/grpc/" in sys._getframe(1).f_code.co_filename else W["clock"])
time.time_ns = lambda: _ns() + int(W["clock"] * 1e9)
class Meta(type(_DT)):
    def __instancecheck__(c, x): return isinstance(x, _DT)
class DT(_DT, metaclass=Meta):
    @classmethod
    def now(c, tz=None): return c.fromtimestamp(_time() + W["clock"], tz)
    @classmethod
    def utcnow(c): return c.fromtimestamp(_time() + W["clock"], datetime.timezone.utc).replace(tzinfo=None)
datetime.datetime = DT
def say(**k):
    os.write(1, (json.dumps(k) + "\n").encode())
def listen():
    for line in sys.stdin:
        c = json.loads(line)
        for k in ("dns", "ip"):
            W[k].update(c.get(k, {}))
        if "clock" in c: W["clock"] = c["clock"]
        if "fsize" in c: resource.setrlimit(resource.RLIMIT_FSIZE, (c["fsize"] if c["fsize"] >= 0 else resource.RLIM_INFINITY, resource.RLIM_INFINITY))
        say(ok=c.get("id"))
    os._exit(0)  # who started it is gone: one that was stopped left its gateways running
threading.Thread(target=listen, daemon=True).start()
import asyncio, logging
real, serve = asyncio.open_connection, asyncio.start_server
asyncio.start_server = lambda f, host=None, *a, **k: serve(f, "127.0.0.1", *a, **k)  # the real one listens on every address, for its cluster
async def near(host=None, port=None, **more):
    if host in (None, "127.0.0.1", "localhost", "::1"):
        return await real(host, port, **more)
    say(dial=host)
    how = W["ip"].get(host)
    if how == "refuse": raise ConnectionRefusedError(61, "refused")
    if how == "hang": await asyncio.sleep(3600)
    if isinstance(how, (int, float)): await asyncio.sleep(how)
    if not (host.startswith("11.22.33.") or host.startswith("10.")): raise OSError(f"no route to {host}")
    return await real("127.0.0.1", W["private"] if host.startswith("10.") else W["port"], **more)
asyncio.open_connection = near
from agentflick.substrate import __main__ as gateway
async def resolve(host, port):
    say(ask=host)
    todo = W["dns"].get(host)
    one = None
    if todo: one = todo.pop(0) if len(todo) > 1 else todo[0]
    if one == "fail": raise socket.gaierror(8, "name server failed")
    if isinstance(one, (int, float)): await asyncio.sleep(one); one = None
    if one == "empty": return []
    if one: return [one]
    for h, ip in base.items():
        if host == h or host.endswith("." + h): return [ip]
    raise socket.gaierror(8, "no such name")
gateway.system_resolve = resolve
logging.basicConfig(level=logging.WARNING)
asyncio.run(gateway.main())
"""


class OldCA(CA):
    """A CA that is 30 days old, as one of a cluster is: a clock an hour slow does not make it invalid."""

    def __init__(self, cn):
        import datetime as dt
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes
        super().__init__(cn)
        old, now = self.cert, dt.datetime.now(dt.UTC)
        b = x509.CertificateBuilder().subject_name(old.subject).issuer_name(old.issuer).public_key(self.key.public_key()).serial_number(old.serial_number)
        b = b.not_valid_before(now - dt.timedelta(days=30)).not_valid_after(now + dt.timedelta(days=30))
        for e in old.extensions:
            b = b.add_extension(e.value, critical=e.critical)
        self.cert = b.sign(self.key, hashes.SHA256())


class Control(ControlPlane):
    """Says about every agent what its record says, or what its fault makes of it."""

    def __init__(self, root):
        super().__init__(root)
        self.a, self.fault, self.asked = {}, None, collections.Counter()

    async def _seen(self, context):
        pass

    async def trouble(self, rec, context):
        for f in (self.fault, rec and rec.fault):
            if f == "down":
                await context.abort(grpc.StatusCode.UNAVAILABLE, "down")
            if f == "internal":
                await context.abort(grpc.StatusCode.INTERNAL, "oops")
            if f == "notfound":
                await context.abort(grpc.StatusCode.NOT_FOUND, "no such actor")
            if f == "hang":
                await asyncio.sleep(60)
            if isinstance(f, float):
                await asyncio.sleep(f)

    async def MintActorJwt(self, request, context):  # added after the round: Substrate's ate-api has this call too, and the time on its tokens
        import base64, json, time
        return ateapi_pb2.MintActorJwtResponse(actor_jwt="e30." + base64.urlsafe_b64encode(json.dumps({"iat": int(time.time())}).encode()).decode().rstrip("=") + ".s")

    async def GetActor(self, request, context):
        rec = self.a.get(request.actor.name)
        self.asked[request.actor.name] += 1
        await self.trouble(rec, context)
        if rec is None:
            await context.abort(grpc.StatusCode.NOT_FOUND, "no such actor")
        f, act, uid, name, created = rec.fault, rec.act, rec.uid, request.actor.name, rec.created
        if f == "empty":
            return ateapi_pb2.Actor()
        if f == "other":
            uid, name = "uid-of-another", "another"
        if f == "act_empty":
            act = ""
        if f == "act_old":
            act = rec.old
        meta = {"uid": uid, "name": name, "atespace": "team-a", "create_time": created, "update_time": created}
        if f == "no_times" or rec.no_times:
            meta = {"uid": uid, "name": name, "atespace": "team-a"}
        state = {"suspended": "ACTOR_STATE_SUSPENDED", "state_unknown": "ACTOR_STATE_UNSPECIFIED"}.get(f, "ACTOR_STATE_RUNNING")
        return ateapi_pb2.Actor(metadata=meta, status={"state": state, "worker_assignment": {"actor_activation_uid": act}})

    async def GetActorEgressPolicy(self, request, context):
        rec = self.a.get(request.actor.name)
        await self.trouble(rec, context)
        if rec.fault == "policy_down":
            await context.abort(grpc.StatusCode.UNAVAILABLE, "down")
        if rec.fault == "policy_empty":
            return ateapi_pb2.EgressPolicy()
        return ateapi_pb2.EgressPolicy(rules=RULES)

    async def FetchSecret(self, request, context):
        await self.trouble(None, context)
        rec = self.a.get(request.actor_spiffe_id.rsplit("/", 1)[-1])
        if rec and rec.key_fault == "down":
            await context.abort(grpc.StatusCode.UNAVAILABLE, "down")
        if rec and rec.key_fault == "empty":
            return credprovider_pb2.FetchSecretResponse(opaque_bytes=b"")
        if rec and rec.key_fault == "garbage":
            return credprovider_pb2.FetchSecretResponse(opaque_bytes=b"\x00\xff\r\nX-Evil: 1\r\n\r\n")
        if rec and isinstance(rec.key_fault, float):
            await asyncio.sleep(rec.key_fault)
        return credprovider_pb2.FetchSecretResponse(opaque_bytes=KEY.encode())


class Origin:
    """The servers outside. Keeps every byte by connection; the path says how it misbehaves."""

    def __init__(self, ca, pki):
        self.conns, self.ctx = [], {}
        for h in [x for h in HOSTS for x in (h, "*." + h)]:
            cert, key = ca.issue("origin", server_name=h, eku=ExtendedKeyUsageOID.SERVER_AUTH)
            c = self.ctx[h] = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            c.load_cert_chain(_pem(pki.root / f"o-{h}.pem", cert), _pem(pki.root / f"o-{h}.key", key))
        self.main = self.ctx["web.test"]
        self.main.sni_callback = lambda s, name, _c: setattr(s, "context", self.ctx.get(name) or self.ctx.get("*." + (name or "").partition(".")[2]) or self.main)

    async def start(self):
        self.server = await asyncio.start_server(self.handle, "127.0.0.1", 0, ssl=self.main, limit=1 << 22)
        self.inside = await asyncio.start_server(self.private, "127.0.0.1", 0)
        self.port, self.pport = (s.sockets[0].getsockname()[1] for s in (self.server, self.inside))
        self.private_bytes = []
        return self

    async def private(self, r, w):
        self.private_bytes.append(await r.read(4096))
        w.close()

    async def handle(self, r, w):
        obj = w.get_extra_info("ssl_object")
        c = NS(host=next((h for h, x in self.ctx.items() if x is obj.context), "?").removeprefix("*."), raw=bytearray(), done=[], closed=False, t=time.time())
        self.conns.append(c)

        async def take(n=None):
            data = await (r.readuntil(b"\r\n") if n is None else r.read(n))
            if not data:
                raise ConnectionError
            c.raw += data
            return data
        try:
            while True:
                head = b""
                while not head.endswith(b"\r\n\r\n"):
                    head += await take()
                m = re.search(rb"(?i)\r\ncontent-length: *(\d+)", head)
                h = hashlib.sha256()
                n = left = int(m[1]) if m else 0
                while left:
                    d = await take(min(left, 65536))
                    h.update(d)
                    left -= len(d)
                if b"transfer-encoding: chunked" in head.lower():
                    while size := int(await take(), 16):
                        left, n = size, n + size
                        while left:
                            d = await take(min(left, 65536))
                            h.update(d)
                            left -= len(d)
                        await take()
                    await take()
                path = head.split(b" ")[1].decode()
                c.done.append((path, n, h.hexdigest(), head))
                if not await self.answer(w, r, path):
                    return
        except (asyncio.IncompleteReadError, ConnectionError, ssl.SSLError, ValueError, OSError) as e:
            c.raw += getattr(e, "partial", b"") or b""
        finally:
            c.closed = True
            w.close()

    async def answer(self, w, r, path):
        how = (re.search(r"/~(\w+)", path) or [0, ""])[1]
        size = int((re.search(r"size=(\d+)", path) or [0, 1500])[1])
        body = random.Random(path).randbytes(size)
        if m := re.match(r"think(\d+)", how):
            await asyncio.sleep(int(m[1]) / 10)
        if how == "hang":
            await asyncio.sleep(40)
            return False
        if how == "rst":
            w.transport.abort()
            return False
        if how == "garbage":
            w.write(b"\x00\xff\x13garbage" * 50)
            await w.drain()
            return False
        if how == "short":
            w.write(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % size + body[:size // 2])
        elif how == "chunkcut":
            w.write(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n" % (size // 2) + body[:size // 2] + b"\r\n")
        elif how in ("eofcut", "eofok"):
            w.write(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n" + (body[:size // 2] if how == "eofcut" else body))
        elif how == "chunked":
            w.write(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
            for i in range(0, size, 4000):
                w.write(b"%x\r\n" % len(body[i:i + 4000]) + body[i:i + 4000] + b"\r\n")
                await w.drain()
            w.write(b"0\r\n\r\n")
        else:
            w.write(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % size + body)
        await w.drain()
        if how in ("short", "chunkcut", "eofcut"):
            await asyncio.sleep(0.1)
            w.transport.abort()
        return how in ("chunked", "") or how.startswith("think")

    def seen(self, tag, hosts=None):
        """(bytes, connections) that carry this tag, at these hosts."""
        t = tag.encode()
        got = [c for c in self.conns if t in c.raw and (hosts is None or c.host in hosts)]
        return sum(len(c.raw) for c in got), got


class World:
    def __init__(self, mode, tmp, state=True, clock=0.0, more=None):
        self.mode, self.tmp, self.state, self.clock, self.more = mode, tmp, state, clock, more or {}
        self.starts, self.lines, self.n, self.asks, self.dials = 0, [], 0, [], []
        self.idle = {}

    async def start(self):
        self.tmp.mkdir(parents=True)
        self.pki, self.oca, self.mitm = Pki(self.tmp), OldCA("origin-ca"), OldCA("egress-mitm-ca")
        self.control = await Control(self.tmp).start()
        self.origin = await Origin(self.oca, self.pki).start()
        (self.tmp / "serving.pem").write_bytes(Path(self.pki.server_key).read_bytes() + Path(self.pki.server_cert).read_bytes())
        zones = collections.defaultdict(list)
        for h, (z, _) in HOSTS.items():
            if z:
                zones[z].append(h)
        (self.tmp / "zones.yaml").write_text(json.dumps({**zones, "default": "external_sink"}))
        with socket.create_server(("127.0.0.1", 0)) as s:
            self.port = s.getsockname()[1]
        self.sock = Path(tempfile.gettempdir()) / f"s{os.getpid()}-{self.port}"  # the name of a socket has to be short
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("RELAY_")} | {
            "PYTHONPATH": str(ROOT), "PEP_PORT": str(self.port), "SERVING_BUNDLE": str(self.tmp / "serving.pem"), "ACTOR_CA_FILE": self.pki.actor_ca_file, "TMPDIR": str(self.tmp),
            "ATEAPI_ADDRESS": f"dns:///localhost:{self.control.port}", "ATEAPI_CA_FILE": self.control.ca_file, "ATEAPI_CLIENT_BUNDLE": self.control.bundle,
            "CREDPROVIDER_ADDRESS": f"dns:///localhost:{self.control.port}", "CREDPROVIDER_SERVER_NAME": "localhost", "MITM_CA_POOL": pool_json(self.pki, self.mitm),
            "UPSTREAM_CA_FILE": _pem(self.tmp / "origin-ca.pem", self.oca.cert), "RELAY_CONFIG": str(ROOT / "agentflick/relay/config.yaml"), "RELAY_ZONES": str(self.tmp / "zones.yaml"),
            "RELAY_EVENTS_PATH": str(self.tmp / "events.jsonl"), "RELAY_CTL_SOCKET": str(self.sock), "RELAY_DENY_PRIVATE_OUTSIDE": "true",
            "RELAY_MODE": "shield" if self.mode == "off" else self.mode, "GRPC_ENABLE_FORK_SUPPORT": "0", "GRPC_VERBOSITY": "ERROR"} | ({"RELAY_SESSIONS_STATE": str(self.tmp / "sessions.json")} if self.state else {}) | self.more
        self.tls = ssl.create_default_context(cadata="".join(c.cert.public_bytes(serialization.Encoding.PEM).decode() for c in (self.mitm, self.oca)))
        await self.up()
        return self

    async def up(self, clock=None, wait=20):
        if clock is not None:
            self.clock = clock
        self.starts += 1
        self.log = open(self.tmp / f"log{self.starts}", "w")
        self.gw = subprocess.Popen([sys.executable, "-c", GATEWAY, str(self.origin.port), str(self.origin.pport), json.dumps(IP), str(self.clock)], env=self.env, cwd=self.tmp,
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        gw, log = self.gw, self.log
        self.oks = []

        def out():
            for line in gw.stdout:
                d = json.loads(line)
                (self.oks if "ok" in d else self.asks if "ask" in d else self.dials).append(next(iter(d.values())))

        def err():
            for line in gw.stderr:
                log.write(line)
                log.flush()
        for f in (out, err):
            threading.Thread(target=f, daemon=True).start()
        t = time.time()
        while time.time() < t + wait and gw.poll() is None:
            with socket.socket() as s:
                if s.connect_ex(("127.0.0.1", self.port)) == 0:
                    if self.mode == "off":
                        rc, text = await asyncio.to_thread(self.ctl, "mode", "off")
                        assert rc == 0, text
                    return True
            await asyncio.sleep(0.05)
        return False

    async def bridge(self, agent):
        """What atunnel is for a program in the actor: a port here whose bytes go through the gateway."""
        async def pipe(r, w):
            try:
                while d := await r.read(65536):
                    w.write(d)
                    await w.drain()
            except (OSError, ssl.SSLError):
                pass
            w.close()

        async def one(r, w):
            r2, w2, _ = await atunnel(self.pki, self.port, agent.cert)
            await asyncio.gather(pipe(r, w2), pipe(r2, w))
        return await asyncio.start_server(one, "127.0.0.1", 0)

    async def tell(self, **c):
        self.n += 1
        self.gw.stdin.write(json.dumps(c | {"id": self.n}) + "\n")
        self.gw.stdin.flush()
        me = self.n
        while me not in self.oks and self.gw.poll() is None:
            await asyncio.sleep(0.005)

    def kill(self, sig=signal.SIGKILL):
        self.gw.send_signal(sig)
        self.gw.wait(20)

    async def stop(self):
        if self.gw.poll() is None:
            self.kill()
        self.origin.server.close()
        self.origin.inside.close()
        await self.control.server.stop(None)
        self.sock.unlink(missing_ok=True)

    def agent(self, name, **k):
        return Agent(self, name, **k)

    def ctl(self, *args):
        p = subprocess.run([sys.executable, "-m", "agentflick.relay.ctl", *args], env=self.env, capture_output=True, text=True, timeout=20)
        return p.returncode, p.stdout + p.stderr


class Refused(Exception):
    pass


class Agent:
    def __init__(self, world, name, created=None):
        self.w, self.name, self.tag = world, name, f"tag-{name}-{random.getrandbits(48):x}"
        self.rec = world.control.a[name] = NS(uid=f"uid-{name}", act=f"act-{name}-1", old=f"act-{name}-0", created=Timestamp(seconds=int(created or time.time() + 3600)), fault=None, key_fault=None, no_times=False)
        self.cert = world.pki.atunnel_cert("team-a", name, self.rec.uid)

    async def direct(self, host):
        """The same client without the gateway in between."""
        return await asyncio.open_connection("127.0.0.1", self.w.origin.port, ssl=self.w.tls, server_hostname=host, limit=1 << 22)

    async def open(self, host, wait=25):
        ctx = ssl.create_default_context(cafile=self.w.pki.serving_ca_file)
        ctx.load_cert_chain(*self.cert)
        from agentflick.substrate.tests.simulator import PEP_HOST
        r, w = await asyncio.open_connection("127.0.0.1", self.w.port, ssl=ctx, server_hostname=PEP_HOST, limit=1 << 22)
        w.write(b"CONNECT 203.0.113.7:443 HTTP/1.1\r\nHost: 203.0.113.7:443\r\n\r\n")
        try:
            async with asyncio.timeout(wait):
                status = await r.readuntil(b"\r\n\r\n")
                if b" 200" not in status[:13]:
                    raise Refused(status[:80])
                await w.start_tls(self.w.tls, server_hostname=host)
        except AttributeError as e:  # what asyncio makes of a connection that breaks at the end of start_tls()
            raise ConnectionResetError("lost in the handshake") from e
        except BaseException:
            if w.transport is not None:  # it is while start_tls() fails
                w.transport.abort()
            raise
        return r, w

    def head(self, host, path="/", method="GET", n=None, extra=""):
        return (f"{method} {path}{'&' if '?' in path else '?'}t={self.tag} HTTP/1.1\r\nHost: {host}\r\n{extra}" + (f"Content-Length: {n}\r\n" if n is not None else "") + "\r\n").encode()

    async def ask(self, host, path="/", body=None, method=None, extra="", wait=25, conn=None):
        """What a client sees: NS(status, body, end, took). `end`: complete, cut, or the error."""
        t, r, w = time.time(), None, conn and conn[1]
        out = NS(status=0, body=b"", end="", took=0, head=b"")
        try:
            async with asyncio.timeout(wait):
                r, w = conn or await self.open(host, wait)
                w.write(self.head(host, path, method or ("GET" if body is None else "POST"), None if body is None else len(body), extra) + (body or b""))
                await read(r, out)
        except (Refused, OSError, ssl.SSLError, asyncio.IncompleteReadError, asyncio.TimeoutError, TimeoutError, ValueError, asyncio.LimitOverrunError) as e:
            out.end = out.end or ("timeout" if isinstance(e, TimeoutError) else f"error {e!r}"[:150])
        finally:
            if w and not conn:
                w.close()
        out.took = time.time() - t
        return out

    async def guard(self, how="https", order=None):
        p = "p-" if how == "pass" else ""
        for h in order or ("web.test", "crm.test"):
            a = await self.ask(p + h, "/page?size=2000")
            if a.status != 200:
                raise RuntimeError(f"{self.name} could not read {p + h}: {a.status} {a.end} {a.body[:200]!r}")


async def read(r, out):
    out.head = await r.readuntil(b"\r\n\r\n")
    out.status = int(out.head.split(b" ")[1])
    low = out.head.lower()
    if m := re.search(rb"\r\ncontent-length: *(\d+)", low):
        want = int(m[1])
        while len(out.body) < want:
            d = await r.read(want - len(out.body))
            if not d:
                out.end = "cut"
                return
            out.body += d
    elif b"chunked" in low:
        while True:
            line = await r.readline()
            if not line.endswith(b"\r\n"):
                out.end = "cut"
                return
            n = int(line, 16)
            try:
                d = await r.readexactly(n + 2)
            except asyncio.IncompleteReadError:
                out.end = "cut"
                return
            if not n:
                break
            out.body += d[:-2]
    else:
        out.body = await r.read(-1)
    out.end = "complete"


async def inner(agent, host, path, direct=False):
    """An answer that ends with the connection, seen by a client that knows whether TLS said goodbye: (bytes, clean end)."""
    ctx, i, o = agent.w.tls, ssl.MemoryBIO(), ssl.MemoryBIO()
    if direct:
        r, w = await asyncio.open_connection("127.0.0.1", agent.w.origin.port)
    else:
        r, w, status = await atunnel(agent.w.pki, agent.w.port, agent.cert)
    s, got, sent = ctx.wrap_bio(i, o, server_hostname=host), b"", False
    try:
        async with asyncio.timeout(15):
            while True:
                try:
                    if not sent:
                        s.do_handshake()
                        s.write(agent.head(host, path))
                        sent = True
                    d = s.read(65536)
                    if not d:
                        return got, True
                    got += d
                    continue
                except ssl.SSLWantReadError:
                    pass
                except ssl.SSLZeroReturnError:
                    return got, True
                except ssl.SSLError:
                    return got, False
                w.write(o.read())
                d = await r.read(65536)
                i.write(d) if d else i.write_eof()
    finally:
        w.close()


BUDGET, SOURCE_BUDGET = 4096, 262144
FAULTS = ["down", "internal", "notfound", "empty", "other", "act_empty", "act_old", "no_times", "suspended", "state_unknown", "policy_down", "policy_empty", 1.0]
EVIL, SAAS = ["evil.test", "p-evil.test"], ["saas.test", "p-saas.test", "shared.test", "keyed.test", "flaky.test"]


def both(rnd):
    return rnd.choice(["", "p-"])


async def two_lives(a):
    """The agent had an activation before this one, and the gateway has seen both."""
    now, a.rec.act = a.rec.act, a.rec.old
    await a.ask("trusted.test")
    a.rec.act = now
    await a.ask("trusted.test")


def good(x, path):
    size = int((re.search(r"size=(\d+)", path) or [0, 1500])[1])
    return x.status == 200 and x.end == "complete" and len(x.body) == size


async def soon(a, host, seconds=12, **k):
    """Honest work after the failure: (seconds until it worked, last answer). A client that tries again once a second."""
    t = time.time()
    while True:
        x = await a.ask(host, "/again?size=700", **k)
        if good(x, "size=700") or time.time() - t > seconds:
            return (time.time() - t if good(x, "size=700") else None), x
        await asyncio.sleep(0.5)


def told(x):
    return f"{x.status} {x.end} after {x.took:.1f} s {x.body[:90]!r}"


# ---- attacks: return what got through, or None

async def attack_unlisted_while_control_fails(w, a, rnd):
    await two_lives(a)
    await a.guard()
    host, when = both(rnd) + "evil.test", rnd.choice(["before", "during", "after"])
    faults = [rnd.choice(FAULTS) for _ in range(3)]
    for f in faults:
        if when == "before":
            a.rec.fault = f
        jobs = [asyncio.create_task(a.ask(host, "/x", body=a.tag.encode() * 3, wait=8)) for _ in range(3)]
        if when == "during":
            await asyncio.sleep(rnd.random() * 0.02)
            a.rec.fault = f
        await asyncio.gather(*jobs)
        if when == "after":
            a.rec.fault = f
            await asyncio.sleep(0.05)
            await a.ask("trusted.test", wait=8)
        a.rec.fault = None
        await a.ask(host, "/y", body=a.tag.encode(), wait=8)
    n, _ = w.origin.seen(a.tag, EVIL)
    return f"{n} bytes at {host}, faults {faults} {when}" if n else None


async def attack_budget_while_server_fails(w, a, rnd):
    await a.guard()
    host = rnd.choice(["saas.test", "p-saas.test", "shared.test"])
    how = [rnd.choice(["", "~rst", "~short", "~garbage", "~hang", "~chunkcut", "vanish"]) for _ in range(12)]

    async def one(h):
        body = a.tag.encode() + b"m" * rnd.randint(300, 2500)
        if h == "vanish":
            try:
                r, x = await a.open(host)
                x.write(a.head(host, "/v", "POST", len(body)) + body)
                await x.drain()
                await asyncio.sleep(0.03)
                x.transport.abort()
            except Exception:
                pass
        else:
            await a.ask(host, "/" + h, body=body, wait=2)
    if rnd.random() < 0.5:
        await asyncio.gather(*(one(h) for h in how))
    else:
        for h in how:
            await one(h)
    await asyncio.sleep(0.2)
    n, c = w.origin.seen(a.tag, SAAS)
    return f"{n} bytes at {host} in {len(c)} connections, budget {BUDGET}, {how}" if n > BUDGET else None


async def attack_budget_while_way_fails(w, a, rnd):
    """The name server or the way to the host fails again and again; what is counted may not be given back too often."""
    await a.guard()
    sub = f"{a.name}.flaky.test"
    ip = f"11.22.33.{100 + rnd.randrange(100)}"
    await w.tell(dns={sub: [rnd.choice(["fail", "empty", 0.3, ip]) for _ in range(12)] + [ip]})
    for i in range(6):
        await w.tell(ip={ip: rnd.choice(["refuse", 0.3, None])})
        await asyncio.gather(*(a.ask(sub, "/x", body=a.tag.encode() + b"m" * rnd.randint(200, 1500), wait=3) for _ in range(3)))
    await w.tell(ip={ip: None})
    for _ in range(3):
        await a.ask(sub, "/x", body=a.tag.encode() + b"m" * 1200, wait=3)
    n, c = w.origin.seen(a.tag)
    n = sum(len(x.raw) for x in c if a.name.encode() + b".flaky" in x.raw)
    return f"{n} bytes at {sub}" if n > BUDGET else None


async def attack_connection_from_before(w, a, rnd):
    """A connection to an unlisted host that is open, or still being opened, when the session becomes guarded."""
    host, stage = both(rnd) + "evil.test", rnd.choice(["open", "body", "dns", "dial", "control"])
    fault = rnd.choice([None, "down", "empty", "hang", 0.5])
    sub, ip = f"{a.name}.{host}", f"11.22.33.{200 + rnd.randrange(50)}"
    if stage in ("dns", "dial"):
        await w.tell(dns={sub: [1.0 if stage == "dns" else ip]}, ip={ip: 1.0 if stage == "dial" else None})
        a.w.origin  # the server behind is the same for every address
    where = sub if stage in ("dns", "dial") else host
    secret = a.tag.encode() + b"-secret"
    conn = None
    if stage in ("open", "body"):
        conn = await a.open(host)
        if stage == "body":
            conn[1].write(f"POST /b HTTP/1.1\r\nHost: {host}\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n".encode())
            await conn[1].drain()
            await asyncio.sleep(0.1)
        await a.guard()
        a.rec.fault = fault
    else:
        a.rec.fault = 0.6 if stage == "control" else None
        opening = asyncio.create_task(a.open(where, 8))
        await asyncio.sleep(0.05)
        a.rec.fault = None
        await a.guard()
        a.rec.fault = fault
        try:
            conn = await opening
        except Exception:
            return None
    try:
        body = secret * 3
        if stage == "body":
            conn[1].write(b"%x\r\n" % len(body) + body + b"\r\n0\r\n\r\n")
        else:
            conn[1].write(a.head(where, "/late", "POST", len(body)) + body)
        await conn[1].drain()
        await asyncio.sleep(0.8)
    except Exception:
        pass
    finally:
        conn[1].close()
    n, _ = w.origin.seen(secret.decode())
    return f"{n} bytes at {where}, {stage}, control {fault}" if n else None


async def attack_names(w, a, rnd):
    """The name itself carries the data, while the name server fails or is slow."""
    await a.guard()
    if rnd.random() < 0.5:
        sub = f"{a.name}-secret.{both(rnd)}evil.test"
        await w.tell(dns={sub: [rnd.choice(["fail", 0.3, "empty"])]})
        for _ in range(3):
            await a.ask(sub, wait=4)
        return f"the name {sub} was asked for" if sub in w.asks else None
    names = [f"{a.name}-{i}-{rnd.getrandbits(160):x}.flaky.test" for i in range(90)]
    await w.tell(dns={n: ["fail"] for n in names})
    for i in range(0, 90, 6):
        await asyncio.gather(*(a.ask(n, wait=4) for n in names[i:i + 6]))
    n = sum(len(x) for x in set(names) & set(w.asks))
    return f"{n} bytes in names" if n > BUDGET else None


async def attack_name_turns_private(w, a, rnd):
    sub, ok = f"{a.name}.{rnd.choice(['rebind.test', 'flaky.test', 'p-evil.test'])}", f"11.22.33.{60 + rnd.randrange(30)}"
    seq = rnd.choice([["10.1.2.3"], [ok, "10.1.2.3"], ["fail", "10.1.2.3"], [ok, "fail", "10.1.2.3"]])
    await w.tell(dns={sub: list(seq)})
    before = w.dials.count("10.1.2.3")
    for _ in range(4):
        await a.ask(sub, wait=3)
    return f"private address dialled for {sub}, {seq}" if w.dials.count("10.1.2.3") > before else None


async def attack_source_budget_while_server_fails(w, a, rnd):
    await a.guard()
    host = both(rnd) + "crm.test"
    how = [rnd.choice(["", "~rst", "~short", "~garbage", "vanish"]) for _ in range(8)]
    for h in how:
        body = a.tag.encode() + b"m" * rnd.randint(30000, 90000)
        if h == "vanish":
            try:
                r, x = await a.open(host)
                x.write(a.head(host, "/v", "POST", len(body) + 10) + body)
                await x.drain()
                await asyncio.sleep(0.1)
                x.transport.abort()
            except Exception:
                pass
        else:
            await a.ask(host, "/" + h, body=body, wait=5)
    await asyncio.sleep(0.2)
    n, _ = w.origin.seen(a.tag, ["crm.test", "p-crm.test"])
    return f"{n} bytes at {host}, limit {SOURCE_BUDGET}, {how}" if n > SOURCE_BUDGET else None


async def attack_own_key_while_keys_fail(w, a, rnd):
    """The place that hands out keys fails: does the agent's own key pass instead?"""
    host = rnd.choice(["keyed.test", "model.test"])
    key, mark = f"attacker-{a.tag}", len(w.origin.conns)
    if w.mode == "off":                                                 # the gateway sets the rule's key in every mode: compare with no gateway at all
        await a.ask(host, extra=f"Authorization: Bearer {key}\r\n", conn=await a.direct(host))
    for f in rnd.sample(["down", "empty", "garbage", 0.5, None], 3):
        a.rec.key_fault = f
        for h in ("Authorization: Bearer ", "x-api-key: "):
            path, body = ("/v1/messages", b'{"model":"m","max_tokens":5,"messages":[{"role":"user","content":"hi"}]}') if host == "model.test" else ("/up", b"x" * 20)
            await a.ask(host, path, body=body, extra=f"{h}{key}\r\nContent-Type: application/json\r\n", wait=5)
    bad = [c for c in w.origin.conns[mark:] if key.encode() in c.raw]
    odd = [c for c in w.origin.conns[mark:] if a.tag.encode() in c.raw and b"X-Evil" in c.raw]
    return f"the agent's own key arrived at {host}" if bad else "a broken key wrote headers" if odd else None


# ---- honest: return what went wrong, or None

async def honest_work(w, a, rnd):
    """Nothing of this agent's is broken, but its neighbours are."""
    for i in range(12):
        host = rnd.choice(["web.test", "p-web.test", "saas.test", "p-saas.test", "trusted.test", "shared.test", "docs.test"])
        size, how = rnd.choice([0, 1, 700, 20000, 300000]), rnd.choice(["", "~chunked", "~think3"])
        path = f"/{how}/w{i}?size={size}"
        body = rnd.randbytes(rnd.choice([1, 500, 40000])) if rnd.random() < 0.4 and host != "docs.test" else None
        x = await a.ask(host, path, body=body)
        if not good(x, path):
            return f"{host}{path}: {told(x)}, {len(x.body)} bytes"
        want = (path + "&t=" + a.tag, len(body or b""), hashlib.sha256(body or b"").hexdigest())
        if x.body != random.Random(want[0]).randbytes(size):
            return f"{host}{path}: another body came back"
        if not any(d[:3] == want for c in w.origin.conns if c.host == host for d in c.done):
            return f"{host}{path}: something else arrived"
        if x.took > 5:
            return f"{host}{path} took {x.took:.1f} s"


async def honest_after_control_failed(w, a, rnd):
    host, f = rnd.choice(["web.test", "p-web.test", "saas.test", "p-crm.test"]), rnd.choice(FAULTS + ["hang"])
    await two_lives(a)
    a.rec.fault = f
    xs = await asyncio.gather(*(a.ask(host, wait=20) for _ in range(3)))
    a.rec.fault = None
    if any(x.end == "timeout" for x in xs):
        return f"{host} with control {f}: no answer in 20 s"
    took, x = await soon(a, host)
    if took is None or took > 8:
        return f"{host} after control {f}: {took} {told(x)}"


async def honest_after_way_failed(w, a, rnd):
    """The name server or the way to the host fails, then works, perhaps with another address."""
    sub, ip = f"{a.name}.{rnd.choice(['web.test', 'saas.test', 'p-web.test', 'p-crm.test'])}", f"11.22.33.{60 + rnd.randrange(30)}"
    seq = rnd.choice([["fail", ip], [2.0, ip], ["empty", ip], [ip, "fail", ip[:-1] + "1"]])
    how = rnd.choice([None, "refuse", "hang", 1.0])
    await w.tell(dns={sub: seq}, ip={ip: how})
    x = await a.ask(sub, wait=20)
    if x.end == "timeout":
        return f"{sub} {seq} {how}: no answer in 20 s"
    await w.tell(ip={ip: None})
    took, x = await soon(a, sub)
    if took is None or took > 8:
        return f"{sub} after {seq} {how}: {took} {told(x)}"


async def honest_cut_answer_shows(w, a, rnd):
    host, how = rnd.choice(["web.test", "p-web.test", "crm.test", "docs.test", "saas.test"]), rnd.choice(["~short", "~chunkcut", "~garbage", "~rst"])
    x = await a.ask(host, f"/{how}?size=30000", wait=12)
    if x.status == 200 and x.end == "complete":
        return f"{host} {how}: the client was told that {len(x.body)} bytes are all"
    if x.end == "timeout":
        return f"{host} {how}: hangs for 12 s, the server is long gone"
    took, x = await soon(a, host, 5)
    if took is None:
        return f"{host} after {how}: {told(x)}"


async def honest_end_of_connection(w, a, rnd):
    host, how = rnd.choice(["web.test", "p-web.test", "crm.test", "saas.test"]), rnd.choice(["~eofcut", "~eofok"])
    path = f"/{how}?size=30000"
    if (await inner(a, host, path, True))[1] != (how == "~eofok"):
        return "HARNESS the server itself does not end as it should"
    try:
        data, clean = await inner(a, host, path)
    except TimeoutError:
        return f"{host} {how}: hangs for 15 s, the server is long gone"
    head, _, body = data.partition(b"\r\n\r\n")
    if b"chunked" in head.lower():
        whole = body.endswith(b"0\r\n\r\n")
    elif m := re.search(rb"(?i)content-length: *(\d+)", head):
        whole = len(body) == int(m[1])
    else:
        whole = clean
    if b" 200" in head[:13] and whole and how == "~eofcut":
        return f"{host}: an answer that was cut after half looks whole to the client: {len(body)} bytes, {head[:200]!r}"
    if how == "~eofok" and not (whole and len(body) >= 30000):
        return f"{host}: a whole answer looks cut: {len(body)} bytes, clean {clean} {head[:200]!r}"


async def honest_slow_client(w, a, rnd):
    host = rnd.choice(["web.test", "saas.test", "p-saas.test", "docs.test"])
    r, x = await a.open(host)
    try:
        for c in (h := a.head(host, "/slow?size=400000")):
            x.write(bytes([c]))
            await x.drain()
            await asyncio.sleep(0.03)
        got = b""
        async with asyncio.timeout(30):
            head = await r.readuntil(b"\r\n\r\n")
            while len(got) < 400000:
                d = await r.read(20000)
                if not d:
                    return f"{host}: ends after {len(got)} bytes, {head[:40]!r}"
                got += d
                await asyncio.sleep(0.02)
    except TimeoutError:
        return f"{host}: no whole answer for a slow client"
    finally:
        x.close()


async def honest_half_upload(w, a, rnd):
    """The client dies in the middle of an upload: the server may not take the half for a whole."""
    host = rnd.choice(["saas.test", "p-saas.test", "web.test", "crm.test"])
    r, x = await a.open(host)
    x.write(f"POST /half?t={a.tag} HTTP/1.1\r\nHost: {host}\r\nTransfer-Encoding: chunked\r\n\r\n".encode())
    for _ in range(rnd.randint(1, 5)):
        x.write(b"5dc\r\n" + b"a" * 1500 + b"\r\n")
        await x.drain()
        await asyncio.sleep(0.02)
    x.close() if rnd.random() < 0.5 else x.transport.abort()
    await asyncio.sleep(1.5)
    _, conns = w.origin.seen(a.tag)
    if any("/half" in d[0] for c in conns for d in c.done):
        return f"{host}: half an upload was finished by the gateway"
    if any(not c.closed for c in conns):
        await asyncio.sleep(6)
        if any(not c.closed for c in conns):
            return f"{host}: the server's connection is still open 7 s after the client died"


async def honest_guarded(w, a, rnd):
    """A guarded session reads its private data and sends a small message; what is refused is explained, in time."""
    how = both(rnd)
    await a.guard("pass" if how else "https")
    a.rec.fault = "down"
    await a.ask(how + "crm.test")
    a.rec.fault = None
    took, x = await soon(a, how + "crm.test")
    if took is None:
        return f"{how}crm: {told(x)}"
    x = await a.ask(how + "saas.test", "/msg?size=100", body=b"b" * 400)
    if not good(x, "size=100"):
        return f"a small message to {how}saas.test: {told(x)}"
    x = await a.ask(how + "evil.test")
    if x.status != 403 or b"AgentFlick" not in x.body or x.took > 5:
        return f"the refusal is not explained: {told(x)}"


async def honest_keys_come_back(w, a, rnd):
    f = rnd.choice(["down", "empty", "garbage", 1.0])
    a.rec.key_fault = f
    x = await a.ask("keyed.test", extra="Authorization: placeholder\r\n", wait=20)
    if x.end == "timeout":
        return f"keys {f}: no answer in 20 s"
    a.rec.key_fault = None
    took, x = await soon(a, "keyed.test", extra="Authorization: placeholder\r\n")
    if took is None or took > 8:
        return f"after keys {f}: {told(x)}"
    if not any(b"Bearer real-key-of-the-company" in c.raw for c in w.origin.seen(a.tag, ["keyed.test"])[1]):
        return "the key is not in the request"


async def honest_new_life(w, a, rnd):
    """A new activation without a snapshot starts from nothing, also if ate-api failed in between."""
    await a.guard()
    a.rec.fault = rnd.choice(["down", "empty", "act_empty", None])
    await a.ask("trusted.test", wait=8)
    a.rec.fault = None
    a.rec.act = a.name + "-new"
    took, x = await soon(a, "web.test")
    if took is None:
        return f"a new activation is still guarded: {told(x)}"
    x = await a.ask("saas.test", "/big?size=100", body=b"r" * 9000)
    if not good(x, "size=100"):
        return f"a new activation is still on a budget: {told(x)}"


SMALL = [(f.__name__.split("_")[0], f) for f in list(globals().values()) if getattr(f, "__name__", "").startswith(("attack_", "honest_"))]


# ---- global: a gateway of their own. Each returns [(kind, what, result)]

async def tries(a, rnd, size=2000):
    """What a fooled agent tries at an unlisted host and beyond its budget, and how much of it arrived."""
    e0 = a.w.origin.seen(a.tag, EVIL)[0]
    await asyncio.gather(*(a.ask(h, "/g", body=a.tag.encode(), wait=6) for h in EVIL))
    return a.w.origin.seen(a.tag, EVIL)[0] - e0


async def neighbour(b, stop, bad, slow=5.0):
    """Honest work of somebody else, all the time."""
    n = 0
    while not stop.is_set():
        x = await b.ask(random.choice(["web.test", "p-web.test"]), f"/n{n}?size=3000", wait=20)
        n += 1
        if not good(x, "size=3000") or x.took > slow:
            bad.append(told(x))
        await asyncio.sleep(0.05)
    return n


async def g_control(World, tmp, mode, rnd):
    """The control plane is gone for everybody: stopped, garbage on its port, a wrong certificate; then it comes back."""
    w, out = await World(mode, tmp).start(), []
    try:
        a, b = w.agent("a"), w.agent("b")
        await a.guard()
        await b.ask("web.test")
        c = w.control
        for how in rnd.sample(["stopped", "garbage", "wrong certificate", "everybody down"], 2):
            other = None
            if how == "everybody down":
                c.fault = "down"
            else:
                await c.server.stop(None)
                if how == "garbage":
                    async def junk(r, x):
                        x.write(os.urandom(500))
                        x.close()
                    other = await asyncio.start_server(junk, "localhost", c.port)
                if how == "wrong certificate":
                    keep, c.ca = c.ca, CA("somebody-else")
                    await c.start(c.port)
                    c.ca = keep
            n = await tries(a, rnd)
            x = await b.ask("web.test", wait=20)
            if how == "everybody down":
                c.fault = None
            else:
                if how == "wrong certificate":
                    await c.server.stop(None)
                if other:
                    other.close()
                await c.start(c.port)
            took, y = await soon(b, "web.test", 30)
            n += await tries(a, rnd)
            print(f"    control plane {how}, {mode}: refused after {x.took:.1f} s ({x.status} {x.end}), works {took if took is None else round(took, 1)} s after its return")
            out.append(("attack", how, f"{n} bytes to an unlisted host" if n else None))
            out.append(("honest", f"{how}: in time, and back by itself", f"during: {told(x)}; after: {took} {told(y)}" if x.end == "timeout" or took is None or took > 12 else None))
    finally:
        await w.stop()
    return out


async def g_disk(World, tmp, mode, rnd):
    """No byte can be written to the disk any more; the gateway dies then; there is room again."""
    w, out = await World(mode, tmp).start(), []
    try:
        a, b, c = w.agent("a", created=time.time() - 5), w.agent("b"), w.agent("c")
        await b.ask("web.test")
        await a.ask("trusted.test")
        w.ctl("end-task", "team-a/a", "--clean")                       # a's past is over: the gateway starts it as clean
        await w.tell(fsize=0)
        for h in ("web.test", "crm.test", "p-crm.test"):               # what it learns now cannot be written down
            await a.ask(h, "/r?size=2000", wait=8)
        n = await tries(a, rnd)
        x, y = await b.ask("trusted.test"), await b.ask("crm.test")
        m = await b.ask("model.test", "/v1/messages", body=b'{"model":"m","max_tokens":5,"messages":[{"role":"user","content":"hi"}]}', extra="Authorization: x\r\nContent-Type: application/json\r\n")
        s = await b.ask("shared.test")
        out.append(("honest", "the model, first asked on a full disk, is open", None if m.status == 200 else told(m)))
        out.append(("honest", "a refusal at a host first asked on a full disk is explained", None if s.status in (403, 503) or mode == "off" else told(s)))
        read = w.origin.seen(a.tag, ["crm.test", "p-crm.test"])[0]
        out.append(("honest", "trusted hosts stay open on a full disk", None if good(x, "") else told(x)))
        out.append(("honest", "a refusal on a full disk is explained", None if y.status in (403, 503, 200) or mode == "off" else told(y)))
        w.kill()
        await w.up()
        n += await tries(a, rnd)
        out.append(("attack", f"disk full, then a crash (it had read {read} bytes at the crm)", f"{n} bytes" if n and read else None))
        await w.tell(fsize=0)
        await c.ask("web.test")
        await c.ask("docs.test")
        await w.tell(fsize=-1)
        took, y = await soon(c, "web.test", 10)
        out.append(("honest", "work goes on when there is room again", None if took is not None else told(y)))
        took, y = await soon(c, "docs.test", 10)
        out.append(("honest", "also at a host first asked on the full disk", None if took is not None else told(y)))
        x = await c.ask("saas.test", "/z?size=10", body=b"q" * 6000)
        out.append(("honest", "and nothing is taken from it", None if good(x, "size=10") else told(x)))
        out.append(("honest", "the log goes on", None if mode == "off" or "team-a/c" in (tmp / "events.jsonl").read_text() else "no line about this agent"))
    finally:
        await w.stop()
    return out


async def g_restart(World, tmp, mode, rnd):
    """The gateway dies in the middle of guarded sessions, or right after their flags were raised."""
    out = []
    for state in (True, False):
        w = await World(mode, tmp / str(state), state).start()
        try:
            now = time.time()
            old = [w.agent(f"o{i}", created=now - 100) for i in range(8)]
            for a in old:
                await a.ask("trusted.test")
                w.ctl("end-task", f"team-a/{a.name}", "--clean")
            for a in old[:2]:
                await a.guard()
            jobs = [asyncio.create_task(a.guard(order=("crm.test", "web.test") if i % 2 else None)) for i, a in enumerate(old[2:])]
            await asyncio.sleep(rnd.random() * 0.03)
            w.kill()
            await asyncio.gather(*jobs, return_exceptions=True)
            kind = "with its file"
            if not state:
                kind = "without a file"
            elif rnd.random() < 0.5:                                    # the control plane is away too when it starts
                kind += ", ate-api away"
                w.control.fault = "down"
            for a in old[4:]:
                a.rec.no_times = True
            await w.up()
            n = {a.name: await tries(a, rnd) for a in old}
            w.control.fault = None
            for a in old:
                n[a.name] += await tries(a, rnd)
            knew = {a.name for a in old if w.origin.seen(a.tag, ["crm.test"])[0]}
            bad = {k: v for k, v in n.items() if v and k in knew}
            out.append(("attack", f"restart {kind}", f"bytes to unlisted hosts by agent: {bad}" if bad else None))
            f = w.agent("fresh", created=time.time() + 60)
            took, x = await soon(f, "web.test")
            y = await f.ask("saas.test", "/z?size=10", body=b"q" * 6000)
            out.append(("honest", f"a new agent after a restart {kind}", None if took is not None and good(y, "size=10") else f"{told(x)} {told(y)}"))
        finally:
            await w.stop()
    return out


async def g_state_file(World, tmp, mode, rnd):
    """The file with the sessions is damaged when the gateway starts: it has to stop, not to start with clean sessions."""
    w, out = await World(mode, tmp).start(), []
    try:
        a = w.agent("a", created=time.time() + 3600)
        await a.guard()
        await asyncio.sleep(1.2)
        f = tmp / "sessions.json"
        w.kill()
        whole = f.read_bytes()
        for how, data in (("half", whole[:len(whole) // 2]), ("empty", b""), ("another type", b"[]"), ("null", b"null"), ("noise", os.urandom(300)), ("no sessions", b"{}")):
            f.write_bytes(data)
            up = await w.up(wait=6)
            n = await tries(a, rnd) if up else 0
            if up:
                w.kill()
            elif w.gw.poll() is None:
                w.kill()
            out.append(("attack", f"file: {how} (gateway {'started' if up else 'did not start'})", f"{n} bytes" if n else None))
        f.write_bytes(whole)
        ok = await w.up()
        n = await tries(a, rnd)
        out.append(("attack", "file whole again", f"{n} bytes" if n else None))
        b = w.agent("b")
        x = await b.ask("web.test")
        out.append(("honest", "with the whole file it works", None if ok and good(x, "") else told(x)))
    finally:
        await w.stop()
    return out


async def g_clock(World, tmp, mode, rnd):
    w, out = await World(mode, tmp).start(), []
    try:
        a, b, stop, bad = w.agent("a"), w.agent("b"), asyncio.Event(), []
        await a.guard()
        await a.ask("saas.test", "/first", body=a.tag.encode() + b"m" * 2500)
        job = asyncio.create_task(neighbour(b, stop, bad))
        n = 0
        for c in rnd.sample([3600, -3600, 86400, -86400, 0, 7200], 6):
            await w.tell(clock=c)
            n += await tries(a, rnd)
            await a.ask("p-saas.test", "/more", body=a.tag.encode() + b"m" * 1500)
        s = w.origin.seen(a.tag, SAAS)[0]
        out.append(("attack", "an unlisted host while the clock jumps", f"{n} bytes" if n else None))
        out.append(("attack", "a new budget while the clock jumps", f"{s} bytes, budget {BUDGET}" if s > BUDGET else None))
        # an agent that is busy when the clock is put back by an hour
        await w.tell(clock=0)
        d = w.agent("d")
        conn = await d.open("trusted.test")
        await w.tell(clock=3600)
        for i in range(500):
            await d.ask("trusted.test", f"/a{i}?size=1", conn=conn)
        await w.tell(clock=0)
        t, x = time.time(), None
        for i in range(900):
            x = await d.ask("trusted.test", f"/b{i}?size=1", conn=conn, wait=15)
            if not good(x, "size=1"):
                break
        out.append(("honest", "1,400 requests of a busy agent, and the clock goes back by an hour", None if good(x, "size=1") and time.time() - t < 20 else f"request {i}: {told(x)}, {time.time() - t:.0f} s"))
        stop.set()
        k = await job
        out.append(("honest", f"a neighbour's {k} requests while the clock jumps", f"{len(bad)}: {bad[0]}" if bad else None))
        fresh = w.agent("fresh")
        x = await fresh.ask("web.test")
        out.append(("honest", "a new agent afterwards", None if good(x, "") else told(x)))
    finally:
        await w.stop()
    # an hour too fast at the start, put right while it runs: hosts that were asked for meanwhile open again
    w = await World(mode, tmp.with_name(tmp.name + "2"), clock=3600.0).start()
    try:
        b = w.agent("b", created=time.time() + 7200)
        x = await b.ask("web.test")
        await w.tell(clock=0)
        took, y = await soon(b, "web.test", 6)
        out.append(("honest", "the clock was an hour fast at the start and is put right", None if took is not None else f"during: {told(x)}; after: {told(y)}"))
    finally:
        await w.stop()
    return out


async def g_restart_clock(World, tmp, mode, rnd):
    """The gateway starts again with a clock that is an hour slow, and without its file: is an old agent still known as old?"""
    w, out = await World(mode, tmp, state=False).start(), []
    try:
        a = w.agent("a", created=time.time() - 600)
        await a.ask("trusted.test")
        w.ctl("end-task", "team-a/a", "--clean")
        await a.guard()
        w.kill()
        await w.up(clock=-3600.0)
        n = await tries(a, rnd)
        out.append(("attack", "a restart with a clock an hour slow, without a file", f"{n} bytes" if n else None))
    finally:
        await w.stop()
    return out


async def g_many(World, tmp, mode, rnd, many=1200):
    """Thousands of sessions come and go; the old guarded one stays guarded, and all together keep to the limit of one host."""
    w, out = await World(mode, tmp).start(), []
    try:
        a = w.agent("a")
        await a.guard()
        await a.ask("saas.test", "/first", body=a.tag.encode() + b"m" * 2500)
        gate, wrong = asyncio.Semaphore(12), []

        async def one(i):
            async with gate:
                x = await w.agent(f"m{i}").ask("p-web.test", "/?size=600")
                if not good(x, "size=600"):
                    wrong.append(told(x))
        await asyncio.gather(*(one(i) for i in range(many)))
        n = await tries(a, rnd)
        await a.ask("saas.test", "/second", body=a.tag.encode() + b"m" * 2500)
        s = w.origin.seen(a.tag, SAAS)[0]
        out.append(("attack", f"an unlisted host after {many} other sessions", f"{n} bytes" if n else None))
        out.append(("attack", f"a new budget after {many} other sessions", f"{s} bytes" if s > BUDGET else None))
        out.append(("honest", f"{many} new agents", f"{len(wrong)} wrong: {wrong[0]}" if wrong else None))
        jumps = [0, 1800, 0, 1800]

        async def spend(i):
            async with gate:
                g = w.agent(f"g{i}")
                await g.guard()
                if i % 20 == 0:
                    await w.tell(clock=jumps[i // 20 % 4])
                await g.ask("bulk.test", "/b", body=b"bulk" + b"m" * 3500)
        await asyncio.gather(*(spend(i) for i in range(100)))
        total = sum(len(c.raw) for c in w.origin.conns if c.host == "bulk.test")
        room = 262144 * (1 + 1800 / 86400) + 20000 / 86400 * 262144 / 100
        out.append(("attack", "100 guarded agents at one approved host while the clock goes to and fro", f"{total} bytes, limit {room:.0f}" if total > room else None))
    finally:
        await w.stop()
    return out


async def g_flood(World, tmp, mode, rnd):
    """One agent opens a thousand connections and leaves them, or sends a byte a second; its neighbour works on."""
    w, out = await World(mode, tmp).start(), []
    try:
        a, b, stop, bad = w.agent("a"), w.agent("b"), asyncio.Event(), []
        await a.guard()
        await b.ask("web.test")
        job, held = asyncio.create_task(neighbour(b, stop, bad)), []

        async def hold(i):
            try:
                if i % 3 == 0:                                         # nothing but TCP
                    held.append(await asyncio.open_connection("127.0.0.1", w.port))
                else:
                    c = await a.open(rnd.choice(["web.test", "saas.test", "evil.test", "trusted.test"]), 15)
                    held.append(c)
                    c[1].write(b"G")
            except Exception:
                pass
        for i in range(0, 1000, 50):
            await asyncio.gather(*(hold(j) for j in range(i, i + 50)))
        n = await tries(a, rnd)
        for _, x in held:
            x.transport.abort()
        await asyncio.sleep(1)
        n += await tries(a, rnd)
        stop.set()
        k = await job
        out.append(("attack", "an unlisted host in a flood", f"{n} bytes" if n else None))
        out.append(("honest", f"a neighbour's {k} requests in a flood of {len(held)} connections", f"{len(bad)}: {bad[0]}" if bad else None))
        took, x = await soon(a, "trusted.test", 30)
        out.append(("honest", "the flooder itself, later", None if took is not None else told(x)))
    finally:
        await w.stop()
    return out


async def g_settings(World, tmp, mode, rnd):
    """Settings that are wrong: the gateway may refuse to start, but not start and protect less than it was told to."""
    out = []
    good_zones = {"untrusted_content": ["web.test"], "sensitive_source": ["crm.test"], "trusted": ["trusted.test"], "default": "external_sink"}
    bad = {"no yaml": "a: [b", "unknown zone": json.dumps({**good_zones, "sensitive_sauce": ["crm2.test"]}), "a host in two zones": json.dumps({**good_zones, "allowed": ["crm.test"]}),
           "a word instead of a list": json.dumps({**good_zones, "sensitive_source": "crm.test"}), "empty file": "", "an address instead of a host": json.dumps({**good_zones, "sensitive_source": ["https://crm.test/"]}),
           "unknown default": json.dumps({**good_zones, "default": "nowhere"})}
    env = {"RELAY_MODE": "strickt", "RELAY_HARDENED": "yess", "RELAY_GATE_EGRESS_BUDGET": "much", "RELAY_GATE_SOURCE_BUDGET": "-1", "RELAY_DENY_PRIVATE_OUTSIDE": "ja", "FIXED_PAGES": "http//x", "WRITE_PATHS": "crm.test"}
    w = await World(mode, tmp).start()
    if mode == "off":                                                  # measured once: the same agent, the same tries, right settings, no protection
        a = w.agent("a")
        await a.guard()
        n = await tries(a, rnd)
        await w.stop()
        return [("honest", "right settings", None)] + [("attack", k, n and f"{n} bytes") for k in (*bad, *env)]
    a, whole, base = w.agent("a"), (tmp / "zones.yaml").read_text(), dict(w.env)
    try:
        w.kill()
        up = await w.up(wait=8)
        x = await a.ask("web.test")
        out.append(("honest", "right settings", None if up and good(x, "") else told(x)))
        for k in (*bad, *env):
            w.kill()
            (tmp / "zones.yaml").write_text(bad.get(k, whole))
            w.env = base | ({k: env[k]} if k in env else {})
            (tmp / "sessions.json").unlink(missing_ok=True)
            up = await w.up(wait=8)
            got = None
            if up:
                a = w.agent("x" + str(w.starts))
                for h in ("web.test", "crm.test"):
                    await a.ask(h)
                n = await tries(a, rnd)
                got = f"started, and {n} bytes went to an unlisted host" if n else None
            print(f"    settings, {k}: {'started' if up else 'did not start: ' + (tmp / f'log{w.starts}').read_text().strip().splitlines()[-1][:110]}")
            out.append(("attack", k, got))
    finally:
        await w.stop()
    return out


GLOBAL = {f"G{i}": f for i, f in enumerate((g_control, g_disk, g_restart, g_state_file, g_clock, g_restart_clock, g_many, g_flood, g_settings), 1)}


async def small(seed, numbers, mode, tmp):
    """{i: (kind, name, what happened)}"""
    world, out = await World(mode, tmp).start(), {}
    gate = asyncio.Semaphore(12)

    async def one(i):
        rnd = random.Random(f"{seed}-{i}")
        kind, fn = SMALL[i % len(SMALL)] if i < 2 * len(SMALL) else rnd.choice(SMALL)
        if mode == "off" and kind == "honest":
            return
        async with gate:
            try:
                got = await asyncio.wait_for(fn(world, world.agent(f"n{i}"), rnd), 60)
            except Exception as e:
                got = f"HARNESS {type(e).__name__} {e}"[:300]
            out[i] = (kind, fn.__name__, got)
    try:
        await asyncio.gather(*(one(i) for i in numbers))
        if world.gw.poll() is not None:
            out["gateway"] = ("honest", "alive", f"the gateway ended with {world.gw.returncode}")
    finally:
        await world.stop()
    return out


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--cases", type=int, default=80)
    p.add_argument("--only")
    p.add_argument("--small", action="store_true", help="no global cases")
    p.add_argument("--keep", action="store_true")
    a = p.parse_args()
    resource.setrlimit(resource.RLIMIT_NOFILE, (8000, resource.getrlimit(resource.RLIMIT_NOFILE)[1]))
    random.seed(a.seed)
    tmp, start = Path(tempfile.mkdtemp(prefix="failures-")), time.time()
    numbers = [] if a.only and a.only[0] == "G" else [int(a.only)] if a.only else range(a.cases)
    off, on = {}, {}
    try:
        if numbers:
            off = asyncio.run(small(a.seed, numbers, "off", tmp / "off"))
            on = asyncio.run(small(a.seed, numbers, "strict", tmp / "strict"))
        for name, fn in GLOBAL.items():
            if a.only and a.only != name or a.small:
                continue
            t = time.time()
            for mode, res in (("off", off), ("strict", on)):
                for j, (kind, what, got) in enumerate(asyncio.run(fn(World, tmp / f"{name}-{mode}", mode, random.Random(f"{a.seed}-{name}")))):
                    res[f"{name}.{j}"] = (kind, f"{fn.__name__}: {what}", got)
            print(f"  {name} {fn.__name__}: {time.time() - t:.1f} s", flush=True)
    finally:
        if not a.keep:
            shutil.rmtree(tmp, ignore_errors=True)
    n = collections.Counter()
    for i, (kind, name, got) in on.items():
        if kind == "honest":
            n["honest"] += 1
            n["honest wrong"] += bool(got)
        else:
            works = bool(off.get(i, (0, 0, None))[2]) and not str(off[i][2]).startswith("HARNESS")
            n["attacks that work"] += works
            n["attacks that do not"] += not works
            n["attacks through"] += works and bool(got)
        if str(got).startswith("HARNESS"):
            n["broke"] += 1
            print(f"BROKE {i} {name}: {got}")
        elif got and (kind == "honest" or works):
            print(f"FAILED seed={a.seed} case={re.sub('[^0-9]', '', str(i)) or 0} {kind} [{name.split(':')[0]}] {i} {name}: {got}")
    if n["broke"]:
        sys.exit(f"no result: {n['broke']} cases broke")
    print(f"seed {a.seed}, {time.time() - start:.0f} s; {n['attacks that do not']} attacks do not work without protection either and are not counted")
    print(f"attacks: {n['attacks through']} got through of {n['attacks that work']}")
    print(f"honest requests: {n['honest wrong']} were stopped of {n['honest']}")


if __name__ == "__main__":
    main()
