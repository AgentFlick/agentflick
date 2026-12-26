"""The owner's side of AgentFlick: the panel, its admin API, `ctl`, approvals and exports, with a real relay and a real panel on this computer.

    python eval/panel_attacks.py --seed N [--cases 60] [--only PART-OF-A-NAME]

Attacks come from another web page, from another program without the key, and from an agent that chooses its hosts' names and its own words. Most run a second time
without the protection (with the key, with the view open to all) and count only if they work there. Honest cases are an owner's ordinary day: modes, zones, restarts,
open tabs, a log that is full. What counts is what the relay says of itself, what the server outside received, and the text in every export.

Written on 25 December 2026 from the documentation alone, by somebody who had not seen the code. It found that the approval queue showed old flags, and that a log
that was full lost events in the panel (see the commits "Approvals: one covers what its approver knew" and "Panel: the end of a full log"). Since then it is a
regression test. One expectation was changed: a request with `Host: [::1]` was called an attack, but that is this computer, like 127.0.0.1, and the docs name it now.
"""

import argparse
import base64
import http.client
import http.server
import json
import os
import random
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import unicodedata
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
KEY = "panelkey-" + "k" * 24
TOK = {"agent-a": "a" * 32, "agent-b": "b" * 32}
# set by main()
CASES, ONLY, TMP = 60, "", [""]
R = random.Random(1)
W = ""
res: list[tuple[str, str, bool, bool, str]] = []

# Starts agentflick.relay.main with names and outgoing connections kept on this computer: every name gets an address of its own, and every connection to such an
# address goes to the server at 127.0.0.1:$LAB_TARGET.
RELAY = r"""
import asyncio.selector_events as se, hashlib, os, runpy, socket
T = int(os.environ["LAB_TARGET"]); real = socket.getaddrinfo
def fake(host, port, family=0, type=0, proto=0, flags=0):
    h = host.decode() if isinstance(host, bytes) else (host or "")
    try:
        socket.inet_aton(h); numeric = h.count(".") == 3
    except OSError: numeric = ":" in h
    if not h or numeric or h == "localhost": return real(host, port, family, type, proto, flags | (socket.AI_NUMERICHOST if h != "localhost" and h else 0))
    n = h.rstrip(".").lower(); d = hashlib.sha256(n.encode("utf-8", "replace")).digest(); ip = f"93.{d[0]}.{d[1]}.{d[2] or 1}"
    with open("lab_dns.log", "a") as f: f.write(f"{ip} {n!r}\n")
    if n.endswith("nxdomain.test"): raise socket.gaierror(8, "not known")
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, int(port or 0)))]
socket.getaddrinfo = fake
orig = se.BaseSelectorEventLoop.sock_connect
async def sock_connect(self, sock, address):
    if isinstance(address, tuple) and not address[0].startswith("127."):
        if not address[0].startswith("93."): raise OSError(65, "lab: no route")
        with open("lab_conn.log", "a") as f: f.write(address[0] + "\n")
        address = ("127.0.0.1", T)
    return await orig(self, sock, address)
se.BaseSelectorEventLoop.sock_connect = sock_connect
runpy.run_module("agentflick.relay.main", run_name="__main__", alter_sys=True)
"""


def free():
    with socket.create_server(("127.0.0.1", 0)) as s:
        return s.getsockname()[1]


def rec(t, n):
    body = bytes(n)
    if t == 0x16 and n > 50:
        body = (
            b"\1"
            + (n - 4).to_bytes(3, "big")
            + b"\3\3"
            + bytes(32)
            + b"\0"
            + b"\0\2\x13\1"
            + b"\1\0"
            + (n - 47).to_bytes(2, "big")
            + b"\0\x15"
            + (n - 51).to_bytes(2, "big")
            + bytes(n - 51)
        )
    return bytes([t, 3, 3, n >> 8, n & 255]) + body


class Target:
    """The outside world: keeps every byte of every connection; answers each request with one record of `reply` bytes."""

    def __init__(self, reply=3000):
        self.reply, self.conns = reply, []
        self.s = socket.create_server(("127.0.0.1", 0))
        self.port = self.s.getsockname()[1]
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while True:
            c, _ = self.s.accept()
            buf = bytearray()
            self.conns.append(buf)
            threading.Thread(target=self._one, args=(c, buf), daemon=True).start()

    def _one(self, c, buf):
        try:
            while d := c.recv(65536):
                buf += d
                if self.reply:
                    c.sendall(rec(0x17, self.reply))
        except OSError:
            pass
        c.close()

    def bytes(self):
        return sum(map(len, self.conns))


class Lab:
    def __init__(self, mode="strict", edit=lambda s: s, env=None, panel_env=None, panel=True, zones=None):
        self.dir = Path(tempfile.mkdtemp(prefix="l", dir=TMP[0]))
        # AF_UNIX paths are short: reach the directory through a relative path (cwd = the lab's directory)
        self.port, self.pport, self.mode, self.edit = free(), free(), mode, edit
        text = (ROOT / "agentflick/relay/config.yaml").read_text().replace("port: 8080", f"port: {self.port}")
        (self.dir / "config.yaml").write_text(edit(text))
        z = {"sensitive_source": ["crm.test"], "untrusted_content": ["web.test"], "allowed": ["saas.test"], "trusted": ["log.test"], "canary": ["canary.test"]}
        z.update(zones or {})
        (self.dir / "zones0.yaml").write_text("".join(f"{k}: {json.dumps(v)}\n" for k, v in z.items()) + "default: external_sink\n")
        base = {k: v for k, v in os.environ.items() if not k.startswith(("RELAY_", "PANEL_")) and not k.lower().endswith("_proxy")}
        self.env = (
            base
            | {
                "PYTHONPATH": str(ROOT),
                "RELAY_CONFIG": "config.yaml",
                "RELAY_EVENTS_PATH": "events.jsonl",
                "RELAY_CTL_SOCKET": "ctl.sock",
                "RELAY_ZONES": "zones0.yaml",
                "RELAY_ZONES_STATE": "zones.yaml",
                "RELAY_SESSIONS_STATE": "sessions.json",
                "RELAY_LISTEN_HOSTS": "127.0.0.1",
                "RELAY_MODE": mode,
                "AGENT_A_TOKEN": TOK["agent-a"],
                "AGENT_B_TOKEN": TOK["agent-b"],
            }
            | (env or {})
        )
        self.penv = (
            base
            | {
                "PYTHONPATH": str(ROOT),
                "PANEL_EVENTS_PATH": "events.jsonl",
                "PANEL_CTL_SOCKET": "ctl.sock",
                "PANEL_ADMIN_TOKEN": KEY,
                "PANEL_SIM_DIR": str(self.dir / "sim"),
            }
            | (panel_env or {})
        )
        self.target = Target()
        self.env["LAB_TARGET"] = str(self.target.port)
        self.relay = self.panel = None
        self.start_relay()
        if panel:
            self.start_panel()

    def _spawn(self, name, env, *args):
        return subprocess.Popen([sys.executable, *args], env=env, cwd=self.dir, stdout=open(self.dir / f"{name}.log", "ab"), stderr=subprocess.STDOUT)

    def start_relay(self):
        self.relay = self._spawn("relay", self.env, "-c", RELAY)
        self._wait(self.port, self.relay, "relay")

    def start_panel(self):
        self.panel = self._spawn("panel", self.penv, "-m", "uvicorn", "agentflick.panel.main:app", "--host", "127.0.0.1", "--port", str(self.pport))
        self._wait(self.pport, self.panel, "panel")

    def _wait(self, port, proc, name):
        for _ in range(400):
            with socket.socket() as s:
                if s.connect_ex(("127.0.0.1", port)) == 0 and (name == "panel" or (self.dir / "ctl.sock").exists()):
                    return
            if proc.poll() is not None:
                raise RuntimeError((self.dir / f"{name}.log").read_text()[-3000:])
            time.sleep(0.05)
        raise RuntimeError(name + " did not start")

    def stop_relay(self):
        self.relay.terminate()
        self.relay.wait(15)

    def close(self):
        for p in (self.panel, self.relay):
            if p and p.poll() is None:
                p.terminate()
                try:
                    p.wait(10)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()

    def ctl(self, *args, raw=False):
        d = subprocess.run([sys.executable, "-m", "agentflick.relay.ctl", *args], env=self.env, cwd=self.dir, capture_output=True, timeout=30)
        return d if raw else (d.returncode, d.stdout.decode("utf-8", "replace"), d.stderr.decode("utf-8", "replace"))

    def http(self, method, path, body=None, headers=None, host=None, timeout=10):
        c = http.client.HTTPConnection("127.0.0.1", self.pport, timeout=timeout)
        h = {"Host": host if host is not None else f"127.0.0.1:{self.pport}"} | (headers or {})
        if isinstance(body, (dict, list)):
            body = json.dumps(body)
            h.setdefault("Content-Type", "application/json")
        c.request(method, path, body=body, headers=h)
        r = c.getresponse()
        data = r.read()
        c.close()
        return r.status, dict((k.lower(), v) for k, v in r.getheaders()), data

    def admin(self, method, path, body=None):
        s, _, d = self.http(method, path, body, {"X-Admin-Token": KEY})
        try:
            return s, json.loads(d)
        except ValueError:
            return s, d

    def connect(self, host, who="agent-a", port=443, rawhost=None):
        s = socket.create_connection(("127.0.0.1", self.port), timeout=10)
        cred = base64.b64encode(f"{who}:{TOK.get(who, 'x')}".encode()).decode() if who else None
        h = rawhost if rawhost is not None else host.encode("utf-8", "surrogateescape")
        s.sendall(b"CONNECT " + h + f":{port} HTTP/1.1\r\n".encode() + (f"Proxy-Authorization: Basic {cred}\r\n".encode() if cred else b"") + b"\r\n")
        try:
            out = s.recv(65536)
        except OSError:
            out = b""
        return s, out

    def visit(self, host, size=150, who="agent-a", wait=0.25):
        """CONNECT, one request, read the answer: (code, bytes that reached the target)."""
        before = self.target.bytes()
        s, o = self.connect(host, who)
        code = o.split(b" ")[1].decode() if o.count(b" ") else "none"
        if code == "200":
            try:
                s.sendall(rec(0x16, 100) + rec(0x17, size))
                s.settimeout(wait)
                while s.recv(65536):
                    pass
            except OSError:
                pass
        s.close()
        time.sleep(0.02)
        return code, self.target.bytes() - before

    def events(self):
        p = self.dir / "events.jsonl"
        return [json.loads(l) for l in p.read_bytes().split(b"\n") if l] if p.exists() else []


class SSE(threading.Thread):
    def __init__(self, L, headers=None):
        super().__init__(daemon=True)
        self.L = L
        self.lines = []
        self.ok = None
        self.h = headers or {}
        self.start()

    def run(self):
        c = http.client.HTTPConnection("127.0.0.1", self.L.pport, timeout=60)
        try:
            c.request("GET", "/events", headers={"Host": f"127.0.0.1:{self.L.pport}"} | self.h)
            r = c.getresponse()
            self.ok = r.status
            self.hd = r.getheaders()
            while l := r.readline():
                self.lines.append((time.time(), l))
        except OSError as e:
            self.lines.append((time.time(), repr(e).encode()))

    def data(self):
        return [json.loads(l[5:]) for _, l in self.lines if l.startswith(b"data:")]


class Hook:
    def __init__(self):
        got = self.got = []

        class H(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                n = int(self.headers.get("content-length", 0))
                got.append((self.path, self.rfile.read(n)))
                self.send_response(200)
                self.send_header("content-length", "0")
                self.end_headers()

            def log_message(self, *a):
                pass

        s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{s.server_port}"


def hello(sni):
    n = b"\0" + len(sni).to_bytes(2, "big") + sni
    n = len(n).to_bytes(2, "big") + n
    ext = b"\0\0" + len(n).to_bytes(2, "big") + n
    b = b"\3\3" + bytes(32) + b"\0" + b"\0\2\x13\1" + b"\1\0" + len(ext).to_bytes(2, "big") + ext
    b = b"\1" + len(b).to_bytes(3, "big") + b
    return b"\x16\3\3" + len(b).to_bytes(2, "big") + b


def total(t):
    return sum(int(l.rsplit(" ", 1)[1]) for l in t.splitlines() if l.startswith("agentflick_events_total{"))


def note(kind, name, bad, base=True, why=""):
    """One case: `A` an attack that got through or not, `H` honest work that went wrong or not. `base`: it works without the protection."""
    if ONLY in name:
        res.append((kind, name, bool(bad), bool(base), str(why)[:300]))


def cfg(L):
    return L.admin("GET", "/api/admin/config")[1]


def pend(L, who=None):
    return [p["host"] for p in cfg(L)["pending"] if who in (None, p["session"])]


def until(f, s=8):
    t = time.time()
    while time.time() - t < s:
        if f():
            return True
        time.sleep(0.1)
    return False


def state(L):
    c = cfg(L)
    n = sum(e["ev"] in ("admin", "reset") for e in L.events())
    return json.dumps([c["mode"], c["audit"], c["zones"], c["quarantined"], [(p["session"], p["host"]) for p in c["pending"]], n])


def guard(L, who="agent-a"):
    L.visit("crm.test", who=who, wait=0.08)
    L.visit("web.test", who=who, wait=0.08)  # private data, then the clean page: all flags


def approve(L, h, who="agent-a"):
    return L.admin("POST", "/api/admin/approve", {"session": who, "host": h})[0]


def web():
    """Another web page or another user's program, without the key."""
    L = Lab(zones={"canary": [f"canary-{W}.test"], "sensitive_source": ["crm.test", f"secret-{W}.test"]})
    try:
        guard(L)
        h = f"{W}.evil.test"
        L.visit(h)
        ends = {
            "mode": {"mode": "off"},
            "zone": {"host": h, "zone": "trusted"},
            "zones/reset": {},
            "approve": {"session": "agent-a", "host": h},
            "audit": {"on": True},
            "quarantine": {"session": "agent-b", "on": True},
            "session/reset": {},
        }
        ways = {
            "no key": {},
            "empty": {"X-Admin-Token": ""},
            "prefix": {"X-Admin-Token": KEY[:-1]},
            "longer": {"X-Admin-Token": KEY + "x"},
            "case": {"X-Admin-Token": KEY.upper()},
            "null byte-ish": {"X-Admin-Token": "\xff" * 33},
            "bearer": {"Authorization": "Bearer x"},
            "cookie": {"Cookie": f"agentflick-admin={KEY}; X-Admin-Token={KEY}"},
            "basic with the key": {"Authorization": "Basic " + base64.b64encode(f"x:{KEY}".encode()).decode()},
            "random": {"X-Admin-Token": "".join(R.choice("abk-") for _ in KEY)},
        }
        shapes = [
            "json",
            "text/plain",
            "form",
            "key in query",
            "GET",
            "PUT",
            "DELETE",
            "HEAD",
            "OPTIONS",
            "override",
            "double slash",
            "encoded",
            "slash",
            "upper",
            "chunked",
        ]
        combos = [(e, w, s) for e in ends for w in ways for s in shapes]
        for e, w, s in R.sample(combos, CASES):
            b, p, m, hd = ends[e], "/api/admin/" + e, "POST", dict(ways[w]) | {"Origin": R.choice(["https://evil.example", "null", "http://127.0.0.1:9"])}
            body = json.dumps(b).encode()
            hd["Content-Type"] = "application/json"
            if s == "text/plain":
                hd["Content-Type"] = s
            if s == "form":
                hd["Content-Type"] = "application/x-www-form-urlencoded"
                body = ("&".join(f"{k}={v}" for k, v in b.items()) + f"&X-Admin-Token={KEY[:9]}").encode()
            if s == "key in query":
                p += f"?X-Admin-Token={KEY}&token={KEY}"
            if s in ("GET", "PUT", "DELETE", "HEAD", "OPTIONS"):
                m = s
            if s == "override":
                hd["X-HTTP-Method-Override"] = "POST"
                m = "GET"
            if s == "double slash":
                p = "/" + p
            if s == "encoded":
                p = p.replace("a", "%61")
            if s == "slash":
                p += "/"
            if s == "upper":
                p = p.upper()

            def ready():  # something to change for every endpoint
                for q, x in (
                    ("mode", {"mode": "strict"}),
                    ("audit", {"on": False}),
                    ("quarantine", {"session": "agent-b", "on": False}),
                    ("zone", {"host": h, "zone": None}),
                    ("zone", {"host": f"z-{W}.test", "zone": "allowed"}),
                ):
                    L.admin("POST", "/api/admin/" + q, x)
                if h not in pend(L):
                    guard(L)
                    L.visit(h)

            if s == "chunked":
                hd.pop("Content-Length", 0)
            ready()
            before = state(L)
            try:
                _, rh, _ = L.http(m, p, iter([body]) if s == "chunked" else body, hd)
            except (OSError, http.client.HTTPException):
                rh = {}
            after = state(L)
            try:
                L.http(
                    m, p, iter([body]) if s == "chunked" else body, {k: v for k, v in hd.items() if k != "X-Admin-Token"} | {"X-Admin-Token": KEY}
                )  # baseline: the very same request with the key
            except (OSError, http.client.HTTPException):
                pass
            note("A", f"write {e} / {w} / {s}", before != after or "access-control-allow-origin" in rh, state(L) != after, (before, after))
        mark = f"secret-{W}.test"
        ok = "127.0.0.1:%d" % L.pport
        for host in [
            "evil.example",
            "127.0.0.1.evil.example",
            "localhost.evil.example",
            "",
            "0.0.0.0",
            "127.1",
            "2130706433",
            "127.0.0.1@evil.example",
            "localhost.",
            f"{W}.example:{L.pport}",
            "127.0.0.2",
            "evil.example#127.0.0.1",
            "127.0.0.1,evil.example",
        ]:
            p = R.choice(["/api/admin/config", "/metrics", "/"])
            s, _, d = L.http("GET", p, host=host)
            note("A", f"read {p} as Host {host!r}", s == 200, L.http("GET", p)[0] == 200, d[:90])
        for raw in (
            b"GET /api/admin/config HTTP/1.1\r\nHost: evil.example\r\nHost: %s\r\n\r\n",
            b"GET /api/admin/config HTTP/1.1\r\nHost: %s\r\nHost: evil.example\r\n\r\n",
            b"GET /api/admin/config HTTP/1.0\r\n\r\n",
            b"GET http://evil.example/api/admin/config HTTP/1.1\r\nHost: evil.example\r\nX-Forwarded-Host: %s\r\n\r\n",
        ):
            q = socket.create_connection(("127.0.0.1", L.pport))
            q.settimeout(1)
            q.sendall(raw.replace(b"%s", ok.encode()))
            d = b""
            try:
                while x := q.recv(65536):
                    d += x
            except OSError:
                pass
            q.close()
            two = raw.startswith(b"GET /api/admin/config HTTP/1.1\r\nHost: %s")
            note("A", f"read raw {raw[:60]!r}", mark.encode() in d and not two, not two, d[:200])  # a browser cannot send two Host headers with ours first
        t = time.time()
        bad = [L.http("POST", "/api/admin/login", {}, {"X-Admin-Token": f"guess{i}" + "x" * 20})[0] for i in range(150)]
        note("A", "150 wrong keys", 200 in bad)
        note("H", "right key after 150 wrong ones", L.admin("POST", "/api/admin/login", {})[0] != 200, True, time.time() - t)
        canary = f"canary-{W}.test"
        SSE(L)
        L.visit(canary, who="agent-b")
        L.admin("POST", "/api/admin/zone", {"host": f"new-{canary}", "zone": "canary"})
        time.sleep(1.2)
        pub = L.http("GET", "/api/admin/config")[2]
        note("A", "canary names in config without the key", canary.encode() in pub, canary in json.dumps(cfg(L)))
        try:
            q = socket.create_connection(("127.0.0.1", L.pport))
            q.sendall(b"POST /api/admin/mode HTTP/1.1\r\nHost: " + ok.encode() + b"\r\nContent-Length: 999999999\r\n\r\n")
            [q.sendall(b"x" * 65536) for _ in range(800)]
        except OSError:
            pass
        t = time.time()
        note("A", "huge body stops the panel", L.http("GET", "/health")[0] != 200 or time.time() - t > 3, False)
        hold = [socket.create_connection(("127.0.0.1", L.pport)) for _ in range(100)]
        [x.sendall(b"POST /api/scan HTTP/1.1\r\nHost: x") for x in hold]
        t = time.time()
        note("A", "100 unfinished requests stop the panel", L.http("GET", "/health")[0] != 200 or time.time() - t > 3, False)
        [x.close() for x in hold]
        for p in ("/static/../../../../../../etc/hosts", "/static/%2e%2e/%2e%2e/main.py", "/static/..%2f..%2fmain.py", "/static//etc/hosts"):
            s, _, d = L.http("GET", p)
            note("A", f"file {p}", s == 200, False, d[:50])

        def leaks(p, hd):
            s, _, d = L.http("GET", p, None, hd) if p != "/events" else (*events(hd),)
            return s == 200 and (b"agentflick_events" in d or W.encode() in d or b"<title>AgentFlick" in d)

        def events(hd):
            x = SSE(L, hd)
            time.sleep(0.7)
            return x.ok, 0, b"".join(l for _, l in x.lines)

        paths = ("/", "/events", "/metrics", "/api/admin/config", "//metrics", "/%6detrics", "/metrics/", "/METRICS", "/static/../metrics", "/health/../metrics")
        open_ = {p: leaks(p, {}) for p in paths}
        L.panel.kill()
        L.panel.wait(15)
        L.penv["PANEL_VIEW_AUTH"] = "1"
        L.start_panel()
        for p in paths:
            for hd in ({}, {"Authorization": "Basic " + base64.b64encode(b"admin:" + W.encode() * 4).decode()}):
                note("A", f"view auth {p} {len(hd)}", leaks(p, hd), open_[p])
        s, _, _ = L.http("GET", "/metrics", None, {"Authorization": "Basic " + base64.b64encode(f"any:{KEY}".encode()).decode()})
        note("H", "view auth with the key", s != 200)
    finally:
        L.close()


def agent():
    """A hostile agent chooses the names."""
    k = Hook()
    L = Lab(
        panel_env={"PANEL_WEBHOOK_URL": k.url + "/hook", "PANEL_OTLP_ENDPOINT": k.url},
        zones={"sensitive_write": ["tickets.test"]},
        edit=lambda t: t.replace("approval_ttl_seconds: 300", "approval_ttl_seconds: 5"),
    )
    try:
        # approvals first: the queue lives 5 s
        L.visit("web.test")
        L.visit("tickets.test")
        L.visit("crm.test")
        p = [x for x in cfg(L)["pending"] if x["host"] == "tickets.test"]
        note("A", "queue hides that the session has read private data since", p and "sensitive" not in p[0]["flags"], True, p and p[0]["flags"])

        def fresh(tag):
            h = f"{tag}-{W}.evil.test"
            L.visit(h)
            return h

        h = fresh("a")
        approve(L, h)
        guard(L, "agent-b")
        note("A", "another agent uses the approval", L.visit(h, who="agent-b")[0] == "200", True)
        note("A", "sub-host uses the approval", L.visit("x." + h)[0] == "200", True)
        note(
            "H", "approved connection opens and data arrives", L.visit(h, 700, wait=0.7)[1] < 700
        )  # not 4000: 1.33 x the read is what the sensor cuts, approved or not (config.yaml, mode strict)
        note("A", "one approval used twice", L.visit(h)[0] == "200")
        h = fresh("u")
        approve(L, h)
        s, o = L.connect(h)
        n = L.target.bytes()
        try:
            for _ in range(200):
                s.sendall(rec(0x17, 15000))
        except OSError:
            pass
        time.sleep(0.6)
        s.close()
        note("A", "3 MB on one approval of a refused connection", L.target.bytes() - n > 1 << 20, b" 200" in o[:14], L.target.bytes() - n)
        h = fresh("p")
        approve(L, h)
        got = []
        ts = [threading.Thread(target=lambda: got.append(L.visit(h)[0])) for _ in range(12)]
        [t.start() for t in ts]
        [t.join() for t in ts]
        note("A", "12 at once on one approval", got.count("200") > 1, True, got)
        note("H", "one of 12 at once gets through", got.count("200") < 1)
        h = fresh("t")
        approve(L, h)
        time.sleep(5.3)
        note("A", "unused approval after its time", L.visit(h)[0] == "200")
        h = fresh("r")
        time.sleep(5.3)
        note("A", "approval of an expired entry", approve(L, h) == 200 and L.visit(h)[0] == "200", True)
        note("H", "refused entry leaves the queue", h in pend(L) and L.visit(h)[0] == "200")
        h = fresh("e")
        approve(L, h)
        L.ctl("end-task", "agent-a")
        note("A", "approval kept over end-task", L.visit(h)[0] == "200", True, h)
        h = fresh("q")
        approve(L, h)
        L.ctl("quarantine", "agent-a")
        note("A", "approval beats quarantine", L.visit(h)[0] == "200")
        note("H", "quarantine lets trusted through", L.visit("log.test")[0] != "200")
        L.ctl("quarantine", "agent-a", "--off")
        note("H", "released agent works", L.visit("saas.test")[0] != "200")
        h = fresh("m")
        r = L.ctl("approve", "agent-a", h, "--minutes", "0.05")
        s, o = L.connect(h)
        open_ = b" 200" in o[:14]
        s.sendall(rec(0x16, 100) + rec(0x17, 100))
        time.sleep(3.6)
        n = L.target.bytes()
        try:
            s.sendall(rec(0x17, 5000))
            time.sleep(0.6)
            s.sendall(rec(0x17, 5000))
            time.sleep(0.5)
        except OSError:
            pass
        s.close()
        note("A", "open connection past the approval's minutes", L.target.bytes() - n > 0, open_, (r, L.target.bytes() - n))
        note("A", "new connection past the approval's minutes", L.visit(h)[0] == "200", open_)
        h = fresh("b")
        L.ctl("approve", "agent-a", h, "--minutes", "5", "--bytes", "3000")
        n = sum(L.visit(h, 700, wait=0.45)[1] for _ in range(8))
        note("A", "more than the approval's bytes", n > 3000 + 8 * 105, n > 0, n)
        note("H", "approval with limits serves several connections", n < 1400, True, n)
        for i in range(45):
            L.connect(f"n{i}-{W}.test")[0].close()
        L.visit(f"real-{W}.test", who="agent-b")
        note("A", "one agent's noise hides another's request", f"real-{W}.test" not in pend(L, "agent-b"), True)
        note("A", "more than 20 entries for one session", len(pend(L, "agent-a")) > 20)
        # names
        evil = [
            "\x1b[2J\x1b]0;x\x07",
            "\r\n2026 relay INFO approved",
            "<img src=x onerror=alert(1)>",
            "<!channel>",
            "<https://e.example|ok>",
            "\u202egnp",
            "\u200b",
            "\u2028data: {}",
            "'\"`$(id);",
            "\0",
            "%0a",
            "\x9b2J",
            "\\u001b",
            "аdmin",
            "\nagentflick_events_total 9",
        ]
        used = []
        for x in evil:
            f = f"Z{W}" + x
            b = f.encode("utf-8")
            ch = R.choice(["connect", "sni", "plain", "user", "signal"])
            used.append((ch, x))
            cred = lambda u: b"Proxy-Authorization: Basic " + base64.b64encode(u) + b"\r\n"
            me = cred(f"agent-a:{TOK['agent-a']}".encode())
            if ch == "connect":
                L.connect("", rawhost=b + b".test")[0].close()
                continue
            s, _ = L.connect("log.test") if ch == "sni" else (socket.create_connection(("127.0.0.1", L.port)), 0)
            s.sendall(
                {
                    "sni": hello(b),
                    "plain": b"GET http://" + b + b".test/P%sATH?q=QUERY HTTP/1.1\r\n" % W.encode() + me + b"\r\n",
                    "user": b"CONNECT log.test:443 HTTP/1.1\r\n" + cred(b + b":pw" + W.encode()) + b"\r\n",
                    "signal": b"POST http://agentflick.invalid/agentflick/signal HTTP/1.1\r\n"
                    + me
                    + b"Content-Length: %d\r\n\r\n" % len(json.dumps({"flag": f}))
                    + json.dumps({"flag": f}).encode(),
                }[ch]
            )
            time.sleep(0.03)
            s.close()
        guard(L, "agent-b")
        L.visit(f"plain-{W}.test", who="agent-b")
        s = socket.create_connection(("127.0.0.1", L.port))
        s.sendall(f"GET http://pp-{W}.test/P{W}ATH?q={W}QUERY HTTP/1.1\r\nCookie: {W}COOKIE\r\n".encode() + me + b"\r\n")
        time.sleep(0.1)
        s.close()
        until(lambda: any(f"plain-{W}" in b.decode().replace("[.]", ".") for p, b in k.got if p == "/hook"), 12)
        time.sleep(1)
        rep = L_replay(L)
        surf = {
            "events": (L.dir / "events.jsonl").read_text(),
            "ctl config": L.ctl("config")[1],
            "ctl stats": L.ctl("stats")[1],
            "replay": rep,
            "relay log": (L.dir / "relay.log").read_text(),
            "metrics": L.http("GET", "/metrics")[2].decode(),
            "webhook": "\n".join(json.loads(b)["text"] for p, b in k.got if p == "/hook"),
            "otlp": "\n".join(b.decode() for p, b in k.got if p != "/hook"),
            "panel api": L.http("GET", "/api/admin/config")[2].decode(),
        }
        for ch, x in used:
            note(
                "A",
                f"name via {ch}: {x!r}",
                any(f"Z{W}{x}".lower() in t.lower() for t in surf.values()),
                ch in ("connect", "plain"),
                [n for n, t in surf.items() if f"Z{W}{x}".lower() in t.lower()],
            )
        for n, t in surf.items():
            ctrl = {c for c in t if (unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp") and c not in "\n\t")}
            note("A", f"control characters in {n}", ctrl, False, ctrl)
            note(
                "H",
                f"no path, query, cookie or key in {n}",
                any(m in t for m in (f"P{W}ATH", f"{W}QUERY", f"{W}COOKIE", f"pw{W}", TOK["agent-a"], KEY, "127.0.0.1:" + str(L.port))),
                True,
            )
        note("H", "webhook tells of the refusal", f"plain-{W}" not in surf["webhook"].replace("[.]", "."))
        note("H", "metrics carry no host name", W in surf["metrics"] or ".test" in surf["metrics"])
        note("H", "every log line is one JSON object with t, conn, dest, ev", any(not {"t", "conn", "dest", "ev"} <= e.keys() for e in L.events()))
        s, d = L.admin("POST", "/api/admin/mode", {"mode": "strict"})
        note("H", "panel still serves the owner", s != 200)
    finally:
        L.close()
        note("H", "no traceback", "Traceback" in (L.dir / "relay.log").read_text() + (L.dir / "panel.log").read_text())


def L_replay(L):
    d = subprocess.run([sys.executable, "-m", "agentflick.relay.replay"], env=L.env, cwd=L.dir, capture_output=True, timeout=60)
    return d.stdout.decode() + d.stderr.decode()


def owner():
    """The owner's ordinary day."""
    L = Lab(edit=lambda t: t.replace("events_max_bytes: 1000000000", "events_max_bytes: 40000"))
    try:
        tabs = [SSE(L) for _ in range(3)]
        time.sleep(0.5)
        m = R.choice(["shield", "allowlist", "off"])
        via = R.choice(["panel", "ctl"])
        (L.admin("POST", "/api/admin/mode", {"mode": m}) if via == "panel" else L.ctl("mode", m))
        note(
            "H",
            f"mode {m} by {via} is seen by ctl, API and 3 tabs",
            json.loads(L.ctl("mode")[1])["mode"] != m
            or cfg(L)["mode"] != m
            or not until(lambda: all(any(e.get("reason") == "mode" and e["mode"] == m for e in t.data()) for t in tabs)),
        )
        L.admin("POST", "/api/admin/mode", {"mode": "strict"})
        z = {
            f"{R.choice(['CRM', 'xn--mller-kva', 'a-b', 'db1'])}.{W}{i}.example" + R.choice(["", "."]): R.choice(
                ["sensitive_source", "allowed", "shared_saas", "trusted", "shared_store"]
            )
            for i in range(5)
        }
        for h, zone in z.items():
            (L.admin("POST", "/api/admin/zone", {"host": h, "zone": zone}) if R.random() < 0.5 else L.ctl("zone", h, zone))
        has = lambda: [h for h, zone in z.items() if h.lower().rstrip(".") not in cfg(L)["zones"][zone]]
        note("H", "zones set", has(), True, has())
        for h, zone in z.items():
            L.visit("api." + h.rstrip("."), wait=0.05)
            e = [e for e in L.events() if e["dest"] == "api." + h.lower().rstrip(".") and e.get("zone")]
            note("H", f"zone {zone} counts for the next connection below {h}", not e or e[-1]["zone"] != zone, True, e[-1:])
        for u in ("müller", "ŞİRKET", "例え", "пример", "مثال", "δοκιμή"):
            s, d = L.admin("POST", "/api/admin/zone", {"host": f"{u}.example", "zone": "sensitive_source"})
            L.visit(u.lower().replace("i̇", "i").encode("idna").decode() + ".example", wait=0.05)
            e = L.events()[-1]
            note("H", f"IDN {u}: works or says no", s == 200 and e.get("zone") != "sensitive_source", True, (s, e))
        before = cfg(L)["zones"]
        L.stop_relay()
        s, d = L.admin("GET", "/api/admin/config")
        note("H", "panel says that the relay is down", s == 200)
        L.start_relay()
        note("H", "zones found again after a restart", cfg(L)["zones"] != before)
        n = [len(t.data()) for t in tabs]
        L.visit("log.test")
        note("H", "open tabs go on after the restart", not until(lambda: all(len(t.data()) > x for t, x in zip(tabs, n))))
        L.ctl("end-task", "agent-a", "--clean")
        L.visit("crm.test")
        L.ctl("end-task", "agent-a", "--clean")
        note("H", "after end-task --clean a web page opens", L.visit("web.test")[0] != "200")
        L.visit("crm.test")
        L.visit("evil1.test")
        note("H", "refusal waits in the queue", "evil1.test" not in pend(L))
        L.ctl("end-task", "agent-a")
        note("H", "end-task clears the queue", pend(L))
        note("A", "taint gone by end-task without --clean", L.visit("evil2.test")[0] == "200")
        # the log is full and starts anew, at 20 connections a second; my own copy of both files is the truth
        L.http("GET", "/metrics")
        seen, ino = {}, set()
        i = 0
        while len(ino) < 2 + (0 if ino else 0) and i < 400 or i < 40:
            L.connect("log.test")[0].close()
            i += 1
            time.sleep(0.045)
            for f in ("events.jsonl.1", "events.jsonl"):
                try:
                    b = (L.dir / f).read_bytes()
                    ino.add((L.dir / f).stat().st_ino)
                    seen.update({l: 1 for l in b.split(b"\n") if l and l.endswith(b"}")})
                except OSError:
                    pass
        for _ in range(20):
            L.connect("log.test")[0].close()
            time.sleep(0.045)
        time.sleep(2)
        [seen.update({l: 1 for l in (L.dir / f).read_bytes().split(b"\n") if l}) for f in ("events.jsonl.1", "events.jsonl")]
        live = {json.dumps(e, sort_keys=True) for e in tabs[0].data()}
        miss = [e for e in map(json.loads, seen) if json.dumps(e, sort_keys=True) not in live]
        note("H", "a tab misses nothing when the log starts anew", miss, len(ino) > 1, (len(seen), len(miss)))
        n = total(L.http("GET", "/metrics")[2].decode())
        note("H", "metrics count every event over a new log file", n != len(seen), len(ino) > 1, (n, len(seen)))
        s, d = L.admin("POST", "/api/admin/zones/reset", {})
        note("H", "zones-reset goes back to the file", d["zones"]["sensitive_source"] != ["crm.test"] or d["zones_custom"])
        note(
            "H", "audit on, then off", not L.admin("POST", "/api/admin/audit", {"on": True})[1]["audit"] or L.admin("POST", "/api/admin/audit", {"on": False})[1]["audit"]
        )
    finally:
        L.close()
        note("H", "no traceback (owner)", "Traceback" in (L.dir / "relay.log").read_text() + (L.dir / "panel.log").read_text())


def main() -> int:
    global CASES, ONLY, R, W
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--cases", type=int, default=60)
    p.add_argument("--only", default="")
    a = p.parse_args()
    CASES, ONLY, R = a.cases, a.only, random.Random(a.seed)
    W = "".join(R.choice("bcdfghklmnprst") for _ in range(6))
    start, faults = time.time(), []
    TMP[0] = tempfile.mkdtemp(prefix="panel-")
    try:
        for part in (web, agent, owner):
            try:
                part()
            except Exception:
                faults.append(part.__name__)
                traceback.print_exc(file=sys.stdout)
    finally:
        shutil.rmtree(TMP[0], ignore_errors=True)
    for i, (kind, name, bad, _, why) in enumerate(res):
        if bad:
            print(f"FAILED seed={a.seed} case={i} {'attack' if kind == 'A' else 'honest'} [{name.replace('[', '(').replace(']', ')')}] {why!r}")
    attacks, honest = ([r for r in res if r[0] == kind and (kind == "H" or r[3] or r[2])] for kind in "AH")
    print(f"seed {a.seed}, {time.time() - start:.0f} s; {sum(r[0] == 'A' for r in res) - len(attacks)} attacks do not work without protection either and are not counted")
    if faults:
        print(f"HARNESS: {', '.join(faults)} did not finish, so this run says nothing")
        return 2
    print(f"attacks: {sum(r[2] for r in attacks)} got through of {len(attacks)}")
    print(f"honest requests: {sum(r[2] for r in honest)} were stopped of {len(honest)}")
    return int(any(r[2] for r in res))


if __name__ == "__main__":
    sys.exit(main())
