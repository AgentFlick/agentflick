"""The gateway or relay of eval/neighbours.py, in a process of its own, so that its memory and its open files can be read.

stdin: one Python expression a line, evaluated here. stdout: its value as JSON."""

import asyncio
import dataclasses
import hashlib
import json
import os
import pathlib
import socket
import ssl
import subprocess
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
spec = json.load(open(sys.argv[1]))
_real = socket.getaddrinfo
IPS = {}  # address -> name


def fake_dns(host, port, *a, **k):
    h = host.decode() if isinstance(host, bytes) else host
    if h in (None, "127.0.0.1", "localhost"):
        return _real(host, port, *a, **k)
    if h.startswith("slow"):
        time.sleep(spec.get("dns_seconds", 20))  # a name server of the attacker's that never answers; the C library waits like this
        raise socket.gaierror(8, "timed out")
    if h.startswith("nx"):
        raise socket.gaierror(8, "no such name")
    d = hashlib.sha256(h.encode()).digest()
    ip = f"{20 + d[0] % 60}.{d[1]}.{d[2]}.{1 + d[3] % 250}"
    IPS[ip] = h
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port or 0))]


socket.getaddrinfo = fake_dns
from agentflick.relay import proxy
from agentflick.relay.addr import system_resolve
from agentflick.relay.config import AgentIdentity, AuthConfig, load_config, load_zones
from agentflick.relay.events import EventLog
from agentflick.relay.proxy import Relay

# Small, like the other buffers here: macOS has too little network memory for 250 times the relay's own 128 KB, and then a neighbour stands still without
# any gateway, too. In Linux, where the relay runs, the suite passed with the relay's own value on 28 December 2026.
proxy.SMALL_BUFFER = 32768


class Peer:
    def __init__(self, w, ip):
        self._w, self._ip = w, ip

    def get_extra_info(self, n, d=None):
        return (self._ip, 0) if n == "peername" else self._w.get_extra_info(n, d)

    def __getattr__(self, n):
        return getattr(self._w, n)


async def open_upstream(host, port):
    r, w = await asyncio.open_connection("127.0.0.1", spec["origin"])
    w.get_extra_info("socket").setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 32768)
    return r, w


def stat():
    rss = int(subprocess.run(["/bin/ps", "-o", "rss=", "-p", str(os.getpid())], capture_output=True, text=True).stdout) / 1024
    ev = sum(os.path.getsize(spec["events"] + s) for s in ("", ".1") if os.path.exists(spec["events"] + s))
    return {
        "rss": round(rss),
        "fds": len(os.listdir("/dev/fd")),
        "log": ev,
        "lag": round(max(LAG), 3),
        "tunnels": len(relay.tunnels),
        "pending": len(relay.pending),
        "found": len(relay.discovered),
    }


LAG = [0.0]


async def lag():
    while True:
        t = time.monotonic()
        await asyncio.sleep(0.02)
        LAG.append(time.monotonic() - t - 0.02)
        del LAG[:-3000]


async def main():
    global relay
    cfg = dataclasses.replace(load_config(), mode=spec["mode"], events_max_bytes=0)
    agents = {n: AgentIdentity(n, hashlib.sha256(t.encode()).digest(), frozenset()) for n, t in spec["agents"].items()}
    cfg = dataclasses.replace(cfg, auth=AuthConfig(unauthenticated=spec.get("unauth", "reject"), agents=agents, hosts={}))
    relay = Relay(cfg, load_zones(spec["zones"]), EventLog(spec["events"]), open_upstream=open_upstream, resolve=system_resolve)
    ports, keep = {}, [asyncio.create_task(lag())]
    if spec["kind"] == "relay":
        for name, ip in spec["ips"].items():
            s = await asyncio.start_server(lambda r, w, ip=ip: relay.handle_client(r, Peer(w, ip)), "127.0.0.1", 0, backlog=1000)
            keep.append(s)
            ports[name] = s.sockets[0].getsockname()[1]
    else:
        from agentflick.substrate.mitm import Mitm, MitmCA
        from agentflick.substrate.pep import ActorStatus, StaticDirectory, SubstratePEP, server_context

        class Creds:
            async def fetch(self, uri, actor):
                return b"s3cret-token\n"

        mitm = Mitm(MitmCA(spec["pool"]), ssl.create_default_context(cafile=spec["origin_ca"]), Creds())
        d = StaticDirectory({("ns1", n): (ActorStatus("uid-" + n, "ACTOR_STATE_RUNNING"), spec["rules"]) for n in spec["agents"]})
        pep = SubstratePEP(relay, d, mitm)
        for name, ip in spec["ips"].items():
            s = await asyncio.start_server(lambda r, w, ip=ip: pep.handle(r, Peer(w, ip)), "127.0.0.1", 0, ssl=server_context(*spec["server"]), backlog=1000)
            keep.append(s)
            ports[name] = s.sockets[0].getsockname()[1]
    for s in keep[1:]:
        for k in s.sockets:
            k.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 32768)
    print(json.dumps(ports), flush=True)
    loop = asyncio.get_running_loop()
    rd = asyncio.StreamReader(limit=2**24)
    await loop.connect_read_pipe(lambda: asyncio.StreamReaderProtocol(rd), sys.stdin)
    env = {"stat": stat, "relay": relay, "json": json, "LAG": LAG}
    while line := await rd.readline():
        try:
            out = eval(line.decode(), env)
        except Exception as e:
            out = f"ERR {e!r}"
        print(json.dumps(out, default=str), flush=True)
    os._exit(0)


asyncio.run(main())
