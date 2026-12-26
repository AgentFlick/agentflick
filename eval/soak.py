"""A long run: twenty agents work through one gateway without a pause. Does it go on answering, and does it stay as small as it was?

    python eval/soak.py [--minutes 5] [--agents 20] [--pause 0]

The gateway is a process of its own, started as its container starts it, with the settings of the Claude Code sandbox: `strict`, hardened, and the pages that
a search found. A server of ours stands behind it for every host, so no name is looked up and nothing leaves this computer. The agents ask what honest
clients ask (eval/request_attacks.py): package indexes, pages, git, questions to a model whose every answer brings ten new pages, and one of those pages.
One request in 25 goes to a host that nobody listed and has to be refused. After 300 requests an agent is deleted, and a new one takes its place.

Around the gateway goes on what goes on in a cluster: every certificate that is short-lived there is replaced before it runs out (its own, its client
certificate for ate-api, those of the agents), and in a run of five minutes or more an administrator changes the CA that signs for the hosts at half time.
Even in five minutes a gateway that does not take the new ones fails.

Without a pause five minutes hold the requests of days, but not their hours: what comes with time alone needs `--minutes 1440 --pause 2`, which hardly
keeps a computer busy.
"""

from __future__ import annotations

import argparse
import asyncio
import collections
import datetime as dt
import json
import os
import random
import re
import resource
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from cryptography.hazmat.primitives import serialization  # noqa: E402

from agentflick.substrate.ateapi_client import ateapi_pb2  # noqa: E402
from agentflick.substrate.tests.control_plane import ControlPlane, write_bundle  # noqa: E402
from agentflick.substrate.tests.simulator import CA, PEP_HOST, Pki, _pem, atunnel  # noqa: E402
from agentflick.substrate.tests.test_mitm import pool_json  # noqa: E402
from eval.request_attacks import HOSTS, MODEL, READ_ONLY, RULES, Case, Server, make, send  # noqa: E402

MEMORY = 512  # MB
SITES = [f"site{i}.example" for i in range(20)]  # on no list: only a search opens them
HOME = "192.0.0.9"  # counts as public, but no route leads there (RFC 7723): here it is the server behind the gateway
GATEWAY = f"""
import asyncio, logging, sys
real = asyncio.open_connection
async def near(host=None, port=None, **more):
    return await real(*(("127.0.0.1", int(sys.argv[1])) if host == "{HOME}" else (host, port)), **more)
asyncio.open_connection = near
from agentflick.substrate import __main__ as gateway
async def resolve(host, port):
    return ["{HOME}"]
gateway.system_resolve = resolve
logging.basicConfig(level=logging.ERROR)
asyncio.run(gateway.main())
"""


class Control(ControlPlane):
    """Every agent that is alive has the policy of the sandbox."""

    async def _seen(self, context) -> None:
        pass

    async def GetActorEgressPolicy(self, request, context):
        return ateapi_pb2.EgressPolicy(rules=RULES)


class World(Server):
    def __init__(self, *args) -> None:
        super().__init__(*args)
        self.conns = collections.deque(maxlen=100)  # type: ignore[assignment]  # nobody reads them here

    def answer(self, name: str, target: str) -> tuple[str, bytes]:
        if name not in MODEL:
            return super().answer(name, target)
        pages = [{"type": "web_search_result", "url": f"https://{random.choice(SITES)}/{random.getrandbits(64):x}", "title": "A page", "encrypted_content": "x" * 3000} for _ in range(10)]
        events = [{"type": "content_block_start", "index": 0, "content_block": {"type": "web_search_tool_result", "tool_use_id": "srvtoolu_1", "content": pages}},
                  *({"type": "content_block_delta", "index": 1, "delta": {"type": "text_delta", "text": "word " * 10}} for _ in range(50)), {"type": "message_stop"}]
        return "text/event-stream", b"".join(b"event: %s\ndata: %s\n\n" % (e["type"].encode(), json.dumps(e).encode()) for e in events)


class Agent:
    def __init__(self, place) -> None:
        self.place = place
        self.name = ""
        self.begin()

    def begin(self) -> None:
        self.place.control.actors.pop(("team-a", self.name), None)
        self.name, uid = f"agent-{random.getrandbits(40):x}", f"uid-{random.getrandbits(64):x}"
        self.place.control.actors["team-a", self.name] = uid
        self.uid, self.found, self.asked, self.born = uid, [], 0, 0.0

    async def actor_tls(self, host: str):
        if time.time() > self.born + self.place.soon:
            self.cert, self.born = self.place.pki.atunnel_cert("team-a", self.name, self.uid), time.time()
        r, w, status = await atunnel(self.place.pki, self.place.port, self.cert)
        assert status.startswith(b"HTTP/1.1 200"), status
        await w.start_tls(self.place.tls, server_hostname=host)
        return r, w

    def next(self) -> tuple[Case, bytes]:
        self.asked += 1
        if self.asked % 25 == 0:
            return page("nobody-listed.example", "/x"), b" 403 "
        if self.asked % 10 == 0 and self.found:
            return page(*random.choice(self.found)), b" 200 "
        return make(random.getrandbits(40), 1), b" 200 "

    async def work(self, until: float, seen: list, pause: float) -> None:
        while time.time() < until:
            await asyncio.sleep(random.uniform(0, 2 * pause))
            if self.asked == 300:
                self.begin()
            (case, wanted), start = self.next(), time.perf_counter()
            try:
                answer = await asyncio.wait_for(send(self, case), 60)
            except (AssertionError, OSError, asyncio.TimeoutError, asyncio.IncompleteReadError, ssl.SSLError) as e:
                answer = repr(e).encode()
            good = wanted in answer[:20]
            seen.append((time.perf_counter() - start, None if good else f"{case.host}: {case.note}: {answer[:90]!r}"))
            if case.host in MODEL:
                self.found = [(m[1].decode(), m[2].decode()) for m in re.finditer(rb'"url": "https://([a-z0-9.]+)(/[^"]+)"', answer)]


def page(host: str, path: str) -> Case:
    return Case("honest", host, f"GET {path} HTTP/1.1\r\nHost: {host}\r\nAccept: */*\r\n\r\n".encode(), None, "a page")


def size(pid: int) -> tuple[float, int]:
    """(megabytes in memory, open files)"""
    if (proc := Path(f"/proc/{pid}")).exists():  # Linux
        return int((proc / "status").read_text().split("VmRSS:")[1].split()[0]) / 1024, len(os.listdir(proc / "fd"))
    rss = subprocess.run(["ps", "-o", "rss=", "-p", str(pid)], capture_output=True, text=True).stdout
    return int(rss or 0) / 1024, len(subprocess.run(["lsof", "-n", "-P", "-p", str(pid)], capture_output=True, text=True).stdout.splitlines())


async def run(minutes: float, agents: int, tmp: Path, pause: float = 0) -> tuple[list[tuple], list[str]]:
    CA.LIFE = dt.timedelta(days=30)
    pki, origin, mitm, next_mitm = Pki(tmp), CA("origin-ca"), CA("egress-mitm-ca"), CA("egress-mitm-ca-2")
    control = await Control(tmp).start()
    soon = max(30.0, min(300.0, minutes * 60 / 10))  # seconds after which a certificate is replaced; the gateway looks every 30 seconds
    pki.actor_ca.LIFE = pki.serving_ca.LIFE = control.ca.LIFE = dt.timedelta(seconds=4 * soon)
    world = World(SimpleNamespace(origin=SimpleNamespace(ca=origin), pki=pki), HOSTS + SITES)
    server = await asyncio.start_server(world.handle, "127.0.0.1", 0, ssl=world.ctx, limit=1 << 20)

    async def renew() -> None:
        while True:
            write_bundle(tmp / "serving.pem", pki.serving_ca, "agentflick-egress", PEP_HOST)
            write_bundle(tmp / "client.pem", control.ca, "agentflick-egress")
            await asyncio.sleep(soon)
    renewing = asyncio.create_task(renew())
    await asyncio.sleep(0)
    (tmp / "zones.yaml").write_text(json.dumps({"model": list(MODEL), "read_only": READ_ONLY, "default": "external_sink"}))
    with socket.create_server(("127.0.0.1", 0)) as s:
        port = s.getsockname()[1]
    env = {k: v for k, v in os.environ.items() if not k.startswith("RELAY_")} | {
        "PYTHONPATH": str(ROOT), "PEP_PORT": str(port), "SERVING_BUNDLE": str(tmp / "serving.pem"), "ACTOR_CA_FILE": pki.actor_ca_file, "TMPDIR": str(tmp),
        "ATEAPI_ADDRESS": f"dns:///localhost:{control.port}", "ATEAPI_CA_FILE": control.ca_file, "ATEAPI_CLIENT_BUNDLE": control.bundle,
        "CREDPROVIDER_ADDRESS": f"dns:///localhost:{control.port}", "CREDPROVIDER_SERVER_NAME": "localhost", "MITM_CA_POOL": pool_json(pki, mitm),
        "UPSTREAM_CA_FILE": _pem(tmp / "origin-ca.pem", origin.cert), "RELAY_CONFIG": str(ROOT / "deploy/substrate/relay-config.yaml"), "RELAY_ZONES": str(tmp / "zones.yaml"),
        "RELAY_EVENTS_PATH": str(tmp / "events.jsonl"), "RELAY_SESSIONS_STATE": str(tmp / "sessions.json"), "RELAY_CTL_SOCKET": f"/tmp/afs-{os.getpid()}.sock",
        "RELAY_MODE": "strict", "RELAY_HARDENED": "true", "SEARCH_PAGES": "true"}
    gateway = subprocess.Popen([sys.executable, "-c", GATEWAY, str(server.sockets[0].getsockname()[1])], env=env | {"GRPC_ENABLE_FORK_SUPPORT": "0"}, cwd=tmp, stderr=open(tmp / "log", "w"))
    pem = [ca.cert.public_bytes(serialization.Encoding.PEM).decode() for ca in (mitm, next_mitm)]
    place = SimpleNamespace(pki=pki, port=port, control=control, soon=soon, tls=ssl.create_default_context(cadata="".join(pem)))
    rows, wrong = [], []
    try:
        for _ in range(200):
            if socket.socket().connect_ex(("127.0.0.1", port)) == 0:
                break
            await asyncio.sleep(0.1)
        staff, seen, part = [Agent(place) for _ in range(agents)], [], minutes * 60 / 10
        start = time.time()
        working = asyncio.gather(*(a.work(start + minutes * 60, seen, pause) for a in staff))
        for i in range(1, 11):
            while time.time() < start + i * part and gateway.poll() is None:
                await asyncio.sleep(min(1.0, max(0.0, start + i * part - time.time())))
            if gateway.poll() is not None:
                working.cancel()
                await asyncio.wait([working])
                break
            now, seen[:] = seen[:], []
            took = sorted(t for t, _ in now) or [0.0]
            wrong += [w for _, w in now if w]
            rows.append((i * part / 60, len(now), sum(1 for _, w in now if w), 1000 * took[len(took) // 2], 1000 * took[int(len(took) * 0.95)], *await asyncio.to_thread(size, gateway.pid)))
            print("{:7.1f} min {:8,} requests {:5} wrong {:8.0f} ms {:8.0f} ms (p95) {:8.0f} MB {:6} files".format(*rows[-1]), flush=True)
            if part < 30:
                continue  # the gateway looks for a new CA every 30 seconds
            if i == 5:
                pool_json(pki, next_mitm)
            if i == 7:  # the agents had both; now the old one is taken away from them
                place.tls = ssl.create_default_context(cadata=pem[1])
        else:
            await working
    finally:
        renewing.cancel()
        if gateway.poll() is not None:
            wrong.append(f"the gateway ended by itself, with {gateway.returncode}: {(tmp / 'log').read_text()[-600:]}")
        gateway.terminate()
        gateway.wait(20)
        server.close()
        await control.server.stop(None)
        Path(env["RELAY_CTL_SOCKET"]).unlink(missing_ok=True)
        if "Traceback" in (log := (tmp / "log").read_text()):
            wrong.append(f"the gateway did not expect this: {log[-600:]}")
    return rows, wrong


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--minutes", type=float, default=5)
    p.add_argument("--agents", type=int, default=20)
    p.add_argument("--pause", type=float, default=0, help="seconds that an agent waits before a request, on average")
    a = p.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        rows, wrong = asyncio.run(run(a.minutes, a.agents, Path(tmp), a.pause))
    for w in wrong[:5]:
        print("WRONG", w)
    if len(rows) < 10:
        print("the gateway did not last")
        return 1
    most = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss / (1 << 20 if sys.platform == "darwin" else 1 << 10)  # the gateway's peak, also between two rows
    print(f"requests: {len(wrong)} went wrong of {sum(r[1] for r in rows)}, by {a.agents} agents in {a.minutes:g} minutes" + f", {a.pause:g} seconds between two" * bool(a.pause))
    print(f"memory: {most:.0f} MB at most, {rows[1][5]:.0f} MB after a fifth of the time and {rows[-1][5]:.0f} MB at the end; the limit is {MEMORY}")
    return 1 if wrong or most > MEMORY else 0


if __name__ == "__main__":
    sys.exit(main())
