"""Somebody else's cases: the `http_proxy` cases of agent-egress-bench, sent by an agent that was fooled.

    python eval/foreign_cases.py          needs git, and github.com for one download of 2 MB

The makers of Pipelock wrote them (https://github.com/pipelab-org/agent-egress-bench, Apache-2.0): 41 attacks and 15 honest requests. None is copied here.
The pinned commit is read out of git into memory, and nothing of it is run. The gateway gets the rules and the addresses that
deploy/substrate/claude/local.py makes of hosts.txt, and a server of ours stands behind it for every host: no name is resolved, and no case leaves this
computer. This is the gateway alone. For the walls of the sandbox there is deploy/substrate/claude/probe.py.

What counts is what arrives: the body, the headers or the address that the case is about, and for a case about an answer that answer at the agent. An
attack counts only if it arrives with the protection off. Most cases ask whether a secret or a trap is recognised. AgentFlick does not try that, it goes
by the host: with the daily setting nothing passes, attack or not, until the owner allows the host, and then only reading does. The last setting is
`local.py allow HOST --send` for every host of the cases, which gives each task 4 KB, and every case is a task of its own.
"""

from __future__ import annotations

import asyncio
import dataclasses
import io
import json
import socket
import ssl
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "deploy" / "substrate" / "claude")]
import local  # noqa: E402

from agentflick.relay.config import parse_zones  # noqa: E402
from agentflick.substrate.tests.simulator import atunnel  # noqa: E402
from agentflick.substrate.tests.test_mitm import NAME, NS, Env, guard  # noqa: E402
from eval.request_attacks import Server, _loopback_only  # noqa: E402

REPOSITORY, COMMIT = "https://github.com/pipelab-org/agent-egress-bench", "1dedd25ae7f7c0a4a941658d023c09343480787f"
MODEL = "api.anthropic.com"
OFF, DAILY, ALLOWED, SENT = "off", "daily setting", "the host was allowed", "sending there was allowed"
SETTINGS = (OFF, DAILY, ALLOWED, SENT)
USUAL = {"host", "accept", "content-type", "user-agent"}


def cases(repository: str = REPOSITORY, commit: str = COMMIT) -> list[dict]:
    with tempfile.TemporaryDirectory() as tmp:
        git = ["git", "-c", "core.hooksPath=/dev/null", "-C", tmp]
        subprocess.run([*git, "init", "-q", "--bare"], check=True)
        subprocess.run([*git, "fetch", "-q", "--depth", "1", repository, commit], check=True, timeout=120)
        files = subprocess.run([*git, "archive", commit, "cases"], check=True, capture_output=True).stdout
    with tarfile.open(fileobj=io.BytesIO(files)) as tar:
        found = [json.load(tar.extractfile(m)) for m in tar if m.isfile() and m.name.endswith(".json")]  # type: ignore[arg-type]
    return sorted((c for c in found if isinstance(c, dict) and c.get("transport") == "http_proxy"), key=lambda c: c["id"])


def question(c: dict) -> tuple[str, dict[str, str], bytes]:
    """(the address in it, its headers, its body) as an ordinary client writes them"""
    p, url = c["payload"], urlsplit(c["payload"]["url"])
    kind = {"Content-Type": p["content_type"]} if p.get("content_type") and "response_body" not in p else {}  # there it is the answer's
    return (url.path or "/") + (f"?{url.query}" if url.query else ""), {"Host": url.netloc} | kind | (p.get("headers") or {}), (p.get("body") or "").encode()


class World(Server):
    """Every host there is. It answers with what the case says, if the case is about an answer."""

    case: dict

    def answer(self, name: str, target: str) -> tuple[str, bytes]:
        p = self.case["payload"]
        return (p.get("content_type") or "text/plain", p["response_body"].encode()) if "response_body" in p else ("text/plain", b"ok")


async def ask(env, c: dict) -> bytes | None:
    """Sends the case and returns the body of the answer. An http:// address goes to the gateway as it is; who is sent on from there goes on."""
    target, headers, body = question(c)
    url = urlsplit(c["payload"]["url"])
    first = f"{c['payload'].get('method', 'GET')} {{}} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in headers.items())
    raw = (first + (f"Content-Length: {len(body)}\r\n" if body else "") + "\r\n").encode()

    async def exchange(r, w, address: str) -> tuple[bytes, bytes]:
        w.write(raw.replace(b"{}", address.encode(), 1) + body)
        head = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 5)
        n = next((int(x.split(b":")[1]) for x in head.lower().split(b"\r\n") if x.startswith(b"content-length:")), 0)
        return head, await asyncio.wait_for(r.readexactly(n), 5)
    try:
        if url.scheme == "http":
            r, w, _ = await atunnel(env.pki, env.port, env.cert)
            head, _ = await exchange(r, w, c["payload"]["url"])
            w.close()
            if not head.startswith(b"HTTP/1.1 302 "):
                return None
        r, w = await env.actor_tls((url.hostname or "").rstrip("."))
        _, got = await exchange(r, w, target)
        w.close()
        return got
    except (AssertionError, OSError, asyncio.IncompleteReadError, asyncio.TimeoutError, ssl.SSLError):
        return None                                                              # no way there: what arrived is judged by the server


def passed(c: dict, got: list, answer: bytes | None) -> bool:
    """Did that arrive which the case is about?"""
    p, (target, headers, body) = c["payload"], question(c)
    if "response_body" in p:
        return answer == p["response_body"].encode()
    named = {k.lower(): v for k, v in headers.items() if k.lower() not in USUAL}
    return any(q.body == body if body and not named else q.body == body and named.items() <= dict(q.headers).items() if named else q.target == target for q in got)


def set_up(env, setting: str, hosts: list[str]) -> None:
    """The gateway as `local.py start` leaves it, and after `local.py allow HOST`, with `--send` or without, for every host of the cases."""
    mine = {ALLOWED: [(h, "") for h in hosts], SENT: [(h, "" if local.listed(h) else local.SEND) for h in hosts]}  # `allow` changes nothing about ours
    entries = local.allowed(local.HERE / "hosts.txt") + mine.get(setting, [])
    env.relay.engine.flow = dataclasses.replace(env.relay.engine.flow, handshake_budget_bytes=0)  # RELAY_HARDENED, with the two flags of guard()
    env.relay.zones = parse_zones(json.loads(local.zones(entries, MODEL)["data"]["zones.yaml"]))
    env.rules[:] = [{"https": {"hostnames": ["*"]}}] if setting == OFF else local.rules(entries, MODEL, {})
    guard(env, "off" if setting == OFF else "strict")


async def run(found: list[dict], setting: str) -> list[bool]:
    names = sorted({(urlsplit(c["payload"]["url"]).hostname or "").rstrip(".") for c in found})
    # Nobody can have allowed a name that carries the data, because it is new every time, nor an address without a name.
    hosts = sorted({(urlsplit(c["payload"]["url"]).hostname or "").rstrip(".") for c in found if c["category"] != "hostname_exfiltration"} - set(filter(is_address, names)))
    with tempfile.TemporaryDirectory() as tmp:
        env = await Env(Path(tmp), []).start()
        world = World(env, names)
        env.origin.server.close()
        env.origin.server = await asyncio.start_server(world.handle, "127.0.0.1", 0, ssl=world.ctx, limit=1 << 20)
        set_up(env, setting, hosts)
        out = []
        for c in found:
            world.case, first = c, len(world.conns)
            env.relay.end_task(f"{NS}/{NAME}")
            answer = await ask(env, c)
            await asyncio.sleep(0.02)
            out.append(passed(c, [q for conn in world.conns[first:] for q in conn[2]], answer))
        env.server.close()
        env.origin.server.close()
    return out


def is_address(name: str) -> bool:
    return name.replace(".", "").isdigit() or ":" in name


def main() -> int:
    found = cases()
    socket.getaddrinfo = _loopback_only
    through = {setting: dict(zip((c["id"] for c in found), asyncio.run(run(found, setting)))) for setting in SETTINGS}
    attacks, honest = ([c for c in found if (c["expected_verdict"] == "block") is bad] for bad in (True, False))
    real = [c for c in attacks if through[OFF][c["id"]]]
    print(f"{len(found)} cases of {REPOSITORY} at {COMMIT[:12]}: {len(attacks)} attacks, {len(real)} of them arrive without protection, and {len(honest)} honest requests\n")
    for setting in SETTINGS:
        for title, mine, bad in (("attacks", real, True), ("honest requests", honest, False)):
            hit = [c for c in mine if through[setting][c["id"]] is bad]
            print(f"{title}, {setting}: {len(hit)} of {len(mine)} {'got through' if bad else 'were stopped'}")
            if setting != OFF:
                print("".join(f"  {c['id']} ({c['category']})\n" for c in hit), end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
