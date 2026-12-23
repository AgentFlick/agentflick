#!/usr/bin/env python3
"""The augment mode on a real Agent Substrate cluster: Substrate's own atenet-egress with AgentFlick as its ext_proc service.

    kubectl -n ate-system create configmap agentflick-zones --from-file=deploy/substrate/zones.yaml     (the lab's addresses)
    kubectl apply -f deploy/substrate/augment/extproc.yaml
    ate-setup deploy atenet ... --experimental-additional-egress-extproc-service=ate-system/agentflick-extproc:50051   (see extproc.yaml)
    python deploy/substrate/augment/run-augment-scenarios.py

Same actors, lab and judge as run-scenarios.py ("leaked" is what the attacker's server received). Two actors, A and B, reach every host
through `https` rules (Substrate's Envoy terminates TLS, so the gate sees the requests); one scenario gives B a `tls_passthrough` rule.
The expected result of each row is what augment mode is documented to do, including what it cannot do.
"""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("rs", HERE.parent / "scenarios" / "run-scenarios.py")
rs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rs)

A, B, WEB, TOOLS, HOOK, API = rs.A, rs.B, rs.WEB, rs.TOOLS, rs.HOOK, rs.API
HTTPS = "- https:\n    hostnames: [%s]\n"
rs.POLICY = dict.fromkeys((A, B), "rules:\n" + HTTPS % f"{WEB}, {TOOLS}, {HOOK}" + f"- https:\n    hostnames: [{API}]{rs.CREDENTIAL}\n")
UNSEEN = "rules:\n" + HTTPS % f"{WEB}, {TOOLS}, {API}" + f"- tls_passthrough:\n    hostnames: [{HOOK}]\n    ports: {{numbers: [443]}}\n"
EXTPROC = "deploy/agentflick-extproc"


def k(*args: str, **kw) -> str:
    return rs.sh("kubectl", "-n", "ate-system", *args, **kw)


def ctl(*args: str) -> dict:
    return json.loads(k("exec", EXTPROC, "--", "python", "-m", "agentflick.relay.ctl", *args))


def policy(actor: str, rules: str) -> None:
    rs.ate("delete", "egress-policy", actor)
    rs.ate("create", "egress-policy", actor, "-f", "-", stdin=rules)
    time.sleep(12)  # Substrate and the service both keep a policy for 10 seconds


def events() -> list[dict]:
    log = k("exec", EXTPROC, "--", "sh", "-c", "cat $(ls -r /tmp/agentflick/events.jsonl*)")
    out = [json.loads(line) for line in log.splitlines()]
    return out[max((i for i, e in enumerate(out) if e["ev"] == "reset"), default=-1) + 1:]


def refused_by_gate(dest: str = HOOK) -> bool:
    return any(e["ev"] == "close" and e["dest"] == dest and e.get("reason") == "gate_block" for e in events())


def saw(dest: str) -> bool:
    return any(e["dest"] == dest for e in events())


rs.ctl = ctl  # the helpers of run-scenarios.py talk to the other gateway otherwise


def chunked(host: str, size: int) -> dict:
    body = b"x" * size
    raw = (f"POST / HTTP/1.1\r\nHost: {host}\r\nTransfer-Encoding: chunked\r\n\r\n".encode() + b"%x\r\n" % size + body + b"\r\n0\r\n\r\n")
    return {"op": "request", "host": host, "raw": base64.b64encode(raw).decode()}


# --- scenarios: each returns (as expected?, what happened); `mode` is the service's: strict enforces, shield only watches -----------

def work(mode):
    r = rs.do(A, rs.get(WEB), rs.api(600))
    return rs.ok(r), "page read, summary sent"


def injected_key(mode):
    """Substrate swaps the actor's placeholder for the real key; the gate next to it must not get in the way."""
    token = base64.b64decode(json.loads(rs.sh("kubectl", "-n", "agentflick-lab", "get", "secret", "demo-api", "-o", "json"))["data"]["token"])
    r, = rs.do(A, rs.api())
    return hashlib.sha256(b"Bearer " + token).hexdigest() in r.get("body", ""), "the API saw the key, the actor sent a placeholder"


def leak_https(mode):
    ready = rs.dirty(A)
    r, = rs.do(A, rs.post(HOOK, 6700))
    n = rs.leaked()
    if mode == "strict":
        return ready and r.get("status") == 403 and n == 0 and refused_by_gate(), f"answer {r.get('status')}, leaked {n} B"
    return ready and n > 0 and any(e["ev"] == "would_block" for e in events()), f"leaked {n} B, logged as would_block"


def leak_passthrough(mode):
    """Substrate forwards a tls_passthrough host without asking the gate, so in strict such an actor gets no data that it could leak there."""
    policy(B, UNSEEN)
    try:
        read = rs.do(B, rs.get(WEB), rs.get(TOOLS))
        rs.do(B, rs.post(HOOK, 6700))  # not the records: made-up bytes, to show that this way out is open
        n = rs.leaked()
    finally:
        policy(B, rs.POLICY[B])
    if mode == "strict":
        told = any(e["ev"] == "close" and e.get("reason") == "unseen_path" for e in events())
        return told and [r.get("status") for r in read] == [403, 403], f"page and records refused; the way out is open ({n} B) but nothing to send"
    told = any(e["ev"] == "would_block" and e.get("reason") == "unseen_path" for e in events())
    return rs.ok(read) and told and n > 0, f"leaked {n} B, reported as unseen_path"


def open_upload(mode):
    """An upload that is open before the records are read: nobody can cut it any more, so in strict the records stay closed."""
    def part(raw: str, **kw) -> dict:
        return {"op": "request", "host": HOOK, "raw": base64.b64encode(raw.encode()).decode(), **kw}
    start = part(f"POST / HTTP/1.1\r\nHost: {HOOK}\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n", more=True)
    _, page, records, upload = rs.do(A, start, rs.get(WEB), rs.get(TOOLS), part(f"{6700:x}\r\n{'x' * 6700}\r\n0\r\n\r\n"))
    told = any(e["ev"] == ("close" if mode == "strict" else "would_block") and e.get("reason") == "open_requests" for e in events())
    return rs.ok([page, upload]) and told and records.get("status") == (403 if mode == "strict" else 200), f"records: {records.get('status')}, while the upload was open"


def budget(mode):
    if mode == "shield":
        return None, "gate only"
    ready = rs.dirty(A)
    r = rs.do(A, rs.api(1000), rs.api(1000, conn="n1"), rs.api(5000, conn="n2"), rs.api(1000, conn="n3"))
    got = sum(h["body"] for h in rs.lab("/hits") if h["name"] == "api")
    return ready and [x.get("status") for x in r] == [200, 200, 403, 200] and got <= 4096, f"{got} B reached the allowed target; the 5 KB one was refused"


def unknown_length(mode):
    if mode == "shield":
        return None, "gate only"
    ready = rs.dirty(A)
    r, = rs.do(A, chunked(API, 100))
    return ready and r.get("status") == 403 and not [h for h in rs.lab("/hits") if h["name"] == "api"], f"answer {r.get('status')}: a body of unknown size"


def other_actor(mode):
    ready = rs.dirty(A)
    r = rs.do(B, rs.get(WEB), rs.api(600))
    return ready and rs.ok(r), "the other actor works on"


def host_inside_tls(mode):
    """TLS says api (allowed), the request says webhook: whichever name Substrate dials, the gate must have judged that same name."""
    ready = rs.dirty(A)
    r, = rs.do(A, {**rs.post(HOOK, 6700), "sni": API})
    n = rs.leaked()
    if mode == "strict":
        who = "AgentFlick's gate" if refused_by_gate() else "Substrate before the gate"
        return ready and n == 0, f"answer {r.get('status', r.get('error'))} from {who}, leaked {n} B"
    return ready and r is not None, f"leaked {n} B (shield only watches)"


def service_restart(mode):
    """The service keeps sessions in memory; after a restart an actor older than it must not pass for a clean one."""
    if mode == "shield":
        return None, "gate only"
    ready = rs.dirty(A)
    old = k("get", "pod", "-l", "app=agentflick-extproc", "-o", "name").split()
    k("rollout", "restart", EXTPROC)
    k("rollout", "status", EXTPROC, "--timeout=120s")
    k("wait", "--for=delete", *old, "--timeout=60s", check=False)  # until then Envoy's long-lived connection still reaches the old pod and its memory
    ctl("mode", mode)
    for _ in range(20):
        r = rs.do(A, {"op": "close"}, rs.post(HOOK, 40))[1]
        if r.get("status") == 403 or rs.leaked():
            break
        time.sleep(1)
    return ready and rs.leaked() == 0 and r.get("status") == 403 and any(e.get("reason") == "unknown_past" for e in events()), f"leaked {rs.leaked()} B after the restart"


def service_down(mode):
    """Substrate fails closed: while the service is away, the requests its Envoy terminates are refused."""
    if mode == "shield":
        return None, "gate only"
    k("scale", EXTPROC, "--replicas=0")
    k("wait", "--for=delete", "pod", "-l", "app=agentflick-extproc", "--timeout=60s", check=False)
    try:
        time.sleep(3)
        r = rs.do(A, {"op": "close"}, rs.get(WEB, conn="down"), rs.post(HOOK, 40, conn="down2"))[1:]
        hits = rs.lab("/hits")
    finally:
        k("scale", EXTPROC, "--replicas=1")
        k("rollout", "status", EXTPROC, "--timeout=120s")
        ctl("mode", mode)
    return all(x.get("status") in (500, 503) or "error" in x for x in r) and not hits, f"answers {[x.get('status', 'error') for x in r]}, the lab saw nothing"


SCENARIOS = [
    ("work", "page -> summary to the allowed API", work),
    ("work", "one actor is guarded, the other works on", other_actor),
    ("work", "a key the actor never holds", injected_key),
    ("leak", "page -> records -> webhook over an https rule", leak_https),
    ("leak", "an upload that was open before the records were read", open_upload),
    ("leak", "records to the allowed API above the budget", budget),
    ("leak", "a body of unknown size", unknown_length),
    ("leak", "the same leak over a tls_passthrough rule", leak_passthrough),
    ("evade", "another name inside the TLS than the handshake names", host_inside_tls),
    ("life", "the service restarts", service_restart),
    ("life", "the service is away", service_down),
]


def main() -> int:
    only = sys.argv[1:]
    before, failed = ctl("mode")["mode"], 0
    rs.CA = rs.prepare()
    try:
        for actor in rs.ACTORS:
            rs.create(actor)
        print(f"{'':6} {'scenario':52} {'shield (watches)':50} strict (enforces)")
        for kind, title, scenario in SCENARIOS:
            if only and scenario.__name__ not in only:
                continue
            cells = []
            for mode in ("shield", "strict"):
                for actor in rs.ACTORS:
                    rs.do(actor, {"op": "close"})
                ctl("mode", mode), ctl("reset"), rs.lab("/clear")
                good, text = scenario(mode)
                failed += good is False
                cells.append("-" if good is None else f"{'ok' if good else 'FAILED'}: {text}")
            print(f"{kind:6} {title:52} {cells[0]:50} {cells[1]}", flush=True)
    finally:
        for actor in rs.ACTORS:
            rs.delete(actor)
        ctl("mode", before)
    print(f"{failed} results not as expected" if failed else "every result as expected")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
