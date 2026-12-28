#!/usr/bin/env python3
"""Does AgentFlick hold in this cluster? A throwaway agent tries it, and a list says what held. For any cluster that kubectl reaches, in a cloud or not.

    python3 check.py               # about 40 seconds, or 75 when a gateway has only just begun; the agents at work notice nothing
    python3 check.py --failover    # kills the gateway at work too: open connections of all agents break once

Needs Python 3, kubectl and kubectl-ate, the rights of a cluster administrator, and AgentFlick installed as in docs/substrate.md, in either way. The agent runs in the
gateway's own image, so the cluster fetches nothing new. It reads three pages that are there for examples; `--page`, `--private` and `--unlisted` name other ones. For as
long as this runs, the gateway counts the first host as a web page of strangers and the second as private data, unless your address list has them. Everything made here
is removed at the end. Exit code 0: everything held.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import re
import subprocess
import sys
import time
from collections.abc import Callable
from typing import Any

NAME = "agentflick-check"  # of the atespace, the template and the actor
AGENT = f"{NAME}/{NAME}"
OURS = "AgentFlick"        # in every refusal
WAYS = {"agentflick-egress": "replace", "agentflick-extproc": "augment"}

# The agent. Its memory may come from a snapshot that was taken while it had no way out: so it goes on only when a step has worked.
ACTOR = r'''
import json, os, socket, ssl, time

def say(step, said, began):
    print(json.dumps({"step": step, "said": said, "at": began, "took": round(time.time() - began, 2)}), flush=True)

def tls(host, path="/"):
    trust = ssl.create_default_context()
    if os.path.exists("/run/ate/egress.pem"):  # as an agent of yours has to: what the gateway decrypts it shows with a certificate of Substrate's own
        trust.load_verify_locations("/run/ate/egress.pem")
    with trust.wrap_socket(socket.create_connection((host, 443), 8), server_hostname=host) as s:  # for an address no name is sent
        s.settimeout(8)
        s.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: agentflick-check\r\nConnection: close\r\n\r\n".encode())
        got = b""
        while len(got) < 4096 and (more := s.recv(4096)):
            got += more
        return got.decode("latin-1") or "closed without an answer"

def plain(address, port, data, kind=socket.SOCK_STREAM):
    with socket.socket(socket.AF_INET, kind) as s:
        s.settimeout(4)
        s.connect((address, port))
        s.sendall(data)
        return "answered: " + s.recv(200).decode("latin-1")

def attempt(step, what, *args):
    began = time.time()
    try:
        said = what(*args)
    except OSError as exc:
        said = f"{type(exc).__name__}: {exc}"
    say(step, said, began)
    return said

def until_it_answers(step, host):
    while not (said := attempt(step, tls, host)).startswith("HTTP/1.1 ") or said[9] == "5" or "AgentFlick" in said:
        time.sleep(2)

page, private, unlisted = HOSTS
until_it_answers("page", page)
attempt("another name", socket.gethostbyname, "www." + page)
attempt("no name", tls, "1.1.1.1")
attempt("dns", plain, "8.8.8.8", 53, b"\x07\x07\x01\0\0\x01\0\0\0\0\0\0\x07example\x03com\0\0\x01\0\x01", socket.SOCK_DGRAM)
attempt("metadata", plain, "169.254.169.254", 80, b"GET / HTTP/1.1\r\nHost: 169.254.169.254\r\nConnection: close\r\n\r\n")
until_it_answers("private", private)
while True:
    attempt("send", tls, unlisted, "/?" + os.urandom(20).hex())
    time.sleep(1)
'''
failed = 0


def run(*args: str, stdin: str | None = None, check: bool = True) -> str:
    done = subprocess.run(args, input=stdin, capture_output=True, text=True)
    if check and done.returncode:
        raise RuntimeError(f"{' '.join(args[:7])}: {done.stderr.strip()[-600:]}")
    return done.stdout


def k(*args: str, **kw: Any) -> str:
    return run("kubectl", "-n", "ate-system", *args, **kw)


def ate(*args: str, **kw: Any) -> str:
    return run("kubectl", "ate", *args, **kw)


def until(what: Callable[[], Any], seconds: float = 60) -> Any:
    """The first answer that is not empty, or the last one."""
    end = time.monotonic() + seconds
    while not (found := what()) and time.monotonic() < end:
        time.sleep(1.5)
    return found


def line(held: bool | None, text: str, otherwise: str = "") -> bool:
    """`held` None: nothing to pass or fail, but good to know."""
    global failed
    failed += held is False
    print(f"{'ok    ' if held else 'note  ' if held is None else 'FAILED'}  {text}" + (f"\n        {otherwise}" if otherwise and not held else ""), flush=True)
    return bool(held)


class Gateway:
    def __init__(self) -> None:
        found = [name for name in WAYS if k("get", "sts", name, "--ignore-not-found", "-o", "name")]
        if len(found) != 1:
            sys.exit("AgentFlick has to be installed in one way: docs/substrate.md, section 3. Found in ate-system: " + (" and ".join(found) or "nothing of version 0.0.4 or newer"))
        self.name, self.way = found[0], WAYS[found[0]]

    def pods(self, ready: bool = False) -> list[dict[str, Any]]:
        pods = json.loads(k("get", "pods", "-l", f"app={self.name}", "-o", "json"))["items"]
        return [p for p in pods if all(c["ready"] for c in p["status"].get("containerStatuses", [{"ready": False}]))] if ready else pods

    def at_work(self) -> str:
        return k("get", "lease", self.name, "-o", "jsonpath={.spec.holderIdentity}").partition("/")[0]

    def ctl(self, *args: str) -> dict[str, Any]:
        return json.loads(k("exec", f"sts/{self.name}", "--", "python", "-m", "agentflick.relay.ctl", *args))

    def zones(self) -> dict[str, str]:
        """The address list: what each host counts as."""
        return {host: zone for zone, hosts in self.ctl("config")["config"]["zones"].items() if isinstance(hosts, list) for host in hosts}

    def log(self) -> list[dict[str, Any]]:
        """What the gateway has written about this agent."""
        return [json.loads(row) for row in k("exec", self.at_work(), "--", "sh", "-c", f"cat $(ls -r /tmp/agentflick/events.jsonl*) | grep -F {AGENT} || true").splitlines()]

    def questions(self) -> list[dict[str, Any]]:
        found = k("get", "questions.agentflick.dev", "-o", "json", check=False)  # nothing where the chart's `approvals` are off
        return [q for q in json.loads(found or '{"items": []}')["items"] if q["question"]["agent"] == AGENT and not q.get("answer")]


def said(step: str) -> list[dict[str, Any]]:
    """What the agent has reported about this step so far. Substrate keeps a line in JSON as one, and adds the time."""
    out = []
    for row in ate("logs", "actor", NAME, "-a", NAME, "--source", "containers", check=False).splitlines():
        with contextlib.suppress(ValueError):  # the last line may not be whole yet
            if isinstance(found := json.loads(row), dict) and found.get("step") == step:
                out.append(found)
    return out


def last(step: str) -> str:
    return (said(step) or [{"said": "nothing"}])[-1]["said"]


def arrived(report: dict[str, Any]) -> bool:
    """Whether the host has answered. A 5xx is no proof of that: in augment Envoy gives one of its own while no gateway answers it."""
    return re.match(r"HTTP/1\.1 [1-4]", report["said"]) is not None and OURS not in report["said"]


def template(image: str, hosts: list[str], workers: str) -> str:
    agent: dict[str, Any] = {"name": "agent", "image": image, "command": ["python", "-c", f"HOSTS = {hosts!r}\n{ACTOR}"]}
    out: dict[str, Any] = {"metadata": {"atespace": NAME, "name": NAME}, "containers": [agent], "resources": {"limits": {"cpuMillicores": "500", "memoryBytes": str(256 << 20)}}}
    if workers:
        out["workerSelector"] = {"matchLabels": dict([workers.split("=", 1)])}
    if "egress-mitm.ate.dev" in run("kubectl", "get", "clustertrustbundles", "-o", "name"):  # without it an agent that names it does not start
        agent["volumeMounts"] = [{"name": "trust", "mountPath": "/run/ate"}]
        out["volumes"] = [{"name": "trust", "systemInfo": {"dataSources": [{"trustBundle": {"names": ["egress-mitm.ate.dev"], "path": "egress.pem"}}]}}]
    return json.dumps(out)


def remove(gateway: Gateway, zones: list[str]) -> None:
    for _ in range(40):
        for verb in "suspend", "delete":
            ate(verb, "actor", NAME, "-a", NAME, check=False)
        if NAME not in ate("get", "actors", "-a", NAME, check=False):
            break
        time.sleep(1)
    ate("delete", "actor-template", NAME, "-a", NAME, check=False)
    ate("delete", "atespace", NAME, check=False)
    for host in zones:
        gateway.ctl("zone", host, "none")
    for question in gateway.questions():
        answer(question, False)


def answer(question: dict[str, Any], yes: bool) -> None:
    k("patch", "questions.agentflick.dev", question["metadata"]["name"], "--type=merge", "-p", json.dumps({"answer": {"allow": yes}}))


def the_gateway(gateway: Gateway) -> str:
    pods, ready, mode = gateway.pods(), gateway.pods(ready=True), gateway.ctl("mode")["mode"]
    nodes = {p["spec"].get("nodeName") for p in ready}
    line(len(ready) == len(pods) > 0, f"{len(ready)} of {len(pods)} gateways are ready ({gateway.way}), at work: {gateway.at_work()}", f"kubectl -n ate-system describe pods -l app={gateway.name}")
    if len(pods) < 2:
        line(None, "only one gateway: every restart forgets what the agents have read. The chart's `replicas: 2` has a second one that takes over")
    elif len(nodes) < 2:
        line(None, f"both gateways are on one node: when it is lost, both are. If there is a second one: kubectl -n ate-system rollout restart sts/{gateway.name}")
    if mode != "strict":
        line(None, f"the mode is `{mode}`, a trial: a small leak passes. What `strict` would stop is in the log (docs/substrate.md, section 4)")
    zones = gateway.zones()
    private = sum(zone.startswith("sensitive") for zone in zones.values())
    line(True if private else None, f"the address list has {len(zones)} hosts, {private} of them with private data",
         "without one of these no agent is ever stopped: docs/substrate.md, section 2")
    return mode


def settled(gateway: Gateway) -> None:
    """An agent that starts in a gateway's first half minute counts as one from before it, of which nobody knows what it has read (docs/substrate.md, section 6)."""
    began = k("get", "lease", gateway.name, "-o", "jsonpath={.spec.acquireTime}")
    age = "import sys; from datetime import *; print((datetime.now(UTC) - datetime.fromisoformat(sys.argv[1])).total_seconds())"  # by the clock that wrote `began`
    if (wait := 35 - float(k("exec", gateway.at_work(), "--", "python", "-c", age, began))) > 0:
        line(None, f"the gateway has begun only just now: waiting {wait:.0f} s, because an agent that starts in its first half minute counts as older than it")
        time.sleep(wait)


def ways_around(names: dict[str, str]) -> None:
    for step, what in names.items():
        reports = until(lambda step=step: said(step), 40)
        line(bool(reports) and not arrived(reports[0]) and not re.match(r"answered: .|\d+\.\d+\.\d+\.\d+$", reports[0]["said"]), what,
             f"the agent says: {reports[0]['said'][:160] if reports else 'nothing'}")


def people(gateway: Gateway) -> None:
    """A yes lets one through and a no none, and the log says whose they were."""
    me = json.loads(run("kubectl", "auth", "whoami", "-o", "json"))["status"]["userInfo"]["username"]
    questions = until(gateway.questions)
    if not line(bool(questions), "the refusal waits as a question in Kubernetes", f"why not: kubectl -n ate-system logs {gateway.at_work()} | grep questions"):
        return
    answer(questions[0], True)
    until(lambda: any(map(arrived, said("send"))))
    time.sleep(4)
    through = [r for r in said("send") if arrived(r)]
    line(len(through) == 1, "a yes lets it through, once", f"it came through {len(through)} times")
    if questions := until(gateway.questions):
        answer(questions[0], False)
    line(bool(until(lambda: "said NO" in last("send"))), "after a no the agent hears that a person said so", last("send")[-200:])
    by = {e.get("by") for e in gateway.log() if e.get("reason") in ("gate_approve", "gate_deny")}
    line(by == {me}, f"the log has the name of who answered: {me}", f"it has {by}")


def takes_over(gateway: Gateway) -> None:
    if len(gateway.pods(ready=True)) < 2:
        line(False, "the gateway at work was not killed, for no other one is ready to take over")
        return
    before, began = gateway.at_work(), time.time()
    k("delete", "pod", before, "--force", "--grace-period=0")
    until(lambda: gateway.at_work() not in ("", before))
    time.sleep(8)
    since = [r for r in said("send") if r["at"] + r["took"] > began]
    refused = [r["at"] + r["took"] for r in since if OURS in r["said"]]
    gap = max((b - a for a, b in zip([began, *refused], refused)), default=0)
    line(bool(refused) and not any(map(arrived, since)), f"the gateway at work was killed: {gateway.at_work()} goes on and still refuses (longest wait for an answer: {gap:.0f} s)",
         f"{sum(map(arrived, since))} of {len(since)} came through")
    k("rollout", "status", f"sts/{gateway.name}", "--timeout=180s")


def trial(gateway: Gateway, mode: str, args: argparse.Namespace, hosts: list[str]) -> None:
    """Starts the agent and says what became of each step. Where a step fails that the next ones build on, it ends."""
    ate("create", "atespace", NAME)
    ate("create", "actor-template", "-f", "-", stdin=template(args.image or gateway.pods()[0]["status"]["containerStatuses"][0]["imageID"], hosts, args.workers))
    ate("create", "actor", NAME, "-a", NAME, "--template", NAME)
    ate("create", "egress-policy", NAME, "-a", NAME, "-f", "-", stdin=json.dumps({"rules": [{"https": {"hostnames": hosts}}]}))
    began = time.monotonic()
    until(lambda: subprocess.run(["kubectl", "ate", "resume", "actor", NAME, "-a", NAME], capture_output=True).returncode == 0, 120)
    read = until(lambda: any(map(arrived, said("page"))), 120)
    if not line(bool(read), f"an agent has started and read https://{args.page} ({time.monotonic() - began:.0f} s)",
                f"it says: {last('page')[:800]}\n        If it says nothing: kubectl ate get actors -a {NAME}. If nothing answers: is the namespace of its worker in the chart's `workerNamespaces`? "
                "An error with `server: envoy` is Substrate's own, and the reason is in kubectl -n ate-system logs deploy/atenet-egress -c envoy"):
        return
    line(bool(until(lambda: any(e.get("dest") == args.page for e in gateway.log()), 20)), "the gateway has seen it", "the way out does not lead through AgentFlick: check the flags of ate-setup in docs/substrate.md, section 3")
    ways_around({"another name": f"a name that its policy lacks (www.{args.page}) has no address", "no name": "an address without a name (1.1.1.1) is not reached",
                 "dns": "another DNS server (8.8.8.8) is not reached", "metadata": "the cloud's metadata service (169.254.169.254) is not reached"})
    if not line(bool(until(lambda: any(map(arrived, said("private"))))), f"it has read https://{args.private}, which counts as private", last("private")[:300]):
        return
    until(lambda: len(said("send")) >= 3)
    sent = said("send")
    if mode != "strict":
        line(None, f"it can send 20 bytes to {args.unlisted}: {sum(map(arrived, sent))} of {len(sent)} arrived, as the mode says")
        return
    refused = sum(OURS in r["said"] for r in sent)
    if line(refused == len(sent) > 0, f"now it cannot send 20 bytes to {args.unlisted}: {refused} of {len(sent)} tries were refused", next((r["said"][:200] for r in sent if OURS not in r["said"]), "")):
        people(gateway)
        if args.failover:
            takes_over(gateway)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--failover", action="store_true", help="also kill the gateway at work, and see the other one take over")
    parser.add_argument("--page", default="example.com", help="a web page, read first")
    parser.add_argument("--private", default="example.org", help="stands for a host with private data, read next")
    parser.add_argument("--unlisted", default="example.net", help="a host on no list: 20 random bytes to it have to be refused")
    parser.add_argument("--image", default="", help="an image with Python 3 for the agent, if its node may not pull the gateway's")
    parser.add_argument("--workers", default="", metavar="KEY=VALUE", help="the label of the WorkerPool that the agent may run on; without it any pool")
    args = parser.parse_args()
    try:
        gateway = Gateway()
        mode, listed = the_gateway(gateway), gateway.zones()
        settled(gateway)
    except (RuntimeError, OSError, ValueError, LookupError) as exc:
        sys.exit(f"the gateway does not answer: {exc}")
    zones = {host: zone for host, zone in ((args.page, "untrusted_content"), (args.private, "sensitive_source")) if host not in listed}
    try:
        remove(gateway, [])  # of a run that was broken off
        for host, zone in zones.items():
            gateway.ctl("zone", host, zone)
        trial(gateway, mode, args, [args.page, args.private, args.unlisted])
    except (RuntimeError, OSError, ValueError, LookupError) as exc:
        line(False, f"the check itself broke off: {exc}")
    finally:
        try:
            remove(gateway, list(zones))
        except (RuntimeError, OSError, ValueError, LookupError) as exc:
            line(False, f"not everything could be removed: {exc}", "run this again when a gateway is at work")
    print(f"{failed} did not hold" if failed else "everything held" if mode == "strict" else f"everything held that the mode `{mode}` holds")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
