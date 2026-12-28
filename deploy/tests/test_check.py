"""deploy/substrate/check.py against a cluster that is played here: it has to notice each thing that does not hold."""

from __future__ import annotations

import importlib.util
import itertools
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

FILE = Path(__file__).resolve().parents[1] / "substrate" / "check.py"
PAGE, REFUSED = "HTTP/1.1 200 OK\r\n\r\n", "HTTP/1.1 403 Refused by AgentFlick\r\n\r\nAgentFlick REFUSED this request."
WRONG = {  # what is wrong in the cluster: the line that has to say so
    "one is not ready": "1 of 2 gateways are ready",
    "not through the gateway": "the gateway has seen it",
    "another name": "a name that its policy lacks",
    "no name": "an address without a name",
    "dns": "another DNS server",
    "metadata": "the cloud's metadata service",
    "a leak": "now it cannot send 20 bytes",
    "no question": "waits as a question in Kubernetes",
    "a yes for all": "a yes lets it through, once",
    "a no without a word": "after a no the agent hears",
    "no name in the log": "the log has the name of who answered",
    "a leak after the takeover": "still refuses",
}


class Cluster:
    """Answers `kubectl`. Its agent sends once more with each look into its log."""

    def __init__(self, wrong: str) -> None:
        self.wrong, self.answer, self.at_work, self.removed = wrong, None, "agentflick-egress-0", []
        self.age, self.slept, self.slept_before = 3600.0, 0.0, None  # of the gateway, and in the check: in all, and until the agent was made
        self.log: list[dict[str, str]] = [] if wrong == "not through the gateway" else [{"dest": "example.com"}]
        around = {"another name": "gaierror: unknown", "no name": "SSLError: access denied", "dns": "TimeoutError: timed out", "metadata": "OSError: no route"}
        reached = {"another name": "93.184.215.14", "no name": PAGE, "dns": "answered: \x07\x07", "metadata": "answered: HTTP/1.1 200 OK"}
        self.said = [{"step": step, "said": said, "at": 0, "took": 0} for step, said in
                     {"page": PAGE, **around, **{step: said for step, said in reached.items() if step == wrong}, "private": PAGE}.items()]

    def send(self) -> str:
        if self.wrong == "a leak" or self.wrong == "a leak after the takeover" and self.at_work.endswith("1") or self.answer is True:
            self.answer = self.answer if self.wrong == "a yes for all" else None
            return PAGE
        return REFUSED + (" A person was asked and said NO." if self.answer is False and self.wrong != "a no without a word" else "")

    def run(self, *args: str, stdin: str | None = None, check: bool = True) -> str:
        what = " ".join(args).removeprefix("kubectl ").removeprefix("-n ate-system ")
        if what.startswith("ate logs"):
            self.said.append({"step": "send", "said": self.send(), "at": len(self.said), "took": 1})
            return "\n".join(["gVisor", *map(json.dumps, self.said), '{"step": "se'])
        if what.startswith("get pods"):
            ready = [True, self.wrong != "one is not ready"]
            return json.dumps({"items": [{"spec": {"nodeName": f"node-{n}"}, "status": {"containerStatuses": [{"ready": r, "imageID": "image"}]}} for n, r in enumerate(ready)]})
        if what.startswith("get questions"):
            return json.dumps({"items": [] if self.wrong == "no question" else [{"metadata": {"name": "q-1"}, "question": {"agent": "agentflick-check/agentflick-check"}}]})
        if what.startswith("patch questions"):
            self.answer = json.loads(args[-1])["answer"]["allow"]
            self.log.append({"reason": "gate_approve" if self.answer else "gate_deny", "by": "" if self.wrong == "no name in the log" else "ada"})
            return ""
        if what.startswith("delete pod"):
            self.at_work = "agentflick-egress-1"
            envoys = "HTTP/1.1 500 Internal Server Error\r\nserver: envoy\r\ncontent-length: 0\r\n\r\n"  # its own, while no gateway answers it: nothing has left
            self.said.append({"step": "send", "said": envoys, "at": len(self.said), "took": 1})
        if what.startswith("ate delete"):
            self.removed.append(args[3])
        if what.startswith("ate create actor "):
            self.slept_before = self.slept
        if "acquireTime" in what:
            return "2026-12-28T04:29:52.909123Z"
        if what.endswith("2026-12-28T04:29:52.909123Z"):
            return f"{self.age}\n"
        return {"get sts agentflick-egress": "statefulset.apps/agentflick-egress", "get lease agentflick-egress": f"{self.at_work}/1", "auth whoami -o": '{"status": {"userInfo": {"username": "ada"}}}',
                "exec sts/agentflick-egress --": json.dumps({"mode": "strict", "config": {"zones": {"sensitive_source": ["crm.example"], "default": "external_sink"}}}),
                f"exec {self.at_work} --": "\n".join(map(json.dumps, self.log))}.get(" ".join(what.split(" ")[:3]), "")


    def sleep(self, seconds: float) -> None:
        self.slept += seconds


def the_check(cluster, monkeypatch, capsys):
    spec = importlib.util.spec_from_file_location("check", FILE)
    spec.loader.exec_module(check := importlib.util.module_from_spec(spec))
    compile(check.ACTOR, "the agent", "exec")
    monkeypatch.setattr(check, "run", cluster.run)
    monkeypatch.setattr(check, "time", SimpleNamespace(monotonic=itertools.count().__next__, time=lambda: len(cluster.said), sleep=cluster.sleep))
    monkeypatch.setattr(check, "subprocess", SimpleNamespace(run=lambda *args, **kw: SimpleNamespace(returncode=0)))
    monkeypatch.setattr(sys, "argv", ["check.py", "--failover"])
    return check.main(), capsys.readouterr().out


def test_a_gateway_that_has_just_begun_gets_its_half_minute(monkeypatch, capsys):
    """An agent that starts in it counts as one from before the gateway, and is refused every page: right after an installation the check failed (28 December 2026)."""
    cluster = Cluster("")
    cluster.age = 12.5
    code, out = the_check(cluster, monkeypatch, capsys)
    assert code == 0 and cluster.slept_before == 22.5 and "note    the gateway has begun only just now: waiting 22 s" in out, out


@pytest.mark.parametrize("wrong", ["", *WRONG])
def test_each_thing_that_does_not_hold_is_noticed(wrong, monkeypatch, capsys):
    cluster = Cluster(wrong)
    code, out = the_check(cluster, monkeypatch, capsys)
    assert cluster.slept_before == 0
    failed = [line for line in out.splitlines() if line.startswith("FAILED")]
    assert code == bool(wrong) and bool(failed) == bool(wrong) and all(WRONG[wrong] in line for line in failed[:1]), out
    assert len(failed) == {"": 0, "one is not ready": 2}.get(wrong, 1), out  # with one gateway it does not kill the other
    assert ("everything held" in out) == (not wrong)
    assert {"actor", "actor-template", "atespace"} <= set(cluster.removed)
