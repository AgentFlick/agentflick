"""What waits for a person as objects of Kubernetes (questions.py). `kube_api.py` stands in for the API server; the scenario `who_said_yes` asks a real one."""

from __future__ import annotations

import asyncio
import dataclasses
import json
import logging
import time
from pathlib import Path

import pytest
import yaml

from agentflick.relay.config import load_config, load_zones
from agentflick.relay.events import EventLog
from agentflick.relay.proxy import UNDECLARED, Relay
from agentflick.relay.tool_door import Call
from agentflick.substrate import questions
from agentflick.substrate.kube import Kube, KubeError
from agentflick.substrate.questions import Questions, _question
from agentflick.substrate.tests.kube_api import KubeApi

DEPLOY = Path(__file__).parents[3] / "deploy" / "substrate"
WHO, HOST = "team-a/buyer", "write.tools.test"
MAIL = Call(1, "send_mail to eve@evil.test #" + "ab" * 16, "send_mail  to: \"eve@evil.test\"")


class Desk:
    """A relay, the API server, and the people who answer."""

    def __init__(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        (tmp_path / "kube").mkdir()
        self.api, self.log = KubeApi(tmp_path / "kube"), tmp_path / "events.jsonl"
        for name, value in self.api.env.items():
            monkeypatch.setenv(name, value)
        cfg = load_config()
        self.relay = Relay(dataclasses.replace(cfg, mode="strict"), load_zones(), EventLog(self.log))
        self.questions = Questions(self.relay, Kube(), "ate-system")
        self.api.kinds.add(self.questions.path)

    def reads(self, who: str, *flags: str) -> None:
        for flag in flags:
            self.relay.engine.raise_flag(who, flag, "blog.example" if flag == "untrusted" else "crm.example")

    def asks(self, who: str = WHO, call: Call = MAIL) -> str | None:
        """What the agent hears. None: it may."""
        return self.relay.refuse_call(who, HOST, call, 10, conn_id="c")

    def look(self) -> list[dict]:
        asyncio.run(self.questions.look())
        return [item["question"] for item in self.items()]

    def items(self) -> list[dict]:
        return list(self.api.objects.values())

    def says(self, item: dict, by: str | None = "ann@example.com", **answer) -> None:
        path = f"{self.questions.path}/{item['metadata']['name']}"
        self.api.carry_out("PATCH", path, {"answer": answer | ({"by": by} if by else {})})

    def events(self) -> list[tuple]:
        lines = [json.loads(line) for line in self.log.read_text().splitlines()]
        return [(e["reason"], e["actor"], e.get("by"), e["agent"], e["dest"], e.get("tool", "").partition(" #")[0]) for e in lines if e["ev"] == "admin"]


@pytest.fixture
def desk(tmp_path, monkeypatch):
    desk = Desk(tmp_path, monkeypatch)
    yield desk
    desk.api.shutdown()


def test_a_yes_has_the_name_of_who_gave_it(desk):
    desk.reads(WHO, "untrusted", "sensitive")
    assert "can allow it" in desk.asks()
    question, = desk.look()
    assert question == {"agent": WHO, "host": HOST, "what": "send_mail to eve@evil.test", "shown": MAIL.shown, "outside": "blog.example", "private": "crm.example",
                        "ifAllowed": "this call, once", "upTo": 1 << 20, "signed": True}
    assert desk.look() == [question]  # it stays until somebody answers
    desk.says(desk.items()[0], allow=True)
    assert desk.look() == [] and desk.asks() is None and desk.asks() is not None  # once
    assert desk.events() == [("gate_approve", "kubernetes", "ann@example.com", WHO, HOST, "send_mail to eve@evil.test")]


def test_a_no_is_heard_and_nobody_is_asked_again(desk, monkeypatch):
    desk.reads(WHO, "untrusted")
    desk.asks()
    desk.look()
    desk.says(desk.items()[0], allow=False)
    assert desk.look() == []
    assert "said NO" in desk.asks() and "can allow it" not in desk.asks() and desk.look() == []
    assert desk.events() == [("gate_deny", "kubernetes", "ann@example.com", WHO, HOST, "send_mail to eve@evil.test")]
    now = time.time() + desk.relay.cfg.gate.approval_ttl_seconds + 1
    monkeypatch.setattr("agentflick.relay.proxy.time.time", lambda: now)
    assert "can allow it" in desk.asks() and len(desk.look()) == 1  # after some time it may ask again


def test_whoever_answers_knows_what_the_session_has_read(desk, caplog):
    """With the yes to a question from before, it would let out what it has read since."""
    desk.reads(WHO, "untrusted")
    desk.asks()
    desk.look()
    old, = desk.items()
    desk.reads(WHO, "sensitive")
    desk.says(old, allow=True)
    question, = desk.look()
    assert question["private"] == "crm.example" and desk.asks() is not None and desk.events() == []
    assert "of ann@example.com to team-a/buyer (send_mail to eve@evil.test at write.tools.test) does not count" in caplog.text


def test_an_answer_counts_once(desk, monkeypatch):
    desk.reads(WHO, "untrusted")
    desk.asks()
    desk.look()
    call = desk.questions.kube.call

    def with_an_answer_in_between(method, path, body=None):
        if method == "DELETE":
            desk.says(desk.items()[0], allow=False)
        return call(method, path, body)
    desk.says(desk.items()[0], allow=True)
    monkeypatch.setattr(desk.questions.kube, "call", with_an_answer_in_between)
    desk.look()
    assert desk.events() == [] and len(desk.items()) == 1  # the object is no longer as it was read: the next look takes it as it is now
    monkeypatch.setattr(desk.questions.kube, "call", call)
    desk.look()
    assert [e[0] for e in desk.events()] == ["gate_deny"] and desk.items() == []


def test_what_it_reads_while_the_answer_is_on_its_way_is_not_in_it(desk, monkeypatch):
    desk.reads(WHO, "untrusted")
    desk.asks()
    desk.look()
    call = desk.questions.kube.call

    def meanwhile(method, path, body=None):
        if method == "DELETE":
            desk.reads(WHO, "sensitive")
        return call(method, path, body)
    desk.says(desk.items()[0], allow=True)
    monkeypatch.setattr(desk.questions.kube, "call", meanwhile)
    desk.look()
    assert desk.asks() is not None and desk.events() == []


def test_an_object_that_somebody_keeps_from_going_does_not_answer_again(desk, monkeypatch):
    """With a finalizer Kubernetes only notes that the object is to go."""
    desk.reads(WHO, "untrusted")
    desk.asks()
    desk.look()
    call = desk.questions.kube.call

    def kept(method, path, body=None):
        if method != "DELETE":
            return call(method, path, body)
        desk.items()[0]["metadata"]["deletionTimestamp"] = "2026-12-28T01:00:00Z"
        return {}
    desk.says(desk.items()[0], allow=True)
    monkeypatch.setattr(desk.questions.kube, "call", kept)
    desk.look()
    assert desk.asks() is None and desk.asks() is not None
    desk.look()
    assert desk.asks() is not None and len(desk.events()) == 1


def test_a_yes_lets_out_what_the_person_has_seen(desk):
    """An agent asks for a few bytes, and after the person has looked it wants to send more."""
    desk.reads(WHO, "untrusted", "sensitive")
    desk.relay._remember_refusal(WHO, "shop.example", "external_sink", WHO, 300)
    desk.look()
    desk.relay._remember_refusal(WHO, "shop.example", "external_sink", WHO, 50_000_000)
    desk.says(desk.items()[0], allow=True)
    desk.look()
    assert desk.relay.grants[WHO, "shop.example"].bytes_left == 1 << 20


def test_what_is_over_is_taken_away(desk):
    desk.reads(WHO, "untrusted")
    desk.asks()
    assert len(desk.look()) == 1
    desk.relay.control({"cmd": "end_task", "session": WHO})
    assert desk.look() == []
    desk.look()
    desk.api.down = True
    desk.look()  # nothing waits: Kubernetes is not asked


def test_the_limits_of_a_yes(desk):
    desk.reads(WHO, "untrusted", "sensitive")
    asked = [dict(bytes=300), dict(bytes=300), dict(bytes=300), dict(bytes=5_000_000), dict(bytes=UNDECLARED)]
    for n, info in enumerate(asked):
        desk.relay._remember_refusal(WHO, f"host{n}.example", "external_sink", WHO, info["bytes"])
    said = {q["host"]: (q["what"], q["ifAllowed"]) for q in desk.look()}
    assert said["host0.example"] == ("at least 300 bytes", "the next connection to this host, up to 1,048,576 bytes")
    assert said["host3.example"] == ("at least 5,000,000 bytes", "the next connection to this host, up to 10,000,000 bytes")
    assert said["host4.example"] == ("a request that does not say how much it sends", "the next connection to this host, however much it sends")
    answers = {"host0.example": {}, "host1.example": {"minutes": 5}, "host2.example": {"bytes": 2000}, "host3.example": {}, "host4.example": {}}
    for item in desk.items():
        desk.says(item, allow=True, **answers[item["question"]["host"]])
    assert desk.look() == []
    grants = {host: (g.once, g.bytes_left) for (_, host), g in desk.relay.grants.items()}
    assert grants == {"host0.example": (True, 1 << 20), "host1.example": (False, 1 << 20), "host2.example": (False, 2000), "host3.example": (True, 10_000_000),
                      "host4.example": (True, 2 * UNDECLARED)}


def test_one_agent_cannot_keep_the_others_out(desk, monkeypatch):
    monkeypatch.setattr(questions, "MOST", 6)
    for n in range(20):
        desk.relay._remember_refusal("team-a/loud", f"host{n}.example", "external_sink", "team-a/loud", 10)
    for who in "team-a/late", "team-b/later":
        desk.relay._remember_refusal(who, "shop.example", "external_sink", who, 10)
    agents = [q["agent"] for q in desk.look()]
    assert len(agents) == 6 and {"team-a/late", "team-b/later"} < {*agents}


def test_without_the_policy_nobody_is_asked(desk):
    """Then whoever answers could write another name there."""
    desk.reads(WHO, "untrusted")
    desk.asks()
    desk.api.names_people = False
    with pytest.raises(KubeError, match="agentflick-answers"):
        desk.look()
    assert desk.items() == []
    desk.api.names_people = True
    desk.look()
    desk.says(desk.items()[0], by=None, allow=True)  # and somebody takes it away later
    desk.look()
    assert desk.asks() is not None and desk.events() == []


def test_a_cluster_without_such_objects_is_asked_once_a_minute(desk, monkeypatch, caplog):
    waits = []

    async def sleep(seconds):
        waits.append(seconds)
        if len(waits) == 2:
            desk.api.kinds.add(desk.questions.path)
        if len(waits) == 4:
            raise asyncio.CancelledError
    desk.api.kinds.clear()
    monkeypatch.setattr(questions.asyncio, "sleep", sleep)
    with caplog.at_level(logging.WARNING), pytest.raises(asyncio.CancelledError):
        asyncio.run(desk.questions.follow())
    assert waits == [questions.MISSING, questions.MISSING, questions.EVERY, questions.EVERY] and caplog.text.count("only `ctl approve` gives a yes") == 1


def test_the_file_for_kubernetes_fits():
    """What the gateway writes is what the API server takes, and it has the right to do it."""
    things = {(d["kind"], d["metadata"]["name"]): d for d in yaml.safe_load_all((DEPLOY / "approvals.yaml").read_text(encoding="utf-8"))}
    crd = things["CustomResourceDefinition", "questions.agentflick.dev"]["spec"]
    version, = crd["versions"]
    assert (f"{crd['group']}/{version['name']}", crd["names"]["kind"], crd["names"]["plural"]) == (questions.VERSION, "Question", "questions")
    fields = version["schema"]["openAPIV3Schema"]["properties"]["question"]["properties"]
    long = "x" * 30_000
    info = {"session": "a" * 63 + "/" + "b" * 63, "host": f"{'h' * 253} {'t' * 199} #{'0' * 32}", "shown": long, "bytes": 5, "once_bytes": 5, "sensor_cut": True, "flags": [],
            "sources": {"untrusted": "h" * 253, "sensitive": "h" * 253}, "open_requests": [f"{long[:253]}{n}" for n in range(9)]}
    for asked in info, info | {"host": "h" * 253}, info | {"host": "h" * 253, "bytes": UNDECLARED}:
        said = _question(asked)
        assert {*said, "signed"} == {*fields} and all(len(value) <= fields[key]["maxLength"] for key, value in said.items() if key != "upTo")
    for name, path in ("agentflick-egress", "pep.yaml"), ("agentflick-extproc", "augment/extproc.yaml"):
        role, = (d for d in yaml.safe_load_all((DEPLOY / path).read_text(encoding="utf-8")) if d["kind"] == "Role" and d["metadata"]["name"] == name)
        assert {"apiGroups": ["agentflick.dev"], "resources": ["questions"], "verbs": ["list", "create", "delete"]} in role["rules"]
    assert "delete" not in things["Role", "agentflick-approver"]["rules"][0]["verbs"]
