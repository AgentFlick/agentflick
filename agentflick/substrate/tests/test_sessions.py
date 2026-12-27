"""What the standby gets to know (sessions.py): after a change of gateway every actor is treated as if there had been none."""

from __future__ import annotations

import asyncio
import dataclasses
import json
import random
import time
from types import SimpleNamespace
from typing import Any

import pytest

from agentflick.relay.config import load_config, load_zones
from agentflick.relay.proxy import UNDECLARED, Relay
from agentflick.relay.tool_door import Call
from agentflick.substrate.pep import ActivationTracker, ActorStatus
from agentflick.substrate.sessions import PAGES, Sessions

ACTORS = ["team-a/one", "team-a/two", "team-b/one"]
HOSTS = ["web.test", "other.test", "tools.test", "tools.test", "webhook.test", "saas.test", "saas.test", "write.tools.test", "ticket.tools.test", "api.anthropic.com"]
START = 1_800_000_000.0


class Gateway:
    """The relay and the tracker of a front end, and what its standby has got to know."""

    def __init__(self, mode: str = "strict") -> None:
        cfg = load_config()
        # Without the refill of the destinations' budgets, whose size then hangs on when somebody looks, and with small numbers: every limit is met.
        gate = dataclasses.replace(cfg.gate, session_budget_bytes=9000, source_budget_bytes=20_000, dest_budget_bytes=20_000, quarantine_after_cuts=3)
        self.relay = Relay(dataclasses.replace(cfg, mode=mode, gate=gate), load_zones())
        self.past = ActivationTracker(self.relay, requests_outlive=True)
        self.told: dict[str, str] = {}
        self.pair = SimpleNamespace(copy=None, put=self.told.__setitem__, known=lambda: list(self.told), works=lambda: True, has=lambda key: True, beat=lambda: None)

    async def begin(self, texts: dict[str, str]) -> Gateway:
        self.sessions = Sessions(self.relay, self.past, self.pair)
        self.sessions.restore(texts)
        everything = asyncio.Event()
        self.pair.copy = "a standby"
        self.pair.collect(everything.set)
        await everything.wait()
        return self

    async def do(self, what: str, who: str, *more: Any) -> Any:
        relay, engine, said = self.relay, self.relay.engine, None
        match what:
            case "status":
                self.past.track(who, *more)
            case "ask":
                host, cost, late = more
                said = relay.judge(who, host, cost + late, agent=who, conn_id="x", late=late)
                engine.session(who).clean_fetch = None  # it is for a connection that is opened right after
            case "write":
                said = relay.refuse_write(who, *more, conn_id="x")
            case "call":
                said = relay.refuse_call(who, "tools.test", *more, conn_id="x")
            case "found":
                relay.found_page(who, *more)
            case "offer":
                relay.offers_tools(who, "tools.test", *more)
            case "page":
                said = relay.is_fixed_page(who, *more), relay.takes_page(who, *more)
            case "read" | "send":  # a connection of its own, which ends at once
                host, size = more
                engine.open("c1", who, host, relay.effective_zone(host))
                for direction, kind, length in ("out", 22, 500), ("in", 23, 900), ("out", 23, 74), ("out", 23, 300), ("in" if what == "read" else "out", 23, size):  # TLS
                    a = engine.record("c1", direction, kind, length, time.time())
                    said = [*(said or ()), a.decision, a.reason, a.risk]
                engine.settle("c1", left=True)
                engine.close("c1")
                if "cut" in said:
                    relay.note_cut(who)
            case "ctl":
                answer = relay.control({"session": who, **more[0]})
                said = answer["ok"], answer.get("error")
        await relay.kept(who)
        return said

    def state(self, who: str) -> Any:
        """What decides, as far as one can see it from outside."""
        relay, now = self.relay, time.time()
        session = relay.engine.session(who)
        return {"session": relay.engine.summary(who), "asked": {k: i for k, i in relay.pending.items() if i["last"] > now - 300}, "yes": relay._expire_approvals() or relay.grants,
                "quarantined": relay.quarantined, "mode": relay.mode, "audit": relay.audit, "zones": relay.zones, "tasks": {k: v for k, v in relay.task_texts.items() if v},
                "saas": relay.engine.dest_left("saas.test", now), "reads": [(r.dest, r.n, r.m_after) for r in relay.engine._live_reads(session, now)],
                "taint": (session.tainted_until, session.taint_source), "spent": session.guard, "package_reads": relay.package_reads.get(who, 0),
                "tools": relay.tools_seen}


def something(rng: random.Random, first: Gateway, versions: dict[str, int]) -> tuple[Any, ...]:
    """What an actor or a person does next."""
    who, host, relay = rng.choice(ACTORS), rng.choice(HOSTS), first.relay
    page = f"https://news{rng.randrange(3)}.test/{rng.choice(['', 'a/', 'a/b'])}"
    match rng.randrange(17):
        case 0:
            versions[who] += 1  # a new process, or news about the same one
            new = rng.random() < 0.5
            return "status", who, ActorStatus("uid", "ACTOR_STATE_RUNNING", f"act-{versions[who] if new else 1}", rng.random() < 0.7, START - rng.choice([500, -500]), time.time(),
                                              rng.choice(["", "", "team-a/tag"]), versions[who], START)
        case 1 | 2 | 3 | 4:
            return "ask", who, host, rng.choice([50, 300, 1500]), rng.choice([0, 0, 0, 200, UNDECLARED])
        case 5:
            return "read", who, rng.choice(["tools.test", "web.test"]), rng.choice([600, 1500, 3000])
        case 6 | 7:
            return "send", who, host, rng.choice([600, 2000, 4000])
        case 8:
            return "write", who, "tools.test", (rng.choice(["GET", "POST"]), rng.choice(["/x", "/a/b.git/info/refs?service=git-receive-pack"]), {})
        case 9:
            return "call", who, Call(1, rng.choice(["pay", "mail"]), shown="{}"), rng.choice([10, 500])
        case 10:
            return "found", who, page, "", rng.randrange(3)
        case 11:
            target = page.partition(".test")[2]
            return "page", who, page.split("/")[2], 443, target
        case 12 | 13 if relay.pending:
            session, asked = rng.choice(sorted(relay.pending))
            return "ctl", session, {"cmd": "approve", "host": asked, **rng.choice([{}, {"minutes": 5}, {"bytes": 1000}, {"minutes": 2, "bytes": 5000}, {"bytes": 2 * UNDECLARED}, {"cmd": "deny"}])}
        case 14:
            return "ctl", who, rng.choice([{"cmd": "end_task"}, {"cmd": "end_task", "clean": True}, {"cmd": "quarantine", "on": rng.random() < 0.3}, {"cmd": "flag", "flag": "sensitive"},
                                           {"cmd": "page", "url": page}, {"cmd": "task", "text": f"write to {rng.randrange(3)}"}])
        case 16:
            return "offer", who, rng.choice(["/mcp", "/a b"]), [{"name": rng.choice(["get", "send"]), "inputSchema": {"properties": {rng.choice(["to", "x"]): {}}}}]
        case 15 if rng.random() < 0.3:
            return "ctl", who, rng.choice([{"cmd": "mode", "mode": rng.choice(["strict", "strict", "shield"])}, {"cmd": "audit", "on": rng.random() < 0.3}, {"cmd": "zones_reset"}, {"cmd": "reset"},
                                           {"cmd": "zone", "host": "other.test", "zone": rng.choice(["allowed", "canary", "read_only"])}])
    return "ask", who, host, 100, 0


@pytest.mark.parametrize("seed", range(12))
def test_whoever_takes_over_answers_as_the_last_one_would_have(monkeypatch, seed):
    """`first` never ends; `now` is replaced again and again by one that only knows what its predecessor has told the standby."""
    rng, clock = random.Random(seed), [START + 1000]
    monkeypatch.setattr(time, "time", lambda: clock[0])

    async def go():
        first, now = await Gateway().begin({}), await Gateway().begin({})
        versions, reasons = dict.fromkeys(ACTORS, 1), set()
        for step in range(1500):
            clock[0] += rng.choice([0.0, 0.1, 1.0, 20.0])
            if rng.random() < 0.03:
                now = await Gateway().begin(now.told)
            did = something(rng, first, versions)
            said = await first.do(*did), await now.do(*did)
            assert said[0] == said[1], (step, did)
            assert first.state(did[1]) == now.state(did[1]), (step, did)
            reasons |= {said[0]} if did[0] == "ask" else set()
        return reasons
    assert asyncio.run(go()) >= {None, "gate_block", "source_budget", "quarantine"}  # it was no quiet day


def run_two(change, mode: str = "strict", late: str = "strict"):
    """A gateway does `change`, and one with the setting `late` takes over."""
    async def go():
        last = await Gateway(mode).begin({})
        await change(last)
        return await Gateway(late).begin(last.told)
    return asyncio.run(go())


def test_what_cannot_be_read_counts_as_unknown():
    old = ActorStatus("uid", "ACTOR_STATE_RUNNING", "act-1", False, 1.0, 1.0, "", 1, 100.0)

    async def change(last):
        for who in ACTORS:
            last.past.track(who, dataclasses.replace(old, created=200.0))
            await last.relay.kept(who)
        assert not any(last.relay.engine.session(who).flags for who in ACTORS)
        last.told[ACTORS[0]] = "{"
        last.told[ACTORS[1]] = json.dumps(json.loads(last.told[ACTORS[1]]) | {"grants": {"web.test": {}}})  # of another version
        last.told[PAGES + ACTORS[2]] = "[1]"
    new = run_two(change)
    for who in ACTORS:
        new.past.track(who, dataclasses.replace(old, created=200.0, since=300.0))  # older than this gateway
    assert [sorted(new.relay.engine.session(who).flags) for who in ACTORS] == [["egress", "sensitive", "untrusted"]] * 2 + [[]]


def test_an_actor_nobody_has_seen_is_new_if_it_is_younger_than_the_first_gateway():
    seen = ActorStatus("uid", "ACTOR_STATE_RUNNING", "act-1", False, 200.0, 200.0, "", 1, 100.0)

    async def change(last):
        last.past.track(ACTORS[0], seen)  # says when this gateway began: 100
        await last.relay.kept("")
    new = run_two(change)
    for who, created in (ACTORS[1], 200.0), (ACTORS[2], 50.0):
        new.past.track(who, dataclasses.replace(seen, created=created, changed=created, since=300.0))
    assert [bool(new.relay.engine.session(who).flags) for who in ACTORS] == [False, False, True]


def test_what_somebody_changed_stays_until_the_settings_change():
    async def change(last):
        assert last.relay.control({"cmd": "mode", "mode": "allowlist"})["ok"]
        assert last.relay.control({"cmd": "zone", "host": "crm.example", "zone": "sensitive_source"})["ok"]
        await last.relay.kept("")
    same, other = run_two(change), run_two(change, late="shield")
    assert (same.relay.mode, other.relay.mode) == ("allowlist", "shield")
    assert same.relay.zones.zone_of("crm.example") == other.relay.zones.zone_of("crm.example") == "sensitive_source"
