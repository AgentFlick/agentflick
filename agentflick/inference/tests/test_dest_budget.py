"""Budget per destination (gate.dest_budget_bytes): one counter for all guarded sessions, refilled over time."""

from __future__ import annotations

import dataclasses

import pytest

from agentflick.inference.engine import Engine
from agentflick.inference.tests.test_engine import FLOW, RISK
from agentflick.inference.tests.test_gate import GATE

TASK, LIFE, DEST, DAY = 4096, 65536, 262144, 86400


def engine(enforce: bool, dest: int = DEST) -> tuple[Engine, list]:
    e = Engine(FLOW, RISK, dataclasses.replace(GATE, egress_budget_bytes=TASK, session_budget_bytes=LIFE, dest_budget_bytes=dest,
                                               dest_budget_seconds=DAY, dest_budget_enforce=enforce))
    told: list = []
    e.on_dest_full = lambda *a: told.append(a)
    return e, told


def send(e: Engine, session: str, host: str, n: int, t: float = 0.0, chunk: int = 500) -> int:
    """A guarded session sends up to n bytes to an allowed host; returns what got through."""
    e.admit(session, "untrusted_content"), e.admit(session, "sensitive_source")
    if not e.admit(session, "allowed", cost=73, dest=host, t=t):
        return 0
    conn, sent = f"{session}/{host}/{t}", 0
    e.open(conn, session, host, "allowed", paid=True)
    while sent < n and e.record(conn, "out", 0x17, chunk, t).decision != "cut":
        sent += chunk
    e.close(conn)
    return sent


@pytest.mark.parametrize(("enforce", "low", "high"), [(False, 1_000_000, 1_300_000), (True, DEST * 0.9, DEST)])
def test_twenty_agents_with_fifty_tasks_each(enforce, low, high):
    """Each stays within its own budgets; together they take 1.2 MB to one host unless the destination has a budget too."""
    e, told = engine(enforce)
    total = 0
    for _task in range(50):
        for agent in range(20):
            total += send(e, f"a{agent}", "saas.test", TASK)
            e.end_task(f"a{agent}")
    assert low < total <= high
    assert len(told) == 1 and told[0][0] == "saas.test" and told[0][2] == DEST      # reported once, enforced or not


def test_it_refills_and_other_destinations_are_not_affected():
    e, told = engine(True, dest=TASK)
    assert send(e, "a", "saas.test", TASK) > 3000
    assert not e.can_admit("b", "allowed", cost=2000, dest="saas.test") or not e.guarded("b")
    e.admit("b", "untrusted_content"), e.admit("b", "sensitive_source")
    assert not e.can_admit("b", "allowed", cost=2000, dest="saas.test", t=60)
    assert e.can_admit("b", "allowed", cost=2000, dest="other.test", t=60)
    assert e.can_admit("b", "allowed", cost=2000, dest="saas.test", t=DAY / 2)       # half a day: half of it is back
    assert e.admit("b", "allowed", cost=2000, dest="saas.test", t=60, force=True)    # a human may let it through


def test_the_cut_says_why():
    e, _ = engine(True, dest=TASK)
    send(e, "a", "saas.test", TASK - 1500)
    e.admit("b", "untrusted_content"), e.admit("b", "sensitive_source")
    assert e.admit("b", "allowed", cost=73, dest="saas.test")
    e.open("c", "b", "saas.test", "allowed", paid=True)
    a = e.record("c", "out", 0x17, 2000, 0.0)
    assert a.decision == "cut" and a.reason == "dest_budget"


def test_a_session_that_is_not_guarded_is_not_counted():
    e, _ = engine(True)
    e.admit("a", "sensitive_source"), e.admit("a", "allowed", cost=73, dest="saas.test")
    e.open("c", "a", "saas.test", "allowed")
    e.record("c", "out", 0x17, 9000, 0.0)
    assert e.dests == {}


def test_clean_first_fetches_count_too():
    """Twenty agents with a backdoored model can each put 4 KB into one first request to the same page."""
    e, _ = engine(True, dest=TASK)
    e.admit("a", "sensitive_source"), e.admit("a", "untrusted_content", cost=73, dest="web.test")
    e.open("c", "a", "web.test", "untrusted_content")
    assert e.record("c", "out", 0x17, 3000, 0.0).decision != "cut"
    e.admit("b", "sensitive_source")
    assert not e.can_admit("b", "untrusted_content", cost=2000, dest="web.test")


def test_reported_again_only_after_it_was_half_empty():
    e, told = engine(False, dest=TASK)
    for t in (0, 0, 60, 3600):
        send(e, f"a{t}", "saas.test", TASK, t=t)
        e.end_task(f"a{t}", clean=True)
    assert len(told) == 1
    send(e, "b", "saas.test", TASK, t=3600 + DAY)
    send(e, "c", "saas.test", TASK, t=3600 + DAY)
    assert len(told) == 2


def test_that_the_day_is_full_is_said_where_whole_requests_are_refused_too():
    """Nothing gets as far as the counter there: a request that does not fit is refused before any of it leaves."""
    e, told = engine(True, dest=TASK)
    e.admit("a", "untrusted_content"), e.admit("a", "sensitive_source")
    assert e.hold("a", "allowed", 3000, "saas.test") and told == []
    e.admit("b", "untrusted_content"), e.admit("b", "sensitive_source")
    assert [e.why_not("b", "allowed", 2000, "saas.test") for _ in range(3)] == ["gate_block"] * 3
    assert [(host, limit) for host, _, limit in told] == [("saas.test", TASK)] and e.dest_left("saas.test", 0) == TASK - 3000


def test_a_day_is_not_given_back_twice():
    """Sandboxes hold a day's worth for requests that never come. The day refills, others use it up, and then the first ones hang up."""
    e, _ = engine(True)

    def hold(who: str, t: float):
        e.raise_flag(who, "untrusted"), e.raise_flag(who, "sensitive")
        return e.hold(who, "allowed", 4000, "saas.test", t) if e.why_not(who, "allowed", 4000, "saas.test", t) is None else None
    waiting = [held for i in range(65) if (held := hold(f"slow{i}", 0))]
    assert len(waiting) == 65 and sum(hold(f"a{i}", DAY) is not None for i in range(200)) == 65
    for held in waiting:
        e.release(held, DAY)
    assert hold("b", DAY) is None
    short = hold("c", DAY + 7200)
    e.release(short, DAY + 7201)
    assert e.dest_left("saas.test", DAY + 7201) == pytest.approx(DEST - 65 * 4000 + 7200 * DEST / DAY, abs=10)   # a request of a second: all of it is back

