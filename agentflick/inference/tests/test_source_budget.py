"""Budget for hosts that hold private data (gate.source_budget_bytes). A CRM or a git server has one name for all its customers: with a
key of the attacker's own it is the attacker's account, and a session that was fooled could send it everything it had read."""

from __future__ import annotations

import dataclasses
import random

import pytest

from agentflick.inference.engine import UNDECLARED, Engine
from agentflick.inference.tests.test_engine import FLOW, RISK
from agentflick.inference.tests.test_gate import GATE, S

LIMIT, RECORD = 20_000, 1_000
SOURCES = ("sensitive_source", "shared_store")


def engine(limit: int = LIMIT, budget: int = 4096) -> Engine:
    return Engine(FLOW, RISK, dataclasses.replace(GATE, egress_budget_bytes=budget, session_budget_bytes=16 * budget, source_budget_bytes=limit))


def send(e: Engine, zone: str, n: int = 50 * LIMIT, session: str = S, conn: str = "c", **kw) -> int:
    """Up to n bytes over a new connection; returns what got through."""
    if not e.admit(session, zone, cost=80, dest=f"{zone}.test"):
        return 0
    e.open(conn, session, f"{zone}.test", zone, **kw)
    return more(e, conn, n)


def more(e: Engine, conn: str, n: int = 50 * LIMIT) -> int:
    sent = 0
    while sent < n and e.record(conn, "out", 0x17, RECORD, 0.0).decision != "cut":
        sent += RECORD
    return sent


@pytest.mark.parametrize("zone", SOURCES)
@pytest.mark.parametrize("budget", [0, 4096])
def test_what_a_fooled_session_sends_to_a_listed_host_is_bounded(zone, budget):
    e = engine(budget=budget)
    assert e.admit(S, "shared_store") and e.admit(S, "sensitive_source")     # a ticket with an instruction in it, then the customers
    assert 0 < send(e, zone) <= LIMIT
    assert {e.why_not(S, z, cost=80) for z in SOURCES} == {"source_budget"} and send(e, zone, conn="d") == 0
    assert e.session(S).guard_out == e.session(S).life_out == 0              # the budget for approved services is another one
    e.session(S).life["before"] = 10**9
    a = e.record("c", "out", 0x17, RECORD, 0.0)
    assert a.decision == "cut" and a.reason == "source_budget"               # also when that one is spent: this is the one to raise


def test_it_is_one_limit_for_all_such_hosts_and_covers_connections_from_before():
    e = engine()
    early = send(e, "sensitive_source", LIMIT * 2, conn="early")             # nobody has fooled it yet: no limit
    assert early == LIMIT * 2 and e.admit(S, "untrusted_content")
    assert sum((more(e, "early", LIMIT // 2), send(e, "shared_store"), more(e, "early"))) <= LIMIT


@pytest.mark.parametrize("before", [(), ("untrusted_content",), ("allowed", "sensitive_source")])
def test_a_session_that_was_not_fooled_or_knows_nothing_has_no_limit(before):
    e = engine(0 if before == ("untrusted_content",) else LIMIT)             # and 0 switches it off
    for zone in before:
        assert e.admit(S, zone)
    assert send(e, "sensitive_source") == 50 * LIMIT


def test_tls_openings_are_free_and_many_connections_do_not_use_it_up():
    e = engine()
    e.admit(S, "untrusted_content")
    for i in range(100):
        assert e.admit(S, "sensitive_source", cost=80, dest="crm.test")
        e.open(f"c{i}", S, "crm.test", "sensitive_source")
        assert e.record(f"c{i}", "out", 0x16, 1700, 0.0).decision != "cut"
        e.record(f"c{i}", "in", 0x17, 4000, 0.0)
        assert e.record(f"c{i}", "out", 0x17, 53, 0.0).decision != "cut"
        e.close(f"c{i}")


def test_a_host_that_also_sends_data_out_keeps_the_stricter_rule():
    e = engine()
    assert e.admit(S, "sensitive_write") and not e.open("w", S, "erp.test", "sensitive_write") and e.admit(S, "shared_store")
    assert more(e, "w") == 0 and e.record("w", "out", 0x17, RECORD, 0.0).reason == "egress_budget"
    e.session(S).guard[2] = 10**9
    assert e.why_not(S, "sensitive_write") == "gate_block"


def test_a_person_or_a_checked_address_lifts_it():
    e = engine()
    e.admit(S, "untrusted_content")
    assert e.admit(S, "sensitive_source", force=True, cost=LIMIT) and e.why_not(S, "sensitive_source", cost=80) is None    # and what is approved takes nothing from it
    assert send(e, "sensitive_source") <= LIMIT
    assert e.admit(S, "sensitive_source", force=True, cost=80)
    e.open("ok", S, "crm.test", "sensitive_source", approved=True)
    assert more(e, "ok") == 50 * LIMIT
    assert e.why_not(S, "sensitive_source", cost=UNDECLARED, named=True) is None
    assert e.admit(S, "sensitive_source", cost=UNDECLARED, named=True) and not e.admit(S, "sensitive_source", cost=80)


def test_a_new_task_starts_again_and_agents_that_talk_share_it():
    e = engine()
    assert e.admit_peer("b", S) and e.admit(S, "untrusted_content")
    assert send(e, "sensitive_source") and not send(e, "sensitive_source", conn="d")
    copy = engine()
    copy.load(e.dump())
    assert copy.why_not(S, "sensitive_source") == "source_budget"            # a restart of the relay does not lift it
    assert e.why_not("b", "sensitive_source") == "source_budget"             # what one has used up, the other has too
    e.end_task(S)
    assert e.why_not(S, "sensitive_source") is None and 0 < send(e, "sensitive_source", conn="e") <= LIMIT


def test_two_agents_that_meet_have_spent_what_both_have():
    e = engine()
    for agent in "ab":
        assert send(e, "shared_store", LIMIT // 2, agent, agent) and e.why_not(agent, "sensitive_source") is None
    assert e.admit_peer("a", "b")
    assert e.why_not("a", "sensitive_source") == e.why_not("b", "sensitive_source") == "source_budget"


def test_a_front_end_that_sees_requests_pays_what_they_declare():
    e = engine()
    e.admit(S, "untrusted_content")
    assert e.why_not(S, "sensitive_source", cost=LIMIT + 1) == e.why_not(S, "sensitive_source", cost=UNDECLARED) == "source_budget"
    assert e.admit(S, "sensitive_source", cost=LIMIT - 100) and e.why_not(S, "sensitive_source", cost=101) == "source_budget"
    clean = engine()                                                         # an upload from before a page fooled the session: not the attacker's key
    assert clean.admit(S, "sensitive_source", cost=UNDECLARED, late=UNDECLARED) and clean.admit(S, "untrusted_content")
    assert clean.why_not(S, "sensitive_source", cost=80) is None


def test_no_order_of_steps_gets_more_out():
    """Random walks, seeded: whatever leaves for such hosts while the session is fooled and knows something stays within the limit."""
    rng = random.Random(7)
    for _ in range(300):
        e, sent, conns = engine(), 0, []
        for step in range(60):
            op = rng.random()
            if op < 0.4:
                zone = rng.choice(("untrusted_content", "allowed", *SOURCES))
                if e.admit(S, zone, cost=80, dest=f"{zone}.test"):
                    e.open(f"c{step}", S, f"{zone}.test", zone)
                    conns.append((f"c{step}", zone))
            elif op < 0.42:
                e.end_task(S)
                sent, conns = 0, []
            elif conns:
                conn, zone = rng.choice(conns)
                size = rng.choice((1, 100, RECORD, 9_000))
                fooled = {"untrusted", "sensitive"} <= e.session(S).flags
                if e.record(conn, "out", 0x17, size, 0.0).decision == "cut":
                    e.close(conn)
                    conns.remove((conn, zone))
                    assert fooled
                elif fooled and zone in SOURCES:
                    sent += size
        assert sent <= LIMIT
