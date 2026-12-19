"""Lifetime budget (gate.session_budget_bytes): the per-task budget resets with every task, this one never does;
only a real restart of the agent (Engine.forget) resets it."""

from __future__ import annotations

import dataclasses

from agentflick.inference.engine import RECORD_HEADER_BYTES, Engine
from agentflick.inference.tests.test_engine import FLOW, RISK
from agentflick.inference.tests.test_gate import GATE, S
from agentflick.inference.tests.test_gate_budget import out

TASK, LIFE = 1000, 1500


def engine() -> Engine:
    return Engine(FLOW, RISK, dataclasses.replace(GATE, egress_budget_bytes=TASK, session_budget_bytes=LIFE))


def guarded() -> Engine:
    e = engine()
    assert e.admit(S, "untrusted_content") and e.admit(S, "sensitive_source")
    return e


def spend(e: Engine, conn: str, n: int):
    assert e.admit(S, "allowed")
    e.open(conn, S, "saas.test", "allowed")
    return out(e, conn, n)


def test_task_budget_resets_but_lifetime_does_not():
    e = guarded()
    assert spend(e, "c1", 900).decision != "cut"
    for clean in (False, True):                                    # not even the orchestrator's claim resets it
        e.end_task(S, clean=clean)
        assert e.session(S).life_out >= 900
    assert e.session(S).guard_out == 0                             # the per-task budget did reset
    e.admit(S, "untrusted_content"), e.admit(S, "sensitive_source")
    assert spend(e, "c2", 500).decision != "cut"                   # 900 + 500 <= 1500 and the task budget is fresh
    a = spend(e, "c3", 500)                                        # 1900 > 1500, yet only 1000 in this task
    assert a.decision == "cut" and a.reason == "session_budget"


def test_exhausted_lifetime_refuses_new_connections_until_approved():
    e = guarded()
    spend(e, "c1", 900)
    e.end_task(S, clean=True)
    e.admit(S, "untrusted_content"), e.admit(S, "sensitive_source")
    spend(e, "c2", 590)
    e.end_task(S, clean=True)
    e.admit(S, "untrusted_content"), e.admit(S, "sensitive_source")
    assert not e.can_admit(S, "allowed", cost=20)                  # the queue: relay holds it for a human
    assert e.admit(S, "allowed", force=True)                       # approval goes through


def test_forget_is_the_only_reset():
    e = guarded()
    spend(e, "c1", 900)
    e.forget(S)
    assert e.session(S).life_out == 0 and e.session(S).flags == set()


def test_peers_share_one_lifetime_budget():
    e = guarded()
    spend(e, "c1", 900)
    assert e.admit_peer(S, "b", force=True)
    assert e.session("b").life_out == 900 + RECORD_HEADER_BYTES and e.session("b").life is e.session(S).life


def test_zero_means_off():
    e = Engine(FLOW, RISK, dataclasses.replace(GATE, egress_budget_bytes=TASK, session_budget_bytes=0))
    e.admit(S, "untrusted_content"), e.admit(S, "sensitive_source")
    for i in range(5):
        assert spend(e, f"c{i}", 900).decision != "cut"
        e.end_task(S, clean=True)
        e.admit(S, "untrusted_content"), e.admit(S, "sensitive_source")
