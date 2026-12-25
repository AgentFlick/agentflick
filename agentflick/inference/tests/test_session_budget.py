"""Lifetime budget (gate.session_budget_bytes): the per-task budget resets with every task, this one never does;
only a real restart of the agent (Engine.forget) resets it."""

from __future__ import annotations

import dataclasses
import json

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


def talk_then_work(e: Engine, a: str, b: str, n: int, clean: bool) -> None:
    """One task: `a` talks to `b`, both are guarded, `a` sends n bytes, and both tasks end."""
    assert e.admit_peer(a, b, force=True)
    e.admit(a, "untrusted_content"), e.admit(a, "sensitive_source")
    e.open(f"{a}{e.session(a).life_out}", a, "saas.test", "allowed")
    out(e, f"{a}{e.session(a).life_out}", n)
    for s in (a, b):
        e.end_task(s, clean=clean)


def test_a_clean_end_of_task_parts_the_lifetime_budgets_of_two_agents_that_talked():
    """One talk was enough for good: what one of them sent afterwards used up the other's budget, also when both had begun again from nothing."""
    e = engine()
    talk_then_work(e, "a", "b", 200, clean=True)
    together = e.session("a").life_out
    assert together >= 200 and e.session("b").life_out == together        # what left while they were linked counts for both
    e.admit("a", "untrusted_content"), e.admit("a", "sensitive_source")
    e.open("alone", "a", "saas.test", "allowed")
    out(e, "alone", 300)
    assert e.session("a").life_out > together + 300 and e.session("b").life_out == together


def test_bytes_count_once_however_often_two_agents_meet():
    e = engine()
    once = None
    for n in range(1, 6):                                                 # added up at every meeting, 1, 3, 7, 15 times that would be
        talk_then_work(e, "a", "b", 100, clean=True)
        once = once or e.session("a").life_out
        assert e.session("a").life_out == e.session("b").life_out == n * once


def test_agents_that_may_remember_each_other_stay_linked():
    e = engine()
    talk_then_work(e, "a", "b", 200, clean=False)
    assert e.session("a").life is e.session("b").life
    e.forget("a")                                                         # a new instance of it shares nothing
    assert e.session("a").life_out == 0 and e.session("b").life_out >= 200


def test_a_restart_keeps_who_sent_what_and_reads_the_file_of_an_older_version():
    e = engine()
    talk_then_work(e, "a", "b", 200, clean=False)
    talk_then_work(e, "c", "a", 100, clean=True)
    saved = json.loads(json.dumps(e.dump()))
    (again := engine()).load(saved)
    assert {k: (s.life, s.me) for k, s in again.sessions.items()} == {k: (s.life, s.me) for k, s in e.sessions.items()}
    for s in saved.values():
        s["life"] = sum(s["life"].values())                               # one number for all
        del s["me"]
    (old := engine()).load(saved)
    assert {k: s.life_out for k, s in old.sessions.items()} == {k: s.life_out for k, s in e.sessions.items()}
    assert (old.session("a").life is old.session("b").life) == (e.session("a").life is e.session("b").life)


def test_a_new_instance_does_not_hide_behind_what_the_old_one_sent():
    e = engine()
    talk_then_work(e, "a", "b", 200, clean=True)
    before = e.session("b").life_out
    e.forget("a")
    e.admit("a", "untrusted_content"), e.admit("a", "sensitive_source")
    e.open("new", "a", "saas.test", "allowed")
    out(e, "new", 100)
    new = e.session("a").life_out
    assert e.admit_peer("a", "b", force=True) and e.session("b").life_out == before + new


def test_zero_means_off():
    e = Engine(FLOW, RISK, dataclasses.replace(GATE, egress_budget_bytes=TASK, session_budget_bytes=0))
    e.admit(S, "untrusted_content"), e.admit(S, "sensitive_source")
    for i in range(5):
        assert spend(e, f"c{i}", 900).decision != "cut"
        e.end_task(S, clean=True)
        e.admit(S, "untrusted_content"), e.admit(S, "sensitive_source")
