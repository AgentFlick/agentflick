"""End of task (end_task): egress and the budget reset per task; untrusted and sensitive are sticky (except with clean)."""

from __future__ import annotations

import copy
import dataclasses

import pytest
from agentflick.inference.tests.test_gate import GATE, S
from agentflick.inference.tests.test_gate_budget import engine, guarded

from agentflick.inference.engine import Engine
from agentflick.inference.tests.test_engine import FLOW, RISK


def test_clean_task_end_frees_the_next_task():
    e = Engine(FLOW, RISK, GATE)
    assert e.admit(S, "sensitive_source") and e.admit(S, "allowed")      # M2: report -> SaaS
    assert not e.admit(S, "untrusted_content")                          # all-day session: M1 no longer opens
    e.end_task(S, clean=True)
    assert e.admit(S, "untrusted_content")


@pytest.mark.parametrize("before", ["db.example", "a report", "the last task"])
def test_two_agents_that_meet_bring_what_each_has_read(before):
    """An approval for a host covers what came from that host alone: not what the other agent has from somewhere else."""
    e = Engine(FLOW, RISK, GATE)
    e.admit("a", "allowed", dest="pay.example", force=True)
    for who in "ab":
        e.admit(who, "sensitive_write", dest="pay.example")
    assert not e.read_since("a", {"egress"}, "pay.example")
    if before == "db.example":
        e.admit("b", "sensitive_source", dest="db.example")
    elif before == "a report":
        e.raise_flag("b", "sensitive")
    else:
        e.end_task("b")
        e.admit("b", "sensitive_write", dest="pay.example")
    for one, other in ("ab", "ba"):
        f = copy.deepcopy(e)
        assert f.admit_peer(one, other)
        assert [f.read_since(who, {"egress"}, host) for who in "ab" for host in ("pay.example", "db.example")] == [{"sensitive"}] * 4


def test_task_end_keeps_sensitive_without_clean():
    """A secret that was read may remain in the agent's memory: a poisoned page is the third flag in the next task too."""
    e = Engine(FLOW, RISK, GATE)
    e.admit(S, "sensitive_source") and e.admit(S, "allowed")
    e.end_task(S)
    assert e.session(S).flags == {"sensitive"}
    assert e.admit(S, "allowed")                                        # egress was reset
    assert not e.admit(S, "untrusted_content")


def test_who_is_asked_in_the_next_task_still_sees_where_it_was_read():
    """Substrate suspends an idle actor and resumes it, and after that a question had no "Read from" and no "Knows from" (28 December 2026)."""
    e = Engine(FLOW, RISK, GATE)
    e.admit(S, "untrusted_content", dest="web.test", force=True), e.admit(S, "sensitive_source", dest="crm.test", force=True)
    for _ in range(2):
        e.end_task(S)
        assert e.summary(S)["sources"] == {"sensitive": "crm.test", "untrusted": "web.test"}
        assert e.read_since(S, set(), "crm.test") == {"sensitive", "untrusted"}
    e.end_task(S, clean=True)
    assert "sources" not in e.summary(S)


def test_tainted_task_end_keeps_untrusted():
    """An injection may remain in the agent's memory: the next task starts with `untrusted`."""
    e = Engine(FLOW, RISK, GATE)
    e.admit(S, "untrusted_content")
    e.end_task(S)
    assert e.session(S).flags == {"untrusted"}
    assert e.admit(S, "sensitive_source")
    assert not e.admit(S, "allowed")                                    # exfiltration across tasks is still stopped


def test_clean_flag_drops_taint_when_orchestrator_wipes_context():
    e = Engine(FLOW, RISK, GATE)
    e.admit(S, "untrusted_content")
    e.end_task(S, clean=True)
    assert not e.session(S).flags


def test_end_task_restores_budget():
    e = guarded()
    e.admit(S, "allowed", cost=500)
    e.end_task(S, clean=True)
    assert e.session(S).guard_out == 0


def test_end_task_unlinks_peers():
    e = Engine(FLOW, RISK, GATE)
    e.admit(S, "sensitive_source")
    e.admit("peer", "allowed")
    assert e.admit_peer(S, "peer")
    e.end_task(S, clean=True)
    assert e.session("peer").flags == {"sensitive", "egress"}           # the other side's set stays in place
    e.admit(S, "untrusted_content")
    assert "untrusted" not in e.session("peer").flags                   # no longer shared


def test_initial_flags_survive_end_task():
    e = Engine(FLOW, RISK, dataclasses.replace(GATE, initial=frozenset({"sensitive"})))
    e.end_task(S, clean=True)
    assert e.session(S).flags == {"sensitive"}


def test_unknown_session_end_is_harmless():
    e = engine()
    e.end_task("nobody")
    assert "nobody" not in e.sessions


def test_task_end_keeps_the_sensors_taint_unless_the_context_was_wiped():
    """The page is still in the agent's memory: without this, a copy of the records in the next task was a warning, not a cut."""
    e = engine()
    e.open("w", S, "web.test", "untrusted_content")
    e.record("w", "in", 0x17, 5000, 0.0)
    until = e.session(S).tainted_until
    e.end_task(S)
    assert e.session(S).tainted_until == until > 0
    e.end_task(S, clean=True)
    assert e.session(S).tainted_until < 0
