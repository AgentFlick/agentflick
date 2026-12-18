"""The gate's invariant, in every reachable state.

Instead of individual scenarios, here the gate is compared with a small, independently written reference model:
for three sessions, all zones of the repository configuration and agent-to-agent connections, every operation is
tried in every reachable state. What is tested:

1. Without human approval, no session (or the group it forms with the agents it talked to) carries all three flags.
2. Agents that talked share one flag set; this is transitive (if A-B and B-C talked, so did A and C).
3. A refused connection changes no session's flags.
4. `can_admit` gives the same answer as `admit` and changes nothing.
"""

from __future__ import annotations

import dataclasses

import copy
from collections import deque

from agentflick.inference.engine import Engine
from agentflick.inference.params import GATE_FLAGS
from agentflick.inference.tests.test_engine import FLOW, RISK
from agentflick.relay.config import ZONES, load_config

GATE = dataclasses.replace(load_config().gate, egress_budget_bytes=0)  # model of the classic gate; budget: test_gate_budget.py
SESSIONS = ("A", "B", "C")
ALL = len(GATE_FLAGS)


class Model:
    """Reference model: groups (agents that talked) and the group's flags. Written without looking at the engine's code."""

    def __init__(self) -> None:
        self.group = {s: s for s in SESSIONS}                       # session -> group representative
        self.flags = {s: frozenset(GATE.initial) for s in SESSIONS}  # representative -> flags

    def of(self, session: str) -> frozenset[str]:
        return self.flags[self.group[session]]

    def connect(self, session: str, zone: str) -> bool:
        merged = self.of(session) | GATE.flags.get(zone, frozenset())
        if len(merged) == ALL:
            return False
        self.flags[self.group[session]] = merged
        return True

    def talk(self, session: str, peer: str) -> bool:
        merged = self.of(session) | self.of(peer)
        if len(merged) == ALL:
            return False
        keep, gone = self.group[session], self.group[peer]
        for s in SESSIONS:
            if self.group[s] == gone:
                self.group[s] = keep
        self.flags[keep] = merged
        return True

    def key(self) -> tuple:
        return tuple((self.group[s], tuple(sorted(self.of(s)))) for s in SESSIONS)


def operations() -> list[tuple[str, str, str]]:
    ops = [("connect", s, zone) for s in SESSIONS for zone in ZONES if zone != "agent"]
    ops += [("talk", s, p) for s in SESSIONS for p in SESSIONS if s != p]
    return ops


def apply(engine: Engine, op: tuple[str, str, str]) -> bool:
    kind, session, target = op
    if kind == "connect":
        return engine.admit(session, target)
    # The order in the relay: first admit for the `agent` zone, admit_peer once the connection is set up.
    return engine.admit(session, "agent") and engine.admit_peer(session, target)


def snapshot(engine: Engine) -> dict[str, frozenset[str]]:
    return {s: frozenset(engine.session(s).flags) for s in SESSIONS}


def test_gate_matches_the_reference_model_in_every_reachable_state():
    start_engine, start_model = Engine(FLOW, RISK, GATE), Model()
    for s in SESSIONS:
        start_engine.session(s)
    seen = {start_model.key()}
    queue = deque([(start_engine, start_model)])
    refused = admitted = 0
    while queue:
        engine, model = queue.popleft()
        for op in operations():
            e, m = copy.deepcopy(engine), copy.deepcopy(model)
            before = snapshot(e)
            if op[0] == "connect":
                would = e.can_admit(op[1], op[2])
                assert snapshot(e) == before, f"can_admit changed the state: {op}"
            ok = apply(e, op)
            expected = m.connect(op[1], op[2]) if op[0] == "connect" else m.talk(op[1], op[2])
            assert ok == expected, f"{op}: engine {ok}, model {expected}; previous state {before}"
            if op[0] == "connect":
                assert would == ok, f"can_admit and admit disagree: {op}"
            after = snapshot(e)
            if not ok:
                refused += 1
                assert after == before, f"a refused operation changed flags: {op}"
                continue
            admitted += 1
            for s in SESSIONS:
                assert after[s] == m.of(s), f"after {op}, {s}: engine {sorted(after[s])}, model {sorted(m.of(s))}"
                assert len(after[s]) < ALL, f"after {op}, {s} carries all three flags"
            if m.key() not in seen:
                seen.add(m.key())
                queue.append((e, m))
    # Did the search really explore something: both acceptance and refusal must have been seen, and several group shapes formed.
    assert admitted > 100 and refused > 100 and len(seen) > 50


def test_agents_that_talked_keep_sharing_flags_transitively():
    engine = Engine(FLOW, RISK, GATE)
    assert apply(engine, ("talk", "A", "B")) and apply(engine, ("talk", "B", "C"))
    assert engine.admit("C", "sensitive_source")          # C read the secret
    assert not engine.admit("A", "untrusted_content")     # A can no longer go to untrusted content
    assert engine.admit("A", "allowed")                   # but an upload to an allowed target stays at two flags
    assert snapshot(engine) == {s: frozenset({"sensitive", "egress"}) for s in SESSIONS}


def test_human_approval_is_the_only_way_to_a_third_flag():
    engine = Engine(FLOW, RISK, GATE)
    assert engine.admit("A", "untrusted_content")
    assert not engine.admit("A", "sensitive_source")
    assert engine.admit("A", "sensitive_source", force=True)     # human approval
    assert len(engine.session("A").flags) == ALL
    for zone in ZONES:                                            # after the approval every new connection asks for approval again
        assert not engine.can_admit("A", zone) and not engine.admit("A", zone)
    assert not engine.admit_peer("B", "A")                        # a clean agent cannot connect to it either
