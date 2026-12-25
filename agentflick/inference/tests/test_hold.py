"""Engine.hold() and pay(): what is about to leave has its place in the budgets first, and is paid for in the step in which it leaves.

Things happen at the same time: names are looked up, requests are made ready. If each of them were only compared with what is left, all of them would
count on the same room."""

from __future__ import annotations

import dataclasses
import random

import pytest

from agentflick.inference.engine import CLOSE_NOTIFY_BYTES, GOODBYE, RECORD_HEADER_BYTES, Engine
from agentflick.inference.tests.test_engine import FLOW, RISK
from agentflick.inference.tests.test_gate import GATE, S

TASK, LIFE, DAY = 1000, 2500, 6000


def engine(**gate) -> Engine:
    return Engine(FLOW, RISK, dataclasses.replace(GATE, **{"egress_budget_bytes": TASK, "session_budget_bytes": LIFE, "source_budget_bytes": TASK} | gate))


def guarded(e: Engine, key: str = S) -> Engine:
    for flag in ("untrusted", "sensitive"):
        e.raise_flag(key, flag)
    return e


def opened(e: Engine, conn: str, zone: str = "allowed", key: str = S, dest: str = "saas.test", ours: bool = False) -> str:
    assert e.admit(key, zone, dest=dest)
    e.open(conn, key, dest, zone, paid=True, ours=ours)
    e.conns[conn].seen_out_app = True                             # the TLS opening is over
    return conn


def out(e: Engine, conn: str, n: int, rec_type: int = 0x17):
    return e.record(conn, "out", rec_type, n - RECORD_HEADER_BYTES, 0.0)


@pytest.mark.parametrize("zone", ["allowed", "sensitive_source"])
def test_what_is_held_is_not_there_for_others_until_it_is_given_back(zone):
    e = guarded(engine())
    first = e.hold(S, zone, 700, dest="saas.test")
    assert e.why_not(S, zone, cost=400) is not None and e.why_not(S, zone, cost=300) is None
    e.release(first)
    e.release(first)                                              # a second time gives nothing
    assert e.why_not(S, zone, cost=TASK) is None and e.session(S).guard == [0, 0, 0] and e.session(S).life_out == 0


def test_the_limit_for_the_first_page_holds_for_names_that_do_not_exist_too():
    """A lookup that fails raises no flag, so the next name is the first page again: 15 names left where a setting allowed the letters of one."""
    e = engine(clean_fetch_bytes=300)
    e.raise_flag(S, "sensitive")
    left = 0
    while e.why_not(S, "untrusted_content", cost=140, dest=f"{left}.test") is None and left < 20:
        assert e.hold(S, "untrusted_content", 140, dest=f"{left}.test")               # paid for good: nobody gives it back
        left += 1
    assert left == 2


@pytest.mark.parametrize("zone, budget", [("allowed", 0), ("sensitive_source", 2)])
def test_what_is_written_takes_the_place_of_what_was_held_for_it(zone, budget):
    e = guarded(engine())
    e.holds[opened(e, "c", zone, ours=True)] = e.hold(S, zone, 700, dest="saas.test")
    assert e.pay("c", 600, 0.0, told=True) is None and e.session(S).guard[budget] == 600 and not e.holds
    assert e.pay("c", 500, 0.0, told=True) and e.session(S).guard[budget] == 600    # refused in words: it takes nothing
    assert e.pay("c", 400, 0.0) is None and e.session(S).guard[budget] == TASK
    assert e.pay("c", 1, 0.0) and e.why_not(S, zone)                                # in the middle of a request: the next one is refused in words
    assert e.pay("gone", 5000, 0.0) is None


def test_nothing_is_held_where_no_budget_applies():
    e = engine()
    assert e.hold(S, "allowed", 700) is None                      # not guarded
    guarded(e)
    assert e.hold(S, "external_sink", 700) is None                # nothing may go there at all
    assert e.hold(S, "sensitive_source", 700, named=True) is None
    e.release(None)


def test_a_clean_first_fetch_is_held_too():
    """Its name leaves before the session is guarded: with it a name that does not exist would cost nothing."""
    e = engine()
    e.raise_flag(S, "sensitive")
    e.hold(S, "untrusted_content", 700, dest="web.test")
    assert e.session(S).guard_out == 700 and e.session(S).flags == {"sensitive"}


def test_a_refused_record_closes_the_task_and_takes_nothing_of_the_life():
    """It did not leave. Counted there too, one message that was too long used up what later tasks could still send. The task stays over its
    limit: nobody can be told why inside the connection, so the next one is refused in words."""
    e = guarded(engine())
    assert out(e, opened(e, "c"), 16_000).reason == "egress_budget" and e.why_not(S, "allowed", cost=80) and e.session(S).life_out == 0
    e.end_task(S)
    assert e.why_not(S, "allowed", cost=80) is None
    e = guarded(engine(source_budget_bytes=TASK))
    assert out(e, opened(e, "r", "sensitive_source"), TASK + 1).reason == "source_budget" == e.why_not(S, "sensitive_source", cost=80)


def test_the_reason_names_the_budget_that_is_used_up():
    e = guarded(engine())
    e.session(S).life["before"] = LIFE - 100
    assert out(e, opened(e, "c"), 200).reason == "session_budget"
    e.end_task(S)
    assert e.why_not(S, "allowed", cost=1)                                    # refused in words from now on
    e = guarded(engine())
    e.session(S).life["before"] = LIFE - 100
    assert out(e, opened(e, "c"), 16_000).reason == "egress_budget"           # too long for any task: that is no reason to end the life
    e.end_task(S)
    assert e.why_not(S, "allowed", cost=80) is None


@pytest.mark.parametrize("zone", ["allowed", "sensitive_source"])
def test_a_goodbye_over_the_budget_is_no_leak(zone):
    e = guarded(engine())
    opened(e, "c", zone)
    assert out(e, "c", TASK).decision != "cut"
    assert e.record("c", "out", 0x17, CLOSE_NOTIFY_BYTES, 0.0) is GOODBYE
    assert e.record("c", "out", 0x15, 26, 0.0) is GOODBYE
    assert out(e, "c", 100).decision == "cut"


def test_what_has_not_left_when_a_task_ends_is_for_the_next_one_to_pay():
    """The old task had paid for it. So requests that waited for their body all left in the last task, with what only that one had read."""
    e = guarded(engine())
    e.holds["c"], e.holds["c name"] = e.hold(S, "allowed", 700, dest="saas.test"), e.hold(S, "allowed", 100, dest="saas.test")
    e.end_task(S)
    assert not e.holds and e.session(S).guard_out == e.session(S).life_out == 0
    assert e.pay(opened(e, "c", ours=True), 700, 0.0, told=True) is None and e.session(S).guard_out == 700
    assert e.pay("c", 700, 0.0, told=True) == "egress_budget"


def test_agents_that_talk_get_back_what_is_theirs():
    e = guarded(engine())
    held = e.hold(S, "allowed", 700)
    assert e.admit_peer("b", S, force=True)
    assert e.session("b").guard_out == 700
    e.release(held)
    assert e.session("b").guard_out == e.session(S).guard_out == e.session("b").life_out == 0
    e.holds["c"] = held = e.hold(S, "allowed", 700)
    e.end_task(S)
    assert e.admit_peer("b", S, force=True)                       # what both have was put together once more
    e.release(held)
    assert e.session("b").guard_out == e.session(S).guard_out == e.session("b").life_out == 0


@pytest.mark.parametrize("between", ["a reset", "an entry of its own for the subdomain"])
def test_what_others_have_sent_to_a_host_is_never_given_back(between):
    e = guarded(engine(dest_budget_bytes=DAY, dest_budget_seconds=1e12))
    e.dest_key = lambda host: "saas.test"
    e.holds["c"] = e.hold(S, "allowed", 700, dest="eu.saas.test")
    if between == "a reset":
        e.reset()
    else:
        e.dest_key = str
    guarded(e, "b")
    e.hold("b", "allowed", 500, dest="eu.saas.test")
    e.release(e.holds.pop("c", None))
    assert e.dests[e.dest_key("eu.saas.test")][0] == 500


@pytest.mark.parametrize("seed", range(40))
def test_whatever_happens_at_the_same_time_the_budgets_hold_and_nothing_is_lost(seed):
    """Against a ledger of what was let through, which does not read the engine."""
    rnd = random.Random(seed)
    e = engine(dest_budget_bytes=DAY, dest_budget_enforce=True, dest_budget_seconds=1e12)
    agents, task, life, day, let_through = ("a", "b"), {"a": 0, "b": 0}, {"a": 0, "b": 0}, 0, 0
    conns: dict[str, tuple[str, bool]] = {}                       # connection -> its agent, and whether the front end speaks TLS there itself
    ready: dict[str, tuple[str, int]] = {}                        # connection, which may not be open yet -> its agent, the size of the request
    names: list[tuple[str, int]] = []                             # on their way: they have left
    shut: dict[str, set[str]] = {"egress_budget": set(), "session_budget": set(), "dest_budget": set()}   # by something that did not fit
    for a in agents:
        guarded(e, a)

    def left(agent: str, n: int) -> None:
        nonlocal day, let_through
        task[agent], life[agent], day, let_through = task[agent] + n, life[agent] + n, day + n, let_through + 1
        assert task[agent] <= TASK and life[agent] <= LIFE and day <= DAY

    def one_of(own: bool) -> str | None:
        these = sorted(c for c, (_, mine) in conns.items() if mine == own)
        return rnd.choice(these) if these else None

    def connect(conn: str, agent: str, own: bool) -> bool:
        if not e.admit(agent, "allowed", dest="saas.test"):
            return False
        e.open(conn, agent, "saas.test", "allowed", paid=True, ours=own)
        e.conns[conn].seen_out_app = True
        conns[conn] = agent, own
        return True

    for step in range(600):
        agent, what = rnd.choice(agents), rnd.random()
        if what < .1:
            connect(f"c{step}", agent, own=False)
        elif what < .35:                                          # a request is made ready: for a new connection, or on one that is open
            conn = rnd.choice((f"c{step}", one_of(own=True) or f"c{step}"))
            agent, n = conns.get(conn, (agent,))[0], rnd.randrange(20, 500)
            e.release(e.holds.pop(conn, None)), ready.pop(conn, None)
            if e.why_not(agent, "allowed", cost=n, dest="saas.test") is None:
                e.holds[conn], ready[conn] = e.hold(agent, "allowed", n, dest="saas.test"), (agent, n)
        elif what < .5 and ready:                                 # it is written, or given up
            conn = rnd.choice(sorted(ready))
            (agent, n), held = ready.pop(conn), conn in e.holds
            if rnd.random() < .2 or conn not in conns and not connect(conn, agent, own=True):
                e.release(e.holds.pop(conn, None))
            elif e.pay(conn, n, 0.0, told=True) is None:
                left(agent, n)
            else:                                                 # only if its room is gone: with the task that held it, or something did not fit
                assert not held or agent in set().union(*shut.values())
        elif what < .56 and (conn := one_of(own=True)):           # a piece of a request that is already on its way
            n = rnd.randrange(23, 300)
            if (reason := e.pay(conn, n, 0.0)) is None:
                left(conns[conn][0], n)
            else:
                shut[reason].add(conns[conn][0])
            ready.pop(conn, None)
        elif what < .7 and (conn := one_of(own=False)):           # a record of the agent's own TLS
            n = rnd.randrange(6, 300)
            a = out(e, conn, n)
            if a.decision == "cut":
                shut[a.reason].add(conns[conn][0])
            elif a is GOODBYE:                                    # it did not fit, and is dropped without an alarm
                shut["egress_budget"].add(conns[conn][0]), shut["session_budget"].add(conns[conn][0])
            else:
                left(conns[conn][0], n)
        elif what < .74 and conns:
            conn = rnd.choice(sorted(conns))
            e.release(e.holds.pop(conn, None)), ready.pop(conn, None)
            e.close(conn), conns.pop(conn)
        elif what < .84:                                          # a name: found (then admit() takes it), or not (then it stays paid)
            n = rnd.randrange(70, 300)
            if e.why_not(agent, "allowed", cost=n, dest="saas.test") is None:
                e.hold(agent, "allowed", n, dest="saas.test")
                names.append((agent, n))
                left(agent, n)
        elif what < .92 and names:
            who, n = names.pop(rnd.randrange(len(names)))
            if rnd.random() < .5:
                assert e.admit(who, "allowed", cost=n, dest="saas.test", paid=True) or who in shut["egress_budget"] | shut["session_budget"]
        elif what > .98:                                          # the relay closes what is open; what is ready for a new connection stays so
            e.end_task(agent)
            for conn in [c for c in conns if conns[c][0] == agent]:
                e.close(conn), conns.pop(conn), ready.pop(conn, None)
            task[agent] = 0
            shut["egress_budget"].discard(agent)
    for held in e.holds.values():
        e.release(held)
    assert let_through >= 5                                       # the walk did something
    for a in agents:                                              # exactly what left, but for the budget that something was too long for
        assert e.session(a).guard_out == task[a] or a in shut["egress_budget"] and e.session(a).guard_out > task[a]
        assert e.session(a).life_out == life[a] or a in shut["session_budget"] and e.session(a).life_out > life[a]
    assert e.dests["saas.test"][0] == pytest.approx(day, abs=1)
