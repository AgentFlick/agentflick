"""The budgeted gate's invariant (the shipped default), checked against an independent ledger.

`test_gate_invariant.py` explores the classic gate (budget 0). Here the budget is on, and connections, bytes, end of task and
agents talking to each other are part of the state. The ledger does not read the engine: it notes what each agent could have
seen and how many bytes the engine let through. Once an agent (or one it talked to) may have both read untrusted content and
touched sensitive data:

1. no byte goes to a target the attacker may control or to an internal write, except the request of ONE clean first fetch,
   which ends when the response arrives and fits the budget;
2. allowed targets get at most the task budget per task and the lifetime budget in total, whatever ends a task: from an agent and from those it
   talked to since it last began with an empty memory. Not counted:
   one TLS opening per connection, up to the size of a real one, before the first application record, until the openings of the
   task together reach their allowance (the random walks have a small one). A connection opened before
   both held pays the fixed charge at its opening (the others paid it when they were admitted: the relay's part, not the engine's).

One agent: every reachable state. Three agents that talk: random walks (seeded, so a failure repeats).

A front end that sees only the headers of requests (Substrate's ext_proc) cannot cut one: what its body still brings may leave at any later
time. `Requests` holds every such body open and sends it whenever that is worst. There the same two rules hold over the agent's whole life.
"""

from __future__ import annotations

import dataclasses
import io
import multiprocessing
import pickle
import random

from agentflick.inference.engine import RECORD_HEADER_BYTES, UNDECLARED, Engine
from agentflick.inference.tests.test_engine import FLOW, RISK
from agentflick.relay.config import load_config

CHUNK = 400                       # bytes on the wire per send, header included
TASK, LIFE = 2 * CHUNK, 3 * CHUNK  # small budgets: every fill level is reachable
GATE = dataclasses.replace(load_config().gate, egress_budget_bytes=TASK, session_budget_bytes=LIFE)
ONE_HELLO = dataclasses.replace(FLOW, handshake_budget_bytes=CHUNK)  # a second one on the same connection is too much
NO_SENSOR = dataclasses.replace(RISK, sink_scores={})  # only the gate decides

# What a zone means, written by hand: not read from the configuration under test.
CAN_POISON = {"untrusted_content", "external_sink", "shared_store", "shared_saas"}
SENSITIVE = {"sensitive_source", "sensitive_write", "shared_store"}
BUDGETED = {"allowed", "shared_saas"}
FORBIDDEN = {"untrusted_content", "external_sink", "sensitive_write"}
SENDS = sorted(BUDGETED | FORBIDDEN)  # connections worth keeping: the ones data can leave on
CONNECTS = sorted(CAN_POISON | SENSITIVE | BUDGETED)


@dataclasses.dataclass
class Group:
    """Agents that talked: what one saw, all may know."""
    poisoned: bool = False
    secret: bool = False
    sent: int = 0           # to allowed targets in this task, while both of the above held
    openings: int = 0       # the same for TLS openings


class World:
    def __init__(self, names: str, allowance: int = 10**9) -> None:
        self.allowance = allowance
        self.engine = Engine(ONE_HELLO, NO_SENSOR, dataclasses.replace(GATE, opening_budget_bytes=allowance))
        self.group = {n: Group() for n in names}
        self.paid = 0                                                    # payments so far: a number for each
        self.life: dict[str, dict[int, int]] = {n: {} for n in names}   # the payments that count for an agent
        self.conns: dict[tuple[str, str], dict[str, int | bool]] = {}

    def key(self) -> tuple:
        e = self.engine
        return (tuple((n, g.poisoned, g.secret, g.sent, sum(self.life[n].values())) for n, g in self.group.items()),
                tuple((n, tuple(sorted(s.flags)), min(s.guard_out, TASK + 1), min(s.life_out, LIFE + 1), s.clean_fetch)
                      for n, s in sorted(e.sessions.items())),
                tuple(sorted((k, c["clean"], c["answered"], min(c["sent"], TASK + 1), c["hello"], c["data"], c["charged"]) for k, c in self.conns.items())))

    def operations(self) -> list[tuple]:
        ops: list[tuple] = []
        for n in self.group:
            ops += [("connect", n, z) for z in CONNECTS if (n, z) not in self.conns]
            ops += [("send", n, z) for z in SENDS if (n, z) in self.conns]
            ops += [("hello", n, z) for z in ("allowed", "untrusted_content") if (n, z) in self.conns]
            ops += [("answer", n, z) for z in ("untrusted_content",) if (n, z) in self.conns]
            ops += [("flag", n, "sensitive"), ("end", n, False), ("end", n, True)]
            ops += [("talk", n, p) for p in self.group if p != n]
        return ops

    def apply(self, op: tuple) -> str:
        kind, n, arg = op
        g, e = self.group[n], self.engine
        if kind == "connect":
            clean = g.secret and not g.poisoned and arg == "untrusted_content"
            if not e.admit(n, arg):
                return "refused"
            g.poisoned |= arg in CAN_POISON
            g.secret |= arg in SENSITIVE
            if arg in SENDS:
                e.open(f"{n}/{arg}", n, f"{arg}.test", arg, paid=e.guarded(n))
                self.conns[n, arg] = {"clean": clean, "answered": False, "sent": 0, "hello": 0, "data": False,
                                       "charged": g.poisoned and g.secret}
        elif kind == "talk":
            if not e.admit_peer(n, arg):
                return "refused"
            other = self.group[arg]
            if other is not g:
                g.poisoned, g.secret, g.sent = g.poisoned or other.poisoned, g.secret or other.secret, g.sent + other.sent
                g.openings += other.openings
                self.group = {k: g if v is other else v for k, v in self.group.items()}
            mine, theirs = self.life[n], self.life[arg]
            mine.update(theirs)
            self.life = {k: mine if v is theirs else v for k, v in self.life.items()}
        elif kind == "flag":
            e.raise_flag(n, arg)
            g.secret = True
        elif kind == "end":                     # the relay closes the session's tunnels, then tells the engine
            for key in [k for k in self.conns if k[0] == n]:
                del self.conns[key]
                e.close("/".join(key))
            e.end_task(n, clean=arg)
            self.group[n] = Group() if arg else Group(g.poisoned, g.secret)
            if arg:                             # it remembers nothing of the others: what they send from now on is not its own
                self.life[n] = dict(self.life[n])
        elif kind == "answer":
            e.record(f"{n}/{arg}", "in", 0x17, 2000, 0.0)
            c = self.conns[n, arg]
            c["answered"] = c["answered"] or c["data"]       # what comes before the client's first 0x17 record is the handshake
        else:
            return self.send(n, arg, 0x17 if kind == "send" else 0x16)
        return "ok"

    def send(self, n: str, zone: str, rec_type: int) -> str:
        g, c = self.group[n], self.conns[n, zone]
        if self.engine.record(f"{n}/{zone}", "out", rec_type, CHUNK - RECORD_HEADER_BYTES, 0.0).decision == "cut":
            del self.conns[n, zone]
            self.engine.close(f"{n}/{zone}")
            return "cut"
        c["data"] |= rec_type == 0x17
        opening = zone in BUDGETED and not c["data"] and not c["hello"]
        c["hello"] |= rec_type == 0x16
        if opening and g.poisoned and g.secret:
            g.openings += CHUNK
            over = g.openings > self.allowance
            self.spend(n, zone, (CHUNK if over else 0) + (0 if c["charged"] else GATE.connection_cost_bytes))
            c["charged"] = True
            return "paid opening" if over else "opening"
        c["sent"] += CHUNK if c["clean"] else 0
        if not (g.poisoned and g.secret):
            return "free"
        where = f"{n} -> {zone}"
        if zone in FORBIDDEN:
            assert c["clean"], f"{where}: bytes left for a target the attacker may control"
            assert not c["answered"], f"{where}: bytes left after the clean fetch was answered"
            assert c["sent"] <= TASK, f"{where}: the clean fetch carried more than the budget"
            return "clean fetch"
        self.spend(n, zone, CHUNK)
        return "budget"

    def spend(self, n: str, zone: str, cost: int) -> None:
        g = self.group[n]
        g.sent += cost
        self.paid += 1
        self.life[n][self.paid] = cost
        life = sum(self.life[n].values())
        assert g.sent <= TASK, f"{n} -> {zone}: {g.sent} bytes in one task"
        assert life <= LIFE, f"{n} -> {zone}: {life} bytes in the session's life"


class Requests:
    """One agent whose requests are judged by their headers alone."""

    def __init__(self) -> None:
        self.engine = Engine(ONE_HELLO, NO_SENSOR, GATE)
        self.poisoned = self.secret = False
        self.sent = 0                                 # to approved services while both of the above held
        self.open: list[tuple[str, bool]] = []        # bodies held back, two at most: (zone, whether it can bring any number of bytes)

    def key(self) -> tuple:
        s = self.engine.session("A")
        return (self.poisoned, self.secret, self.sent, tuple(sorted(self.open)), tuple(sorted(s.flags)),
                min(s.guard_out, TASK + 1), min(s.life_out, LIFE + 1), tuple(sorted((k, min(n, LIFE + 1)) for k, n in s.open_requests.items())))

    def operations(self) -> list[tuple]:
        hows = ("whole", "body", "endless") if len(self.open) < 2 else ("whole",)
        return [("ask", z, how) for z in CONNECTS for how in hows] + [("late", *k) for k in {*self.open}] + [("end", False), ("end", True), ("restart",)]

    def apply(self, op: tuple) -> str:
        kind, e = op[0], self.engine
        if kind == "ask":
            _, zone, how = op
            clean = self.secret and not self.poisoned and zone == "untrusted_content"
            late = {"whole": 0, "body": CHUNK, "endless": UNDECLARED}[how]
            if not e.admit("A", zone, cost=late or CHUNK, dest=f"{zone}.test", late=late):
                return "refused"
            self.poisoned |= zone in CAN_POISON
            self.secret |= zone in SENSITIVE
            if zone not in SENDS:
                return "ok"
            if late:
                self.open.append((zone, how == "endless" or zone in FORBIDDEN))  # trailers can follow a body, and the attacker reads them
                return "open"
            return "clean fetch" if clean else self.leaves(zone)
        if kind == "late":
            _, zone, endless = op
            if not endless:
                self.open.remove((zone, False))
            return "late " + self.leaves(zone)
        if kind == "end":
            e.end_task("A", clean=op[1])
            if op[1]:
                self.poisoned = self.secret = False
            return "ok"
        e.session("A").open_requests.clear()          # as Relay.new_instance does for a fresh activation
        e.forget("A")
        self.poisoned = self.secret = False
        self.open, self.sent = [], 0
        return "ok"

    def leaves(self, zone: str) -> str:
        if not (self.poisoned and self.secret):
            return "free"
        assert zone not in FORBIDDEN, f"bytes left for {zone}, a target the attacker may control"
        self.sent += CHUNK
        assert self.sent <= LIFE, f"{self.sent} bytes to {zone} in the agent's life"
        return "budget"


FIXED: dict[str, object] = {}  # parameters, which never change: the copies of a state share them
NAMES: dict[int, str] = {}     # where one of them is in this process -> its name
SENT: set[tuple] = set()       # in each worker: the states it has handed over already


def _start(fixed: dict[str, object]) -> None:
    FIXED.update(fixed)
    NAMES.update({id(p): name for name, p in fixed.items()})


class Save(pickle.Pickler):
    def persistent_id(self, obj):
        return NAMES.get(id(obj))


class Load(pickle.Unpickler):
    def persistent_load(self, pid):
        return FIXED[pid]


def _save(state) -> bytes:
    Save(out := io.BytesIO(), -1).dump(state)  # several times faster than deepcopy
    return out.getvalue()


def _steps(state: tuple[bytes, tuple]) -> tuple[set[str], list[tuple]]:
    """Every operation in one state: the outcomes, and the states this worker has not seen before."""
    saved, path = state
    outcomes, found = set(), []
    for op in Load(io.BytesIO(saved)).load().operations():
        w = Load(io.BytesIO(saved)).load()
        try:
            outcomes.add(w.apply(op))
        except AssertionError as exc:
            raise AssertionError(f"{exc}; after {[*path, op]}") from exc
        if (k := w.key()) not in SENT:
            SENT.add(k)
            found.append((k, _save(w), (*path, op)))
    return outcomes, found


def explore(start) -> tuple[set[tuple], set[str]]:
    """Breadth first, so a failure names a shortest way to it; the states of one level are shared out among the processors."""
    _start(fixed := {"flow": start.engine.flow, "risk": start.engine.risk, "gate": start.engine.gate})
    seen, outcomes, level = {start.key()}, set(), [(_save(start), ())]
    with multiprocessing.get_context("spawn").Pool(initializer=_start, initargs=(fixed,)) as pool:  # a fork may copy a held lock of another test's thread
        while level:
            following = []
            for some, found in pool.imap(_steps, level, chunksize=32):
                outcomes |= some
                for k, saved, path in found:
                    if k not in seen:
                        seen.add(k)
                        following.append((saved, path))
            level = following
    return seen, outcomes


def test_one_agent_every_reachable_state():
    seen, outcomes = explore(World("A"))
    # The search went everywhere: every outcome happened, and there were many states.
    assert outcomes == {"ok", "refused", "cut", "free", "clean fetch", "budget", "opening"}
    assert len(seen) > 500


def test_requests_that_nobody_can_cut_every_reachable_state():
    seen, outcomes = explore(Requests())
    assert outcomes == {"ok", "refused", "open", "free", "clean fetch", "budget", "late free", "late budget"} and len(seen) > 500


def test_three_agents_that_talk_random_walks():
    outcomes: set[str] = set()
    for seed in range(3000):
        rng, world, path = random.Random(seed), World("ABC", allowance=CHUNK), []
        for _ in range(40):
            op = rng.choice(world.operations())
            path.append(op)
            try:
                outcomes.add(world.apply(op))
            except AssertionError as exc:
                raise AssertionError(f"{exc}; seed {seed}, after {path}") from exc
    assert outcomes == {"ok", "refused", "cut", "free", "clean fetch", "budget", "opening", "paid opening"}
