"""The two gateways of pair.py in a world of its own: virtual time, late and lost messages, processes that stop anywhere.

Each process runs the real Pair, in threads of which only one runs at a time: whenever one waits (for time, a message, the Lease), the world picks the next event. So a seed
always gives the same run, and an hour of trouble takes a moment.
"""

import heapq
import itertools
import math
import os
import random
import threading

import pytest

from agentflick.substrate import pair as pair_module
from agentflick.substrate.kube import Names
from agentflick.substrate.pair import Pair


class Ended(BaseException):
    """The process that this thread belongs to is gone."""


class Universe:
    """Virtual time for threads that take turns."""

    def __init__(self, seed: int, bad_luck: float = 0.0) -> None:
        self.dice, self.now, self.events, self.count = random.Random(seed), 0.0, [], itertools.count()
        self.bad_luck = bad_luck  # share of the messages and calls that take seconds
        self.turn = threading.Event()  # set: the scheduler may go on
        self.failures: list[str] = []
        self.threads: list[threading.Thread] = []

    def at(self, when: float, wake) -> None:
        heapq.heappush(self.events, (when, next(self.count), wake))

    def spawn(self, machine: "Machine", work, *args) -> None:
        go = threading.Event()

        def run() -> None:
            go.wait()
            try:
                machine.check()
                work(*args)
            except Ended:
                pass
            except BaseException as exc:  # noqa: BLE001
                self.failures.append(f"{machine.name}: {exc!r}")
            finally:
                self.turn.set()
        thread = threading.Thread(target=run, daemon=True)
        self.threads.append(thread)
        thread.start()
        self.at(self.now, lambda: self._resume(go))

    def _resume(self, go: threading.Event) -> None:
        self.turn.clear()
        go.set()
        self.turn.wait()

    def pause(self, machine: "Machine", until: float, ready=lambda: False) -> bool:
        """The calling thread waits until ready(), or until the time has come. True: ready() came first."""
        go, deadline = threading.Event(), until

        def look() -> None:
            if machine.ended or ready() or self.now >= deadline:
                if self.now < machine.stopped_until and not machine.ended:  # the machine stands still
                    self.at(machine.stopped_until, look)
                else:
                    self._resume(go)
            else:
                machine.waiting.append(look)
        self.at(self.now, look)
        if deadline < math.inf:
            self.at(deadline, machine.look_again)
        self.turn.set()
        go.wait()
        machine.check()
        return bool(ready())

    def run(self, until: float) -> None:
        while self.events and self.events[0][0] <= until:
            when, _, wake = heapq.heappop(self.events)
            self.now = max(self.now, when)
            wake()
        self.now = until


class Wire:
    """One direction of a connection."""

    def __init__(self) -> None:
        self.messages: list[tuple[float, object]] = []
        self.last = 0.0


class SimLink:
    def __init__(self, machine, out: Wire, into: Wire, peer) -> None:
        self.machine, self.out, self.into, self.peer = machine, out, into, peer

    def _put(self, wire: Wire, what) -> None:
        world = self.machine.universe
        late = world.dice.uniform(1, 8) if world.dice.random() < world.bad_luck else world.dice.choice([0.0005, 0.0005, 0.001, 0.02])
        wire.last = max(wire.last, world.now + late)  # in order
        if (cut := self.machine.net.cut_until(self.machine, self.peer)) > world.now:
            wire.last = max(wire.last, cut + late)    # TCP sends it again when the way is open
        wire.messages.append((wire.last, what))
        world.at(wire.last, self.peer.look_again)

    def send(self, message) -> None:
        self.machine.check()
        self.machine.stand_still()
        if self.machine.universe.dice.random() < self.machine.universe.bad_luck / 10:
            raise OSError("connection reset")
        self._put(self.out, message)

    def receive(self, timeout: float):
        world = self.machine.universe

        def here() -> bool:
            return bool(self.into.messages) and self.into.messages[0][0] <= world.now
        if not world.pause(self.machine, world.now + timeout, here):
            raise TimeoutError("timed out")
        message = self.into.messages.pop(0)[1]
        if message is None:
            self.into.messages.insert(0, (0.0, None))
            raise OSError("hung up")
        return message

    def close(self) -> None:
        self._put(self.out, None)


class Net:
    def __init__(self) -> None:
        self.machines: dict[str, Machine] = {}
        self.cuts: dict[frozenset[str], float] = {}

    def cut_until(self, a, b) -> float:
        return self.cuts.get(frozenset((a.address, b.address)), 0.0)


class SimLease:
    """The object in Kubernetes: changes one after the other, answers that come late or never, and hours when nobody answers."""

    name = "test"

    def __init__(self, universe: Universe) -> None:
        self.universe, self.version, self.now, self.down_until = universe, 0, Names(seen=0), 0.0
        self.pods: dict[str, Machine] = {}
        self.away: dict[str, float] = {}  # pods that somebody has taken away, and until when
        self.late = 0.0                   # so many seconds the next write takes, and nobody hears of it

    def of(self, machine) -> "SimLeaseOf":
        return SimLeaseOf(self, machine)


class SimLeaseOf:
    name = "test"

    def __init__(self, lease: SimLease, machine) -> None:
        self.lease, self.machine = lease, machine

    def _call(self, what, late: float = 0.0):
        world, dice, result = self.machine.universe, self.machine.universe.dice, []

        def carried_out() -> None:
            if world.now >= self.lease.down_until:
                result.append(what())
        there = world.now + late + (dice.uniform(1, 20) if dice.random() < 2 * world.bad_luck else dice.choice([0.002, 0.005, 0.03]))  # it may count long after the caller has given up
        world.at(there, carried_out)
        back = there + (100 if late or dice.random() < 2 * world.bad_luck else dice.choice([0.002, 0.005]))
        world.at(back, self.machine.look_again)
        if not world.pause(self.machine, world.now + 3, lambda: bool(result) and world.now >= back):
            raise OSError("no answer")
        return result[0]

    def read(self) -> Names:
        return self._call(lambda: self.lease.now)

    def write(self, before: Names, holder: str, address: str, copy: str) -> bool:
        def change() -> bool:
            if before.seen != self.lease.version:
                return False
            self.lease.version += 1
            self.lease.now = Names(holder, address, copy, self.lease.version)
            return True
        late, self.lease.late = self.lease.late, 0.0
        return self._call(change, late)

    def gone(self, who: str) -> bool:
        pod = who.partition("/")[0]
        return self._call(lambda: self.lease.pods[pod].ended and self.lease.away.get(pod, 0.0) > self.machine.universe.now)

    def not_ready(self, who: str) -> None:
        pass


class SimCondition:
    def __init__(self, machine) -> None:
        self.machine = machine

    def __enter__(self) -> None:
        pass

    def __exit__(self, *_: object) -> None:
        pass

    def notify_all(self) -> None:
        self.machine.look_again()

    def wait_for(self, ready, timeout: float = math.inf) -> bool:
        return self.machine.universe.pause(self.machine, self.machine.universe.now + timeout, ready)


class Machine:
    """One process: the world that Pair sees, and on top of it a gateway that counts what it lets out for each actor."""

    def __init__(self, universe: Universe, net: Net, lease: SimLease, ledger: "Ledger", pod: str, number: int) -> None:
        self.universe, self.net, self.ledger, self.pod, self.name = universe, net, ledger, pod, f"{pod}/{number}"
        self.address, self.waiting, self.ended, self.stopped_until = f"10.0.0.{pod[-1]}", [], False, 0.0
        self.calls: list[SimLink] = []
        self.listens = False
        net.machines[self.address] = lease.pods[pod] = self
        self.pair = Pair(self.name, self.address, f"door of {self.name}", lease.of(self), self)
        self.counts: dict[str, int] = {}
        universe.spawn(self, self.live)

    # what Pair uses
    def clock(self) -> float:
        return self.universe.now

    def Condition(self) -> SimCondition:  # noqa: N802
        return SimCondition(self)

    def sleep(self, seconds: float) -> None:
        self.universe.pause(self, self.universe.now + seconds)

    def spawn(self, work, *args) -> None:
        self.universe.spawn(self, work, *args)

    def end(self, why: str, code: int = 1) -> None:
        self.crash()
        raise Ended

    def call(self, address: str) -> SimLink:
        peer = self.net.machines.get(address)
        self.sleep(0.001)
        if peer is None or peer.ended or not peer.listens or self.net.cut_until(self, peer) > self.universe.now:
            raise OSError("refused")
        there, back = Wire(), Wire()
        peer.calls.append(SimLink(peer, back, there, self))
        peer.look_again()
        self.links = [*getattr(self, "links", []), (there, peer)]
        peer.links = [*getattr(peer, "links", []), (back, self)]
        return SimLink(self, there, back, peer)

    def callers(self):
        self.listens = True
        while True:
            self.universe.pause(self, math.inf, lambda: self.calls)
            link = self.calls.pop(0)
            yield lambda link=link: link

    # what the test does with it
    def check(self) -> None:
        if self.ended:
            raise Ended

    def look_again(self) -> None:
        waiting, self.waiting = self.waiting, []
        for look in waiting:
            self.universe.at(self.universe.now, look)

    def stand_still(self) -> None:
        if self.universe.now < self.stopped_until:
            self.sleep(0)

    def crash(self) -> None:
        self.ended = True
        for wire, peer in getattr(self, "links", []):  # the kernel hangs up for it, unless the way is cut
            SimLink(self, wire, wire, peer)._put(wire, None)
        self.look_again()

    # the gateway
    def live(self) -> None:
        texts = self.pair.wait()
        self.counts = {who: int(n) for who, n in (texts or {}).items()}
        self.ledger.begins(self, texts)
        self.pair.collect = self.collect
        self.pair.lead()
        for who in "abc":
            self.spawn(self.serve, who)
        self.spawn(self.beats)

    def beats(self) -> None:
        while True:
            self.sleep(1)
            self.pair.beat()

    def collect(self, done) -> None:
        def tell() -> None:
            for who in list(self.counts):
                self.pair.put(who, str(self.counts[who]))  # as it is now, like Sessions.collect
                self.sleep(0.001)
            done()
        self.spawn(tell)

    def serve(self, who: str) -> None:
        """An actor: before each thing that leaves, the standby knows of it."""
        while True:
            self.sleep(self.universe.dice.uniform(0, 0.5))
            if not self.pair.works():
                continue
            number = self.counts[who] = self.counts.get(who, 0) + 1
            self.pair.put(who, str(number))
            while not (self.pair.has(who) and self.pair.works()):
                self.sleep(0.005)
            self.ledger.left(self, who, number)  # no wait between works() and this, as in Tunnel._pump


class Ledger:
    """What the world outside has seen."""

    def __init__(self, universe: Universe) -> None:
        self.universe, self.last, self.at_work, self.wrong, self.gaps = universe, {}, None, [], []
        self.seen_at, self.cold, self.starts = 0.0, 0, 0
        self.over: set[str] = set()

    def begins(self, machine: Machine, texts) -> None:
        self.starts += 1
        if texts is None:
            self.cold += 1
            self.last = {}  # it treats every actor as one that has read everything
        for who, number in self.last.items():
            if machine.counts.get(who, 0) < number:
                self.wrong.append(f"{self.universe.now:.2f}: {machine.name} knows {machine.counts.get(who, 0)} of {who}, but {number} have left")

    def left(self, machine: Machine, who: str, number: int) -> None:
        now = self.universe.now
        if self.at_work is not machine:
            if machine.name in self.over:
                self.wrong.append(f"{now:.2f}: {machine.name} works after {self.at_work.name}")
            if self.at_work is not None:
                self.over.add(self.at_work.name)
            self.at_work = machine
        self.gaps.append((now - self.seen_at, now))
        self.seen_at, self.last[who] = now, number


MISHAPS = "kill", "kill", "stop", "cut", "api", "leave", "slow", "away"


def scenario(seed: int, mishaps: tuple[str, ...] = MISHAPS, every: float = 12, length: float = 100.0, bad_luck: float | None = None) -> Ledger:
    """`length` seconds with mishaps and 100 without. In every second run 3 of 100 messages take seconds."""
    universe, net = Universe(seed, (0.0001, 0.03)[seed % 2] if bad_luck is None else bad_luck), Net()
    lease, ledger, dice, numbers = SimLease(universe), Ledger(universe), universe.dice, itertools.count(1)
    pods = lease.pods

    def start(pod: str) -> None:
        if (pod not in pods or pods[pod].ended) and lease.away.get(pod, 0.0) <= universe.now:
            Machine(universe, net, lease, ledger, pod, next(numbers))

    def mishap() -> None:
        what, pod = dice.choice(mishaps), dice.choice(list(pods))
        machine = pods[pod]
        if what == "away":
            lease.away[pod] = universe.now + dice.uniform(1, 60)
        if what in ("kill", "away") and not machine.ended and (what == "kill" or dice.random() < 0.5):
            machine.crash()
        elif what in ("leave", "away") and not machine.ended:
            universe.spawn(machine, machine.pair.leave) if machine.pair.until > -math.inf else machine.crash()
        elif what in ("stop", "slow"):
            machine.stopped_until = universe.now + (dice.uniform(0.2, 2.5) if what == "slow" else dice.uniform(3, 40))
        elif what == "cut":
            net.cuts[frozenset(("10.0.0.0", "10.0.0.1"))] = universe.now + dice.uniform(0.5, 30)
        elif what == "api":
            lease.down_until = universe.now + dice.uniform(1, 40)
        universe.at(universe.now + dice.expovariate(1 / every), lambda: universe.now < length and mishap())

    def kubelet() -> None:
        """Starts again what has ended."""
        for pod in pods:
            if pods[pod].ended:
                universe.at(universe.now + dice.uniform(0.5, 10), lambda pod=pod: start(pod))
        universe.at(universe.now + 2, kubelet)

    universe.at(0, lambda: start("gateway-0"))
    universe.at(dice.uniform(0, 3), lambda: start("gateway-1"))
    universe.at(4, kubelet)
    if mishaps:
        universe.at(15, mishap)
    universe.run(length + 100)
    for machine in list(net.machines.values()) + list(pods.values()):
        machine.ended = True
        machine.look_again()
    universe.run(length + 101)
    ledger.wrong += universe.failures
    ledger.end = length + 100
    return ledger


def test_never_two_at_work_and_nothing_is_forgotten():
    """Kills, stops, cut networks and hours without Kubernetes' API, in any order. PAIR_SEEDS=<first>-<last> tries others: 1,000 take five minutes."""
    first, last = map(int, os.environ.get("PAIR_SEEDS", "0-24").split("-"))
    warm = 0
    for seed in range(first, last):
        ledger = scenario(seed)
        assert not ledger.wrong, (seed, ledger.wrong[:3])
        assert ledger.end - ledger.seen_at < 30, (seed, "nobody is at work any more", ledger.seen_at)
        warm += ledger.starts - ledger.cold
    assert warm > (last - first) / 3


@pytest.mark.parametrize("mishap", ["kill", "cut"])
def test_the_standby_is_ready_as_long_as_it_can_take_over(mishap):
    """Kubernetes sends connections only to pods that say they are ready. The standby said no from the loss of the other one until it was at work itself: for up to two
    seconds there was no pod at all, and every new connection was refused at once instead of waiting (28 December 2026). It has to say no when the other one goes on alone."""
    universe, net = Universe(1), Net()
    lease, ledger, ready = SimLease(universe), Ledger(universe), {}
    first = Machine(universe, net, lease, ledger, "gateway-0", 1)
    universe.at(1, lambda: Machine(universe, net, lease, ledger, "gateway-1", 2))

    def look() -> None:
        standby = lease.pods["gateway-1"].pair
        ready[universe.now] = standby.in_step or standby.works()
    for tenth in range(150, 350):
        universe.at(tenth / 10, look)
    universe.at(20.05, first.crash if mishap == "kill" else lambda: net.cuts.update({frozenset(("10.0.0.0", "10.0.0.1")): 1000}))
    universe.run(35)
    at_work = [machine.pod for machine in lease.pods.values() if machine.pair.works()]
    for machine in lease.pods.values():
        machine.ended = True
        machine.look_again()
    universe.run(36)
    assert not ledger.wrong + universe.failures
    if mishap == "kill":
        assert at_work == ["gateway-1"] and all(ready.values()), [t for t, r in ready.items() if not r]
    else:
        assert at_work == ["gateway-0"] and ready[20.0] and not any(r for t, r in ready.items() if t > 26)


@pytest.mark.parametrize(("mishap", "silence"), [("leave", 1.5), ("kill", 7)])
def test_the_standby_takes_over_with_everything(mishap, silence):
    """One gateway ends every minute, in a network without delays: agents wait less than atunnel does (10 seconds), and nothing is forgotten."""
    for seed in range(4):
        ledger = scenario(seed, (mishap,), 60, bad_luck=0.0)
        assert not ledger.wrong and ledger.cold == 1
        assert max((gap for gap, when in ledger.gaps if when > 8), default=0) < silence, seed


def test_who_slept_through_others_work_does_not_go_on():
    """The one at work stands still. The standby takes over, ends, and leaves the Lease empty: the first one, awake again, does not know what happened in between."""
    universe, net = Universe(1), Net()
    lease, ledger = SimLease(universe), Ledger(universe)
    first = Machine(universe, net, lease, ledger, "gateway-0", 1)
    universe.run(2)
    second = Machine(universe, net, lease, ledger, "gateway-1", 2)
    universe.run(6)
    assert lease.now.copy.startswith(second.name)
    first.stopped_until = 40.0
    universe.run(20)
    assert lease.now.holder == second.name and ledger.at_work is second
    universe.spawn(second, second.pair.leave)
    universe.run(30)
    assert second.ended and lease.now.holder == ""
    universe.run(60)
    assert first.ended and not ledger.wrong and ledger.seen_at < 21


@pytest.mark.parametrize("names", ["the other one at work", "the other one stands by"])
def test_a_pod_that_was_taken_away_keeps_nobody_waiting(names):
    """Both end at once, and only one comes back: from two gateways to none, and then to one."""
    universe, net = Universe(1), Net()
    lease, ledger = SimLease(universe), Ledger(universe)
    first, second = ("gateway-1", "gateway-0") if names == "the other one at work" else ("gateway-0", "gateway-1")
    for number, pod in enumerate((first, second)):
        Machine(universe, net, lease, ledger, pod, number)
        universe.run(universe.now + 5)
    assert lease.now.holder.startswith(first) and lease.now.copy.startswith(second)
    for pod in lease.pods:
        lease.pods[pod].crash()
    back = Machine(universe, net, lease, ledger, "gateway-0", 9)
    universe.run(25)
    assert lease.now.holder != back.name and ledger.at_work is not back  # the other pod is still in the list: it may come back, and know everything
    lease.away["gateway-1"] = math.inf
    universe.run(30)
    assert lease.now.holder == back.name and ledger.at_work is back and not ledger.wrong


def test_a_name_from_before_a_new_connection_does_not_count():
    """The write that names the standby comes late. Meanwhile the connection has broken, and with it went all that the standby had been told."""
    universe, net = Universe(1), Net()
    lease, ledger = SimLease(universe), Ledger(universe)
    first = Machine(universe, net, lease, ledger, "gateway-0", 1)
    universe.run(5)
    lease.late = 2.5
    second = Machine(universe, net, lease, ledger, "gateway-1", 2)
    universe.run(6)
    (wire, _), = first.links
    SimLink(first, wire, wire, second)._put(wire, None)
    while len(first.links) == 1:
        universe.run(universe.now + 0.001)
    second.stopped_until = 7.8  # between its new connection and its look at the Lease
    universe.run(7.7)
    assert lease.now.copy.startswith(second.name)
    universe.run(60)
    assert not ledger.wrong and ledger.starts == 1 and ledger.at_work is first and lease.now.copy.startswith(second.name)


def test_a_quiet_day_has_no_change():
    ledger = scenario(1, mishaps=(), bad_luck=0.0)
    assert not ledger.wrong and ledger.starts == 1 and max(gap for gap, when in ledger.gaps if when > 5) < 3


def test_the_rules_are_needed(monkeypatch):
    """Without the wait of rule 3 the same runs do find two at work: the test sees what it is for."""
    monkeypatch.setattr(pair_module, "SILENCE", 0.2)
    assert any(scenario(seed).wrong for seed in range(40))
