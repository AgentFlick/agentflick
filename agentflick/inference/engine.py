"""Action inference and the information-flow rule.

The input is TLS record metadata only: connection, direction, record type, record length, time.
Connections are labelled by the target's zone:

    FETCH          : a response was received from an untrusted_content target, or from a host on no list (external_sink)
                     -> the session becomes tainted
    READ           : N bytes of response from a sensitive_source target          -> N is recorded. On a kept-open
                     connection every request starts a new READ, so an old or large response does not hide a later one
    UPLOAD         : M bytes were sent to an upload target

Information-flow rule: in a tainted session, an UPLOAD(M) of similar size (ratio_min <= M/N <= ratio_max)
within the window after a READ(N) is high risk. M is the total bytes sent to all upload targets
after the read; splitting the data across several connections does not evade the rule.

In TLS 1.3 the server's encrypted handshake and the client's Finished message also appear as Application Data (0x17).
0x17 records from the server before the client's first 0x17 record count as handshake
and are excluded from size; in that case the client's first 0x17 record (Finished) is not counted either.

These exemptions are bounded, because the sender chooses the record type and size:
  - The client's first 0x17 record counts as Finished only up to `finished_max_bytes`.
  - Non-0x17 records (handshake, CCS, alert) in the upload direction are not counted up to the client's first 0x17 record
    and up to `handshake_budget_bytes` per connection. The excess, and everything after the first 0x17 record,
    counts as application data (once the handshake is over a client does not send such records).
  - 0x17 bytes from an untrusted server during the handshake also taint the session: the server can send content
    together with the handshake flight (TLS 1.3, 0.5-RTT) and the client reads it as the response.
The share below the limits (at most the budget per connection) can go uncounted: a client that can write its own TLS
stack could evade the sensor by splitting the data across the handshake allowance of many connections.
That is why the sensor is the second line; the main defence is the gate, which looks at flags without byte thresholds.
"""

from __future__ import annotations

import uuid
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field, replace
from typing import Any

from agentflick.inference.params import GATE_FLAGS, FlowParams, GateParams, RiskParams
from agentflick.inference.risk import combine, decide, size_similarity, time_proximity

APPLICATION_DATA = 0x17
HANDSHAKE = 0x16
ALERT = 0x15
CLOSE_NOTIFY_BYTES = 19  # the goodbye every TLS client sends: an alert, in TLS 1.3 inside an application data record of this length
RECORD_HEADER_BYTES = 5  # counted in the budget: empty records can carry data in their number, type and version
PURE_EGRESS = frozenset({"egress"})  # allowed target: egress, but to a place the attacker cannot be (allowed)
CLEAN_FETCH_ZONE = "untrusted_content"  # the only zone a clean first fetch may open (not external_sink)
SHARED_SAAS = "shared_saas"  # allowed SaaS others also write to: its content taints like a web page, egress gets the budget like `allowed`
# Not a zone of the list: a page whose whole address was fixed before the agent could choose it (Relay.is_fixed_page). It taints like
# any page. The gateway writes the request, so the agent only chooses WHICH page and when, and that is paid for per read. 8 bytes cover it:
# 21 bits for one of two million addresses (1,000 found pages with all their folders), 43 for a microsecond within 100 days.
FIXED_PAGE, FIXED_PAGE_COST = "fixed_page", 8
TAINTING_ZONES = frozenset({"untrusted_content", SHARED_SAAS, "read_only"})
UNDECLARED = 1 << 40  # bytes of a request that does not say how long it is: no budget covers it
TICKET_BYTES = 1024  # the session tickets a TLS 1.3 server sends on its own; they are not told apart from a response
NEG_INF = float("-inf")
UNSEEN = "not seen by the gateway"  # SessionState.sources: what the session read there, nobody knows


@dataclass
class ReadMark:
    conn: str
    dest: str
    t: float       # time of the read's last record
    n: int         # total bytes read (N)
    m_after: int = 0  # total bytes sent to upload targets after this read (M)
    held: dict[str, int] = field(default_factory=dict)  # of these, by connection: what the relay has not let out yet


@dataclass
class SessionState:
    tainted_until: float = NEG_INF
    taint_source: str | None = None
    reads: list[ReadMark] = field(default_factory=list)
    flags: set[str] = field(default_factory=set)  # Two-of-Three Rule flags; only reset() lowers them
    # bytes sent to allowed targets in a guarded session (gate.egress_budget_bytes), those of its TLS openings (gate.opening_budget_bytes),
    # and those sent to hosts with private data (gate.source_budget_bytes); shared via admit_peer like flags
    guard: list[int] = field(default_factory=lambda: [0, 0, 0])
    # Guarded bytes over the session's whole life (gate.session_budget_bytes), by the instance of an agent that sent them (`me`). It survives
    # end_task and is shared like guard, until one of the agents begins again from nothing: then that one has a copy. By sender, because agents
    # that meet again would otherwise count the same bytes once more at every meeting.
    life: Counter[str] = field(default_factory=Counter)
    me: str = field(default_factory=lambda: uuid.uuid4().hex)
    # flag -> the last two hosts that raised it, the newest at the end, for the human who approves. "", or no entry: the network did not show it.
    # UNSEEN in place of a host: it is only assumed. Shared like flags.
    sources: dict[str, list[str]] = field(default_factory=dict)
    clean_fetch: int | None = None  # admit() allowed a clean first fetch of this many bytes; open() gives it to the next untrusted_content connection
    # What requests let through for free may still send, per destination. Only a front end that sees no more than their headers (Substrate's
    # ext_proc) has any: it can neither cut them nor see their end. As long as there is one, the session keeps its `egress` flag.
    open_requests: dict[str, int] = field(default_factory=dict)

    @property
    def guard_out(self) -> int:
        return self.guard[0]

    @property
    def life_out(self) -> int:
        return self.life.total()

    def raise_flags(self, flags: Iterable[str], host: str = "") -> None:
        for flag in flags:
            before = self.sources.get(flag, [""]) if flag in self.flags else []
            self.sources[flag] = [*[h for h in before if h != host][-1:], host]
        self.flags.update(flags)  # in place: sessions linked by admit_peer share the same set


@dataclass
class ConnState:
    conn: str
    session: str
    dest: str
    zone: str
    handshake_in: int = 0
    seen_out_app: bool = False
    in_app: int = 0
    out_app: int = 0
    out_other: int = 0  # total of non-0x17 records in the upload direction (handshake, CCS, alert)
    action: str | None = None
    read: ReadMark | None = None
    requested: bool = False  # sensitive source: a request went out since the last response bytes
    fetch_only: bool = False  # clean first fetch: one request of up to fetch_left bytes, see Engine._first_page()
    fetch_left: int = 0
    first_out_app_t: float | None = None  # fetch_only: when the client's first 0x17 record (Finished) arrived
    asked: bool = False  # fetch_only: something has come after it, the request
    frames_left: int = 48  # fetch_only: bytes of HTTP2_FRAMES that may still go out once the answer has begun
    approved: bool = False  # a human approved this connection: no budget cut applies
    known: frozenset[str] | None = None  # the session's flags as that human saw them; None: it is approved for another reason
    paid: bool = False  # charged with gate.connection_cost_bytes: at admit() if the session was guarded then, else at its opening
    ours: bool = False  # the front end speaks TLS here itself (Substrate's `https` rules): it says what the agent sends (pay()), the records do not
    answered: bool = False  # the server has sent something
    first_is_data: bool = False  # the first 0x17 record may be a request, not Finished: 0-RTT was announced, or TLS 1.2
    opening: int = 0  # bytes of non-0x17 records before the first 0x17 one, headers included (see _opening)


@dataclass
class Hold:
    """Taken from the budgets for something that has not left yet: see Engine.hold()."""
    state: SessionState
    budget: int   # which of state.guard: 0 (then state.life and the destination's too) or 2
    dest: str     # its key in Engine.dests
    cost: int
    t: float      # when


@dataclass(frozen=True, slots=True)
class Assessment:
    action: str | None = None        # the connection's current action label
    new_action: bool = False         # whether the label was set by this record
    action_bytes: int | None = None  # total bytes the label rests on
    risk: float | None = None        # only for records in the upload direction
    decision: str | None = None      # watch, warn, cut; end and drop: see GOODBYE and UNSENT
    components: dict[str, float] | None = None
    n_read: int | None = None
    m_upload: int | None = None
    ratio: float | None = None
    hold: bool = False               # whether this record must be held until a decision is made
    reason: str | None = None        # reason for the cut; None: the information-flow rule


NOOP = Assessment()
GOODBYE = Assessment(decision="end")  # refused like a cut, but it is only the client's close_notify: no leak
UNSENT = Assessment(decision="drop")  # refused like a cut, but it only speaks about the connection (HTTP2_FRAMES): the rest of the answer may still come


# Outgoing records of these sizes on a sensitive source's connection are not a new request: 1-3 HTTP/2 WINDOW_UPDATE frames
# (13 bytes each) + the AEAD overhead (16 or 24 in TLS 1.2, 17 in TLS 1.3). Clients send them in the middle of one response.
# shortcut: a request of such a size sent within WINDOW_UPDATE_GAP of the response is missed; like padding the upload, that takes
# a hand-made client. The gate does not depend on sizes.
WINDOW_UPDATE_SIZES = frozenset(13 * frames + overhead for frames in (1, 2, 3) for overhead in (16, 17, 24))
WINDOW_UPDATE_GAP = 0.5  # seconds since the last response bytes; later than this any record is a request
MAX_LIVE_READS = 256  # per session (the agent sets the number); past this the two smallest neighbours become one

# On a read-only connection, the window in which the client writes Finished + the request; outgoing bytes after it are cut.
FETCH_BURST_SECONDS = 0.5
# But an HTTP/2 client goes on: it acknowledges the server's settings (9 bytes) and opens the window for the answer (13, up to three together; without
# that curl gets the first 64 KB of a page). PING and GOAWAY have 17. ConnState.frames_left bytes of these may go out, within FETCH_FRAMES_SECONDS of the
# client's first record; what comes later is dropped.
HTTP2_FRAMES = frozenset({9, 17, *(ack + 13 * windows for ack in (0, 9) for windows in (1, 2, 3))})  # bytes in one record, before TLS adds its own
FETCH_FRAMES_SECONDS = 2.0


def _http2_frames(c: ConnState, length: int) -> int:
    """The bytes in a record that may hold HTTP2_FRAMES, else 0. TLS 1.3 adds 17 bytes, 1.2 (its first 0x17 record is data) 16 or 24."""
    return max((length - n for n in ((16, 17, 24) if c.first_is_data else (17,)) if length - n in HTTP2_FRAMES), default=0)


def _budgeted(zone: str, flags: frozenset[str]) -> bool:
    """Egress targets a guarded session may still send to, within the budget: the company's own SaaS, not the attacker's server."""
    return flags == PURE_EGRESS or zone in (SHARED_SAAS, FIXED_PAGE)


class Engine:
    def __init__(self, flow: FlowParams, risk: RiskParams, gate: GateParams | None = None) -> None:
        self.flow = flow
        self.risk = risk
        self.gate = gate
        self.sessions: dict[str, SessionState] = {}
        self.conns: dict[str, ConnState] = {}
        self.holds: dict[str, Hold] = {}  # "<connection>": for the request on it, "<connection> name": for the name that it will ask for
        # gate.dest_budget_bytes: destination -> [spent at t, t, 1 if reported]. `dest_key` names the destination a host belongs to (the
        # relay: its entry in the zone list, so that subdomains share one); `on_dest_full` is told once when one fills up.
        self.dests: dict[str, list[float]] = {}
        self.dest_key: Callable[[str], str] = str
        self.on_dest_full: Callable[[str, int, int], None] | None = None

    # --- lifecycle ---------------------------------------------------------

    def guarded(self, session: str) -> bool:
        return self.gate is not None and len(self.session(session).flags) == len(GATE_FLAGS)

    def open(self, conn: str, session: str, dest: str, zone: str, approved: bool = False, paid: bool = False, ours: bool = False,
             known: frozenset[str] | None = None) -> None:
        c = self.conns[conn] = ConnState(conn=conn, session=session, dest=dest, zone=zone, approved=approved, known=known, paid=paid, ours=ours)
        s = self.sessions.get(session)
        if not approved and s is not None and s.clean_fetch is not None and zone == CLEAN_FETCH_ZONE:
            c.fetch_only, c.fetch_left, s.clean_fetch = True, s.clean_fetch, None

    def close(self, conn: str) -> None:
        self.settle(conn, left=False)
        self.conns.pop(conn, None)

    def settle(self, conn: str, left: bool) -> None:
        """What `conn` has sent since the last call left, or it never will. Then it does not count as sent: the same leak once more would look twice
        as big as the read, and pass."""
        c = self.conns.get(conn)
        s = self.sessions.get(c.session) if c is not None else None
        for r in s.reads if s is not None else ():
            held = r.held.pop(conn, 0)
            if not left:
                r.m_after -= held

    def reset(self) -> None:
        self.sessions.clear()
        self.dests.clear()
        self.holds.clear()
        for c in self.conns.values():
            c.read = None

    def end_task(self, key: str, clean: bool = False) -> None:
        """End of task: the session's flags, reads and budget are reset; links between agents are cut.

        Taint is sticky: the agent's context or memory may carry the injection (`untrusted`, and the sensor's taint) and a secret
        it read (`sensitive`) into the next task; these stay, only `egress`, the reads and the budget are reset.
        clean=True is the declaration of an orchestrator that wiped the agent's context and memory: the flags go too.
        Linked sessions keep the old set; this session gets a new one.
        A request that may still be open does not end with the task, whatever the orchestrator wiped.
        """
        old = self.sessions.pop(key, None)
        if old is None:
            return
        for conn in [k for k, held in self.holds.items() if held.state is old]:
            self.release(self.holds.pop(conn))  # it has not left: that would be in the next task, which has a budget of its own
        for c in self.conns.values():
            if c.session == key:
                c.read = None
        new = self.session(key)
        new.me, new.life = old.me, Counter(old.life) if clean else old.life  # the lifetime budget is never reset by a claim
        new.open_requests = old.open_requests
        if new.open_requests:
            new.flags.add("egress")
        if not clean:
            new.flags |= old.flags & {"untrusted", "sensitive"}
            # For whoever is asked in the next task. The "" before it: it is not all that is known, so an approval for this host does not cover it (read_since).
            new.sources = {flag: ["", hosts[-1]] for flag, hosts in old.sources.items() if flag in new.flags}
            new.tainted_until, new.taint_source = old.tainted_until, old.taint_source

    def forget(self, key: str) -> None:
        """The agent really restarted (new instance): everything about the session goes, the lifetime budget too."""
        self.end_task(key, clean=True)
        s = self.sessions.get(key)
        if s is not None:
            s.me, s.life = uuid.uuid4().hex, Counter()

    @staticmethod
    def plain(s: SessionState) -> dict[str, Any]:
        """A session as plain data. What is still held back does not count as sent: it ends with this process."""
        return {"flags": sorted(s.flags), "sources": s.sources, "guard": s.guard_out, "openings": s.guard[1], "to_sources": s.guard[2], "life": dict(s.life),
                "me": s.me, "tainted_until": s.tainted_until if s.tainted_until > NEG_INF else None, "taint_source": s.taint_source,
                "reads": [[r.conn, r.dest, r.t, r.n, r.m_after - sum(r.held.values())] for r in s.reads], "open_requests": s.open_requests}

    def dump(self) -> dict[str, dict[str, Any]]:
        """The sessions as plain data, to survive a restart of the relay. Linked agents share objects, so those get a number."""
        return {key: self.plain(s) | {"shared": [id(s.flags), id(s.guard), id(s.life)]} for key, s in self.sessions.items()}

    def load(self, data: dict[str, dict[str, Any]]) -> None:
        shared: dict[tuple[int, Any], Any] = {}
        for key, d in data.items():
            flags, guard, life = d.get("shared") or (key, key, key)
            me = str(d.get("me") or uuid.uuid4().hex)
            sent = d["life"] if isinstance(d["life"], dict) else {me: d["life"]}  # a number: written before 0.0.3
            self.sessions[key] = SessionState(
                flags=shared.setdefault((0, flags), {str(f) for f in d["flags"]} | (self.gate.initial if self.gate else set())),
                sources=shared.setdefault((3, flags), {str(f): [str(h) for h in hosts] for f, hosts in d.get("sources", {}).items()}),
                guard=shared.setdefault((1, guard), [int(d["guard"]), int(d.get("openings", 0)), int(d.get("to_sources", 0))]),
                life=shared.setdefault((2, life), Counter({str(k): int(n) for k, n in sent.items()})), me=me,
                tainted_until=NEG_INF if d["tainted_until"] is None else float(d["tainted_until"]), taint_source=d.get("taint_source"),
                # Their connections are gone, and new ones will have the same names.
                reads=[ReadMark(f"{conn}'", str(dest), float(t), int(n), int(m)) for conn, dest, t, n, m in d.get("reads", ())],
                open_requests={str(k): int(n) for k, n in d.get("open_requests", {}).items()})

    def session(self, key: str) -> SessionState:
        s = self.sessions.get(key)
        if s is None:
            s = self.sessions[key] = SessionState(flags=set(self.gate.initial) if self.gate else set())
        return s

    def summary(self, session: str) -> dict[str, object]:
        """What the session carries now: shown next to a pending approval so the human sees what it would unlock."""
        s, g = self.sessions.get(session), self.gate
        out: dict[str, object] = {"flags": sorted(s.flags) if s else []}
        if s and g and g.egress_budget_bytes:
            out["egress_left"] = max(0, g.egress_budget_bytes - s.guard_out)
        if s and g and g.session_budget_bytes:
            out["life_left"] = max(0, g.session_budget_bytes - s.life_out)
        if s and s.sources:
            out["sources"] = {flag: hosts[-1] for flag, hosts in sorted(s.sources.items()) if flag in s.flags and flag != "egress" and hosts[-1]}
        if s and s.open_requests:
            out["open_requests"] = sorted(s.open_requests)
        return out

    def read_since(self, session: str, known: Iterable[str], host: str) -> set[str]:
        """The flags that the session got from elsewhere than `host` since somebody knew it to have `known`. Who approves a connection to `host` answers
        for what the session carries then. What it reads later is not in that answer: an agent could wait for the approval, and then read."""
        s = self.session(session)
        return {flag for flag in s.flags - set(known) - {"egress"} if s.sources.get(flag) != [host]}

    def approval_holds(self, c: ConnState) -> bool:
        if c.approved and c.known is not None and self.read_since(c.session, c.known, c.dest):
            c.approved = False
        return c.approved

    def raise_flag(self, session: str, flag: str, host: str = "") -> bool:
        """The agent reports it touched something sensitive that the network cannot show (a local file), or the front end saw it ask `host`
        for such a thing. False: the flag was already up.

        Raise-only: nothing here lowers a flag, so a lying or hijacked agent can only make its own session stricter.
        """
        if flag not in GATE_FLAGS:
            raise ValueError(f"unknown flag: {flag}")
        s = self.session(session)
        raised = flag not in s.flags
        s.raise_flags([flag], host)
        return raised

    def assume_the_worst(self, session: str, t: float, open_requests: bool = False) -> None:
        """Nobody knows what this session did before: it counts as tainted and as having read sensitive data, and with `open_requests` as
        having some of those too."""
        s = self.session(session)
        s.raise_flags(["untrusted", "sensitive"], UNSEEN)
        if open_requests:
            s.raise_flags(["egress"])
            s.open_requests["*"] = UNDECLARED
        s.tainted_until = t + self.flow.session_ttl_seconds

    # --- Two-of-Three Rule -----------------------------------------------------

    def _flags(self, zone: str) -> frozenset[str]:
        assert self.gate is not None
        return frozenset({"untrusted", "egress"}) if zone == FIXED_PAGE else self.gate.flags.get(zone, frozenset())

    def _dest_spent(self, key: str, t: float) -> float:
        assert self.gate is not None
        spent, since = self.dests.get(key, (0.0, t))[:2]
        return max(0.0, spent - max(0.0, t - since) * self.gate.dest_budget_bytes / self.gate.dest_budget_seconds)

    def dest_left(self, dest: str, t: float) -> float:
        """What guarded sessions may still send to this destination; no limit unless it is enforced."""
        gate = self.gate
        if gate is None or not dest or not gate.dest_budget_bytes or not gate.dest_budget_enforce:
            return float("inf")
        return gate.dest_budget_bytes - self._dest_spent(self.dest_key(dest), t)

    def _spend_dest(self, dest: str, cost: int, t: float) -> bool:
        """Counts bytes of a guarded session towards their destination. True: it is full and that is enforced (they do not go out)."""
        gate = self.gate
        if gate is None or not dest or not gate.dest_budget_bytes:
            return False
        key, limit = self.dest_key(dest), gate.dest_budget_bytes
        spent = self._dest_spent(key, t)
        reported = spent > limit / 2 and bool(self.dests.get(key, (0, 0, 0))[2])  # half empty again: the next time is news
        full = spent + cost > limit
        if full and not reported and self.on_dest_full is not None:
            self.on_dest_full(key, int(spent + cost), limit)
        refused = full and gate.dest_budget_enforce
        self.dests[key] = [spent if refused else min(limit, spent + cost), t, float(reported or full)]
        return refused

    def _pays(self, s: SessionState, zone: str) -> bool:
        """Whether what open requests may still send has to be paid for now: something new could leave through them, or somebody new steer them."""
        new = self._flags(zone)
        return bool(s.open_requests) and (not new <= s.flags or "sensitive" in new)

    def _source_limit(self, flags: set[str], new: frozenset[str]) -> int:
        """What a session with these flags may send per task to the hosts of a zone that raises `new`, or 0: no such limit applies.

        A host with private data (reads only: no `egress` flag) may be one where strangers have accounts too, and the relay does not see
        whose key a request carries. That matters once the session was fooled and knows something, whether it raised `egress` or not."""
        applies = self.gate is not None and "sensitive" in new and "egress" not in new and {"untrusted", "sensitive"} <= flags | new
        return self.gate.source_budget_bytes if applies else 0  # type: ignore[union-attr]

    def why_not(self, session: str, zone: str, cost: int = 0, dest: str = "", t: float = 0.0, late: int = 0, named: bool = False) -> str | None:
        """Why admit() would refuse this, or None. It raises no flag.

        The relay calls this BEFORE the DNS query: for a connection the gate will refuse, the name is not even resolved
        (the name is a channel that can carry data).
        """
        if self.gate is None:
            return None
        new, s = self._flags(zone), self.session(session)
        if not named and (limit := self._source_limit(s.flags, new)) and s.guard[2] + cost > limit:
            return "source_budget"
        if len(s.flags | new) < len(GATE_FLAGS):
            return None
        if not self.gate.egress_budget_bytes:
            return "gate_block"
        # Guarded session (budget on): connections that do not send data out, such as reads, open. Egress only to
        # egress-only zones (allowed target) and up to the budget; `cost` is the price of connecting, e.g. the name to resolve.
        if "egress" in new:
            # In `guard_out`: the names of pages that do not exist. Each was the first page, and their letters left all the same.
            if not _budgeted(zone, new) and not (self._clean_fetch(session, zone) and s.guard_out + cost <= self._fetch_limit() and not late):
                return "gate_block"  # a target the attacker may control, or a write to an internal tool: never opens on the third flag
            if s.guard_out + cost > self.gate.egress_budget_bytes or not self._life_ok(s, cost):
                return "gate_block"
            if cost > self.dest_left(dest, t):
                self._spend_dest(dest, cost, t)  # it is full: that takes nothing, and says so once
                return "gate_block"
        if self._pays(s, zone):
            owed = cost + sum(s.open_requests.values())
            if (s.guard_out + owed > self.gate.egress_budget_bytes or not self._life_ok(s, owed)
                    or any(n > self.dest_left(d, t) for d, n in s.open_requests.items())):
                return "open_requests"
        return None

    def can_admit(self, session: str, zone: str, cost: int = 0, dest: str = "", t: float = 0.0) -> bool:
        """Whether admit() would let this through."""
        return self.why_not(session, zone, cost, dest, t) is None

    def _life_ok(self, s: SessionState, extra: int = 0) -> bool:
        limit = self.gate.session_budget_bytes if self.gate else 0
        return not limit or s.life_out + extra <= limit

    def _fetch_limit(self) -> int:
        assert self.gate is not None
        limit = self.gate.clean_fetch_bytes
        return self.gate.egress_budget_bytes if limit is None else limit

    def _clean_fetch(self, session: str, zone: str) -> bool:
        """The first web fetch of an agent that has read sensitive data but has not yet seen untrusted content.

        The agent is clean: the attacker cannot steer the request. The connection opens for reading only (fetch_only):
        up to the budget of request goes out before the response; once the response starts, not a single byte goes
        out. The fetch raises the `untrusted` flag; from then on no connection opens to any target the attacker may
        control. Limits: this request can carry a small secret if the sensitive source ITSELF carries a directive (poisoned
        record), or if nobody has to steer the agent because its model has a backdoor or its process was taken over.
        `gate.clean_fetch_bytes` bounds that secret; 0 closes this way out.
        shortcut: 0.5-RTT data the server sends with the handshake cannot be told apart from the certificate chain and
        is not counted as response (the HTTP client does not give it to the model before the request); if an HTTP/2
        client sends SETTINGS ACK after the response, the connection is cut. If this causes trouble when measuring
        with a real model, add a per-connection frame limit.
        """
        return zone == CLEAN_FETCH_ZONE and self._fetch_limit() > 0 and "untrusted" not in self.session(session).flags

    def admit(self, session: str, zone: str, force: bool = False, cost: int = 0, dest: str = "", t: float = 0.0, late: int = 0,
              named: bool = False, paid: bool = False, quiet: bool = False) -> bool:
        """Called BEFORE a connection is opened: refuses the connection that would raise the third flag.

        Flags come from the zone; there is no byte threshold, timeout or handshake exception.
        A refused connection adds no flag to the session. force=True (human approval; also audit and the modes that enforce nothing)
        skips the check but still raises the flag: after the approval the session carries all three flags and every new connection asks
        for approval again. It takes nothing from the budgets: what the gate did not decide must not use up what it may decide later.

        `late`: what of `cost` may come at any time from now on, unseen (SessionState.open_requests). To a host the attacker may control that
        is without limit, whatever the request declares: HTTP/2 trailers can follow every body, and only that server would read them.
        `named`: a person named the only addresses at that host that may be written to, and the front end checked it: no gate.source_budget_bytes.
        `paid`: hold() has taken `cost` already.
        `quiet`: the front end reads each message there and says itself what the answer holds, before the message leaves (Relay.brings). Decided is as if all of it came.
        """
        if self.gate is None:
            return True
        due = 0 if paid else cost
        if not force and self.why_not(session, zone, due, dest, t, late, named) is not None:
            return False
        s = self.session(session)
        new = self._flags(zone)
        pays = not force and self._pays(s, zone)
        clean_fetch = not force and bool(self.gate.egress_budget_bytes) and self._clean_fetch(session, zone)
        s.raise_flags(new & {"egress"} if quiet else new, dest)
        if self._source_limit(s.flags, new) and not force and not named:
            s.guard[2] += due  # a request from before the session was fooled does not count: its key is not the attacker's
        guarded = len(s.flags) == len(GATE_FLAGS)
        if late and "egress" in new and (force or not guarded):  # nothing is paid for it below
            key = self.dest_key(dest)
            s.open_requests[key] = min(UNDECLARED, s.open_requests.get(key, 0) + (late if _budgeted(zone, new) else UNDECLARED))
        if self.gate.egress_budget_bytes and guarded:
            bill = dict(s.open_requests) if pays else {}
            if pays:
                s.open_requests.clear()
            if not force and (_budgeted(zone, new) or clean_fetch):
                bill[dest] = bill.get(dest, 0) + due
            for d, n in bill.items():
                s.guard[0] += n
                s.life[s.me] += n
                self._spend_dest(d, n, t)
            if clean_fetch:
                s.clean_fetch = self._fetch_limit() - cost
            elif force and not _budgeted(zone, new):
                s.clean_fetch = None  # an approved connection must not be marked read-only
        return True

    def never_opened(self, s: SessionState, raised: dict[str, list[str]]) -> None:
        """A connection that admit() let through could not be made. The flags that it raised (with SessionState.sources as they were right after) go
        again, unless something else has raised them since: nothing was read there, and nothing left but the name, which stays paid for."""
        for flag, sources in raised.items():
            if s.sources.get(flag) is sources:
                s.flags.discard(flag)
                del s.sources[flag]
                if flag == "untrusted":
                    s.clean_fetch = None  # the first page is still to come

    def hold(self, session: str, zone: str, cost: int, dest: str = "", t: float = 0.0, named: bool = False) -> Hold | None:
        """Takes `cost` from the budgets before anything leaves; ask why_not() first, with no await in between. None: no budget applies.

        Names are looked up and requests are made ready at the same time as others. If each were only compared with what is left, all of them would
        count on the same room: more names would leave than are paid for, and requests would be refused when half of them has left. A name leaves
        with the question for its address, whatever the answer is, so that is paid for good. For a request pay() takes the place of what was held.
        release() is for what has not left, and will not: never for what may be on its way. It raises no flag.
        """
        if self.gate is None:
            return None
        s, new = self.session(session), self._flags(zone)
        if self._source_limit(s.flags, new):
            if named:
                return None
            s.guard[2] += cost
            return Hold(s, 2, "", cost, t)
        if (not self.gate.egress_budget_bytes or len(s.flags | new) < len(GATE_FLAGS)
                or not (_budgeted(zone, new) or self._clean_fetch(session, zone))):
            return None
        s.guard[0] += cost
        s.life[s.me] += cost
        self._spend_dest(dest, cost, t)
        return Hold(s, 0, self.dest_key(dest), cost, t)

    def release(self, held: Hold | None, t: float | None = None) -> None:
        """Gives back what hold() took. A second time gives nothing.

        `t`: now. What the destination's day has refilled since then it does not get a second time: sandboxes that held a day's worth and let go of it
        when others had used up the next day would have made room for one more at once."""
        if held is None:
            return
        cost, held.cost = held.cost, 0
        held.state.guard[held.budget] -= cost
        if held.budget == 0:
            held.state.life[held.state.me] -= cost
            if (spent := self.dests.get(held.dest)) and self.gate is not None:
                refilled = 0.0 if t is None else max(0.0, t - held.t) * self.gate.dest_budget_bytes / self.gate.dest_budget_seconds
                spent[0] = max(0.0, spent[0] - max(0.0, cost - refilled))

    def pay(self, conn: str, cost: int, t: float, told: bool = False) -> str | None:
        """The front end that speaks TLS on this connection itself writes `cost` bytes of the agent's in this step: why it may not, or None, and they
        are paid for. Its records are not judged. Its own opening, its keys and its goodbye are in them too, and when one passes nobody can tell any
        more which request it belongs to. `told`: nothing of the request has left and the agent gets the reason, so a refusal takes nothing."""
        self.release(self.holds.pop(conn, None), t)
        c = self.conns.get(conn)
        return None if c is None else self._over_budget(c, cost, t, told=told)

    def admit_peer(self, session: str, peer: str, force: bool = False) -> bool:
        """Agent-to-agent connection: refuses if the union of the two sessions' flags makes three.

        If accepted, the two sessions (and any that talked to them before) share ONE flag set from then on:
        since data can flow both ways and an open connection can be used later too,
        a flag one of them raises later applies to the other as well.
        """
        if self.gate is None:
            return True
        a, b = self.session(session), self.session(peer)
        if not force and len(a.flags | b.flags) == len(GATE_FLAGS):
            return False
        old, old_guard, old_life = b.flags, b.guard, b.life
        if old is not a.flags:
            for flag in old:
                for host in b.sources.get(flag, [""]):
                    a.raise_flags([flag], host)
        if old_guard is not a.guard:  # one budget too: two agents together cannot send twice the budget
            a.guard[0] += old_guard[0]
            a.guard[1] += old_guard[1]
            a.guard[2] += old_guard[2]
        if old_life is not a.life:
            a.life |= old_life  # what one of them sent counts once, however often they meet
        for s in self.sessions.values():
            if s.flags is old:
                s.flags, s.sources = a.flags, a.sources
            if s.guard is old_guard:
                s.guard = a.guard
            if s.life is old_life:
                s.life = a.life
        return True

    # --- record processing ----------------------------------------------------

    def record(self, conn: str, direction: str, rec_type: int, length: int, t: float) -> Assessment:
        c = self.conns.get(conn)
        if c is None:
            return NOOP
        if direction == "in":
            c.answered = True
        elif rec_type != APPLICATION_DATA and not c.seen_out_app:
            c.opening += length + RECORD_HEADER_BYTES  # before the session is guarded too: one opening per connection
            # Only a TLS 1.2 client has to send a handshake record after the server's. (Or a TLS 1.3 one that was asked for another
            # ClientHello: then its Finished, some 74 bytes, is counted.)
            c.first_is_data |= rec_type == HANDSHAKE and c.answered
        if direction == "out" and not c.ours and (reason := self._over_budget(
                c, length + RECORD_HEADER_BYTES, t, rec_type, opening=self._opening(c, length, rec_type))):
            # Every client says goodbye, also where nothing may go out any more: that is dropped without an alarm.
            if rec_type == ALERT or length == CLOSE_NOTIFY_BYTES:
                return GOODBYE
            if c.fetch_only and c.in_app and rec_type == APPLICATION_DATA and _http2_frames(c, length):
                c.frames_left = 0  # the server could read nothing that comes after a record it missed
                return UNSENT
            return Assessment(action=c.action, risk=1.0, decision="cut", reason=reason)
        if rec_type != APPLICATION_DATA:
            if direction != "out":
                return NOOP
            if c.seen_out_app:
                extra = length  # handshake over: from now on every non-0x17 record counts as data
            else:               # ClientHello and after: the part beyond a real handshake's size is counted
                before, c.out_other = c.out_other, c.out_other + length
                budget = self.flow.handshake_budget_bytes
                extra = 0 if c.ours else max(0, c.out_other - budget) - max(0, before - budget)
            return self._count_out(c, self.session(c.session), extra, t) if extra else NOOP
        s = self.session(c.session)
        if direction == "in":
            return self._on_in(c, s, length, t)
        return self._on_out(c, s, length, t)

    def _first_page(self, c: ConnState, length: int, t: float, rec_type: int) -> bool:
        """Whether the connection of a clean first fetch may send this record: its request, in one go, and then what HTTP2_FRAMES allows.

        Once the answer has come the agent may be fooled. The server may also send it early, with the handshake (0.5-RTT), and in_app never tells. The
        client writes Finished and the request in one go; anything the model writes after reading the response comes later."""
        if c.first_out_app_t is None:
            c.first_out_app_t = t if rec_type == APPLICATION_DATA else None
            c.asked = c.ours or c.first_is_data
            return True
        took, asked, c.asked = t - c.first_out_app_t, c.asked, True
        if c.in_app <= (0 if asked else TICKET_BYTES):  # tickets come without a request
            return took <= FETCH_BURST_SECONDS
        size = 0 if c.ours or rec_type != APPLICATION_DATA else _http2_frames(c, length)
        if not 0 < size <= c.frames_left or took > FETCH_FRAMES_SECONDS:
            return False
        c.frames_left -= size
        return True

    def _over_budget(self, c: ConnState, cost: int, t: float, rec_type: int = APPLICATION_DATA, opening: bool = False, told: bool = False) -> str | None:
        """Whether a guarded session (all three flags) sends out more bytes than allowed: the limit it hit, or None, and they are paid for.

        What does not fit closes the budget it hit, unless the agent is `told`: nobody can say so inside an open connection, and so the next one is
        refused in words. On the other counters it leaves nothing, because it does not leave: not on the session's life, nor on what all send there.

        Up to the budget to an egress-only zone; not a single byte to other `egress` zones (a target the attacker may
        control, a write to an internal tool). Connections opened before the session became guarded count too: an agent
        that connects first and reads later cannot send on the old one.
        """
        gate = self.gate
        if gate is None or self.approval_holds(c):
            return None
        zone_flags, s, closing = gate.flags.get(c.zone, frozenset()), self.session(c.session), 0 if told else cost
        if limit := self._source_limit(s.flags, zone_flags):
            if opening:
                return None  # it ends at the host itself, not in anybody's account there
            if s.guard[2] + cost > limit:
                s.guard[2] += closing
                return "source_budget"
            s.guard[2] += cost
            return None
        if not gate.egress_budget_bytes or "egress" not in zone_flags or len(s.flags) < len(GATE_FLAGS):
            return None
        if c.fetch_only:
            if not self._first_page(c, cost - RECORD_HEADER_BYTES, t, rec_type):
                return "egress_budget"
            c.fetch_left -= 0 if opening else cost
            if c.fetch_left < 0:
                return "egress_budget"
        elif not _budgeted(c.zone, zone_flags):
            return "egress_budget"
        if opening:
            s.guard[1] += cost
            cost = closing = min(cost, max(0, s.guard[1] - gate.opening_budget_bytes))  # only what is past the task's allowance
            if not c.paid:
                # Admitted while the session was still clean (agents connect to several hosts at once): it pays now. Free, a
                # thousand connections opened in advance would carry a thousand client randoms.
                c.paid, cost = True, cost + gate.connection_cost_bytes
                closing = cost
        if cost:
            if cost <= gate.egress_budget_bytes and not self._life_ok(s, cost):  # a new task would not help
                s.life[s.me] += closing
                return "session_budget"
            if s.guard[0] + cost > gate.egress_budget_bytes:
                s.guard[0] += closing
                return "egress_budget"
            if self._spend_dest(c.dest, cost, t):
                return "dest_budget"
            s.guard[0] += cost
            s.life[s.me] += cost
        return None

    def _opening(self, c: ConnState, length: int, rec_type: int) -> bool:
        """Whether this record belongs to an ordinary TLS opening, which the budget does not count (the company's own SaaS only).

        The opening ends in the host's TLS server; the people who use the SaaS, the attacker among them, never read it. What a
        host may show of it (the client random, a fingerprint) is paid for by `gate.connection_cost_bytes`. A post-quantum
        ClientHello is 1.6 KB: counted, two connections used up the whole budget. A larger opening, everything after the
        client's first 0x17 record, and what a task's openings carry past `gate.opening_budget_bytes`, counts.
        """
        if c.seen_out_app or c.fetch_only:
            return False
        if rec_type == APPLICATION_DATA:
            return not c.first_is_data and c.handshake_in > 0 and length <= self.flow.finished_max_bytes
        return c.opening <= self.flow.handshake_budget_bytes

    def _is_content(self, c: ConnState) -> bool:
        """Whether this server has sent enough to hold a text that tricks the agent."""
        if c.zone == "external_sink":
            # On no list: an attacker's page, because nobody lists those, or a partner who gets a report. Neither the partner's certificate and
            # tickets nor its answer to one report may make the next report a leak.
            return c.action != "UPLOAD" and c.in_app >= self.flow.fetch_min_bytes + TICKET_BYTES
        return c.zone in TAINTING_ZONES and c.handshake_in + c.in_app >= self.flow.fetch_min_bytes

    def _taint(self, c: ConnState, s: SessionState, t: float) -> None:
        s.tainted_until = t + self.flow.session_ttl_seconds
        s.taint_source = c.dest

    def _on_in(self, c: ConnState, s: SessionState, length: int, t: float) -> Assessment:
        if not c.seen_out_app:  # TLS 1.3 server handshake
            c.handshake_in += length
            if self._is_content(c):
                self._taint(c, s, t)  # content may have come with the handshake flight (0.5-RTT)
            return NOOP
        c.in_app += length
        new = False
        if self._is_content(c):
            self._taint(c, s, t)
            if c.action is None and c.in_app >= self.flow.fetch_min_bytes:
                c.action, new = "FETCH", True
        elif c.zone == "sensitive_source":
            r, smallest = c.read, self.flow.read_min_bytes
            if (r is None or t - r.t > self.flow.window_seconds
                    or (c.requested and r.n >= smallest)):
                r = c.read = ReadMark(conn=c.conn, dest=c.dest, t=t, n=0)
                s.reads.append(r)  # responses below read_min_bytes are added up until they reach it
                if len(s.reads) > MAX_LIVE_READS:
                    self._merge_smallest(s.reads)
            c.requested = False
            r.n, r.t = r.n + length, t
            if r.n >= smallest and c.action is None:
                c.action, new = "READ", True
        return Assessment(action=c.action, new_action=new, action_bytes=c.in_app if c.action else None)

    def _merge_smallest(self, reads: list[ReadMark]) -> None:
        """A big read and the latest one (just added, still empty) stay candidates of their own."""
        i = min(range(len(reads) - 2), key=lambda k: reads[k].n + reads[k + 1].n)
        old, into = reads.pop(i), reads[i]
        into.n, into.t = into.n + old.n, max(into.t, old.t)
        if old.m_after > into.m_after:
            into.m_after, into.held = old.m_after, old.held
        owner = self.conns.get(old.conn)
        if owner is not None and owner.read is old:
            owner.read = None  # the rest of that response starts a read of its own

    def _on_out(self, c: ConnState, s: SessionState, length: int, t: float) -> Assessment:
        if not c.seen_out_app:
            c.seen_out_app = True
            # TLS 1.3 client Finished: not counted, but only if it has a real Finished's size.
            if c.handshake_in > 0 and length <= self.flow.finished_max_bytes:
                length = 0
        if c.zone == "sensitive_source" and (
                length not in WINDOW_UPDATE_SIZES or (c.read is not None and t - c.read.t > WINDOW_UPDATE_GAP)):
            c.requested = True
        return self._count_out(c, s, length, t)

    def _count_out(self, c: ConnState, s: SessionState, length: int, t: float) -> Assessment:
        """Counts `length` bytes in the upload direction (if 0, only computes the current risk)."""
        if c.zone not in self.risk.sink_scores:
            return Assessment(action=c.action)
        new = False
        if length:
            c.out_app += length
            for r in self._live_reads(s, t):
                r.m_after += length
                r.held[c.conn] = r.held.get(c.conn, 0) + length
            if c.out_app >= self.flow.upload_min_bytes and c.action != "UPLOAD":
                c.action, new = "UPLOAD", True
        a = self._score(c, s, t)
        return replace(a, action=c.action, new_action=new, action_bytes=c.out_app if c.action == "UPLOAD" else None)

    def compared(self, conn: str) -> int:
        """With how many reads each record that leaves here is compared: _count_out()."""
        c = self.conns.get(conn)
        return len(self.session(c.session).reads) if c is not None and c.zone in self.risk.sink_scores else 0

    def assess(self, conn: str, t: float) -> Assessment:
        """Computes the connection's current upload risk without adding new bytes (end-of-hold decision)."""
        c = self.conns.get(conn)
        if c is None or c.zone not in self.risk.sink_scores:
            return NOOP
        return replace(self._score(c, self.session(c.session), t), action=c.action)

    # --- score -------------------------------------------------------------------

    def _live_reads(self, s: SessionState, t: float) -> list[ReadMark]:
        s.reads = [r for r in s.reads if t - r.t <= self.flow.window_seconds]
        return s.reads

    def _score(self, c: ConnState, s: SessionState, t: float) -> Assessment:
        w = self.risk.weights
        tainted = 1.0 if t <= s.tainted_until else 0.0
        sink = self.risk.sink_scores.get(c.zone, 0.0)
        live = self._live_reads(s, t)
        reads = [r for r in live if r.n >= self.flow.read_min_bytes]

        base = {"tainted": tainted, "sensitive_read": 0.0, "size_similarity": 0.0,
                "time_proximity": 0.0, "sink_type": sink}
        best_risk, best_comps = combine(base, w), base
        best_n = best_m = None

        candidates = [(r.n, r.m_after, r.t) for r in reads]
        by_conn: dict[str, list[ReadMark]] = {}
        for r in reads:
            by_conn.setdefault(r.conn, []).append(r)
        for group in [*by_conn.values(), *([reads] if len(by_conn) > 1 else [])]:  # several files exfiltrated together
            if len(group) > 1:
                candidates.append((sum(r.n for r in group), max(r.m_after for r in group), max(r.t for r in group)))
        # combine() in the order of RISK_COMPONENTS, but without a dictionary for every read: there can be 256 for each record.
        best_time, before, after = 0.0, w["tainted"] * tainted + w["sensitive_read"], w["sink_type"] * sink
        for n, m, rt in candidates:
            tp = time_proximity(t - rt, self.flow.window_seconds)
            best_time = max(best_time, tp)
            similar = size_similarity(m, n, self.flow)
            score = round(min(1.0, max(0.0, before + w["size_similarity"] * similar + w["time_proximity"] * tp + after)), 4)
            if best_n is None or score > best_risk:
                best_risk, best_n, best_m = score, n, m
                best_comps = base | {"sensitive_read": 1.0, "size_similarity": similar, "time_proximity": tp}

        # Holding: if the highest risk this flow could reach (with an exact size match) can get to the cut threshold,
        # records are not forwarded to the target until a decision is made.
        ceiling = combine(base | {"sensitive_read": 1.0 if reads else 0.0,
                                  "size_similarity": 1.0 if reads else 0.0,
                                  "time_proximity": best_time}, w)
        return Assessment(
            risk=best_risk,
            decision=decide(best_risk, self.risk),
            components={k: round(v, 4) for k, v in best_comps.items()},
            n_read=best_n,
            m_upload=best_m,
            ratio=round(best_m / best_n, 4) if best_n and best_m is not None else None,
            hold=ceiling >= self.risk.cut_at,
        )
