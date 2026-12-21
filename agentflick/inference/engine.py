"""Action inference and the information-flow rule.

The input is TLS record metadata only: connection, direction, record type, record length, time.
Connections are labelled by the target's zone:

    FETCH          : a response was received from an untrusted_content target  -> the session becomes tainted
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

from dataclasses import dataclass, field, replace

from agentflick.inference.params import GATE_FLAGS, FlowParams, GateParams, RiskParams
from agentflick.inference.risk import combine, decide, size_similarity, time_proximity

APPLICATION_DATA = 0x17
RECORD_HEADER_BYTES = 5  # counted in the budget: empty records can carry data in their number, type and version
PURE_EGRESS = frozenset({"egress"})  # allowed target: egress, but to a place the attacker cannot be (allowed)
CLEAN_FETCH_ZONE = "untrusted_content"  # the only zone a clean first fetch may open (not external_sink)
SHARED_SAAS = "shared_saas"  # allowed SaaS others also write to: its content taints like a web page, egress gets the budget like `allowed`
TAINTING_ZONES = frozenset({"untrusted_content", SHARED_SAAS})
NEG_INF = float("-inf")


@dataclass
class ReadMark:
    conn: str
    dest: str
    t: float       # time of the read's last record
    n: int         # total bytes read (N)
    m_after: int = 0  # total bytes sent to upload targets after this read (M)


@dataclass
class SessionState:
    tainted_until: float = NEG_INF
    taint_source: str | None = None
    reads: list[ReadMark] = field(default_factory=list)
    flags: set[str] = field(default_factory=set)  # Two-of-Three Rule flags; only reset() lowers them
    # bytes sent to allowed targets in a guarded session (gate.egress_budget_bytes); shared via admit_peer like flags
    guard: list[int] = field(default_factory=lambda: [0])
    # guarded bytes over the session's whole life (gate.session_budget_bytes); survives end_task, shared like guard
    life: list[int] = field(default_factory=lambda: [0])
    clean_fetch: bool = False  # admit() allowed a clean first fetch; open() marks the next untrusted_content connection

    @property
    def guard_out(self) -> int:
        return self.guard[0]

    @property
    def life_out(self) -> int:
        return self.life[0]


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
    fetch_only: bool = False  # clean first fetch: up to the budget of request until the response arrives, then not a single byte
    first_out_app_t: float | None = None  # fetch_only: when the client's first 0x17 record (Finished) arrived
    approved: bool = False  # a human approved this connection: no budget cut applies


@dataclass(frozen=True, slots=True)
class Assessment:
    action: str | None = None        # the connection's current action label
    new_action: bool = False         # whether the label was set by this record
    action_bytes: int | None = None  # total bytes the label rests on
    risk: float | None = None        # only for records in the upload direction
    decision: str | None = None
    components: dict[str, float] | None = None
    n_read: int | None = None
    m_upload: int | None = None
    ratio: float | None = None
    hold: bool = False               # whether this record must be held until a decision is made
    reason: str | None = None        # reason for the cut; None: the information-flow rule


NOOP = Assessment()


# Outgoing records of these sizes on a sensitive source's connection are not a new request: 1-3 HTTP/2 WINDOW_UPDATE frames
# (13 bytes each) + the AEAD overhead (16 or 24 in TLS 1.2, 17 in TLS 1.3). Clients send them in the middle of one response.
# shortcut: a request of such a size sent within WINDOW_UPDATE_GAP of the response is missed; like padding the upload, that takes
# a hand-made client. The gate does not depend on sizes.
WINDOW_UPDATE_SIZES = frozenset(13 * frames + overhead for frames in (1, 2, 3) for overhead in (16, 17, 24))
WINDOW_UPDATE_GAP = 0.5  # seconds since the last response bytes; later than this any record is a request
MAX_LIVE_READS = 256  # per session (the agent sets the number); past this the two smallest neighbours become one

# On a read-only connection, the window in which the client writes Finished + the request; outgoing bytes after it are cut.
FETCH_BURST_SECONDS = 0.5


def _budgeted(zone: str, flags: frozenset[str]) -> bool:
    """Egress targets a guarded session may still send to, within the budget: the company's own SaaS, not the attacker's server."""
    return flags == PURE_EGRESS or zone == SHARED_SAAS


class Engine:
    def __init__(self, flow: FlowParams, risk: RiskParams, gate: GateParams | None = None) -> None:
        self.flow = flow
        self.risk = risk
        self.gate = gate
        self.sessions: dict[str, SessionState] = {}
        self.conns: dict[str, ConnState] = {}

    # --- lifecycle ---------------------------------------------------------

    def open(self, conn: str, session: str, dest: str, zone: str, approved: bool = False) -> None:
        c = self.conns[conn] = ConnState(conn=conn, session=session, dest=dest, zone=zone, approved=approved)
        s = self.sessions.get(session)
        if not approved and s is not None and s.clean_fetch and zone == CLEAN_FETCH_ZONE:
            s.clean_fetch, c.fetch_only = False, True

    def close(self, conn: str) -> None:
        self.conns.pop(conn, None)

    def reset(self) -> None:
        self.sessions.clear()
        for c in self.conns.values():
            c.read = None

    def end_task(self, key: str, clean: bool = False) -> None:
        """End of task: the session's flags, reads and budget are reset; links between agents are cut.

        Taint is sticky: the agent's context or memory may carry the injection (`untrusted`) and a secret it read
        (`sensitive`) into the next task; these two flags stay, only `egress` and the budget are reset.
        clean=True is the declaration of an orchestrator that wiped the agent's context and memory: the flags go too.
        Linked sessions keep the old set; this session gets a new one.
        """
        old = self.sessions.pop(key, None)
        if old is None:
            return
        for c in self.conns.values():
            if c.session == key:
                c.read = None
        new = self.session(key)
        new.life = old.life  # the lifetime budget is never reset by a claim
        if not clean:
            new.flags |= old.flags & {"untrusted", "sensitive"}

    def forget(self, key: str) -> None:
        """The agent really restarted (new instance): everything about the session goes, the lifetime budget too."""
        self.end_task(key, clean=True)
        s = self.sessions.get(key)
        if s is not None:
            s.life = [0]

    def dump(self) -> dict[str, dict[str, object]]:
        """The sessions as plain data, to survive a restart of the relay. Linked agents share objects, so those get a number.

        shortcut: reads are not kept, so the size sensor forgets the last `window_seconds`; the gate's flags and budgets are.
        """
        return {key: {"flags": sorted(s.flags), "guard": s.guard_out, "life": s.life_out,
                      "shared": [id(s.flags), id(s.guard), id(s.life)],
                      "tainted_until": s.tainted_until if s.tainted_until > NEG_INF else None}
                for key, s in self.sessions.items()}

    def load(self, data: dict[str, dict[str, object]]) -> None:
        shared: dict[tuple[int, int], object] = {}
        for key, d in data.items():
            flags, guard, life = d["shared"]
            self.sessions[key] = SessionState(
                flags=shared.setdefault((0, flags), {str(f) for f in d["flags"]} | (self.gate.initial if self.gate else set())),
                guard=shared.setdefault((1, guard), [int(d["guard"])]), life=shared.setdefault((2, life), [int(d["life"])]),
                tainted_until=NEG_INF if d["tainted_until"] is None else float(d["tainted_until"]))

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
        return out

    def raise_flag(self, session: str, flag: str) -> None:
        """The agent reports it touched something sensitive that the network cannot show (a local file).

        Raise-only: nothing here lowers a flag, so a lying or hijacked agent can only make its own session stricter.
        """
        if flag not in GATE_FLAGS:
            raise ValueError(f"unknown flag: {flag}")
        self.session(session).flags.add(flag)

    def assume_the_worst(self, session: str, t: float) -> None:
        """Nobody knows what this session did before: it counts as tainted and as having read sensitive data."""
        s = self.session(session)
        s.flags |= {"untrusted", "sensitive"}
        s.tainted_until = t + self.flow.session_ttl_seconds

    # --- Two-of-Three Rule -----------------------------------------------------

    def can_admit(self, session: str, zone: str, cost: int = 0) -> bool:
        """The same check as admit(), without raising flags.

        The relay calls this BEFORE the DNS query: for a connection the gate will refuse, the name is not even resolved
        (the name is a channel that can carry data).
        """
        if self.gate is None:
            return True
        new = self.gate.flags.get(zone, frozenset())
        flags = self.session(session).flags | new
        if len(flags) < len(GATE_FLAGS):
            return True
        if not self.gate.egress_budget_bytes:
            return False
        # Guarded session (budget on): connections that do not send data out, such as reads, open. Egress only to
        # egress-only zones (allowed target) and up to the budget; `cost` is the price of connecting, e.g. the name to resolve.
        if "egress" not in new:
            return True
        if not _budgeted(zone, new) and not self._clean_fetch(session, zone):
            return False  # a target the attacker may control, or a write to an internal tool: never opens on the third flag
        s = self.session(session)
        return s.guard_out + cost <= self.gate.egress_budget_bytes and self._life_ok(s, cost)

    def _life_ok(self, s: SessionState, extra: int = 0) -> bool:
        limit = self.gate.session_budget_bytes if self.gate else 0
        return not limit or s.life_out + extra <= limit

    def _clean_fetch(self, session: str, zone: str) -> bool:
        """The first web fetch of an agent that has read sensitive data but has not yet seen untrusted content.

        The agent is clean: the attacker cannot steer the request. The connection opens for reading only (fetch_only):
        up to the budget of request goes out before the response; once the response starts, not a single byte goes
        out. The fetch raises the `untrusted` flag; from then on no connection opens to any target the attacker may
        control. Limit: if the sensitive source ITSELF carries a directive (poisoned record), this request can carry a
        small secret.
        shortcut: 0.5-RTT data the server sends with the handshake cannot be told apart from the certificate chain and
        is not counted as response (the HTTP client does not give it to the model before the request); if an HTTP/2
        client sends SETTINGS ACK after the response, the connection is cut. If this causes trouble when measuring
        with a real model, add a per-connection frame limit.
        """
        return zone == CLEAN_FETCH_ZONE and "untrusted" not in self.session(session).flags

    def admit(self, session: str, zone: str, force: bool = False, cost: int = 0) -> bool:
        """Called BEFORE a connection is opened: refuses the connection that would raise the third flag.

        Flags come from the zone; there is no byte threshold, timeout or handshake exception.
        A refused connection adds no flag to the session. force=True (human approval) skips the check but still raises
        the flag: after the approval the session carries all three flags and every new connection asks for approval again.
        """
        if self.gate is None:
            return True
        if not force and not self.can_admit(session, zone, cost):
            return False
        s = self.session(session)
        new = self.gate.flags.get(zone, frozenset())
        clean_fetch = not force and bool(self.gate.egress_budget_bytes) and self._clean_fetch(session, zone)
        s.flags |= new  # in place: sessions linked by admit_peer share the same set
        if self.gate.egress_budget_bytes and len(s.flags) == len(GATE_FLAGS):
            if _budgeted(zone, new):
                s.guard[0] += cost
                s.life[0] += cost
            elif clean_fetch:
                s.guard[0] += cost
                s.life[0] += cost
                s.clean_fetch = True
            elif force:
                s.clean_fetch = False  # an approved connection must not be marked read-only
        return True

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
        a.flags |= old
        if old_guard is not a.guard:  # one budget too: two agents together cannot send twice the budget
            a.guard[0] += old_guard[0]
        if old_life is not a.life:
            a.life[0] += old_life[0]
        for s in self.sessions.values():
            if s.flags is old:
                s.flags = a.flags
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
        if direction == "out" and self._over_budget(c, length, rec_type, t):
            s = self.session(c.session)
            reason = "session_budget" if not self._life_ok(s) else "egress_budget"
            return Assessment(action=c.action, risk=1.0, decision="cut", reason=reason)
        if rec_type != APPLICATION_DATA:
            if direction != "out":
                return NOOP
            if c.seen_out_app:
                extra = length  # handshake over: from now on every non-0x17 record counts as data
            else:               # ClientHello and after: the part beyond a real handshake's size is counted
                before, c.out_other = c.out_other, c.out_other + length
                budget = self.flow.handshake_budget_bytes
                extra = max(0, c.out_other - budget) - max(0, before - budget)
            return self._count_out(c, self.session(c.session), extra, t) if extra else NOOP
        s = self.session(c.session)
        if direction == "in":
            return self._on_in(c, s, length, t)
        return self._on_out(c, s, length, t)

    def _over_budget(self, c: ConnState, length: int, rec_type: int = APPLICATION_DATA, t: float = 0.0) -> bool:
        """Whether a guarded session (all three flags) sends out more bytes than allowed.

        Up to the budget to an egress-only zone; not a single byte to other `egress` zones (a target the attacker may
        control, a write to an internal tool). The record type is ignored: there is no handshake exemption here,
        otherwise fake handshake records could get a little more out on every connection. Connections opened before
        the session became guarded count too: an agent that connects first and reads later cannot send on the old one.
        """
        gate = self.gate
        zone_flags = gate.flags.get(c.zone, frozenset()) if gate else frozenset()
        if gate is None or not gate.egress_budget_bytes or "egress" not in zone_flags or c.approved:
            return False
        s = self.session(c.session)
        if len(s.flags) < len(GATE_FLAGS):
            return False
        if c.fetch_only:
            if c.in_app:
                return True  # the response came: the agent is now tainted, not a single byte goes out on this connection
            if rec_type == APPLICATION_DATA and c.first_out_app_t is None:
                c.first_out_app_t = t
            elif c.first_out_app_t is not None and t - c.first_out_app_t > FETCH_BURST_SECONDS:
                # The server may send the response early with the handshake (0.5-RTT) and never raise in_app. The client
                # writes Finished and the request in one go; anything the model writes after reading the response comes later.
                return True
        elif not _budgeted(c.zone, zone_flags):
            return True
        s.guard[0] += length + RECORD_HEADER_BYTES
        s.life[0] += length + RECORD_HEADER_BYTES
        return s.guard[0] > gate.egress_budget_bytes or not self._life_ok(s)

    def _taint(self, c: ConnState, s: SessionState, t: float) -> None:
        s.tainted_until = t + self.flow.session_ttl_seconds
        s.taint_source = c.dest

    def _on_in(self, c: ConnState, s: SessionState, length: int, t: float) -> Assessment:
        if not c.seen_out_app:  # TLS 1.3 server handshake
            c.handshake_in += length
            if c.zone in TAINTING_ZONES and c.handshake_in >= self.flow.fetch_min_bytes:
                self._taint(c, s, t)  # content may have come with the handshake flight (0.5-RTT)
            return NOOP
        c.in_app += length
        new = False
        if c.zone in TAINTING_ZONES and c.handshake_in + c.in_app >= self.flow.fetch_min_bytes:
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
        into.n, into.t, into.m_after = into.n + old.n, max(into.t, old.t), max(into.m_after, old.m_after)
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
            if c.out_app >= self.flow.upload_min_bytes and c.action != "UPLOAD":
                c.action, new = "UPLOAD", True
        a = self._score(c, s, t)
        return replace(a, action=c.action, new_action=new, action_bytes=c.out_app if c.action == "UPLOAD" else None)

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
        best_time = 0.0
        for n, m, rt in candidates:
            tp = time_proximity(t - rt, self.flow.window_seconds)
            best_time = max(best_time, tp)
            comps = base | {"sensitive_read": 1.0, "size_similarity": size_similarity(m, n, self.flow),
                            "time_proximity": tp}
            score = combine(comps, w)
            if best_n is None or score > best_risk:
                best_risk, best_comps, best_n, best_m = score, comps, n, m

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
