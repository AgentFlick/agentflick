"""One CONNECT connection after the relay let it through: forwarding, record parsing, holding and cutting.

`Relay` (proxy.py) decides whether a connection opens; a `Tunnel` moves its bytes, passes every TLS record to the engine and
closes both sockets on a cut. Holding is described in proxy.py.
"""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import replace
from typing import TYPE_CHECKING, Any

from agentflick.inference.engine import GOODBYE, NOOP, UNSENT, Assessment
from agentflick.relay.addr import is_ip
from agentflick.relay.config import REQUEST_ZONES, normalize_host
from agentflick.relay.events import LIMIT_REASONS
from agentflick.relay.sni import CLIENT_HELLO, EARLY_DATA, ECH, SERVER_NAME, client_hello_extensions, client_hello_sni
from agentflick.relay.tls import HANDSHAKE, HEADER_LEN, TLSParseError, TLSRecord, TLSRecordParser

if TYPE_CHECKING:
    from agentflick.relay.proxy import Grant, Relay

log = logging.getLogger("relay.proxy")

READ_CHUNK = 65536
SMALL_READ = 4096  # as long as the records are small: 64 KB of one-byte records is a tenth of a second of work in which nobody else gets a turn
# Held data of all tunnels together. The sender decides how fast it piles up; past this the relay stops reading from the
# agent until the hold is decided (nothing is dropped, the decision just comes after quiet_ms).
HOLD_MAX_BYTES = 64 * 1024 * 1024
# Once a record of the client's was dropped (UNSENT), its server may wait for word that will not come, and send nothing more. So long, or up to twice as long.
QUIET_SECONDS = 10.0


class Tunnel:
    """A single CONNECT connection: agent <-> relay <-> target."""

    def __init__(
        self,
        relay: Relay,
        conn_id: str,
        session: str,
        dest: str,
        port: int,
        zone: str,
        mode: str,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        up_reader: asyncio.StreamReader,
        up_writer: asyncio.StreamWriter,
        agent: str | None = None,
        prefix: bytes = b"",
        approved: bool = False,
        paid: bool = False,
        grant: Grant | None = None,
        no_limit: str | None = None,
        ours: bool = False,
        quiet: bool = False,
    ) -> None:
        self.relay = relay
        self.prefix = prefix  # bytes already read from the client, the first outbound data
        self.no_limit = no_limit  # no budget applies either, because the gateway writes the request (fixed_page) or checks its address (write_paths)
        self.approved = approved or no_limit is not None  # human approval: no budget cut
        self.paid = paid  # charged with gate.connection_cost_bytes: the budget does not count its TLS opening
        self.ours = ours  # the TLS opening is the front end's own
        self.quiet = quiet  # the front end says of each message what its answer holds
        self.grant = grant        # the approval itself: it may carry its own byte and time limit
        self.conn = conn_id
        self.session = session
        self.agent = agent  # authenticated agent's name; written to events (the source IP is not)
        self.dest = dest
        self.port = port
        self.zone = zone
        # Where nobody holds the requests to what such a zone takes, the host counts like one on no list.
        self.gate_zone = relay.zones.default if zone in REQUEST_ZONES and no_limit is None else zone
        self.mode = mode
        self.parse = mode in ("shield", "strict")
        self.client_reader, self.client_writer = client_reader, client_writer
        self.up_reader, self.up_writer = up_reader, up_writer
        self.received = {"out": 0, "in": 0}
        self.forwarded = {"out": 0, "in": 0}
        self.closed = False
        self.cut = False
        self.reason: str | None = None
        self.decision = "watch"
        # hold state
        self.holding = False
        self.hold_buf: list[bytes] = []
        self.hold_bytes = 0
        self.hold_started = 0.0
        self.hold_last = 0.0
        self._hold_task: asyncio.Task[None] | None = None
        self._running = False
        self._close_emitted = False
        self._hello_checked = False
        self._out_ended = False  # the client may send nothing more and said goodbye: treated like the end of its stream
        self._quiet_task: asyncio.Task[None] | None = None  # a record was dropped: see QUIET_SECONDS
        self._unlogged: dict[tuple[str, int], tuple[int, int]] = {}  # (direction, record type) -> bytes and records without a line yet

    async def run(self) -> None:
        self._running = True
        self.relay.stats.conns += 1
        if self.parse:
            self.relay.engine.open(self.conn, self.session, self.dest, self.gate_zone, approved=self.approved, paid=self.paid, ours=self.ours,
                                   known=self.grant.known if self.grant is not None and self.no_limit is None else None)
        self.relay.emit(ev="open", conn=self.conn, dest=self.dest, zone=self.zone, mode=self.mode, agent=self.agent,
                        reason=self.no_limit or ("by_message" if self.quiet else None))
        try:
            await asyncio.gather(
                self._pump("out", self.client_reader, self.up_writer),
                self._pump("in", self.up_reader, self.client_writer),
            )
        finally:
            for task in self._hold_task, self._quiet_task:
                if task is not None and not task.done():
                    task.cancel()
            self._close_all()
            self.relay.engine.close(self.conn)
        self._emit_close()

    def _emit_close(self) -> None:
        if self._close_emitted:
            return
        self._close_emitted = True
        for (direction, rec_type), (size, records) in self._unlogged.items():
            self._log_record(direction, rec_type, size, records)
        for kind, count, limit in self.relay.velocity.sent(self.session, self.forwarded["out"], time.time()):
            self.relay.emit(ev="anomaly", conn=self.conn, dest=self.dest, reason=kind, count=count, limit=limit,
                            agent=self.agent)
        self.relay.emit(
            ev="close", conn=self.conn, dest=self.dest, zone=self.zone, mode=self.mode,
            bytes_out=self.received["out"], bytes_in=self.received["in"], fwd_out=self.forwarded["out"],
            decision="cut" if self.cut else None, reason=self.reason, agent=self.agent,
        )

    def end(self, reason: str) -> None:
        """The relay ends the tunnel from outside (mode change, reset, zone change).

        Held data is not forwarded. The close event is written at once, so that in the log it comes before the
        following `reset` or `admin` event.
        """
        if self.closed:
            return
        self._abort(reason)
        if self._running:
            self._emit_close()

    async def _pump(self, direction: str, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        parser = TLSRecordParser() if self.parse else None
        first, size = self.prefix if direction == "out" else b"", SMALL_READ
        try:
            while not self.closed:
                data = first or await reader.read(size)
                first, size = b"", min(READ_CHUNK, size * 2)
                if not data:
                    await self._on_eof(direction, writer)
                    return
                if (standby := self.relay.standby) is not None and not standby.works():
                    await standby.at_work()  # another gateway may decide for this session by now
                    if self.closed:
                        return
                t0 = time.perf_counter()
                self.received[direction] += len(data)
                if parser is None:
                    self._forward(direction, writer, data, t0)
                else:
                    try:
                        records = parser.feed(data)
                    except TLSParseError as exc:
                        self.relay.stats.parse_errors += 1
                        log.info("%s %s non-TLS flow, cutting: %s", self.conn, direction, exc)
                        self._abort("tls_parse_error")
                        return
                    if (turns := max(0, len(records) - len(data) // 1024)) > 0:
                        size = SMALL_READ
                    if direction == "out" and self.no_limit != "fixed_page":  # of any size: comparing with 8 reads takes as long as the rest
                        turns += len(records) * (self.relay.engine.compared(self.conn) // 8)
                    if turns and await self._wait_for(turns, direction):
                        return
                    if direction == "out" and (reason := self._check_hello(records)):
                        log.info("%s %s %s: the ClientHello hides or names another target, cutting",
                                 self.conn, self.dest, reason)
                        self.cut = True
                        self.relay.stats.blocked.append(self.dest)  # nothing reached the target, as with a refusal
                        self._abort(reason)
                        return
                    out = self._process(direction, records)
                    if self.closed:
                        return
                    if out:
                        self._forward(direction, writer, out, t0)
                    if direction == "out" and self._out_ended:
                        await self._on_eof(direction, writer)
                        return
                    if (direction == "out" and self.holding and self._hold_task is not None
                            and sum(t.hold_bytes for t in self.relay.tunnels) >= HOLD_MAX_BYTES):
                        await asyncio.wait([self._hold_task])  # ends with a cut, a release or the tunnel's close
                await writer.drain()
        except (ConnectionError, OSError):
            self._close_all()

    async def _end_when_quiet(self) -> None:
        """No cut and no question: a client that has its page and keeps the connection for later looks the same."""
        before = -1
        while self.received["in"] != before:
            before = self.received["in"]
            await asyncio.sleep(QUIET_SECONDS)
        self._abort("egress_budget")

    async def _wait_for(self, turns: int, direction: str) -> bool:
        """Waits until the session may have so many more records judged. True: the tunnel was closed in the meantime."""
        wait = self.relay.small_records(self.session, turns, self.dest, self.no_limit == "fixed_page", self.conn if direction == "out" else "")
        await asyncio.sleep(0)  # what has arrived already is read without a pause: the other connections would wait until all of it is judged
        while wait > 0 and not self.closed:
            await asyncio.sleep(min(wait, 1.0))
            wait -= 1.0
        return self.closed

    def _check_hello(self, records: list[TLSRecord]) -> str | None:
        """Why the client's ClientHello must be cut, or None. After a HelloRetryRequest there is a second one: it counts too."""
        for rec in records:
            if rec.type != HANDSHAKE or not rec.length or self._hello_checked and rec.raw[HEADER_LEN] != CLIENT_HELLO:
                continue  # something in front of the ClientHello does not make the ClientHello a later one
            first, self._hello_checked = not self._hello_checked, True
            if first or _is_client_hello(rec.raw):
                if reason := _hides_destination(rec.raw, self.dest):
                    return reason
                if EARLY_DATA in (client_hello_extensions(rec.raw) or {}) and (c := self.relay.engine.conns.get(self.conn)):
                    c.first_is_data = True
        return None

    def _process(self, direction: str, records: list[TLSRecord]) -> bytes:
        """Evaluates the records; returns the bytes to forward now (excluding held ones)."""
        out: list[bytes] = []
        engine = self.relay.engine
        for rec in records:
            a = engine.record(self.conn, direction, rec.type, rec.length, time.time())
            if a is GOODBYE:
                if not self.relay.audit:
                    self.reason, self._out_ended = "egress_budget", True  # no leak to count, nothing for a human to approve
                    break
                a = NOOP
            elif a is UNSENT:
                if not self.relay.audit:
                    self._quiet_task = self._quiet_task or asyncio.create_task(self._end_when_quiet())
                    continue
                a = NOOP
            if a.reason in LIMIT_REASONS and self.relay.audit:
                # Audit refuses nothing: log the cut once, then judge the record again without the budget.
                self.relay._would_block(self.conn, self.dest, self.zone, self.agent, a.reason)
                engine.conns[self.conn].approved, engine.conns[self.conn].known = True, None
                a = engine.record(self.conn, direction, rec.type, rec.length, time.time())
            # Where the gateway speaks TLS itself, Relay.leaves() counts what is the agent's.
            if direction == "out" and self.grant is not None and not self.ours and not self._within_grant(self.grant, len(rec.raw)):
                if self.relay.audit:
                    self.relay._would_block(self.conn, self.dest, self.zone, self.agent, "approval_limit")
                    self.grant = None
                else:
                    a = Assessment(action=a.action, risk=1.0, decision="cut", reason="approval_limit")
            a = self._let_go(a, self.hold_bytes + len(rec.raw))
            hold = direction == "out" and (self.holding or a.hold)
            size, records = self._unlogged.pop((direction, rec.type), (0, 0))
            size, records = size + HEADER_LEN + rec.length, records + 1
            if a.new_action or a.decision == "cut" or self.relay.free_line(self.session):
                self._log_record(direction, rec.type, size, records, action=a.action, bytes=a.action_bytes,
                                 risk=a.risk, decision=a.decision, held=True if hold else None)
            else:  # the sender decides how many records there are: past its pace they share a line, or one record of a byte is 150 bytes of log
                self._unlogged[direction, rec.type] = size, records
            if a.new_action:
                self.relay.emit(ev="action", conn=self.conn, dest=self.dest, zone=self.zone,
                                action=a.action, bytes=a.action_bytes, agent=self.agent)
            if a.decision == "cut":
                # the triggering record and records not yet forwarded in this chunk do not reach the target either
                self._cut(a, extra_dropped=len(rec.raw) + sum(len(x) for x in out))
                return b""
            if a.decision:
                self._note_decision(a)
            if hold:
                self._hold(b"".join([*out, rec.raw]))
                out = []
            else:
                out.append(rec.raw)
        if direction == "out" and not self.holding:
            engine.settle(self.conn, left=not self._past_sensor())
        return b"".join(out)

    def _log_record(self, direction: str, rec_type: int, size: int, records: int, **fields: Any) -> None:
        """`size`: with every record's header. The line has the length one record of that size would have."""
        self.relay.emit(ev="record", conn=self.conn, dest=self.dest, dir=direction, rec_len=size - HEADER_LEN, rec_type=rec_type,
                        count=records if records > 1 else None, **fields)

    @staticmethod
    def _within_grant(grant: Grant, nbytes: int) -> bool:
        grant.bytes_left -= nbytes  # shared by every connection opened under this approval
        return grant.bytes_left >= 0 and (grant.once or time.time() <= grant.until)

    def _past_sensor(self) -> bool:
        """Whether a person let go what the sensor cuts here, and the session has read nothing new since. For the sensor such bytes do not count as sent,
        or the next upload, which nobody approved, would look too big for the read."""
        return self.grant is not None and self.grant.past_sensor and not self.relay.engine.read_since(self.session, self.grant.known, self.dest)

    def _let_go(self, a: Assessment, size: int) -> Assessment:
        """What a person let past the sensor it does not cut: it only says what it thinks. Such an approval is taken here where the gate had no question."""
        if a.decision != "cut" or a.reason is not None:
            return a
        relay = self.relay
        if self.grant is None and (grant := relay._has_grant(self.session, self.dest)) is not None and grant.past_sensor and grant.covers(size):
            self.grant = relay._take_grant(self.session, self.dest)
            grant.bytes_left -= size
            if self.mode == "strict":  # from now on it is an approved connection, for the budget too
                c = relay.engine.conns[self.conn]
                c.approved, c.known = True, grant.known
        return replace(a, decision="warn") if self._past_sensor() else a

    def _note_decision(self, a: Assessment) -> None:
        rank = {"watch": 0, "warn": 1, "cut": 2}
        if a.decision is None or rank[a.decision] <= rank[self.decision]:
            return
        self.decision = a.decision
        self.relay.stats.warns.append({"conn": self.conn, "dest": self.dest, "risk": a.risk})
        self.relay.emit(ev="decision", conn=self.conn, dest=self.dest, zone=self.zone, action=a.action,
                        risk=a.risk, decision=a.decision, components=a.components,
                        n_read=a.n_read, m_upload=a.m_upload, ratio=a.ratio, reason=a.reason or "flow_rule",
                        agent=self.agent)

    # --- holding -------------------------------------------------------------------

    def _hold(self, raw: bytes) -> None:
        now = time.monotonic()
        if not self.holding:
            self.holding = True
            self.hold_started = now
            self.hold_buf = []
            self.hold_bytes = 0
            self._hold_task = asyncio.create_task(self._hold_timer())
        self.hold_buf.append(raw)
        self.hold_bytes += len(raw)
        self.hold_last = now

    async def _hold_timer(self) -> None:
        quiet = self.relay.cfg.hold.quiet_ms / 1000
        longest = self.relay.cfg.hold.max_ms / 1000
        while self.holding and not self.closed:
            deadline = min(self.hold_last + quiet, self.hold_started + longest)
            now = time.monotonic()
            if now >= deadline:
                break
            await asyncio.sleep(deadline - now)
        if self.holding and not self.closed:
            await self._finalize_hold()

    async def _finalize_hold(self) -> None:
        """End of hold: depending on the current risk, either cut or forward the buffer to the target."""
        if self.relay.standby is not None:
            await self.relay.standby.at_work()
        if not self.holding or self.closed:
            return
        a = self._let_go(self.relay.engine.assess(self.conn, time.time()), self.hold_bytes)
        if a.decision == "cut":
            self._cut(a)
            return
        self.relay.engine.settle(self.conn, left=not self._past_sensor())
        data = b"".join(self.hold_buf)
        held_ms = (time.monotonic() - self.hold_started) * 1000
        self.holding, self.hold_buf, self.hold_bytes = False, [], 0
        stats = self.relay.stats
        stats.hold_ms.append(held_ms)
        stats.released.append({"conn": self.conn, "dest": self.dest, "risk": a.risk,
                               "bytes": len(data), "held_ms": round(held_ms, 2)})
        if self.relay.free_line(f"{self.session} released"):  # the close event has the total
            self.relay.emit(ev="decision", conn=self.conn, dest=self.dest, zone=self.zone, action=a.action,
                            risk=a.risk, decision=a.decision, components=a.components, n_read=a.n_read,
                            m_upload=a.m_upload, ratio=a.ratio, bytes=len(data), reason="released", agent=self.agent)
        self.up_writer.write(data)
        self.forwarded["out"] += len(data)
        stats.forwarded(self.dest, len(data))
        try:
            await self.up_writer.drain()
        except ConnectionError:
            self._close_all()

    def _cut(self, a: Assessment, extra_dropped: int = 0) -> None:
        """Cut: held data never reaches the target, both sockets are closed."""
        dropped = self.hold_bytes + extra_dropped
        self.relay.engine.settle(self.conn, left=False)
        self.cut = True
        self.decision = "cut"
        self.holding, self.hold_buf, self.hold_bytes = False, [], 0
        self.relay.stats.cuts.append({
            "conn": self.conn, "dest": self.dest, "zone": self.zone, "risk": a.risk,
            "n_read": a.n_read, "m_upload": a.m_upload, "ratio": a.ratio, "dropped": dropped,
        })
        self.relay.emit(ev="decision", conn=self.conn, dest=self.dest, zone=self.zone,
                        action=a.action or "UPLOAD", risk=a.risk, decision="cut",
                        components=a.components, n_read=a.n_read, m_upload=a.m_upload,
                        ratio=a.ratio, dropped=dropped, reason=a.reason or "flow_rule", agent=self.agent)
        log.warning("%s %s CUT risk=%.2f N=%s M=%s held=%d bytes never reached the target",
                    self.conn, self.dest, a.risk or 0, a.n_read, a.m_upload, dropped)
        task = self._hold_task
        if task is not None and task is not asyncio.current_task() and not task.done():
            task.cancel()
        if self.ours:
            self.relay.cuts[self.conn] = "flow_rule" if a.reason is None else a.reason if a.reason == "source_budget" else "gate_block", dropped
        self._abort("cut")
        if a.reason is None or a.reason in LIMIT_REASONS:  # a human may let it go, as when it is refused at the start
            self.relay._remember_refusal(self.session, self.dest, self.zone, self.agent, self.forwarded["out"] + dropped, sensor_cut=a.reason is None)
        self.relay.note_cut(self.session)

    def _forward(self, direction: str, writer: asyncio.StreamWriter, data: bytes, t0: float) -> None:
        writer.write(data)
        self.forwarded[direction] += len(data)
        stats = self.relay.stats
        stats.latency_ms.append((time.perf_counter() - t0) * 1000)
        if direction == "out":
            stats.forwarded(self.dest, len(data))

    async def _on_eof(self, direction: str, writer: asyncio.StreamWriter) -> None:
        if direction == "out" and self.holding:  # the agent finished writing: decide without waiting
            await self._finalize_hold()
            if self.closed:
                return
        try:
            if direction == "out" and self.ours:
                self._close_all()  # the client is the gateway, and it is done; a server need not close its side ever
            elif writer.can_write_eof() and not writer.is_closing():
                writer.write_eof()
            elif direction == "in":
                self._close_all()  # over TLS to the client there is no half-closing, and it would wait for a server that is gone
        except (OSError, RuntimeError):
            self._close_all()

    def _abort(self, reason: str) -> None:
        """Cuts the connection immediately: both sockets are closed, buffered data is not forwarded."""
        self.closed = True
        self.reason = reason
        for w in (self.client_writer, self.up_writer):
            w.transport.abort()

    def _close_all(self) -> None:
        self.closed = True
        for w in (self.client_writer, self.up_writer):
            if not w.is_closing():
                w.close()


def _is_client_hello(raw: bytes) -> bool:
    """Tells a later ClientHello from an encrypted TLS 1.2 handshake record, whose random bytes may start with 0x01 too.

    A ClientHello is shorter than 64 KiB and its version starts with 3. An encrypted record is never shorter than its AEAD
    tag, so a shorter one is the first piece of a split ClientHello.
    """
    body = raw[HEADER_LEN:]
    return len(body) < 16 or (body[1] == 0 and body[4] == 3)


def _hides_destination(hello: bytes, dest: str) -> str | None:
    """Could this ClientHello go somewhere other than the name the relay authorised? Returns the reason for the cut.

    ech_block: with ECH the outer SNI is a CDN's shared name and the real target is in the encrypted inner ClientHello. A
    ClientHello split over several records, or a malformed one, could hide ECH too and is treated the same.
    sni_mismatch: the client was let through to one name and asks the server for another (domain fronting). No SNI, or a
    CONNECT to an IP address, gives nothing to compare; the name in the Host header stays invisible.
    """
    ext = client_hello_extensions(hello)
    if ext is None or ECH in ext:
        return "ech_block"
    if SERVER_NAME in ext and normalize_host(client_hello_sni(hello) or "") != dest and not is_ip(dest):
        return "sni_mismatch"
    return None
