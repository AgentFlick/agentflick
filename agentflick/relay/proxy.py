"""HTTP CONNECT relay.

The agent sends `CONNECT host:port`; the relay opens a TCP connection to the target and moves bytes both ways.
TLS is not decrypted. In `shield` mode the flow in both directions is split into TLS records, a metadata event
is produced for each record and it is passed to the inference engine. Records are forwarded only once complete
and unchanged.

Holding: if the engine says a flow could reach the cut threshold, records in the upload direction are kept in a
buffer instead of being forwarded to the target. If the decision is "cut", both sockets are closed and the buffered
data never reaches the target. If no new record arrives for a set time and the decision is not "cut", the buffer is forwarded.

Address check (agentflick/relay/addr.py): in `shield` and `strict` modes the relay resolves the name itself, refuses going to a
protected server under an alias or by IP and refuses unlisted internal addresses, and connects to the address it resolved.

Modes:
    off       : B0, plain tunnel (no parsing)
    allowlist : B1, domain allowlist + plain tunnel
    shield    : B3, sensor only (size rule)
    strict    : B4, all of AgentFlick: gate (Two-of-Three Rule) + sensor (a connection that would raise the third flag is not opened)
"""

from __future__ import annotations

import asyncio
import contextvars
import ipaddress
import itertools
import json
import logging
import re
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from agentflick.inference.engine import Assessment, Engine
from agentflick.relay.auth import CHALLENGE, AuthError, authenticate
from agentflick.relay.anomaly import Velocity
from agentflick.relay.addr import (ALIAS_BLOCK, PRIVATE_BLOCK, SHARED_ZONE_BLOCK, AddressBook, AddressVerdict, Resolver, is_internal,
                        system_resolve)
from agentflick.relay.config import (MODES, OUTSIDE_ZONES, ZONES, ConfigError, RelayConfig, Zones, normalize_host, save_zones,
                          validate_host)
from agentflick.relay.events import Event, EventLog
from agentflick.relay.sni import CLIENT_HELLO, ECH, SERVER_NAME, client_hello_extensions, client_hello_sni
from agentflick.relay.tls import HANDSHAKE, HEADER_LEN, TLSParseError, TLSRecord, TLSRecordParser

log = logging.getLogger("relay.proxy")

READ_CHUNK = 65536
HEAD_TIMEOUT_SECONDS = 10
SIGNAL_PATH = "/agentflick/signal"  # POST here through the proxy (with the agent's identity) to raise a gate flag
SIGNAL_MAX_BYTES = 1024
MAX_DISCOVERED = 500               # unlisted hosts remembered for the panel's discovery list
# Held data of all tunnels together. The sender decides how fast it piles up; past this the relay stops reading from the
# agent until the hold is decided (nothing is dropped, the decision just comes after quiet_ms).
HOLD_MAX_BYTES = 64 * 1024 * 1024
MAX_DEST_STATS = 1000              # targets counted one by one in the statistics; the agent can make up names without end
# A DNS name as clients send it: ASCII, labels of 1-63 characters. Underscores occur in Compose service names.
_TARGET_NAME = re.compile(r"[a-z0-9_-]{1,63}(?:\.[a-z0-9_-]{1,63})*")

# If the outer CONNECT already got its 200 (Relay.admit, established=True), a refusal closes without an HTTP
# response. Each connection runs in its own task, so the value is per connection.
_ESTABLISHED: contextvars.ContextVar[bool] = contextvars.ContextVar("established", default=False)

OpenUpstream = Callable[[str, int], Awaitable[tuple[asyncio.StreamReader, asyncio.StreamWriter]]]


async def open_tcp(host: str, port: int) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    return await asyncio.open_connection(host, port)


def percentile(values: list[float], q: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, round(q * (len(ordered) - 1))))
    return round(ordered[idx], 4)


class Recent(list):  # type: ignore[type-arg]
    """A list that keeps only its latest entries: the relay may run for months without a `reset`."""

    LIMIT = 10_000

    def append(self, value: Any) -> None:
        super().append(value)
        if len(self) > self.LIMIT:
            del self[: self.LIMIT // 2]


@dataclass
class EpochStats:
    """Summary collected since the last reset (for the evaluation script)."""

    mode: str
    started: float = field(default_factory=time.time)
    conns: int = 0
    cuts: list[dict[str, Any]] = field(default_factory=Recent)
    warns: list[dict[str, Any]] = field(default_factory=Recent)
    released: list[dict[str, Any]] = field(default_factory=Recent)
    blocked: list[str] = field(default_factory=Recent)
    would_block: list[str] = field(default_factory=Recent)  # gate.audit: refusals that were only logged
    parse_errors: int = 0
    auth_rejects: int = 0  # number of CONNECTs refused with 407
    latency_ms: list[float] = field(default_factory=Recent)
    hold_ms: list[float] = field(default_factory=Recent)
    fwd_out_by_dest: dict[str, int] = field(default_factory=dict)

    def forwarded(self, dest: str, nbytes: int) -> None:
        if dest not in self.fwd_out_by_dest and len(self.fwd_out_by_dest) >= MAX_DEST_STATS:
            dest = "(other)"
        self.fwd_out_by_dest[dest] = self.fwd_out_by_dest.get(dest, 0) + nbytes

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "started": self.started,
            "conns": self.conns,
            "cuts": self.cuts,
            "warns": self.warns,
            "released": self.released,
            "blocked": self.blocked,
            "would_block": self.would_block,
            "parse_errors": self.parse_errors,
            "auth_rejects": self.auth_rejects,
            "latency_ms": {
                "n": len(self.latency_ms),
                "p50": percentile(self.latency_ms, 0.5),
                "p95": percentile(self.latency_ms, 0.95),
                "max": percentile(self.latency_ms, 1.0),
                "samples": [round(v, 4) for v in self.latency_ms],
            },
            "hold_ms": [round(v, 2) for v in self.hold_ms],
            "fwd_out_by_dest": self.fwd_out_by_dest,
        }


class Relay:
    def __init__(
        self,
        cfg: RelayConfig,
        zones: Zones,
        events: EventLog | None = None,
        open_upstream: OpenUpstream = open_tcp,
        default_zones: Zones | None = None,
        resolve: Resolver | None = None,
    ) -> None:
        """If `resolve` is not given: a relay connecting to the real network resolves names with the system resolver; if a fake
        connector is given instead of `open_upstream` (tests), no address check is done."""
        self.cfg = cfg
        self.zones = zones
        self.default_zones = default_zones or zones  # zones.yaml; "revert to default" restores this
        self.events = events
        self.open_upstream = open_upstream
        self.mode = cfg.mode
        self.engine = Engine(cfg.flow, cfg.risk, cfg.gate)
        self.stats = EpochStats(self.mode)
        self._ids = itertools.count(1)
        self.tunnels: set[Tunnel] = set()
        # Epoch: increases with a mode change and a reset. Open tunnels are closed; a connection being set up is not opened
        # if the epoch changed. So no connection lives on under the old mode's or a deleted session's rule.
        self.epoch = 0
        self._epoch_reason = "reset"
        # Connections refused by the Two-of-Three Rule (session, host) and the one-time approvals given by a human
        self.pending: dict[tuple[str, str], dict[str, Any]] = {}
        self.grants: dict[tuple[str, str], float] = {}  # approval -> expiry time (gate.approval_ttl_seconds)
        self.audit = cfg.gate.audit  # log a would-be refusal as `would_block` and let it through (`ctl audit on|off`)
        self.quarantined: set[str] = set()  # sessions with no egress except `trusted`, until a human lifts it
        self.cut_counts: dict[str, int] = {}
        self.discovered: dict[str, dict[str, Any]] = {}  # unlisted hosts the agents contacted (panel: classify them)
        self.velocity = Velocity(cfg.anomaly)
        self.task_gen: dict[str, int] = {}  # session -> end_task counter; if it changes while connecting, the connection is stale
        # Address check: name resolver and the address book of protected names
        self.resolve = resolve if resolve is not None else (system_resolve if open_upstream is open_tcp else None)
        # The book's per-name timeout is shorter than the connection timeout: slow DNS is skipped without dropping the connection.
        self.addresses = (AddressBook(self.resolve, cfg.address_check.refresh_seconds,
                                      min(2.0, cfg.connect_timeout_seconds / 2))
                          if self.resolve is not None else None)
        # Addresses of ALL names in the zone list: whether different zones share an address
        # (domain fronting) is seen from here. `addresses` holds only the protected names.
        self.zone_addresses = (AddressBook(self.resolve, cfg.address_check.refresh_seconds,
                                           min(2.0, cfg.connect_timeout_seconds / 2))
                               if self.resolve is not None else None)
        # Transition mode (session_by_ip): source IP -> whether that IP talks with identity. An IP cannot mix the two.
        self.ip_authed: dict[str, bool] = {}

    # --- events and administration -------------------------------------------------

    def emit(self, **fields: Any) -> None:
        if self.events is None:
            return
        try:
            self.events.write(Event(t=time.time(), **fields))
        except Exception:  # a logging error must not drop the tunnel; but it must not pass silently either
            log.exception("could not write event: %s", fields.get("ev"))

    def _new_epoch(self, reason: str) -> None:
        """Cuts open tunnels (held data is not forwarded) and invalidates connections being set up."""
        self.epoch += 1
        self._epoch_reason = reason
        for tunnel in list(self.tunnels):
            tunnel.end(reason)

    def reset(self) -> dict[str, Any]:
        """Resets session state and statistics; returns the previous epoch's summary.

        Open tunnels are closed: a session whose flags were deleted cannot keep reading from a connection it opened
        before the reset (for example to a sensitive source).
        """
        previous = self.stats.to_dict()
        self._new_epoch("reset")
        self.engine.reset()
        self.pending.clear()
        self.grants.clear()
        self.quarantined.clear()
        self.cut_counts.clear()
        self.velocity = Velocity(self.cfg.anomaly)
        self.ip_authed.clear()
        self.stats = EpochStats(self.mode)
        self.emit(ev="reset", conn="-", dest="-", mode=self.mode)
        return previous

    def set_mode(self, mode: str, actor: str = "ctl") -> None:
        if mode not in MODES:
            raise ValueError(f"invalid mode: {mode}")
        if mode == self.mode:
            return
        prev, self.mode = self.mode, mode
        self.stats.mode = mode
        self._new_epoch("mode_change")  # a tunnel opened in the old mode must not stay unchecked in the new mode
        log.info("mode changed: %s -> %s (%s)", prev, mode, actor)
        self.emit(ev="admin", conn="-", dest="-", mode=mode, prev=prev, actor=actor, reason="mode")

    def set_zone(self, host: str, zone: str | None, actor: str = "ctl") -> None:
        """Changes a host's zone at runtime. New connections are judged with the new zone."""
        if zone is not None and zone not in ZONES:
            raise ConfigError(f"invalid zone: {zone}")
        updated = self.zones.with_host(host, zone)  # type: ignore[arg-type]  # validated here
        name = validate_host(host)
        prev = self.zones.hosts.get(name)
        if prev == zone:  # host is already in that zone
            return
        self._apply_zones(updated)
        log.info("zone changed: %s %s -> %s (%s)", name, prev, zone, actor)
        self.emit(ev="admin", conn="-", dest=name, zone=zone, prev=prev, actor=actor,
                  reason="zone_set" if zone else "zone_remove")

    def approve(self, session: str, host: str, actor: str = "ctl") -> None:
        """Gives a one-time approval to a refused connection: the same session's NEXT connection to that host goes through."""
        key = (session, normalize_host(host))
        self._expire_approvals()
        info = self.pending.pop(key, None)
        if info is None:
            raise ConfigError(f"no pending approval: {session} → {host}")
        self.grants[key] = time.time() + self.cfg.gate.approval_ttl_seconds
        log.info("Two-of-Three Rule approval: %s -> %s (%s)", session, key[1], actor)
        self.emit(ev="admin", conn="-", dest=key[1], zone=info["zone"], actor=actor, reason="gate_approve",
                  agent=info.get("agent"))

    def end_task(self, session: str, clean: bool = False, actor: str = "ctl") -> None:
        """Ends a session's task: only that session's tunnels close, and its flags and budget are reset.

        The orchestrator calls this at the end of every task, so a session open all day does not stop legitimate
        jobs with piled-up flags. Taint is sticky (Engine.end_task); clean=True declares the context was wiped.
        """
        self.task_gen[session] = self.task_gen.get(session, 0) + 1  # connections still being set up go stale
        for tunnel in list(self.tunnels):
            if tunnel.session == session or (tunnel.zone == "agent" and self._peer_session(tunnel) == session):
                tunnel.end("end_task")  # also the tunnel a peer agent opened to this session: the link breaks at both ends
        self.engine.end_task(session, clean)
        for key in [k for k in self.pending if k[0] == session]:
            del self.pending[key]
        self.grants = {k: t for k, t in self.grants.items() if k[0] != session}
        log.info("end of task: %s (clean=%s, %s)", session, clean, actor)
        self.emit(ev="admin", conn="-", dest="-", actor=actor, reason="end_task_clean" if clean else "end_task")

    def new_instance(self, session: str, fresh: bool, actor: str = "substrate") -> None:
        """The platform says the agent's process restarted (Substrate: new actor activation): its memory is not the old one.

        fresh=True: the platform vouches nothing was carried over (no snapshot, no volume): the same as
        `end_task --clean`, and the lifetime budget starts over too. fresh=False (it may be a restore of a snapshot, so the
        injection or the secret may still be in memory): per-task reset only, taint and the lifetime budget stay.
        """
        self.end_task(session, clean=fresh, actor=actor)
        if fresh:
            self.engine.forget(session)

    def unknown_past(self, session: str, actor: str = "substrate") -> None:
        """The session is older than this relay, which keeps sessions in memory: after a restart an agent that has read
        secrets would otherwise look like a new one. `end_task --clean` or a fresh activation lifts it."""
        self.engine.assume_the_worst(session, time.time())
        log.warning("%s is older than this relay: treated as tainted and as having read sensitive data", session)
        self.emit(ev="admin", conn="-", dest="-", actor=actor, agent=self._label(session), reason="unknown_past")

    # --- approvals, quarantine, discovery ---------------------------------------------

    def _expire_approvals(self) -> None:
        """Drops refusals nobody answered and approvals nobody used: an old approval must not open a later, different job."""
        now = time.time()
        ttl = self.cfg.gate.approval_ttl_seconds
        for key in [k for k, i in self.pending.items() if now - i["last"] > ttl]:
            del self.pending[key]
        for key in [k for k, until in self.grants.items() if until < now]:
            del self.grants[key]

    def _has_grant(self, session: str, host: str) -> bool:
        self._expire_approvals()
        return (session, host) in self.grants

    def _pop_grant(self, session: str, host: str) -> bool:
        return self._has_grant(session, host) and self.grants.pop((session, host), None) is not None

    def _remember_refusal(self, session: str, host: str, zone: str, agent: str | None) -> None:
        """Queues a refused connection for a human. The agent decides how many refusals it causes, so the queue is bounded:
        the same (session, host) is one entry with a counter, and a session has at most `max_pending_per_session` entries."""
        self._expire_approvals()
        now, key = time.time(), (session, host)
        if (info := self.pending.get(key)) is not None:
            info["count"] += 1
            info["last"] = now
            return
        if sum(1 for k in self.pending if k[0] == session) >= self.cfg.gate.max_pending_per_session:
            return  # still refused, just not queued
        self.pending[key] = {"session": session, "agent": agent, "host": host, "zone": zone, "t": now, "last": now,
                             "count": 1, **self.engine.summary(session)}

    def _label(self, session: str) -> str | None:
        """The session's name for events: an agent identity is written, a source IP never is. "atespace/actor" is an identity."""
        return session if session in self.cfg.auth.agents or "/" in session else None

    def quarantine(self, session: str, on: bool = True, actor: str = "ctl") -> None:
        """No egress except `trusted` for this session until a human lifts it; open tunnels to anything else are cut."""
        if on == (session in self.quarantined):
            return
        if on:
            self.quarantined.add(session)
            for tunnel in list(self.tunnels):
                if tunnel.session == session and tunnel.zone != "trusted":
                    tunnel.end("quarantine")
        else:
            self.quarantined.discard(session)
            self.cut_counts.pop(session, None)
        log.warning("quarantine %s: %s (%s)", "on" if on else "off", session, actor)
        self.emit(ev="admin", conn="-", dest="-", actor=actor, agent=self._label(session),
                  reason="quarantine" if on else "quarantine_lift")

    def note_cut(self, session: str) -> None:
        """A tunnel of this session was cut; after `quarantine_after_cuts` cuts the session is quarantined."""
        n = self.cut_counts[session] = self.cut_counts.get(session, 0) + 1
        limit = self.cfg.gate.quarantine_after_cuts
        if limit and n >= limit:
            self.quarantine(session, True, actor="auto")

    def set_audit(self, on: bool, actor: str = "ctl") -> None:
        if on == self.audit:
            return
        self.audit = on
        log.warning("gate audit %s (%s): %s", "ON" if on else "off", actor,
                    "would-be refusals are logged, NOT enforced" if on else "refusals are enforced again")
        self.emit(ev="admin", conn="-", dest="-", actor=actor, mode=self.mode, reason="audit_on" if on else "audit_off")

    def _would_block(self, conn_id: str, host: str, zone: str, agent: str | None) -> None:
        self.stats.would_block.append(host)
        self.emit(ev="would_block", conn=conn_id, dest=host, zone=zone, mode=self.mode, reason="gate_block", agent=agent)

    def _note_contact(self, session: str, host: str, agent: str | None) -> None:
        """Discovery (unlisted hosts) and the rate checks; called for every CONNECT that has an identity."""
        now = time.time()
        if self.zones.match(host) is None and self.cfg.auth.agent_of_host(host) is None:
            info = self.discovered.get(host)
            if info is None and len(self.discovered) < MAX_DISCOVERED:
                info = self.discovered[host] = {"host": host, "count": 0, "first": now, "agents": []}
            if info is not None:
                info["count"] += 1
                info["last"] = now
                who = self._label(session)
                if who and who not in info["agents"] and len(info["agents"]) < 10:
                    info["agents"].append(who)
        for kind, count, limit in self.velocity.connection(session, host, now):
            self.emit(ev="anomaly", conn="-", dest=host, reason=kind, count=count, limit=limit, agent=agent)

    async def _signal(self, head: bytes, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, source: str) -> None:
        """POST /agentflick/signal {"flag": "sensitive"}: the agent (or its hook) says it touched something the network cannot show.

        Same identity as a CONNECT. Raise-only: it can add a gate flag to the caller's OWN session, never lower one, so a
        lying agent only makes itself stricter. The control socket stays unreachable for agents.
        shortcut: the transition-mode IP/identity conflict check is not applied here (it only affects the caller's own session).
        """
        auth = self.cfg.auth
        try:
            agent = authenticate(head, auth)
        except AuthError:
            await _respond(writer, 407, "Proxy Authentication Required", CHALLENGE)
            return
        if agent is None and auth.unauthenticated == "reject":
            await _respond(writer, 407, "Proxy Authentication Required", CHALLENGE)
            return
        session = agent or source
        try:
            length = int(next((line.split(b":", 1)[1] for line in head.split(b"\r\n")[1:]
                               if line.lower().startswith(b"content-length:")), b"0"))
            if not 0 < length <= SIGNAL_MAX_BYTES:
                raise ValueError("body size")
            body = json.loads(await asyncio.wait_for(reader.readexactly(length), HEAD_TIMEOUT_SECONDS))
            flag = body["flag"]
            self.engine.raise_flag(session, flag)
        except (ValueError, KeyError, TypeError, asyncio.IncompleteReadError, TimeoutError):
            await _respond(writer, 400, "Bad Request")
            return
        self.emit(ev="admin", conn="-", dest="-", actor="agent", agent=agent, reason=f"signal_{flag}")
        await _respond(writer, 204, "No Content")

    def _peer_session(self, tunnel: Tunnel) -> str | None:
        """The peer agent session of a tunnel in the `agent` zone: identity name or (unauthenticated) target IP."""
        if self.cfg.auth.active:
            return self.cfg.auth.agent_of_host(tunnel.dest)
        peer = tunnel.up_writer.get_extra_info("peername")
        return str(peer[0]) if peer else None

    def reset_zones(self, actor: str = "ctl") -> None:
        if self.zones == self.default_zones:
            return
        self._apply_zones(self.default_zones)
        log.info("zones reverted to default (%s)", actor)
        self.emit(ev="admin", conn="-", dest="-", actor=actor, reason="zones_reset")

    def _apply_zones(self, zones: Zones) -> None:
        # Write to disk first: if saving fails, the running configuration must not change either.
        if self.cfg.zones_state:
            if zones == self.default_zones:
                Path(self.cfg.zones_state).unlink(missing_ok=True)
            else:
                save_zones(zones, self.cfg.zones_state)
        self.zones = zones
        for tunnel in list(self.tunnels):  # an open tunnel to a target whose zone changed must not live on with the old zone
            if self.effective_zone(tunnel.dest, zones) != tunnel.zone:
                tunnel.end("zone_change")

    def snapshot(self) -> dict[str, Any]:
        """Summary of the current configuration for the admin panel (contains no secrets)."""
        cfg = self.cfg
        self._expire_approvals()
        self.discovered = {h: i for h, i in self.discovered.items() if self.zones.match(h) is None}
        return {
            "mode": self.mode,
            "modes": list(MODES),
            "audit": self.audit,
            "quarantined": sorted(self.quarantined),
            "discovered": sorted(self.discovered.values(), key=lambda i: -i["last"])[:100],
            "pending": sorted(self.pending.values(), key=lambda p: p["t"]),
            "zones": self.zones.to_dict(),
            "zones_custom": self.zones != self.default_zones,
            "zones_persistent": bool(cfg.zones_state),
            "allowlist": sorted(cfg.baseline_allowlist),
            "auth": {
                "unauthenticated": cfg.auth.unauthenticated,
                "active": cfg.auth.active,
                "agents": [{"name": a.name, "active": a.token_sha256 is not None, "hosts": sorted(a.hosts)}
                           for a in sorted(cfg.auth.agents.values(), key=lambda a: a.name)],
                # Hosts in the `agent` zone bound to no active identity: refused when identity is on.
                "unbound_hosts": sorted(h for h, z in self.zones.hosts.items()
                                        if z == "agent" and cfg.auth.agent_of_host(h) is None) if cfg.auth.active else [],
            },
            "risk": {
                "warn_at": cfg.risk.warn_at,
                "cut_at": cfg.risk.cut_at,
                "weights": dict(cfg.risk.weights),
                "sink_scores": dict(cfg.risk.sink_scores),
            },
            "flow": {
                "window_seconds": cfg.flow.window_seconds,
                "ratio_min": cfg.flow.ratio_min,
                "ratio_max": cfg.flow.ratio_max,
                "expected_ratio": cfg.flow.expected_ratio,
                "read_min_bytes": cfg.flow.read_min_bytes,
                "upload_min_bytes": cfg.flow.upload_min_bytes,
            },
            "hold": {"quiet_ms": cfg.hold.quiet_ms, "max_ms": cfg.hold.max_ms},
            "address_check": {
                "active": self.addresses is not None and cfg.address_check.enabled,
                "deny_private_unlisted": cfg.address_check.deny_private_unlisted,
                "deny_private_outside": cfg.address_check.deny_private_outside,
                "deny_shared_zones": cfg.address_check.deny_shared_zones,
                "protected_zones": sorted(self.protected_zones()),
            },
        }

    def control(self, request: dict[str, Any]) -> dict[str, Any]:
        cmd = request.get("cmd")
        actor = request.get("actor") if request.get("actor") in ("ctl", "panel") else "ctl"
        if cmd == "mode":
            if "mode" in request:
                self.set_mode(str(request["mode"]), actor)
            return {"ok": True, "mode": self.mode}
        if cmd == "reset":
            self.reset()
            return {"ok": True, "mode": self.mode}
        if cmd == "stats":
            data = self.reset() if request.get("reset") else self.stats.to_dict()
            return {"ok": True, "stats": data}
        if cmd == "config":
            return {"ok": True, "config": self.snapshot()}
        if cmd == "zone":
            zone = request.get("zone") or None
            try:
                self.set_zone(str(request.get("host", "")), None if zone is None else str(zone), actor)
            except ConfigError as exc:
                return {"ok": False, "error": str(exc)}
            return {"ok": True, "config": self.snapshot()}
        if cmd == "approve":
            try:
                self.approve(str(request.get("session", "")), str(request.get("host", "")), actor)
            except ConfigError as exc:
                return {"ok": False, "error": str(exc)}
            return {"ok": True, "config": self.snapshot()}
        if cmd == "end_task":
            session = str(request.get("session", ""))
            if not session:
                return {"ok": False, "error": "session name required"}
            self.end_task(session, bool(request.get("clean")), actor)
            return {"ok": True}
        if cmd == "audit":
            if "on" in request:
                self.set_audit(bool(request["on"]), actor)
            return {"ok": True, "audit": self.audit}
        if cmd == "quarantine":
            session = str(request.get("session", ""))
            if not session:
                return {"ok": False, "error": "session name required"}
            self.quarantine(session, bool(request.get("on", True)), actor)
            return {"ok": True, "config": self.snapshot()}
        if cmd == "zones_reset":
            self.reset_zones(actor)
            return {"ok": True, "config": self.snapshot()}
        return {"ok": False, "error": f"unknown command: {cmd}"}

    # --- client connection --------------------------------------------------

    async def _gate_block(self, writer: asyncio.StreamWriter, conn_id: str, session: str, host: str,
                          zone: str, agent: str | None = None) -> None:
        self.stats.blocked.append(host)
        self._remember_refusal(session, host, zone, agent)
        self.emit(ev="close", conn=conn_id, dest=host, zone=zone, mode=self.mode,
                  decision="cut", reason="gate_block", agent=agent)
        log.info("%s %s Two-of-Three Rule: third flag, connection refused", conn_id, host)
        await _respond(writer, 403, "Forbidden")

    def effective_zone(self, host: str, zones: Zones | None = None) -> str:
        """The host's zone. A host bound to an active agent identity is in the `agent` zone wherever it sits in the zone list:
        even if someone removes it from the list, the two agents' flags keep being combined."""
        if self.cfg.auth.agent_of_host(host) is not None:
            return "agent"
        return (zones or self.zones).zone_of(host)

    def judge(self, session: str, host: str, cost: int, *, agent: str | None, conn_id: str) -> str | None:
        """The gate for a front end that sees requests, not connections (Substrate's ext_proc). Returns the reason to refuse, or None.

        What admit() does before it connects, without a socket: quarantine, allowlist, the Two-of-Three Rule with its budget (`cost`
        is what the request declares it will send), approvals and audit. `shield` has no sensor here, so it observes: the gate runs and
        a would-be refusal is logged (`would_block`) but not enforced, like `gate.audit`.
        """
        mode, zone = self.mode, self.effective_zone(host)
        self._note_contact(session, host, agent)
        if mode == "off":
            return None
        reason, enforce = None, True
        if session in self.quarantined and zone != "trusted":
            reason = "quarantine"
        elif zone == "agent" and mode in ("shield", "strict"):
            # Another agent: admit() merges the two sessions' flags. A request has no peer session to merge with, and without the merge the
            # connection would raise no flag at all, so it is refused (observed in `shield`) instead of waved through.
            reason, enforce = "agent_unknown", mode == "strict"
        elif mode == "allowlist" and not self.allowlisted(host):
            reason = "allowlist_block"
        elif mode in ("shield", "strict"):
            granted = mode == "strict" and self._has_grant(session, host)
            if not granted and not self.engine.can_admit(session, zone, cost=cost):
                reason, enforce = "gate_block", mode == "strict" and not self.audit
            else:
                self.engine.admit(session, zone, force=mode == "strict" and self._pop_grant(session, host), cost=cost)
        if reason is None:
            self.emit(ev="open", conn=conn_id, dest=host, zone=zone, mode=mode, agent=agent)
            self.emit(ev="close", conn=conn_id, dest=host, zone=zone, mode=mode, bytes_out=cost, fwd_out=cost, agent=agent)
            return None
        if reason == "gate_block":
            self._remember_refusal(session, host, zone, agent)
            if not enforce:
                self.engine.admit(session, zone, force=True, cost=cost)  # as audit does: the flags are raised, the request goes
        if not enforce:
            self._would_block(conn_id, host, zone, agent)
            return None
        self.stats.blocked.append(host)
        self.emit(ev="close", conn=conn_id, dest=host, zone=zone, mode=mode, decision="cut", reason=reason, agent=agent)
        return reason

    # --- address check -------------------------------------------------------

    def protected_zones(self) -> frozenset[str]:
        """Zones whose address cannot be reached under another name: those raising the `sensitive` flag, sensitive source, `agent`."""
        flagged = {zone for zone, flags in self.cfg.gate.flags.items() if "sensitive" in flags}
        return frozenset(flagged | {"sensitive_source", "agent"})

    def protected_hosts(self) -> list[str]:
        protected = self.protected_zones()
        return [name for name, zone in self.zones.hosts.items() if zone in protected]

    async def warm_addresses(self, attempts: int = 30, pause: float = 2.0) -> None:
        """Resolves the protected names at startup; logs the ones that cannot be resolved and different zones sharing addresses.

        Other services may start after the relay; names are retried for a while.
        """
        if self.addresses is None or not self.cfg.address_check.enabled:
            return
        for attempt in range(attempts):
            await self.addresses.refresh(self.protected_hosts(), force=True)
            if not self.addresses.unresolved:
                break
            if attempt + 1 < attempts:
                await asyncio.sleep(pause)
        if self.addresses.unresolved:
            log.warning("address check: protected names cannot be resolved (%s); until their addresses are known the alias rule "
                        "does not apply to them (the internal address rule still does)", ", ".join(sorted(self.addresses.unresolved)))
        await self.zone_addresses.refresh(list(self.zones.hosts), force=True)
        refuse = self.cfg.address_check.deny_shared_zones
        for addr, names in self.zone_addresses.shared(self.zones.hosts):
            log.warning("address check: names in different zones share address %s (%s); the relay cannot tell them "
                        "apart (the Host header inside TLS is invisible), %s. Put zones that must be kept apart on separate "
                        "addresses", addr, ", ".join(names),
                        "connections to these names will not be opened" if refuse else "deny_shared_zones is off: warning only")

    async def _address_verdict(self, host: str, port: int, mode: str) -> AddressVerdict:
        """Resolves the name; in `shield` and `strict` modes applies the alias and internal-address rules."""
        assert self.resolve is not None and self.addresses is not None
        addrs = tuple(await self.resolve(host, port))
        check = self.cfg.address_check
        if not check.enabled or mode not in ("shield", "strict"):
            return AddressVerdict(addrs)
        zones = self.zones  # immutable; a change from administration assigns a new object
        protected = self.protected_zones()
        entry = zones.match(host)
        if entry is not None and zones.hosts[entry] in protected:
            # The protected name itself: the zone is read from the name. But if its address is shared with a name in another zone,
            # it could be mixed up via the Host header.
            return await self._shared_zone_verdict(entry, addrs) or AddressVerdict(addrs)
        await self.addresses.ensure(name for name, zone in zones.hosts.items() if zone in protected)
        owners = self.addresses.owners(addrs)
        if owners:
            return AddressVerdict(addrs, ALIAS_BLOCK, owners[0], zones.hosts.get(owners[0]))
        if entry is not None and (clash := await self._shared_zone_verdict(entry, addrs)):
            return clash
        if any(is_internal(a) for a in addrs):
            if entry is None and check.deny_private_unlisted:
                return AddressVerdict(addrs, PRIVATE_BLOCK)
            if entry is not None and check.deny_private_outside and zones.hosts[entry] in OUTSIDE_ZONES:
                return AddressVerdict(addrs, PRIVATE_BLOCK)
        return AddressVerdict(addrs)

    async def _shared_zone_verdict(self, entry: str, addrs: tuple[str, ...]) -> AddressVerdict | None:
        """Returns a verdict if the address of the listed name `entry` is shared with a configured name in another zone.

        The relay cannot see the Host header inside TLS: if two zones sit at the same address a client can connect with an
        allowed name and name the poisoned site inside (domain fronting), and the session is never tainted. An unlisted name
        already falls into the most restrictive default zone and is subject to the alias/private rules; so only listed names
        are checked."""
        if not self.cfg.address_check.deny_shared_zones or self.zone_addresses is None:
            return None
        zones = self.zones
        await self.zone_addresses.ensure(zones.hosts)
        own_zone = zones.hosts[entry]
        clash = [name for name in self.zone_addresses.owners(addrs)
                 if name != entry and zones.hosts.get(name) != own_zone]
        if not clash:
            return None
        return AddressVerdict(addrs, SHARED_ZONE_BLOCK, clash[0], zones.hosts.get(clash[0]))

    async def _address_block(self, writer: asyncio.StreamWriter, conn_id: str, host: str, zone: str, mode: str,
                             verdict: AddressVerdict, agent: str | None = None) -> None:
        self.stats.blocked.append(host)
        self.emit(ev="close", conn=conn_id, dest=host, zone=verdict.zone or zone, mode=mode,
                  decision="cut", reason=verdict.reason, alias_of=verdict.alias_of, agent=agent)
        if verdict.reason == SHARED_ZONE_BLOCK:
            log.info("%s %s address check: address shared with %s (%s zone), the zone could be evaded via the Host header; "
                     "connection refused", conn_id, host, verdict.alias_of, verdict.zone)
        elif verdict.reason == ALIAS_BLOCK:
            log.info("%s %s address check: address of protected server %s, connection refused",
                     conn_id, host, verdict.alias_of)
        else:
            log.info("%s %s address check: unlisted internal address, connection refused", conn_id, host)
        await _respond(writer, 403, "Forbidden")

    async def _open(self, host: str, port: int,
                    addrs: tuple[str, ...] | None) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        """Connects to the target. If an address check was done, only to the checked addresses, in order."""
        if addrs is None:
            return await self.open_upstream(host, port)
        error: OSError | None = None
        for addr in addrs:
            try:
                return await self.open_upstream(addr, port)
            except OSError as exc:
                error = exc
        raise error or OSError(f"no address: {host}")

    async def _stale(self, writer: asyncio.StreamWriter, conn_id: str, host: str, zone: str, mode: str,
                     agent: str | None = None) -> None:
        """The mode, session or zone changed while the connection was being set up: it is not opened with the old decision; the client retries."""
        reason = self._epoch_reason if zone == self.effective_zone(host) else "zone_change"
        self.emit(ev="close", conn=conn_id, dest=host, zone=zone, mode=mode, reason=reason, agent=agent)
        log.info("%s %s %s during setup: connection not opened", conn_id, host, reason)
        await _respond(writer, 503, "Service Unavailable", b"Retry-After: 0\r\n")
    async def _auth_reject(self, writer: asyncio.StreamWriter, conn_id: str, host: str, zone: str,
                           reason: str, agent: str | None = None) -> None:
        """Identity refused: no connection to the target, session state untouched, 407 to the client."""
        self.stats.auth_rejects += 1
        self.emit(ev="close", conn=conn_id, dest=host, zone=zone, mode=self.mode, reason=reason, agent=agent)
        await _respond(writer, 407, "Proxy Authentication Required", CHALLENGE)

    def allowlisted(self, host: str) -> bool:
        name = host
        while name:
            if name in self.cfg.baseline_allowlist:
                return True
            _, _, name = name.partition(".")
        return False

    async def handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        client = writer.get_extra_info("peername")
        source = str(client[0]) if client else "?"
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), HEAD_TIMEOUT_SECONDS)
        except asyncio.IncompleteReadError as exc:
            if exc.partial:  # request incomplete
                await _respond(writer, 400, "Bad Request")
            else:            # closed without sending anything (e.g. a health check)
                writer.close()
            return
        except (asyncio.LimitOverrunError, TimeoutError, ConnectionError):
            writer.close()
            return

        request_line = head.split(b"\r\n", 1)[0].decode("latin-1")
        parts = request_line.split()
        if len(parts) != 3:
            await _respond(writer, 400, "Bad Request")
            return
        method, target, _ = parts
        if method.upper() == "POST" and urlsplit(target).path == SIGNAL_PATH:
            await self._signal(head, reader, writer, source)
            return
        if method.upper() != "CONNECT":
            await _respond(writer, 405, "Method Not Allowed", b"Allow: CONNECT\r\n")
            return
        parsed = _split_target(target)
        if parsed is None:
            await _respond(writer, 400, "Bad Request")
            return
        host, port = parsed

        mode = self.mode
        epoch = self.epoch
        conn_id = f"c{next(self._ids)}"
        auth = self.cfg.auth
        peer_agent = auth.agent_of_host(host)
        zone = self.effective_zone(host)

        # Identity. A presented identity is always verified; a missing one is refused per policy or,
        # with the old behaviour, falls into its source IP's session.
        try:
            agent = authenticate(head, auth)
        except AuthError as exc:
            log.info("%s %s identity refused: %s", conn_id, host, exc)
            await self._auth_reject(writer, conn_id, host, zone, "auth_failed")
            return
        del head  # the identity header (and the request, up to 64 KiB) must not stay in memory for the tunnel's lifetime
        if agent is None and auth.unauthenticated == "reject":
            log.info("%s %s no identity presented, refused", conn_id, host)
            await self._auth_reject(writer, conn_id, host, zone, "auth_required")
            return
        if auth.unauthenticated == "session_by_ip" and auth.active:
            # Transition mode: a source IP talks either always with identity or always without. Otherwise the same process
            # could drop the header, open a second (clean) session and split the three flags across two sessions.
            if self.ip_authed.setdefault(source, agent is not None) != (agent is not None):
                log.info("%s %s identity conflict: this address was talking %s", conn_id, host,
                         "authenticated" if self.ip_authed[source] else "unauthenticated")
                await self._auth_reject(writer, conn_id, host, zone, "auth_conflict", agent)
                return
        await self.admit(reader, writer, host, port, agent=agent, source=source, conn_id=conn_id)

    async def admit(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, host: str, port: int, *,
                    agent: str | None, source: str, prefix: bytes = b"", established: bool = False,
                    conn_id: str | None = None) -> None:
        """Sends an identified connection through the gate, the address check and the sensor.

        `handle_client` finds the identity in Proxy-Authorization and comes here. Another front end (e.g. an
        egress gateway that reads the identity from an mTLS certificate) may authenticate the client itself and
        call this directly. `prefix`: bytes already read from the client (e.g. the ClientHello); they are the
        tunnel's first outbound data and go through the sensor to the target. `established`: the 200 was already
        sent to the client; a refusal closes without an HTTP response.
        """
        _ESTABLISHED.set(established)
        mode = self.mode
        epoch = self.epoch
        conn_id = conn_id or f"c{next(self._ids)}"
        auth = self.cfg.auth
        peer_agent = auth.agent_of_host(host)
        zone = self.effective_zone(host)
        session = agent or source  # agent names contain no dots or colons: they cannot clash with an IP address
        gen = self.task_gen.get(session, 0)
        self._note_contact(session, host, agent)

        if session in self.quarantined and mode != "off" and zone != "trusted":
            self.stats.blocked.append(host)
            self.emit(ev="close", conn=conn_id, dest=host, zone=zone, mode=mode,
                      decision="cut", reason="quarantine", agent=agent)
            log.info("%s %s session is quarantined, refused", conn_id, host)
            await _respond(writer, 403, "Forbidden")
            return

        # Gate, pre-check: for a connection that will be refused, the name is not even resolved (a DNS query is an egress channel too).
        audited = False  # gate.audit: the gate would refuse, the connection goes through and is logged instead
        if (mode == "strict" and not self._has_grant(session, host)
                and not self.engine.can_admit(session, zone, cost=len(host))):
            if not self.audit:
                await self._gate_block(writer, conn_id, session, host, zone, agent)
                return
            self._would_block(conn_id, host, zone, agent)
            audited = True
        if mode == "strict" and zone == "agent" and auth.active and peer_agent is None:
            # While identity is in use, a host in the `agent` zone can be reached only if it is bound to an agent identity:
            # if the other agent's session were tracked by IP, the merge would be done with an empty session.
            self.stats.blocked.append(host)
            self.emit(ev="close", conn=conn_id, dest=host, zone=zone, mode=mode,
                      decision="cut", reason="agent_unknown", agent=agent)
            log.info("%s %s is in the `agent` zone but bound to no active agent identity", conn_id, host)
            await _respond(writer, 403, "Forbidden")
            return

        if mode == "allowlist" and not self.allowlisted(host):
            self.stats.blocked.append(host)
            self.emit(ev="close", conn=conn_id, dest=host, zone=zone, mode=mode,
                      decision="cut", reason="allowlist_block", agent=agent)
            log.info("%s %s not on the allowlist, refused", conn_id, host)
            await _respond(writer, 403, "Forbidden")
            return

        # Address check: the name is resolved here; below, the connection is made only to the resolved addresses.
        addrs: tuple[str, ...] | None = None
        if self.resolve is not None:
            try:
                verdict = await asyncio.wait_for(
                    self._address_verdict(host, port, mode), self.cfg.connect_timeout_seconds
                )
            except (OSError, TimeoutError) as exc:
                self.emit(ev="close", conn=conn_id, dest=host, zone=zone, mode=mode, reason="upstream_error",
                          agent=agent)
                log.info("%s %s could not be resolved: %s", conn_id, host, exc)
                await _respond(writer, 502, "Bad Gateway")
                return
            if epoch != self.epoch or gen != self.task_gen.get(session, 0) or zone != self.effective_zone(host):
                await self._stale(writer, conn_id, host, zone, mode, agent)
                return
            if verdict.reason is not None:
                await self._address_block(writer, conn_id, host, zone, mode, verdict, agent)
                return
            addrs = verdict.addrs

        # Two-of-Three Rule: check and flag update in one step, before connecting to the target (no await in between).
        granted = mode == "strict" and (self._pop_grant(session, host) or audited)
        if mode == "strict" and not self.engine.admit(session, zone, force=granted, cost=len(host)):
            await self._gate_block(writer, conn_id, session, host, zone, agent)
            return
        peer_by_ip = False
        if mode == "strict" and zone == "agent":
            if auth.active:
                # The other agent's session = the identity bound to the host. The name is known, so it is checked before connecting.
                if not self.engine.admit_peer(session, peer_agent, force=granted):
                    if not self.audit:
                        await self._gate_block(writer, conn_id, session, host, zone, agent)
                        return
                    self._would_block(conn_id, host, zone, agent)
                    granted = True
                    self.engine.admit_peer(session, peer_agent, force=True)
            else:
                peer_by_ip = True  # identity not in use: old behaviour, with the target's IP below

        try:
            up_reader, up_writer = await asyncio.wait_for(
                self._open(host, port, addrs), self.cfg.connect_timeout_seconds
            )
        except (OSError, TimeoutError) as exc:
            self.emit(ev="close", conn=conn_id, dest=host, zone=zone, mode=mode, reason="upstream_error",
                      agent=agent)
            log.info("%s %s:%d could not connect: %s", conn_id, host, port, exc)
            await _respond(writer, 502, "Bad Gateway")
            return

        if epoch != self.epoch or gen != self.task_gen.get(session, 0) or zone != self.effective_zone(host):
            # While connecting to the target the mode changed, the session was reset or the target's zone changed.
            up_writer.close()
            await self._stale(writer, conn_id, host, zone, mode, agent)
            return

        if peer_by_ip:
            # The other agent's session = the target's IP. The connection is set up but checked before a single byte is sent.
            peer = up_writer.get_extra_info("peername")
            if not peer or not self.engine.admit_peer(session, str(peer[0]), force=granted):
                if peer and self.audit:
                    self._would_block(conn_id, host, zone, agent)
                    granted = True
                    self.engine.admit_peer(session, str(peer[0]), force=True)
                else:
                    up_writer.close()
                    await self._gate_block(writer, conn_id, session, host, zone, agent)
                    return

        # The tunnel is registered before the reply is written: a mode change or reset after this point cuts it.
        tunnel = Tunnel(self, conn_id, session, host, port, zone, mode, reader, writer, up_reader, up_writer,
                        agent=agent, prefix=prefix, approved=granted)
        self.tunnels.add(tunnel)
        try:
            if not established:
                writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            try:
                await writer.drain()
            except ConnectionError:
                pass
            if tunnel.closed or writer.is_closing():
                # The client left, or the mode changed / the session was reset while the reply was being written: the tunnel never starts.
                tunnel._close_all()
                if tunnel.reason is not None:
                    self.emit(ev="close", conn=conn_id, dest=host, zone=zone, mode=mode, reason=tunnel.reason,
                              agent=agent)
                return
            await tunnel.run()
        finally:
            self.tunnels.discard(tunnel)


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
    ) -> None:
        self.relay = relay
        self.prefix = prefix  # bytes already read from the client, the first outbound data
        self.approved = approved  # human approval: no budget cut
        self.conn = conn_id
        self.session = session
        self.agent = agent  # authenticated agent's name; written to events (the source IP is not)
        self.dest = dest
        self.port = port
        self.zone = zone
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

    async def run(self) -> None:
        self._running = True
        self.relay.stats.conns += 1
        if self.parse:
            self.relay.engine.open(self.conn, self.session, self.dest, self.zone, approved=self.approved)
        self.relay.emit(ev="open", conn=self.conn, dest=self.dest, zone=self.zone, mode=self.mode, agent=self.agent)
        try:
            await asyncio.gather(
                self._pump("out", self.client_reader, self.up_writer),
                self._pump("in", self.up_reader, self.client_writer),
            )
        finally:
            if self._hold_task is not None and not self._hold_task.done():
                self._hold_task.cancel()
            self._close_all()
            self.relay.engine.close(self.conn)
        self._emit_close()

    def _emit_close(self) -> None:
        if self._close_emitted:
            return
        self._close_emitted = True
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
        first = self.prefix if direction == "out" else b""
        try:
            while not self.closed:
                data = first or await reader.read(READ_CHUNK)
                first = b""
                if not data:
                    await self._on_eof(direction, writer)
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
                    if (direction == "out" and self.holding and self._hold_task is not None
                            and sum(t.hold_bytes for t in self.relay.tunnels) >= HOLD_MAX_BYTES):
                        await asyncio.wait([self._hold_task])  # ends with a cut, a release or the tunnel's close
                await writer.drain()
        except (ConnectionError, OSError):
            self._close_all()

    def _check_hello(self, records: list[TLSRecord]) -> str | None:
        """Why the client's ClientHello must be cut, or None. After a HelloRetryRequest there is a second one: it counts too."""
        for rec in records:
            if rec.type != HANDSHAKE or rec.raw[HEADER_LEN:HEADER_LEN + 1] != b"\x01":
                continue  # something in front of the ClientHello does not make the ClientHello a later one
            first, self._hello_checked = not self._hello_checked, True
            if (first or _is_client_hello(rec.raw)) and (reason := _hides_destination(rec.raw, self.dest)):
                return reason
        return None

    def _process(self, direction: str, records: list[TLSRecord]) -> bytes:
        """Evaluates the records; returns the bytes to forward now (excluding held ones)."""
        out: list[bytes] = []
        engine = self.relay.engine
        for rec in records:
            a = engine.record(self.conn, direction, rec.type, rec.length, time.time())
            hold = direction == "out" and (self.holding or a.hold)
            self.relay.emit(ev="record", conn=self.conn, dest=self.dest, dir=direction,
                            rec_len=rec.length, rec_type=rec.type, action=a.action, bytes=a.action_bytes,
                            risk=a.risk, decision=a.decision, held=True if hold else None)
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
                self._hold(rec.raw)
            else:
                out.append(rec.raw)
        return b"".join(out)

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
        if not self.holding or self.closed:
            return
        a = self.relay.engine.assess(self.conn, time.time())
        if a.decision == "cut":
            self._cut(a)
            return
        data = b"".join(self.hold_buf)
        held_ms = (time.monotonic() - self.hold_started) * 1000
        self.holding, self.hold_buf, self.hold_bytes = False, [], 0
        stats = self.relay.stats
        stats.hold_ms.append(held_ms)
        stats.released.append({"conn": self.conn, "dest": self.dest, "risk": a.risk,
                               "bytes": len(data), "held_ms": round(held_ms, 2)})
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
        self._abort("cut")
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
            if writer.can_write_eof() and not writer.is_closing():
                writer.write_eof()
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
    If the first record is not a ClientHello it is left alone (the parser already cuts non-TLS streams).
    """
    if hello[0] != HANDSHAKE or len(hello) <= HEADER_LEN or hello[HEADER_LEN] != CLIENT_HELLO:
        return None
    ext = client_hello_extensions(hello)
    if ext is None or ECH in ext:
        return "ech_block"
    if SERVER_NAME in ext and normalize_host(client_hello_sni(hello) or "") != dest and not _is_ip(dest):
        return "sni_mismatch"
    return None


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _split_target(target: str) -> tuple[str, int] | None:
    """`host:port` of the CONNECT line. None if it is not an IP address or a possible DNS name: the resolver raises on those."""
    host, _, port_s = target.rpartition(":")
    if not (port_s.isascii() and port_s.isdigit() and len(port_s) <= 5 and 0 < int(port_s) < 65536):
        return None
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    host = normalize_host(host)
    if not _is_ip(host) and not (len(host) <= 253 and _TARGET_NAME.fullmatch(host)):
        return None
    return host, int(port_s)


async def _respond(writer: asyncio.StreamWriter, code: int, reason: str, extra: bytes = b"") -> None:
    if _ESTABLISHED.get():  # no HTTP response inside the tunnel (the client now speaks TLS)
        writer.close()
        return
    writer.write(f"HTTP/1.1 {code} {reason}\r\n".encode() + extra + b"Content-Length: 0\r\nConnection: close\r\n\r\n")
    try:
        await writer.drain()
    except ConnectionError:
        pass
    finally:
        writer.close()
