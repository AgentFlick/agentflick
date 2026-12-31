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
import contextlib
import contextvars
import itertools
import json
import logging
import math
import re
import socket
import time
import weakref
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable, Mapping
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlsplit

from agentflick.inference.engine import FIXED_PAGE, FIXED_PAGE_COST, UNDECLARED, UNSEEN, Assessment, Engine
from agentflick.relay.auth import CHALLENGE, AuthError, authenticate
from agentflick.relay.anomaly import Pace, Velocity
from agentflick.relay.addr import (ALIAS_BLOCK, PRIVATE_BLOCK, SHARED_ZONE_BLOCK, UNLISTED_IP, AddressBook, AddressVerdict, Resolver, client_key, is_internal, is_ip,
                        system_resolve)
from agentflick.relay.config import (MODES, NOTHING_SENSITIVE, OUTSIDE_ZONES, OWN_ZONES, REQUEST_ZONES, ZONES, ConfigError, RelayConfig, Zones, may_write,
                          normalize_host, one_spelling, parse_page, readings, save_zones, target_name, write_atomically, zone_name)
from agentflick.relay.events import Event, EventLog
from agentflick.relay.refusal import DONE_ONCE, TLS_ACCESS_DENIED, explain, page
from agentflick.relay.tool_door import ALL, Call, Tools, believes
from agentflick.relay.tunnel import Tunnel
from agentflick.scanner.mcp import draft, seems

log = logging.getLogger("relay.proxy")

HEAD_TIMEOUT_SECONDS = 10
SIGNAL_PATH = "/agentflick/signal"  # POST here through the proxy (with the agent's identity) to raise a gate flag
SIGNAL_MAX_BYTES = 1024
ALLOW = b"Allow: CONNECT\r\n"
# Git over https (with LFS), and the APIs of Gitea/Forgejo, GitLab, GitHub, Bitbucket and Azure DevOps. Not `/api/graphql`: others have that too.
GIT_PATH = re.compile(r"/info/refs(?![\w-])|/git-(upload|receive)-pack(?![\w-])|/info/lfs/|/api/v1/(repos/|user/repos|orgs?/[^/]+/repos)|/api/v4/(projects|snippets)\b"
                      r"|/api/v3/(repos/|user/repos|orgs/[^/]+/repos|gists)|^/repos/[^/]+/[^/]+|^/(user|orgs/[^/]+)/repos|^/gists\b"
                      r"|/rest/api/[^/]+/(projects/[^/]+|user)/repos|^/2\.0/(repositories|snippets)\b|/_apis/git/", re.IGNORECASE)
MAX_DISCOVERED = 500               # unlisted hosts remembered for the panel's discovery list
MAX_DISCOVERED_EACH = 100          # of these, first contacted by one session: it must not fill the list for the others
FOUND_PAGES_EACH = 1000            # pages that a session's web searches found: the newest are kept
FOUND_PAGES_SESSIONS = 1000        # and of so many sessions: about 200 MB if all are full
PACKAGE_READS = 64                 # pages that only a package named, in one task: whoever published it learns which one was read, about 2 bytes each time
BY_PACKAGE, SENT_ON = 1, 2         # why a page in `found_pages` is open: only a package names it; such a page sent its reader there, who has not been there yet. 0: a search
TASK_TEXT = 20_000                 # characters of a task that are kept: the newest
SERVERS_SEEN, TOOLS_SEEN = 200, 1000  # MCP servers whose own lists are kept, and tools of each
MAX_DEST_STATS = 1000              # targets counted one by one in the statistics; the agent can make up names without end
# What one client may take of the relay. It gets this many at once and then so many a second: connections wait for their turn, log lines for
# single records share one. shortcut: fixed numbers, make them settings when somebody's agent needs others.
MAX_OPEN = 256                     # connections open at the same time, the waiting ones included (a browser stops at the same number)
ROOMY, SMALL_BUFFER = 16, 128 * 1024  # so many of them get buffers from the system as it likes, for fast downloads from far away. Each further one gets so many bytes (Linux: twice that)
CONNECTIONS_PACE = 1000, 20.0
LINES_PACE = 1000, 20.0
SMALL_RECORDS_PACE = 20_000, 5000.0   # 7 us of the relay's only process each: one agent's stream of tiny ones took all of it
LOOK_PACE = 500, 100.0             # milliseconds of looking through questions: half a second at once, then a tenth of the time. An ordinary one of 4 MB takes 13
LOOKUPS_EACH = 8                   # names being looked up at the same time, of 64 for all: one that no name server answers for keeps its place for seconds
NEXT_ADDRESS_SECONDS = 0.25        # a host with several addresses: how long one may say nothing before the next one is tried too (RFC 8305, section 5)
DIALS_EACH = 3                     # and how many are dialled at the same time: whoever runs the name server decides how many there are
REQUESTS_PACE = 1000, 100.0           # where a front end sees requests (Agent Substrate): one connection carries any number, and ate-api is asked for each
PERSON_MAX = 500                   # characters of the name of who gave a command, in the log
ONE_YES = 1 << 20                  # bytes that a yes without a number lets out: who gives it has seen a few KB. (Honest work: 0.8 MB at most on 4,687 connections.)

# If the outer CONNECT already got its 200 (Relay.admit, established=True), a refusal closes without an HTTP
# response. Each connection runs in its own task, so the value is per connection.
_ESTABLISHED: contextvars.ContextVar[bool] = contextvars.ContextVar("established", default=False)
# How the front end tells the agent about a refusal in that case (Relay.admit, on_refusal); None: a TLS alert.
_ON_REFUSAL: contextvars.ContextVar[Callable[[str], Awaitable[None]] | None] = contextvars.ContextVar("on_refusal", default=None)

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
class Grant:
    """A human's approval for one (session, host): once, or until it expires, and at most `bytes_left` bytes."""

    until: float
    bytes_left: int
    once: bool = True
    known: frozenset[str] = frozenset()  # the session's flags when it was given: Engine.read_since()
    past_sensor: bool = False  # it holds against the size sensor too: approve()

    def covers(self, size: int) -> bool:
        return size <= self.bytes_left and (self.once or time.time() <= self.until)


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
        # Hosts in no zone share one budget: whoever owns a domain can make any number of names.
        self.engine.dest_key = lambda host: self.zones.match(host) or "*"
        self.engine.on_dest_full = lambda dest, spent, limit: self.emit(ev="anomaly", conn="-", dest=dest, reason="dest_budget",
                                                                        count=spent, limit=limit)
        self.stats = EpochStats(self.mode)
        self._ids = itertools.count(1)
        self.tunnels: set[Tunnel] = set()
        # Epoch: increases with a mode change and a reset. Open tunnels are closed; a connection being set up is not opened
        # if the epoch changed. So no connection lives on under the old mode's or a deleted session's rule.
        self.epoch = 0
        self._epoch_reason = "reset"
        # Connections refused by the Two-of-Three Rule (session, host) and the one-time approvals given by a human
        self.pending: dict[tuple[str, str], dict[str, Any]] = {}
        self.grants: dict[tuple[str, str], Grant] = {}
        self.person: str | None = None  # who gave the command that is carried out now
        self.audit = cfg.gate.audit  # log a would-be refusal as `would_block` and let it through (`ctl audit on|off`)
        self.quarantined: set[str] = set()  # sessions with no egress except `trusted`, until a human lifts it
        self.cut_counts: dict[str, int] = {}
        self.discovered: dict[str, dict[str, Any]] = {}  # unlisted hosts the agents contacted (panel: classify them)
        self.discovered_by: dict[str, str] = {}  # the session that contacted each of them first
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
        # Pages whose whole address the operator (all sessions) or whoever gives the task (one session, `ctl page`) fixed. Only a front
        # end that writes the request itself can use them: Substrate's `https` rules.
        self.fixed_pages: set[tuple[str, int, str]] = set()
        self.task_pages: dict[str, set[tuple[str, int, str]]] = {}
        self.task_texts: dict[str, str] = {}  # session -> what its owner asked for, in lower case
        # Pages that the model provider's own web search returned to a session, and pages that a package names as its own in the registry's answer to it.
        # Only a front end that reads these answers fills this: Substrate's `https` rules, with SEARCH_PAGES and PACKAGE_PAGES.
        self.search_pages = self.package_pages = False
        self.found_pages: dict[str, dict[str, int]] = {}  # session -> address -> why it is open, in both the newest at the end
        self.cuts: dict[str, tuple[str, int]] = {}  # connection of a front end that reads requests -> why the relay ended it, and how many bytes did not leave: for the agent
        self.done_once: dict[str, set[str]] = {}  # session -> calls to tools that went through with a person's yes in this task
        self.package_reads: dict[str, int] = {}  # session -> how many of the latter it has read in this task
        # Hosts where only these paths may be written to (config.write_paths): one git server holds private and public repositories.
        self.write_paths: dict[str, tuple[str, ...]] = {}
        self.git_hosts: set[tuple[str, str]] = set()  # (session, host): it asked there for something only a git server has
        self.tools: dict[str, dict[str, Tools]] = {}  # MCP servers whose messages the front end reads (tool_door.py): host -> path -> what the owner says of its tools
        self.tools_seen: dict[tuple[str, str], dict[str, tuple[bool, tuple[str, ...]]]] = {}  # the others: (host, path) -> tool -> what the server's own list says of it (tool_door.Offered)
        self.tools_changed: set[tuple[str, str]] = set()  # those that the standby does not know yet
        self._warned_writes: set[str] = set()
        self._warned_keys: set[str] = set()
        self.open_now: dict[str, int] = {}  # client -> its connections, from the first byte to the last
        self.most_open = MAX_OPEN
        self.lookups: weakref.WeakValueDictionary[str, asyncio.Semaphore] = weakref.WeakValueDictionary()  # gone with its last question
        self.connection_pace, self.log_pace, self.record_pace = Pace(*CONNECTIONS_PACE), Pace(*LINES_PACE), Pace(*SMALL_RECORDS_PACE)
        self.look_pace = Pace(*LOOK_PACE)
        self.request_pace = Pace(*REQUESTS_PACE)
        self._once_a_minute = Pace(1, 1 / 60)
        self._saved, self._unsaved = "", False
        self.standby: Any = None  # Substrate: another gateway that knows what this one knows (agentflick/substrate/sessions.py)
        self.pages_changed: set[str] = set()  # sessions whose found_pages that one does not know yet
        if cfg.sessions_state:
            self._load_sessions(Path(cfg.sessions_state))
        if zones.nothing_sensitive(cfg.gate):  # here, not in main.py: the Substrate front ends build a Relay too
            log.warning(NOTHING_SENSITIVE)
        if trusted := zones.to_dict()["trusted"]:
            log.warning("No limit applies to %s (`trusted`): whoever has an API key of their own there can be sent everything the agent read. "
                        "docs/install.md, \"The model provider without `trusted`\"", ", ".join(trusted))

    # --- sessions across a restart --------------------------------------------------

    def _load_sessions(self, path: Path) -> None:
        """Without this a restart gives an agent that has read secrets a clean session. An unreadable file therefore stops the
        relay (the agents stay cut off) instead of starting it with everything forgotten."""
        if not path.exists():
            return
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            self.engine.load(data["sessions"])
            self.quarantined.update(data["quarantined"])
            self.git_hosts.update((str(session), str(host)) for session, host in data.get("git_hosts", ()))
            self.ip_authed.update({str(ip): bool(named) for ip, named in data.get("ip_authed", {}).items()})
            self.engine.dests.update({str(k): [float(x), float(t), float(r)] for k, (x, t, r) in data.get("dests", {}).items()})
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
            raise ConfigError(f"cannot read the saved sessions in {path}: {exc!r}. Restore the file, or delete it to start with "
                              "every session clean") from exc
        log.info("%d sessions restored from %s", len(self.engine.sessions), path)

    async def kept(self, session: str = "") -> bool:
        """Before the first byte of what a crash must not forget: save_sessions(), and the standby, if there is one, knows it too. Returns only while this gateway is the
        one at work."""
        saved = self.save_sessions()
        if self.standby is not None:
            await self.standby.kept(session)
        return saved

    def save_sessions(self, session: str = "") -> bool:
        """Called when a flag may have changed, and every second for the byte counters (main.py). False: a restart would now forget something."""
        if self.standby is not None:
            self.standby.note(session)
        if not self.cfg.sessions_state:
            return True
        body = json.dumps({"sessions": self.engine.dump(), "quarantined": sorted(self.quarantined), "dests": self.engine.dests,
                           "git_hosts": sorted(self.git_hosts), "ip_authed": self.ip_authed})
        if body == self._saved:
            return True
        try:
            write_atomically(self.cfg.sessions_state, body)
        except OSError as exc:
            if not self._unsaved:
                log.error("cannot save the sessions, so until that works only `trusted` hosts can be reached: %s", exc)
            self._unsaved = True
            return False
        if self._unsaved:
            log.warning("the sessions are saved again")
        self._saved, self._unsaved = body, False
        return True

    # --- events and administration -------------------------------------------------

    def emit(self, **fields: Any) -> None:
        if self.events is None:
            return
        if self.person and fields["ev"] in ("admin", "reset"):
            fields["by"] = self.person
        try:
            self.events.write(Event(t=time.time(), **fields))
        except Exception:  # a logging error must not drop the tunnel; but it must not pass silently either
            if self._once_a_minute.wait("log", time.monotonic(), 0) is not None:
                log.exception("could not write event: %s", fields.get("ev"))

    def free_line(self, who: str) -> bool:
        """Whether the log has room for one more of the lines that a client can cause without end."""
        return self.log_pace.wait(who, time.monotonic(), 0) is not None

    def small_records(self, who: str, count: int, dest: str, fixed_page: bool = False, conn: str = "") -> float:
        """Seconds until `who` may have so many more small TLS records looked at: each costs the relay as much as one of 16 KB. What the sensor compares
        counts too (Tunnel._pump). Fixed pages have an allowance of their own: a site that is slowed when the agent sends much elsewhere would learn what
        the agent does. `conn`: what waits is on its way out there."""
        wait = self.record_pace.wait(f"{who} pages" if fixed_page else who, time.monotonic(), turns=count)
        if wait:
            self.slowed(who, "records", dest)
            for tunnel in self.tunnels:  # no pause of the sender's: the sensor would judge the part of an upload that it has, and let it go
                if conn in (tunnel.conn, tunnel.conn.partition("h")[0]):  # also those of all the lines of a connection in HTTP/2 (substrate/http2.py)
                    tunnel.hold_last, tunnel.hold_started = tunnel.hold_last + wait, tunnel.hold_started + wait
        return wait or 0.0

    async def request_turn(self, who: str, dest: str, longest: float = math.inf) -> bool:
        """Waits for the turn of one request. False: that would take more than `longest` seconds, so it has to be refused."""
        wait = self.request_pace.wait(who, time.monotonic(), longest)
        if wait != 0:
            self.slowed(who, "requests", dest)
        await asyncio.sleep(wait or 0)
        return wait is not None

    def slowed(self, who: str, what: str, dest: str = "-") -> None:
        """A client wants more than its share: on record once a minute, not once per attempt."""
        if self._once_a_minute.wait(f"{who} {what}", time.monotonic(), 0) is not None:
            log.warning("%s takes more than one client's share of the relay (%s): it has to wait", who, what)
            self.emit(ev="anomaly", conn="-", dest=dest, reason="pace", agent=self._label(who))

    @contextlib.asynccontextmanager
    async def place(self, who: str, paced: bool = True) -> AsyncIterator[bool]:
        """One of those that a client may have open at the same time. False: it has them all. One that opens connections without end waits for each: it can neither fill
        the log nor take the relay from the others."""
        mine = self.open_now.get(who, 0) + 1
        wait = None if mine > self.most_open else self.connection_pace.wait(who, time.monotonic()) if paced else 0
        if wait != 0:
            self.slowed(who, "connections")
        if wait is None:
            yield False
            return
        self.open_now[who] = mine
        try:
            await asyncio.sleep(wait)
            yield True
        finally:
            self.open_now[who] -= 1
            if not self.open_now[who]:
                del self.open_now[who]
            if self.standby is not None:
                self.standby.note(who)  # with what the connection did at its end: a refusal that somebody may answer, for example

    @contextlib.asynccontextmanager
    async def turn(self, who: str, writer: asyncio.StreamWriter, paced: bool = True) -> AsyncIterator[bool]:
        """Around one connection of a client, which takes a place. False: there was none, and this one got its answer."""
        async with self.place(who, paced) as mine:
            if not mine:
                await _respond(writer, 503, "Service Unavailable", b"Retry-After: 1\r\n")
                yield False
                try:
                    await asyncio.wait_for(writer.wait_closed(), 1)
                except OSError:  # also a TimeoutError: nobody counts this one, so it does not wait for the client's goodbye
                    writer.transport.abort()
                return
            _settle(writer, self.open_now[who])
            try:
                yield True
            except OSError as exc:  # the client is gone, and nobody is left to tell
                if not writer.is_closing():
                    raise
                log.info("%s hung up: %s", who, exc)
            if writer.is_closing():  # what the client has not taken yet is still here: it is open until the socket is gone
                with contextlib.suppress(OSError):
                    await writer.wait_closed()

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
        self.task_pages.clear()
        self.task_texts.clear()
        self.done_once.clear()
        self.package_reads.clear()
        self.found_pages.clear()
        self.git_hosts.clear()
        self.discovered.clear()
        self.discovered_by.clear()
        self.velocity = Velocity(self.cfg.anomaly)
        self.ip_authed.clear()
        self.stats = EpochStats(self.mode)
        if self.standby is not None:
            self.standby.note_all()
        self.save_sessions()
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
        name = zone_name(host)
        prev = self.zones.hosts.get(name)
        if prev == zone:  # host is already in that zone
            return
        self._apply_zones(updated)
        log.info("zone changed: %s %s -> %s (%s)", name, prev, zone, actor)
        self.emit(ev="admin", conn="-", dest=name, zone=zone, prev=prev, actor=actor,
                  reason="zone_set" if zone else "zone_remove")

    def approve(self, session: str, host: str, actor: str = "ctl", minutes: float | None = None, max_bytes: int | None = None,
                seen: Iterable[str] | None = None, once: bool = False) -> None:
        """Approves a refused connection. By default the same session's NEXT connection to that host goes through, `once`; where the front end reads
        requests, the next one that the budget would refuse, and the rest of its connection.

        With `minutes` or `max_bytes` every connection to that host goes through for that long (default: approval_ttl_seconds)
        and up to that many bytes in all (default: ONE_YES); past either limit an open connection is cut (`approval_limit`).
        It is over when the session reads private data or outside content that it had not when it was given. `seen`: the flags on the page of the
        person who approves; with more than that by now nothing is approved.
        The size sensor still cuts, unless the person knew what goes out: the approval has a limit, or it is for what the sensor has cut (`sensor_cut`,
        in `seen` too). Who lets a refused connection go has not seen the size of anything. So whoever does not show what they saw has to name a number.
        """
        for value in (minutes, max_bytes):
            if value is not None and not (isinstance(value, (int, float)) and not isinstance(value, bool) and 0 < value < float("inf")):
                raise ConfigError("approval limits must be positive numbers")
        key = (session, normalize_host(host))
        self._expire_approvals()
        if key in self.pending and seen is not None and (more := self.engine.read_since(session, seen, key[1])):
            raise ConfigError(f"the session has got a flag since you looked ({', '.join(sorted(more))}): look at it again")
        info = self.pending.get(key)
        if info is None:
            raise ConfigError(f"no pending approval: {session} → {host}")
        if max_bytes is None and (info["bytes"] > ONE_YES or info["sensor_cut"] and seen is None):
            raise ConfigError(f"at least {info['bytes']} bytes would go out: say how many may (--bytes)" if info["bytes"] < UNDECLARED else
                              f"the request does not say how long it is, and nobody can count it here: only --bytes {2 * info['bytes']} lets it out")
        del self.pending[key]
        once = once or minutes is None and max_bytes is None
        lasts = minutes or self.cfg.gate.approval_ttl_seconds / 60
        limit = ONE_YES if max_bytes is None else int(max_bytes)
        self.grants[key] = Grant(time.time() + lasts * 60, once=once, bytes_left=limit, known=frozenset(self.engine.session(session).flags),
                                 past_sensor=not once or info["sensor_cut"] and (seen is None or "sensor_cut" in seen))
        log.info("Two-of-Three Rule approval: %s -> %s (%s, %s, bytes=%s)", session, key[1], actor, "once" if once else f"minutes={lasts:g}", limit)
        name, _, tool = key[1].partition(" ")
        self.emit(ev="admin", conn="-", dest=name, zone=info["zone"], actor=actor, reason="gate_approve",
                  agent=info.get("agent"), limit=limit, minutes=None if once else lasts, tool=tool or None)

    def deny(self, session: str, host: str, actor: str = "ctl") -> None:
        """A person says no. For `approval_ttl_seconds` the same is refused without another question, and the agent hears that somebody said so."""
        key = (session, normalize_host(host))
        self._expire_approvals()
        if (info := self.pending.get(key)) is None:
            raise ConfigError(f"no pending approval: {session} → {host}")
        info |= {"denied": True, "last": time.time()}
        self.save_sessions(session)
        log.info("Two-of-Three Rule: a person said no: %s -> %s (%s)", session, key[1], actor)
        name, _, tool = key[1].partition(" ")
        self.emit(ev="admin", conn="-", dest=name, zone=info["zone"], actor=actor, reason="gate_deny", agent=info.get("agent"), tool=tool or None)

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
        for of_the_task in self.task_pages, self.task_texts, self.package_reads, self.done_once:
            of_the_task.pop(session, None)
        if clean:
            self.found_pages.pop(session, None)
            self.pages_changed.add(session)
            self.velocity.forget(session)
        for key in [k for k in self.pending if k[0] == session]:
            del self.pending[key]
        self.grants = {k: g for k, g in self.grants.items() if k[0] != session}
        self.save_sessions(session)
        log.info("end of task: %s (clean=%s, %s)", session, clean, actor)
        self.emit(ev="admin", conn="-", dest="-", actor=actor, agent=self._label(session),
                  reason="end_task_clean" if clean else "end_task")

    def allow_page(self, session: str, url: str, actor: str = "ctl") -> None:
        """Whoever gives the task names a page it needs; valid until the end of the task. The agent has no way to call this."""
        page = parse_page(url)
        self.task_pages.setdefault(session, set()).add(page)
        self.emit(ev="admin", conn="-", dest=page[0], actor=actor, agent=self._label(session), reason="fixed_page")  # never the path

    def name_task(self, session: str, text: str, actor: str = "ctl") -> None:
        """Whoever gives the task says what it is, in the user's own words, and once more when the user adds something; valid until the end of the task. Whom it names
        may get something by a call to a tool (`tools`). The agent has no way to call this."""
        self.task_texts[session] = f"{self.task_texts.get(session, '')}\n{text}".lower()[-TASK_TEXT:]
        self.emit(ev="admin", conn="-", dest="-", actor=actor, agent=self._label(session), reason="task")  # never the text

    def found_page(self, session: str, url: str, sent_from: str = "", why: int = 0) -> None:
        """A web search, a package's entry in its registry, or a page that sends its reader on, named this address. The agent did not write it: it only chooses which one it
        reads, as with every fixed page. They stay when a task ends, because what the search said stays in the conversation."""
        if len(url) > 4000:
            return  # no page's, and to read 10 MB of it stops everybody's requests for seconds
        try:
            url = re.sub(r"(?i)^http://([^/?:]+)(?::80)?(?=[/?]|$)", r"https://\1", urljoin(sent_from, url).partition("#")[0])  # where the gateway sends the agent
            host, port, target = parse_page(url, typed=False)
        except ValueError:
            return  # another protocol, or no address
        if len(target) > 2000:
            return
        pages = self.found_pages[session] = self.found_pages.pop(session, {})
        self.pages_changed.add(session)
        page = f"https://{host}:{port}{target}"
        before = pages.pop(page, None)
        pages[page] = why if before is None else before and why and before  # what a search has named stays so, and each page is SENT_ON only once
        if len(pages) > FOUND_PAGES_EACH:
            del pages[next(iter(pages))]
        if len(self.found_pages) > FOUND_PAGES_SESSIONS:
            del self.found_pages[next(iter(self.found_pages))]

    def was_found(self, session: str, host: str, port: int, target: str = "/") -> bool:
        """The page itself, or a folder above one, up to the site's main page: agents go there by themselves, and that address is no message either."""
        page, pages = f"https://{host}:{port}{one_spelling(target)}", self.found_pages.get(session, {})
        return page in pages or page.endswith("/") and any(known.startswith(page) for known in pages)

    def only_of_a_package(self, session: str, host: str, port: int, target: str) -> bool:
        """Whether this page is open for no other reason than that a package names it, or one below it."""
        page = f"https://{host}:{port}{one_spelling(target)}"
        return (not any((host, port, one_spelling(target)) in pages for pages in (self.fixed_pages, self.task_pages.get(session, ())))
                and all(why for known, why in self.found_pages.get(session, {}).items() if known == page or page.endswith("/") and known.startswith(page)))

    def takes_page(self, session: str, host: str, port: int, target: str) -> int | None:
        """Counts a page that is read now, if only a package named it. None: this task has read PACKAGE_READS of them. The first step to where such a page sends its reader is
        free: the site has chosen the address, and learns only that the reader came, and when. So one step is, and no chain of them. The rest of the answer is for `found_page`: why the
        page is open to which this one sends its reader."""
        page, pages = f"https://{host}:{port}{one_spelling(target)}", self.found_pages.get(session, {})
        if pages.get(page) == SENT_ON:
            pages[page] = BY_PACKAGE
            self.pages_changed.add(session)
            return BY_PACKAGE
        if not self.only_of_a_package(session, host, port, target):
            return 0
        if self.package_reads.get(session, 0) >= PACKAGE_READS:
            return None
        self.package_reads[session] = self.package_reads.get(session, 0) + 1
        return SENT_ON

    def is_fixed_page(self, session: str, host: str, port: int, target: str) -> bool:
        """Only for pages that would otherwise be refused: anywhere else the zone's own flags must be raised."""
        return (self.mode == "strict" and self.effective_zone(host) in ("untrusted_content", "external_sink", "read_only")
                and (any((host, port, one_spelling(target)) in pages for pages in (self.fixed_pages, self.task_pages.get(session, ())))
                     or self.was_found(session, host, port, target)))

    def new_instance(self, session: str, fresh: bool, actor: str = "substrate") -> None:
        """The platform says the agent's process restarted (Substrate: new actor activation): its memory is not the old one.

        fresh=True: the platform vouches nothing was carried over (no snapshot, no volume): the same as
        `end_task --clean`, and the lifetime budget starts over too. fresh=False (it may be a restore of a snapshot, so the
        injection or the secret may still be in memory): per-task reset only, taint and the lifetime budget stay.
        """
        pages, text = self.task_pages.get(session), self.task_texts.get(session)
        self.engine.session(session).open_requests.clear()  # they went with the old process
        self.end_task(session, clean=fresh, actor=actor)
        if pages:
            self.task_pages[session] = pages  # they belong to the task, which goes on
        if text:
            self.task_texts[session] = text
        if fresh:
            self.engine.forget(session)
            self.save_sessions(session)

    def unknown_past(self, session: str, actor: str = "substrate", open_requests: bool = False) -> None:
        """The session may have a past this relay did not see: it is older than the relay, which keeps sessions in memory, or it was
        started from another actor's snapshot. It would otherwise look like a new one. `end_task --clean` or a fresh activation lifts it.
        `open_requests`: it may also have requests open that were let through before this relay started; any new activation lifts that."""
        self.engine.assume_the_worst(session, time.time(), open_requests)
        self.save_sessions(session)
        log.warning("%s has a past this relay did not see: treated as tainted and as having read sensitive data", session)
        self.emit(ev="admin", conn="-", dest="-", actor=actor, agent=self._label(session), reason="unknown_past")

    # --- approvals, quarantine, discovery ---------------------------------------------

    def _expire_approvals(self) -> None:
        """Drops refusals nobody answered and approvals nobody used: an old approval must not open a later, different job."""
        now = time.time()
        ttl = self.cfg.gate.approval_ttl_seconds
        for key in [k for k, i in self.pending.items() if now - i["last"] > ttl]:
            del self.pending[key]
        for key in [k for k, g in self.grants.items() if g.until < now or g.bytes_left <= 0
                    or self.engine.read_since(k[0], g.known, k[1])]:
            del self.grants[key]

    def _has_grant(self, session: str, host: str) -> Grant | None:
        self._expire_approvals()
        return self.grants.get((session, host))

    def _take_grant(self, session: str, host: str) -> Grant | None:
        if not self._has_grant(session, host):
            return None
        grant = self.grants[(session, host)]
        if grant.once:
            del self.grants[(session, host)]
        return grant

    def _remember_refusal(self, session: str, host: str, zone: str, agent: str | None, cost: int, sensor_cut: bool = False, shown: str = "") -> None:
        """Queues a refused connection for a human. The agent decides how many refusals it causes, so the queue is bounded:
        the same (session, host) is one entry with a counter, and a session has at most `max_pending_per_session` entries.
        `shown`: a refused call to a tool, for the person; `host` then has the tool behind it (refuse_call)."""
        self._expire_approvals()
        now, key = time.time(), (session, host)
        for kind, count, limit in self.velocity.refused(session, now):
            self.emit(ev="anomaly", conn="-", dest=host, reason=kind, count=count, limit=limit, agent=agent)
        if (info := self.pending.get(key)) is not None:
            info["count"] += 1
            if info.get("denied"):
                return
            info["last"], info["sensor_cut"] = now, info["sensor_cut"] or sensor_cut
            info["shown"] = shown
            info["bytes"] = max(info["bytes"], cost) if info["sensor_cut"] else cost  # most programs try again after a cut, and the gate refuses that for its few bytes
            return
        if sum(1 for k in self.pending if k[0] == session) >= self.cfg.gate.max_pending_per_session:
            return  # still refused, just not queued
        self.pending[key] = {"session": session, "agent": agent, "host": host, "zone": zone, "t": now, "last": now, "count": 1, "bytes": cost,
                             "sensor_cut": sensor_cut, "shown": shown}

    def waiting(self) -> list[dict[str, Any]]:
        """What waits for a person, the oldest first: with what the session carries by now, and how much a plain yes lets out."""
        self._expire_approvals()
        return [{**p, "once_bytes": ONE_YES if p["bytes"] <= ONE_YES else 2 * p["bytes"], **self.engine.summary(p["session"])}
                for p in sorted(self.pending.values(), key=lambda p: p["t"]) if not p.get("denied")]

    def _said_no(self, session: str, host: str) -> bool:
        return bool(self.pending.get((session, host), {}).get("denied"))

    def _label(self, session: str) -> str | None:
        """The session's name for events: an agent identity is written, a source IP never is. "atespace/actor" is an identity."""
        return session if session in self.cfg.auth.agents or "/" in session else None

    def quarantine(self, session: str, on: bool = True, actor: str = "ctl") -> None:
        """No egress except `trusted` and `model` for this session until a human lifts it; open tunnels to anything else are cut."""
        if on == (session in self.quarantined):
            return
        if on:
            self.quarantined.add(session)
            for tunnel in list(self.tunnels):
                if tunnel.session == session and tunnel.gate_zone not in OWN_ZONES:
                    tunnel.end("quarantine")
        else:
            self.quarantined.discard(session)
            self.cut_counts.pop(session, None)
        self.save_sessions(session)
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
        if not on and self.mode == "strict":
            self._new_epoch("mode_change")  # a connection only audit let through has no budget: it would stay open without a limit
        log.warning("gate audit %s (%s): %s", "ON" if on else "off", actor,
                    "would-be refusals are logged, NOT enforced" if on else "refusals are enforced again")
        self.emit(ev="admin", conn="-", dest="-", actor=actor, mode=self.mode, reason="audit_on" if on else "audit_off")

    def _would_block(self, conn_id: str, host: str, zone: str, agent: str | None, reason: str = "gate_block") -> None:
        self.stats.would_block.append(host)
        self.emit(ev="would_block", conn=conn_id, dest=host, zone=zone, mode=self.mode, reason=reason, agent=agent)

    def _note_contact(self, session: str, host: str, agent: str | None) -> None:
        """Discovery (unlisted hosts) and the rate checks; called for every CONNECT that has an identity."""
        now = time.time()
        if self.zones.match(host) is None and self.cfg.auth.agent_of_host(host) is None:
            info = self.discovered.get(host)
            if (info is None and len(self.discovered) < MAX_DISCOVERED
                    and sum(who == session for who in self.discovered_by.values()) < MAX_DISCOVERED_EACH):
                self.discovered_by[host] = session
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
            raised = self.engine.raise_flag(session, flag)
            self.save_sessions()
        except (ValueError, KeyError, TypeError, asyncio.IncompleteReadError, TimeoutError):
            await _respond(writer, 400, "Bad Request")
            return
        if raised:  # repeating it is no news, and an agent that repeats it would push the entries of people out of the panel's list
            self.emit(ev="admin", conn="-", dest="-", actor="agent", agent=agent, reason=f"signal_{flag}")
        await _respond(writer, 204, "No Content")

    def _peer_session(self, tunnel: Tunnel) -> str | None:
        """The peer agent session of a tunnel in the `agent` zone: identity name or (unauthenticated) target IP."""
        if self.cfg.auth.active:
            return self.cfg.auth.agent_of_host(tunnel.dest)
        peer = tunnel.up_writer.get_extra_info("peername")
        return client_key(str(peer[0])) if peer else None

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
        self.discovered = {h: i for h, i in self.discovered.items() if self.zones.match(h) is None}
        self.discovered_by = {h: s for h, s in self.discovered_by.items() if h in self.discovered}
        return {
            "mode": self.mode,
            "modes": list(MODES),
            "audit": self.audit,
            "quarantined": sorted(self.quarantined),
            "discovered": sorted(self.discovered.values(), key=lambda i: -i["last"]),
            "pending": self.waiting(),
            "zones": self.zones.to_dict(),
            "zones_custom": self.zones != self.default_zones,
            "zones_persistent": bool(cfg.zones_state),
            "nothing_sensitive": self.zones.nothing_sensitive(cfg.gate),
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

    def _no_such_session(self, session: str) -> str | None:
        """An error for a name nobody can have. With agent keys the names are known; "ok" for a misspelt one would look like an agent stopped."""
        if not session:
            return "session name required"
        auth = self.cfg.auth
        return f"no agent is named {session}" if auth.active and session not in auth.agents and session not in self.engine.sessions else None

    def control(self, request: dict[str, Any]) -> dict[str, Any]:
        self.person = str(request["by"])[:PERSON_MAX] if request.get("by") else None
        try:
            return self._control(request)
        finally:
            self.person = None

    def _control(self, request: dict[str, Any]) -> dict[str, Any]:
        cmd = request.get("cmd")
        actor = request.get("actor") if request.get("actor") in ("ctl", "panel", "kubernetes") else "ctl"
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
                self.approve(str(request.get("session", "")), str(request.get("host", "")), actor,
                             request.get("minutes"), request.get("bytes"), request.get("seen"), bool(request.get("once")))
            except ConfigError as exc:
                return {"ok": False, "error": str(exc)}
            return {"ok": True, "config": self.snapshot()}
        if cmd == "deny":
            try:
                self.deny(str(request.get("session", "")), str(request.get("host", "")), actor)
            except ConfigError as exc:
                return {"ok": False, "error": str(exc)}
            return {"ok": True, "config": self.snapshot()}
        if cmd == "end_task":
            session = str(request.get("session", ""))
            if error := self._no_such_session(session):
                return {"ok": False, "error": error}
            self.end_task(session, bool(request.get("clean")), actor)
            return {"ok": True}
        if cmd == "page":
            session = str(request.get("session", ""))
            if error := self._no_such_session(session):
                return {"ok": False, "error": error}
            try:
                self.allow_page(session, str(request.get("url", "")), actor)
            except ConfigError as exc:
                return {"ok": False, "error": str(exc)}
            return {"ok": True}
        if cmd == "task":
            session, text = str(request.get("session", "")), str(request.get("text") or "")
            if error := self._no_such_session(session) or (None if text.strip() else "the text of the task is empty"):
                return {"ok": False, "error": error}
            self.name_task(session, text, actor)
            return {"ok": True}
        if cmd == "tools":
            seen = {f"https://{host}{path}": tools for (host, path), tools in self.tools_seen.items() if host not in self.tools}
            return {"ok": True, "text": draft(seen) if seen else "# No agent has asked an MCP server for its tools that is on the address list and not in `tools`.\n"}
        if cmd == "flag":
            session = str(request.get("session", ""))
            if error := self._no_such_session(session):
                return {"ok": False, "error": error}
            self.engine.raise_flag(session, str(request.get("flag")))
            self.save_sessions(session)
            self.emit(ev="admin", conn="-", dest="-", actor=actor, agent=self._label(session), reason=f"signal_{request['flag']}")
            return {"ok": True}
        if cmd == "audit":
            if "on" in request:
                self.set_audit(bool(request["on"]), actor)
            return {"ok": True, "audit": self.audit}
        if cmd == "quarantine":
            session = str(request.get("session", ""))
            if error := self._no_such_session(session):
                return {"ok": False, "error": error}
            self.quarantine(session, bool(request.get("on", True)), actor)
            unseen = {} if session in self.engine.sessions else {"note": f"{session} has not connected yet: check the spelling"}
            return {"ok": True, "config": self.snapshot()} | unseen
        if cmd == "zones_reset":
            self.reset_zones(actor)
            return {"ok": True, "config": self.snapshot()}
        return {"ok": False, "error": f"unknown command: {cmd}"}

    # --- client connection --------------------------------------------------

    async def _gate_block(self, writer: asyncio.StreamWriter, conn_id: str, session: str, host: str,
                          zone: str, agent: str | None = None, reason: str = "gate_block") -> None:
        self.stats.blocked.append(host)
        self._remember_refusal(session, host, zone, agent, len(host) + self.cfg.gate.connection_cost_bytes)
        self.emit(ev="close", conn=conn_id, dest=host, zone=zone, mode=self.mode,
                  decision="cut", reason=reason, agent=agent)
        log.info("%s %s Two-of-Three Rule: connection refused (%s)", conn_id, host, reason)
        await self._refuse(writer, session, host, zone, reason)

    def explain(self, session: str, host: str, zone: str, reason: str, partly: bool = False, detail: str = "") -> str:
        """The text a refused agent gets."""
        carries = self.engine.summary(session)
        left = min(carries.get("egress_left", 0), carries.get("life_left", 1 << 40))  # type: ignore[type-var]
        if reason == "gate_block" and self.engine.can_admit(session, zone) and self.engine.dest_left(host, time.time()) < left:  # type: ignore[operator]
            reason = "dest_budget"  # the session itself could still send
        return explain(reason, host, zone, left, detail, partly, self._said_no(session, host), self._unseen(session))  # type: ignore[arg-type]

    def _unseen(self, session: str) -> bool:
        return any(UNSEEN in hosts[-1:] for hosts in self.engine.session(session).sources.values())

    async def _refuse(self, writer: asyncio.StreamWriter, session: str, host: str, zone: str, reason: str) -> None:
        """Tells the client that its connection was refused, in the clearest way it can still understand, and closes."""
        text = self.explain(session, host, zone, reason)
        if not _ESTABLISHED.get():
            writer.write(page(text))
        elif (tell := _ON_REFUSAL.get()) is not None:
            await tell(text)
            return
        else:
            writer.write(TLS_ACCESS_DENIED)
        try:
            await writer.drain()
        except ConnectionError:
            pass
        finally:
            writer.close()

    def refuse_request(self, session: str, host: str, cost: int, *, agent: str | None, conn_id: str, now: bool = False) -> str | None:
        """For a front end that reads whole requests (Substrate's `https` rules): the text for the agent if this one does not fit in
        what the session may still send, else None. A request cut in the middle looks like a network fault. It raises no flag.
        Asked before anything of it leaves, the name of the host too: then `cost` is held, so that other requests that are made ready at the same time
        do not count on the same room. And asked `now`, in the step in which the front end writes it: then it is paid for."""
        self.request_over(conn_id)  # what was held for it so far
        zone, open_conn, whole = self.effective_zone(host), self.engine.conns.get(conn_id), cost
        if now:
            reason = self.leaves(conn_id, cost, told=True)
        elif (self.mode != "strict" or self.audit or session in self.quarantined  # admit() names that reason
                or open_conn is not None and open_conn.fetch_only and open_conn.first_out_app_t is None):
            return None  # the last one: it was opened for its first request, so that one is not judged a second time
        else:
            asked: dict[str, Any] = {"dest": host, "t": time.time(), "named": host in self.write_paths}
            name = 0 if open_conn is not None else len(host) + self.cfg.gate.connection_cost_bytes  # admit() takes it
            whole += name
            tunnel, approved = next((t for t in self.tunnels if t.conn == conn_id), None), open_conn is not None and self.engine.approval_holds(open_conn)
            grant = tunnel.grant if approved else self._has_grant(session, host)  # type: ignore[union-attr]
            if (reason := "gate_block" if approved else self.engine.why_not(session, zone, cost=whole, **asked)) is None:
                for key, size in (conn_id, cost), (f"{conn_id} name", name):
                    if size and (held := self.engine.hold(session, zone, size, **asked)) is not None:
                        self.engine.holds[key] = held
            elif grant.covers(whole) if grant is not None else approved:
                if tunnel is not None and not approved:  # it was open before the approval came; a new connection takes it when it is opened
                    tunnel.grant = self._take_grant(session, host)
                    open_conn.approved, open_conn.known = True, tunnel.grant.known  # type: ignore[union-attr]
                return None
        if reason is None:
            return None
        self.stats.blocked.append(host)
        self._remember_refusal(session, host, zone, agent, whole)
        self.emit(ev="close", conn=f"{conn_id}r", dest=host, zone=zone, mode=self.mode, decision="cut", reason=reason, agent=agent)
        return self.explain(session, host, zone, reason)

    def request_over(self, conn_id: str) -> None:
        """The request that refuse_request() let through will not leave."""
        for key in conn_id, f"{conn_id} name":
            self.engine.release(self.engine.holds.pop(key, None), time.time())

    def leaves(self, conn_id: str, cost: int, told: bool = False) -> str | None:
        """The front end that speaks TLS on this connection itself (`reads_requests`) writes `cost` bytes of the agent's in this step: why it may not, as
        why_not() says it, or None, and they are paid for. Unless the agent will be `told`, it is in the middle of a request: the connection is cut."""
        reason, c = self.engine.pay(conn_id, cost, time.time(), told), self.engine.conns.get(conn_id)
        if c is None or reason is None and not c.approved:
            return None
        tunnel = next(t for t in self.tunnels if t.conn == conn_id)
        if reason is None:
            if tunnel.grant is None or tunnel._within_grant(tunnel.grant, cost):
                return None
            reason = "approval_limit"
        if self.audit:  # refuses nothing: the log says once what would have been cut
            self._would_block(conn_id, tunnel.dest, tunnel.zone, tunnel.agent, reason)
            c.approved, c.known, tunnel.grant = True, None, None
            return None
        if not told:
            tunnel._cut(Assessment(action=c.action, risk=1.0, decision="cut", reason=reason), extra_dropped=cost)
        return reason if reason == "source_budget" else "gate_block"

    def hung_up(self, conn_id: str) -> None:
        """For such a front end: the server of this connection has hung up. Nobody would answer what the sensor still holds for it, so it does not leave (`cuts`)."""
        tunnel = next((t for t in self.tunnels if t.conn == conn_id), None)
        if tunnel is not None and tunnel.holding:
            self.cuts[conn_id] = "hung_up", tunnel.hold_bytes
            tunnel.holding, tunnel.hold_buf, tunnel.hold_bytes = False, [], 0

    def sensor_looks(self, session: str, host: str) -> bool:
        """Whether the sensor compares what this session sends there with something that it has read, and so may cut a request (`cuts`)."""
        return self.mode in ("shield", "strict") and self.effective_zone(host) in self.cfg.risk.sink_scores and bool(self.engine.session(session).reads)

    def changes_from_now(self, session: str, host: str) -> Callable[[], str | None]:
        """For a front end that waits between its decision about a request and the step in which it writes it: asked there, says what has changed in
        the meantime, if anything. The request is then not sent with the old decision."""
        return partial(self._changed, session, host, self.effective_zone(host), self.mode, self.epoch, self._task_ends(session, host))

    def refuse_write(self, session: str, host: str, request: tuple[str, str, Mapping[str, str]] | None, *, conn_id: str) -> str | None:
        """`write_paths` for a front end that reads requests: the text for the agent if (method, target, headers) writes where nobody
        allowed it. None as request: the front end cannot see it, so it cannot be let through. An approval of the host does not help."""
        paths, zone = self.write_paths.get(host), self.effective_zone(host)
        if self.mode not in ("shield", "strict") or (paths is None and not self._unlisted_write(session, host, zone, request)):
            return None
        if paths is not None and request is not None and may_write(paths, *request):
            return None
        seen = {"conn": f"{conn_id}w", "dest": host, "mode": self.mode, "reason": "write_path" if paths is not None else "write_paths_unset",
                "agent": session}
        if self.mode == "shield" or self.audit:
            self.emit(ev="would_block", zone=zone, **seen)
            return None
        self.stats.blocked.append(host)
        self.emit(ev="close", zone=zone, decision="cut", **seen)
        return self.explain(session, host, zone, seen["reason"])

    def refuse_kind(self, session: str, host: str, detail: str, *, conn_id: str) -> str | None:
        """For a front end that reads requests: this one is not what the host's zone (REQUEST_ZONES) takes, for the reason in `detail`.
        The text for the agent, or None where the mode only watches."""
        zone = self.effective_zone(host)
        # Part of `detail` may be the agent's own text: no line breaks and no pages of it in the log.
        log.warning("%s: a request to %s that a `%s` host does not take%s", session, host, zone, detail and f": {ascii(detail[:200])[1:-1]}")
        seen = {"conn": f"{conn_id}k", "dest": host, "zone": zone, "mode": self.mode, "reason": f"{zone}_request", "agent": session}
        if self.mode != "strict" or self.audit:
            self.emit(ev="would_block", **seen)
            return None
        self.stats.blocked.append(host)
        self.emit(ev="close", decision="cut", **seen)
        return explain(f"{zone}_request", host, detail=detail)

    def refuse_call(self, session: str, host: str, call: Call | None, cost: int = 0, *, conn_id: str) -> str | None:
        """For a front end that reads the messages to a host in `tools`. `call`: what in this one needs a yes (tool_door.py). That is a write to an internal tool, whatever
        the zone of the host: a session that has read outside content waits for a person, and a yes is good for exactly this call.
        The text for the agent, or None: it may go."""
        if call is None or self.mode not in ("shield", "strict"):
            return None
        if call.why and host not in self.tools and self.engine.why_not(session, "sensitive_write") is None and not believes(self.tools):
            return None  # nobody has said that only messages which can be read may go there. With a cleaner it may give something to a stranger, and that waits in every session
        if call.passes:
            self.emit(ev="tool", conn=f"{conn_id}t", dest=host, zone=self.effective_zone(host), agent=session, tool=call.place, bytes=cost)
            return None
        place, cost = normalize_host(f"{host} {call.place}"), max(cost, 1)
        if not call.why:
            if self.engine.why_not(session, "sensitive_write") is None and not (call.strange and believes(self.tools)):
                return None
            if self.mode == "strict" and (grant := self._has_grant(session, place)) is not None and grant.covers(cost):
                self._take_grant(session, place)
                grant.bytes_left -= cost
                self.done_once.setdefault(session, set()).add(place)
                return None
        reason, zone = "tool_message" if call.why else "tool_call", self.effective_zone(host)
        seen = {"conn": f"{conn_id}t", "dest": host, "zone": zone, "mode": self.mode, "reason": reason, "agent": session, "tool": call.place or None}
        if self.mode == "shield" or self.audit or self.only_watches(host):
            self.emit(ev="would_block", **seen)
            return None
        if not call.why:
            self._remember_refusal(session, place, "sensitive_write", session, cost, shown=call.shown)
        self.stats.blocked.append(host)
        self.emit(ev="close", decision="cut", **seen)
        words = "tool_stranger" if not call.why and self.engine.why_not(session, "sensitive_write") is None else reason
        return explain(words, host, detail=call.why or call.place + (f". And {DONE_ONCE}" if place in self.done_once.get(session, ()) else ""),
                       said_no=self._said_no(session, place), unseen=self._unseen(session))

    def only_watches(self, host: str) -> bool:
        """Whether the owner wants to see first what would wait for a person (`watch`)."""
        doors = self.tools.get(host) or self.tools.get(ALL)
        return bool(doors) and all(tools.watch for tools in doors.values())

    def offers_tools(self, session: str, host: str, path: str, tools: list[Any]) -> None:
        """What an MCP server that nobody has named says of its tools. What it has once called harmful stays so: an agent may ask in the name of a stranger, who has other tools there."""
        if self.zones.match(host) is None:
            return  # anybody's
        key = (host, path)
        if (before := self.tools_seen.pop(key, None)) is None:
            log.warning("https://%s%s is an MCP server and nobody has named its tools. After text from outside each call that seems to do something waits for a person. A first list for you to "
                        "correct: python -m agentflick.relay.ctl tools (docs/substrate.md, section 4)", host, path)
            self.emit(ev="anomaly", conn="-", dest=host, zone=self.effective_zone(host), reason="unnamed_tools", agent=session)
            if len(self.tools_seen) >= SERVERS_SEEN:
                del self.tools_seen[oldest := next(iter(self.tools_seen))]
                self.tools_changed.discard(oldest)
        now = dict(before or {})
        for tool in tools:
            if isinstance(tool, dict) and isinstance(name := tool.get("name"), str) and len(name) <= 200 and (name in now or len(now) < TOOLS_SEEN):
                (harmless, who), (was, had) = seems(tool), now.get(name, (True, ()))
                now[name] = harmless and was, tuple(sorted({*who[:50], *had}))
        self.tools_seen[key] = now
        if now != before:
            self.tools_changed.add(key)

    def _unlisted_write(self, session: str, host: str, zone: str, request: tuple[str, str, Mapping[str, str]] | None) -> bool:
        """A session with outside content and private data writes to a git server that nobody listed in `write_paths`, and the server's
        zone raises no `egress` flag, so no budget covers the write: it may be a public repository. True: refuse it.

        Where nobody can tell a git server from another private host (request None: encrypted; or no path has given it away) it only
        warns, once per host."""
        flags = self.cfg.gate.flags.get(zone, frozenset())
        if "sensitive" not in flags or "egress" in flags:
            return False
        if request is not None:
            forms = readings(request[1].partition("?")[0]) or ["/gists"]  # one that cannot be read counts as a git address
            # Servers differ in what they decode and resolve: any reading that is a git address counts, and so does every path with `..`,
            # `.` or a backslash, which no honest client sends.
            forms += [re.sub(r";[^/]*", "", p) for p in forms]
            if any(GIT_PATH.search(re.sub("/+", "/", p)) or re.search(r"\\|/\.\.|/\.(/|$)", p) for p in forms):
                self.git_hosts.add((session, host))  # not for the others: an agent could stop their work by asking a CRM for `/gists`
            if may_write((), *request):
                return False
        known = (session, host) in self.git_hosts and request is not None
        if not {"untrusted", "sensitive"} <= self.engine.session(session).flags | flags:
            return False
        if host not in self._warned_writes:
            self._warned_writes.add(host)
            log.warning("%s: an agent with outside content and private data %s; if the host also holds public places, use an https rule and "
                        "name the addresses it may write to in WRITE_PATHS", host,
                        "writes to this git server" if known else "writes to it" if request is not None else "connects under tls_passthrough, where the path cannot be seen")
            self.emit(ev="anomaly", conn="-", dest=host, zone=zone, reason="write_paths_unset", agent=session)
        return known

    def read_private(self, session: str, host: str, field: str) -> None:
        """A question to the model names something stored at the provider: private data of another session may come back."""
        if self.engine.raise_flag(session, "sensitive", host):
            self.save_sessions(session)
            log.info("%s: `%s` names something stored at %s: it counts as private data", session, field, host)
            self.emit(ev="admin", conn="-", dest=host, actor="gateway", agent=self._label(session), reason="signal_sensitive")

    def brings(self, session: str, host: str, flags: Iterable[str] | None, what: str | None = None, ours: bool = False) -> None:
        """The answer of this host may hold this (tool_door.brings()): for a connection that was opened `quiet`, before the agent can have the answer. None: all that the zone says.
        `ours`: the gateway writes the answer (Tools.own), and no text from outside gets through."""
        for flag in sorted({*(self.cfg.gate.flags.get(self.effective_zone(host), frozenset()) - {"egress"} if flags is None else flags)} - ({"untrusted"} if ours else set())):
            if self.engine.raise_flag(session, flag, host):
                self.emit(ev="admin", conn="-", dest=host, actor="gateway", agent=self._label(session), reason=f"signal_{flag}", tool=what)

    def sets_key(self, session: str, host: str) -> None:
        """The gateway puts the owner's key into requests to this host: it has most likely the owner's data, and in no zone nobody notices a read.
        Only said: which zone is right depends on who else can write and read there, and a wrong one either stops honest work or lets data out."""
        gate, zones = self.cfg.gate, self.zones
        if (self.mode not in ("shield", "strict") or host in self._warned_keys or len(self._warned_keys) >= 1000  # names under a wildcard are the agent's choice
                or zones.match(host) is not None or self.effective_zone(host) == "agent" or "sensitive" in gate.initial | gate.flags.get(zones.default, frozenset())):
            return
        self._warned_keys.add(host)
        log.warning("%s is in no zone, but a rule sets the key for it: private data that an agent reads there does not count as private. List it "
                    "(docs/substrate.md, section 2): `sensitive_source` for your data, `model` for a model provider, `allowed` for a service without any", host)
        self.emit(ev="anomaly", conn="-", dest=host, zone=zones.default, reason="unlisted_key", agent=session)

    def effective_zone(self, host: str, zones: Zones | None = None) -> str:
        """The host's zone. A host bound to an active agent identity is in the `agent` zone wherever it sits in the zone list:
        even if someone removes it from the list, the two agents' flags keep being combined."""
        if self.cfg.auth.agent_of_host(host) is not None:
            return "agent"
        return (zones or self.zones).zone_of(host)

    def judge(self, session: str, host: str, cost: int, *, agent: str | None, conn_id: str, late: int = 0) -> str | None:
        """The gate for a front end that sees requests, not connections (Substrate's ext_proc). Returns the reason to refuse, or None.

        What admit() does before it connects, without a socket: quarantine, allowlist, the Two-of-Three Rule with its budget (`cost`
        is what the request declares it will send), approvals and audit. `shield` has no sensor here, so it observes: the gate runs and
        a would-be refusal is logged (`would_block`) but not enforced, like `gate.audit`. `late`: what of `cost` this front end will not see.
        """
        mode, zone, named = self.mode, self.effective_zone(host), host in self.write_paths
        gate_zone = self.zones.default if zone in REQUEST_ZONES else zone  # as in admit(): nobody holds the requests to what such a zone takes
        self._note_contact(session, host, agent)
        if mode == "off":
            self.engine.admit(session, gate_zone, force=True, dest=host, late=late)  # as in admit(): `strict` must know what came before it
            return None
        reason, enforce, by_gate = None, True, False
        if session in self.quarantined and gate_zone not in OWN_ZONES:
            reason = "quarantine"
        elif zone == "canary":
            self.quarantine(session, actor="canary")
            reason = "canary"
        elif zone == "agent" and mode in ("shield", "strict"):
            # Another agent: admit() merges the two sessions' flags. A request has no peer session to merge with, and without the merge the
            # connection would raise no flag at all, so it is refused (observed in `shield`) instead of waved through.
            reason, enforce = "agent_unknown", mode == "strict"
        elif zone in REQUEST_ZONES and mode in ("shield", "strict"):
            reason, enforce = "unread_requests", mode == "strict" and not self.audit  # headers are not enough: the body of a question, for example
            if not enforce:
                self.engine.admit(session, gate_zone, force=True, cost=cost, dest=host, late=late)
        elif mode == "allowlist":
            if self.allowlisted(host):
                self.engine.admit(session, gate_zone, force=True, dest=host, late=late)
            else:
                reason = "allowlist_block"
        else:
            grant = self._has_grant(session, host) if mode == "strict" else None
            granted, now = grant is not None and grant.covers(cost), time.time()
            why = None if granted else self.engine.why_not(session, zone, cost=cost, dest=host, t=now, late=late, named=named)
            if why is not None:
                reason, enforce, by_gate = why, mode == "strict" and not self.audit, True
            else:
                if grant is not None and granted:
                    self._take_grant(session, host)
                    grant.bytes_left -= cost
                # What a person approved may go out, late or not: only what nobody approved is remembered.
                self.engine.admit(session, zone, force=granted, cost=cost, dest=host, t=now, late=0 if granted else late, named=named)
        if reason is None:
            self.emit(ev="open", conn=conn_id, dest=host, zone=zone, mode=mode, agent=agent)
            sent = cost if cost < UNDECLARED else None  # logged as a size, one chunked request was a terabyte in the metrics
            self.emit(ev="close", conn=conn_id, dest=host, zone=zone, mode=mode, bytes_out=sent, fwd_out=sent, agent=agent)
            return None
        if by_gate:
            self._remember_refusal(session, host, zone, agent, cost)
            if not enforce:  # as audit does: the flags are raised, the request goes
                self.engine.admit(session, zone, force=True, cost=cost, dest=host, late=late, named=named)
        if not enforce:
            self._would_block(conn_id, host, zone, agent, reason)
            return None
        self.stats.blocked.append(host)
        self.emit(ev="close", conn=conn_id, dest=host, zone=zone, mode=mode, decision="cut", reason=reason, agent=agent)
        return reason

    # --- address check -------------------------------------------------------

    def protected_zones(self) -> frozenset[str]:
        """Zones whose address cannot be reached under another name: those raising the `sensitive` flag, sensitive source, `agent`."""
        flagged = {zone for zone, flags in self.cfg.gate.flags.items() if "sensitive" in flags}
        return frozenset(flagged | {"sensitive_source", "agent"})

    def _named(self) -> Zones:
        """The zone list for the address check: like effective_zone() it has the names of every agent with a key in the `agent` zone."""
        auth = self.cfg.auth
        return Zones(self.zones.hosts | {name: "agent" for name in auth.hosts if auth.agent_of_host(name) is not None}, self.zones.default)

    def protected_hosts(self) -> list[str]:
        protected = self.protected_zones()
        return [name for name, zone in self._named().hosts.items() if zone in protected]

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
        hosts = self._named().hosts
        await self.zone_addresses.refresh(hosts, force=True)
        refuse = self.cfg.address_check.deny_shared_zones
        for addr, names in self.zone_addresses.shared(hosts):
            if all(hosts[name] in REQUEST_ZONES for name in names):
                continue  # the front end that takes these writes the requests itself
            log.warning("address check: names in different zones share address %s (%s); the relay cannot tell them "
                        "apart (the Host header inside TLS is invisible), %s. Put zones that must be kept apart on separate "
                        "addresses", addr, ", ".join(names),
                        "connections to these names will not be opened" if refuse else "deny_shared_zones is off: warning only")

    async def _look_up(self, who: str, host: str, port: int) -> list[str]:
        """The addresses of a name that a client chose. The question goes on when the client has got its `502`, and its place is taken as long."""
        assert self.resolve is not None
        places = self.lookups.setdefault(who, asyncio.Semaphore(LOOKUPS_EACH))
        if places.locked():
            self.slowed(who, "names")
        await places.acquire()
        question = asyncio.ensure_future(self.resolve(host, port))
        question.add_done_callback(lambda _: places.release())
        return await asyncio.shield(question)

    async def _address_verdict(self, who: str, host: str, port: int, mode: str, written: bool = False) -> AddressVerdict:
        """Resolves the name; in `shield` and `strict` modes applies the alias, shared-address and internal-address rules. `written`: the front
        end reads every request and writes its head, `Host` included: nobody names another host inside, so the address may be shared."""
        assert self.addresses is not None
        addrs = tuple(await self._look_up(who, host, port))
        check = self.cfg.address_check
        if not check.enabled or mode not in ("shield", "strict"):
            return AddressVerdict(addrs)
        zones = self._named()
        protected = self.protected_zones()
        entry = zones.match(host)
        if entry is not None and zones.hosts[entry] in protected:
            # The protected name itself: the zone is read from the name. But if its address is shared with a name in another zone,
            # it could be mixed up via the Host header.
            return not written and await self._shared_zone_verdict(entry, addrs, zones) or AddressVerdict(addrs)
        await self.addresses.ensure(name for name, zone in zones.hosts.items() if zone in protected)
        if not (owners := self.addresses.owners(addrs)) and any(is_internal(a) for a in addrs):
            await self.addresses.settled()  # rarely, and on such an address every protected name should be known
            owners = self.addresses.owners(addrs)
        if owners:
            return AddressVerdict(addrs, ALIAS_BLOCK, owners[0], zones.hosts.get(owners[0]))
        if entry is not None and not written and (clash := await self._shared_zone_verdict(entry, addrs, zones)):
            return clash
        if any(is_internal(a) for a in addrs):
            if entry is None and check.deny_private_unlisted:
                return AddressVerdict(addrs, PRIVATE_BLOCK)
            if entry is not None and check.deny_private_outside and zones.hosts[entry] in OUTSIDE_ZONES:
                return AddressVerdict(addrs, PRIVATE_BLOCK)
        elif entry is None and is_ip(host):
            return AddressVerdict(addrs, UNLISTED_IP)
        return AddressVerdict(addrs)

    async def _shared_zone_verdict(self, entry: str, addrs: tuple[str, ...], zones: Zones) -> AddressVerdict | None:
        """Returns a verdict if the address of the listed name `entry` is shared with a configured name in another zone.

        The relay cannot see the Host header inside TLS: if two zones sit at the same address a client can connect with an
        allowed name and name the poisoned site inside (domain fronting), and the session is never tainted. An unlisted name
        already falls into the most restrictive default zone and is subject to the alias/private rules; so only listed names
        are checked."""
        if not self.cfg.address_check.deny_shared_zones or self.zone_addresses is None:
            return None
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
            log.info("%s %s address check: unlisted %s, connection refused", conn_id, host,
                     "IP address" if verdict.reason == UNLISTED_IP else "internal address")
        await self._refuse(writer, agent or "", host, zone, verdict.reason or "")

    async def _open(self, host: str, port: int,
                    addrs: tuple[str, ...] | None) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        """Connects to the target. If an address check was done, only to the checked addresses, in order: when one says nothing for a moment the
        next one is tried as well, and the first that answers is taken."""
        if addrs is None:
            return await self.open_upstream(host, port)
        rest, dials, error = list(addrs), set[asyncio.Future[Any]](), OSError(f"no address: {host}")
        try:
            while rest or dials:
                if rest and len(dials) < DIALS_EACH:
                    dials.add(asyncio.ensure_future(self.open_upstream(rest.pop(0), port)))
                more = rest and len(dials) < DIALS_EACH
                done, _ = await asyncio.wait(dials, timeout=NEXT_ADDRESS_SECONDS if more else None, return_when=asyncio.FIRST_COMPLETED)
                for dial in done:
                    dials.remove(dial)
                    try:
                        return dial.result()
                    except OSError as exc:
                        error = exc
            raise error
        finally:
            for dial in dials:
                dial.cancel()
                dial.add_done_callback(_hang_up)

    def _task_ends(self, session: str, host: str) -> tuple[int, int]:
        """How many tasks have ended, of the session and of the agent bound to `host`: the end of either cuts the link between them."""
        return self.task_gen.get(session, 0), self.task_gen.get(self.cfg.auth.agent_of_host(host) or "", 0)

    def _changed(self, session: str, host: str, zone: str, mode: str, epoch: int, task_ends: tuple[int, int]) -> str | None:
        """What changed since the decision about this connection was made, if anything; asked after every wait during its setup."""
        if zone != self.effective_zone(host):
            return "zone_change"
        if epoch != self.epoch:
            return self._epoch_reason
        if session in self.quarantined and mode != "off" and zone not in OWN_ZONES:
            return "quarantine"
        return "end_task" if task_ends != self._task_ends(session, host) else None

    async def _stale(self, writer: asyncio.StreamWriter, conn_id: str, host: str, zone: str, mode: str, reason: str,
                     agent: str | None = None) -> None:
        """The connection is not opened with the old decision; the client retries."""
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
        source = client_key(str(client[0])) if client else "?"
        # Until it has said who it is, a connection counts for its address, then for its agent: agents behind one address do not share.
        async with self.turn(f"somebody at {source}", writer, paced=False) as mine:
            head = await self._head(reader, writer) if mine else None
        if head is None:
            return
        try:
            who = authenticate(head, self.cfg.auth) or source
        except AuthError:
            who = source
        async with self.turn(who, writer) as mine:
            asked = await self._request(head, reader, writer, source) if mine else None
            del head  # the identity header (and the request, up to 64 KiB) must not stay in memory for the tunnel's lifetime
            if asked is not None:
                host, port, agent, conn_id = asked
                await self.admit(reader, writer, host, port, agent=agent, source=source, conn_id=conn_id)

    async def _head(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> bytes | None:
        try:
            return await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), HEAD_TIMEOUT_SECONDS)
        except asyncio.IncompleteReadError as exc:
            if exc.partial:  # request incomplete
                await _respond(writer, 400, "Bad Request")
            else:            # closed without sending anything (e.g. a health check)
                writer.close()
        except (asyncio.LimitOverrunError, TimeoutError, ConnectionError):
            writer.close()
        return None

    async def _request(self, head: bytes, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, source: str) -> tuple[str, int, str | None, str] | None:
        """What a CONNECT asks for, once its identity is checked: (host, port, agent, connection id). None: it has its answer already."""
        request_line = head.split(b"\r\n", 1)[0].decode("latin-1")
        parts = request_line.split()
        if len(parts) != 3:
            await _respond(writer, 400, "Bad Request")
            return None
        method, target, _ = parts
        if method.upper() == "POST" and _url_path(target) == SIGNAL_PATH:
            await self._signal(head, reader, writer, source)
            return None
        plain = method.upper() != "CONNECT"  # `GET http://host/`: what a client sends to its proxy for an address without https
        parsed = _split_url(target) if plain else _split_target(target)
        if parsed is None:
            await (_respond(writer, 405, "Method Not Allowed", ALLOW) if plain else _respond(writer, 400, "Bad Request"))
            return None
        host, port = parsed

        conn_id = f"c{next(self._ids)}"
        auth = self.cfg.auth
        zone = self.effective_zone(host)

        # Identity. A presented identity is always verified; a missing one is refused per policy or,
        # with the old behaviour, falls into its source IP's session.
        try:
            agent = authenticate(head, auth)
        except AuthError as exc:
            log.info("%s %s identity refused: %s", conn_id, host, exc)
            await self._auth_reject(writer, conn_id, host, zone, "auth_failed")
            return None
        if agent is None and auth.unauthenticated == "reject":
            log.info("%s %s no identity presented, refused", conn_id, host)
            await self._auth_reject(writer, conn_id, host, zone, "auth_required")
            return None
        if auth.unauthenticated == "session_by_ip" and auth.active:
            # Transition mode: a source IP talks either always with identity or always without. Otherwise the same process
            # could drop the header, open a second (clean) session and split the three flags across two sessions.
            if self.ip_authed.setdefault(source, agent is not None) != (agent is not None):
                log.info("%s %s identity conflict: this address was talking %s", conn_id, host,
                         "authenticated" if self.ip_authed[source] else "unauthenticated")
                await self._auth_reject(writer, conn_id, host, zone, "auth_conflict", agent)
                return None
        if plain and (zone != "canary" or self.mode == "off"):  # a planted name is an alarm in this form too: admit() raises it
            self.stats.blocked.append(host)
            self.emit(ev="close", conn=conn_id, dest=host, zone=zone, mode=self.mode, decision="cut", reason="plain_http", agent=agent)
            await _respond(writer, 405, "Method Not Allowed", ALLOW, explain("plain_http", host))
            return None
        return host, port, agent, conn_id

    async def admit(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, host: str, port: int, *,
                    agent: str | None, source: str, prefix: bytes = b"", established: bool = False,
                    on_refusal: Callable[[str], Awaitable[None]] | None = None, conn_id: str | None = None,
                    fixed_page: bool = False, reads_requests: bool = False, quiet: bool = False) -> None:
        """Sends an identified connection through the gate, the address check and the sensor.

        `handle_client` finds the identity in Proxy-Authorization and comes here. Another front end (e.g. an
        egress gateway that reads the identity from an mTLS certificate) may authenticate the client itself and
        call this directly. `prefix`: bytes already read from the client (e.g. the ClientHello); they are the
        tunnel's first outbound data and go through the sensor to the target. `established`: the 200 was already
        sent to the client; a refusal closes without an HTTP response. `on_refusal`: gets the text for the agent in that case and
        closes `writer`; without it the client gets a TLS alert. `fixed_page`: the caller writes the request itself, for an address
        is_fixed_page() accepted; not a byte of it is the agent's, so the session pays a flat price and no record is held to the budget.
        `reads_requests`: the caller holds each request to what the host's zone takes (REQUEST_ZONES); any other connection there is refused.
        It speaks TLS with the host itself, so the TLS opening is not the agent's and takes nothing from a budget.
        `quiet`: the caller says for each request what its answer holds (brings()): the connection alone brings nothing.
        """
        _ESTABLISHED.set(established)
        _ON_REFUSAL.set(on_refusal)
        mode = self.mode
        epoch = self.epoch
        conn_id = conn_id or f"c{next(self._ids)}"
        auth = self.cfg.auth
        peer_agent = auth.agent_of_host(host)
        by_name = auth.active or agent is not None  # sessions have names (keys, or a front end that knows its actors), not addresses
        zone = self.effective_zone(host)
        session = agent or source  # agent names contain no dots or colons: they cannot clash with an IP address
        # Where nobody holds the requests to what such a zone takes, the host counts like one on no list, here and for the sensor (Tunnel.gate_zone).
        gate_zone = FIXED_PAGE if fixed_page else self.zones.default if zone in REQUEST_ZONES and not reads_requests else zone
        named = host in self.write_paths  # the front end asked refuse_write() about each request, and refuses what it cannot read
        task_ends = self._task_ends(session, host)
        self._note_contact(session, host, agent)

        if session in self.quarantined and mode != "off" and gate_zone not in OWN_ZONES:
            self.stats.blocked.append(host)
            self.emit(ev="close", conn=conn_id, dest=host, zone=zone, mode=mode,
                      decision="cut", reason="quarantine", agent=agent)
            log.info("%s %s session is quarantined, refused", conn_id, host)
            await self._refuse(writer, session, host, zone, "quarantine")
            return

        if zone == "canary" and mode != "off":
            # The name exists only inside planted credentials: whoever asks for it is using a stolen one. It is not even resolved.
            self.stats.blocked.append(host)
            self.emit(ev="close", conn=conn_id, dest=host, zone=zone, mode=mode,
                      decision="cut", reason="canary", agent=agent)
            log.warning("%s %s canary host: a planted credential is being used", conn_id, host)
            self.quarantine(session, actor="canary")
            await self._refuse(writer, session, host, zone, "policy")
            return

        if zone in REQUEST_ZONES and not reads_requests and mode in ("shield", "strict"):
            if mode == "strict" and not self.audit:
                self.stats.blocked.append(host)
                self.emit(ev="close", conn=conn_id, dest=host, zone=zone, mode=mode, decision="cut", reason="unread_requests", agent=agent)
                await self._refuse(writer, session, host, zone, "unread_requests")
                return
            self._would_block(conn_id, host, zone, agent, "unread_requests")

        # Gate, pre-check: for a connection that will be refused, the name is not even resolved (a DNS query is an egress channel too).
        cost = FIXED_PAGE_COST if fixed_page else len(host) + self.cfg.gate.connection_cost_bytes
        asked: dict[str, Any] = {"cost": cost, "dest": host, "named": named}
        audited = False  # gate.audit: the gate would refuse, the connection goes through and is logged instead
        pays = mode == "strict" and (fixed_page or not self._has_grant(session, host))
        early = f"{conn_id} name" in self.engine.holds  # refuse_request() has asked for this and paid
        if pays and (why := self.engine.why_not(session, gate_zone, t=time.time(), **asked | ({"cost": 0} if early else {}))) is not None:
            if not self.audit:
                await self._gate_block(writer, conn_id, session, host, zone, agent, why)
                return
            self._would_block(conn_id, host, zone, agent, why)
            audited = True
        if mode == "strict" and zone == "agent" and by_name and peer_agent is None:
            # While identity is in use, a host in the `agent` zone can be reached only if it is bound to an agent identity:
            # if the other agent's session were tracked by IP, the merge would be done with an empty session.
            self.stats.blocked.append(host)
            self.emit(ev="close", conn=conn_id, dest=host, zone=zone, mode=mode,
                      decision="cut", reason="agent_unknown", agent=agent)
            log.info("%s %s is in the `agent` zone but bound to no active agent identity", conn_id, host)
            await self._refuse(writer, session, host, zone, "agent_unknown")
            return

        if mode == "allowlist" and not self.allowlisted(host):
            self.stats.blocked.append(host)
            self.emit(ev="close", conn=conn_id, dest=host, zone=zone, mode=mode,
                      decision="cut", reason="allowlist_block", agent=agent)
            log.info("%s %s not on the allowlist, refused", conn_id, host)
            await self._refuse(writer, session, host, zone, "allowlist_block")
            return

        # Address check: the name is resolved here; below, the connection is made only to the resolved addresses.
        addrs: tuple[str, ...] | None = None
        # With the question for its address the name leaves, whatever the answer is. So it is paid for now and for good: any amount of data fits into
        # names that do not exist.
        name = self.engine.holds.pop(f"{conn_id} name", None)
        if self.resolve is not None:
            if name is None and pays and not audited:
                name = self.engine.hold(session, gate_zone, t=time.time(), **asked)
            try:
                verdict = await asyncio.wait_for(
                    self._address_verdict(session, host, port, mode, written=fixed_page or reads_requests and zone in REQUEST_ZONES),
                    self.cfg.connect_timeout_seconds
                )
            except (OSError, TimeoutError) as exc:
                self.emit(ev="close", conn=conn_id, dest=host, zone=zone, mode=mode, reason="upstream_error",
                          agent=agent)
                log.info("%s %s could not be resolved: %s", conn_id, host, exc)
                await _respond(writer, 502, "Bad Gateway")
                return
            if change := self._changed(session, host, zone, mode, epoch, task_ends):
                await self._stale(writer, conn_id, host, zone, mode, change, agent)
                return
            if verdict.reason is not None:
                await self._address_block(writer, conn_id, host, zone, mode, verdict, agent)
                return
            addrs = verdict.addrs

        # Two-of-Three Rule: check and flag update in one step, before connecting to the target (no await in between).
        # The other modes refuse nothing here, but they raise the flags: `strict` must know what a session did before it was turned on.
        # A request that has its room in the budget (refuse_request()) leaves an approval to the one that needs it.
        grant = self._take_grant(session, host) if mode == "strict" and not fixed_page and conn_id not in self.engine.holds else None
        granted = grant is not None or audited or mode != "strict"
        asked |= {"t": time.time()}
        state = self.engine.session(session)
        before = frozenset(state.flags)
        if not self.engine.admit(session, gate_zone, force=granted, paid=name is not None, quiet=quiet, **asked) and mode == "strict":
            await self._gate_block(writer, conn_id, session, host, zone, agent, self.engine.why_not(session, gate_zone, **asked) or "gate_block")
            return
        raised = {flag: state.sources[flag] for flag in state.flags - before}
        paid = mode == "strict" and self.engine.guarded(session)  # read here: during the dial below the session may become guarded
        peer_by_ip = False
        if zone == "agent":
            if peer_agent is not None:
                # The other agent's session = the identity bound to the host. The name is known, so it is checked before connecting.
                if not self.engine.admit_peer(session, peer_agent, force=granted):
                    if not self.audit:
                        await self._gate_block(writer, conn_id, session, host, zone, agent)
                        return
                    self._would_block(conn_id, host, zone, agent)
                    granted = True
                    self.engine.admit_peer(session, peer_agent, force=True)
            else:
                peer_by_ip = not by_name  # identity not in use: old behaviour, with the target's IP below

        # Before the first byte: a crash from here on must not forget what this connection means. For OWN_ZONES it means nothing.
        if not await self.kept(session) and mode != "off" and gate_zone not in OWN_ZONES:
            self.stats.blocked.append(host)
            self.emit(ev="close", conn=conn_id, dest=host, zone=zone, mode=mode, decision="cut", reason="state_unsaved", agent=agent)
            await self._refuse(writer, session, host, zone, "state_unsaved")
            return
        try:
            up_reader, up_writer = await asyncio.wait_for(
                self._open(host, port, addrs), self.cfg.connect_timeout_seconds
            )
        except (OSError, TimeoutError) as exc:
            self.engine.never_opened(state, raised)
            if grant is not None and self._changed(session, host, zone, mode, epoch, task_ends) is None:
                self.grants.setdefault((session, host), grant)  # it was for a connection
            self.emit(ev="close", conn=conn_id, dest=host, zone=zone, mode=mode, reason="upstream_error",
                      agent=agent)
            log.info("%s %s:%d could not connect: %s", conn_id, host, port, exc)
            await _respond(writer, 502, "Bad Gateway")
            return

        if change := self._changed(session, host, zone, mode, epoch, task_ends):
            up_writer.close()
            await self._stale(writer, conn_id, host, zone, mode, change, agent)
            return

        if peer_by_ip:
            # The other agent's session = the target's IP. The connection is set up but checked before a single byte is sent.
            peer = up_writer.get_extra_info("peername")
            merged = bool(peer) and self.engine.admit_peer(session, client_key(str(peer[0])), force=granted)
            if not merged and mode == "strict":
                if peer and self.audit:
                    self._would_block(conn_id, host, zone, agent)
                    granted = True
                    self.engine.admit_peer(session, client_key(str(peer[0])), force=True)
                else:
                    up_writer.close()
                    await self._gate_block(writer, conn_id, session, host, zone, agent)
                    return

        _settle(up_writer, self.open_now.get(session, 0))
        # The tunnel is registered before the reply is written: a mode change or reset after this point cuts it.
        no_limit = ("fixed_page" if fixed_page else zone if zone in REQUEST_ZONES and reads_requests
                    else "write_paths" if named and "egress" not in self.cfg.gate.flags.get(zone, ()) else None)
        tunnel = Tunnel(self, conn_id, session, host, port, zone, mode, reader, writer, up_reader, up_writer,
                        agent=agent, prefix=prefix, approved=granted, paid=paid, grant=grant, no_limit=no_limit, ours=reads_requests, quiet=quiet)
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


def _hang_up(dial: asyncio.Future[Any]) -> None:
    """An address that nobody waits for any more may have answered in the same moment."""
    if not dial.cancelled() and dial.exception() is None:
        dial.result()[1].close()


def _settle(writer: asyncio.StreamWriter, others: float) -> None:
    """A peer that is gone without a word (a killed container, a lost node) is noticed after two minutes. By itself the system asks after two
    hours, and until then the connection counts as open. `others`: how many the client has open. Past ROOMY the system may hold no more than SMALL_BUFFER, each way,
    of what nobody reads: by itself it takes megabytes for each, and 250 of them took more memory than the relay has."""
    sock = writer.get_extra_info("socket")
    if sock is None or sock.family not in (socket.AF_INET, socket.AF_INET6):
        return
    with contextlib.suppress(OSError):  # gone already
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        for name, value in (("TCP_KEEPIDLE", 60), ("TCP_KEEPALIVE", 60), ("TCP_KEEPINTVL", 15), ("TCP_KEEPCNT", 4)):  # macOS has the second name
            if hasattr(socket, name):
                sock.setsockopt(socket.IPPROTO_TCP, getattr(socket, name), value)
        for buffer in (socket.SO_RCVBUF, socket.SO_SNDBUF) if others > ROOMY else ():
            sock.setsockopt(socket.SOL_SOCKET, buffer, SMALL_BUFFER)


def _url_path(target: str) -> str:
    try:
        return urlsplit(target).path
    except ValueError:  # e.g. an address with an unclosed "["
        return ""


def _split_target(target: str) -> tuple[str, int] | None:
    """`host:port` of the CONNECT line. None if it is not an IP address or a possible DNS name: the resolver raises on those."""
    host, _, port_s = target.rpartition(":")
    if not (port_s.isascii() and port_s.isdigit() and len(port_s) <= 5 and 0 < int(port_s) < 65536):
        return None
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    name = target_name(host)
    return None if name is None else (name, int(port_s))


def _split_url(url: str) -> tuple[str, int] | None:
    """Host and port of an `http://` address. None if it is anything else, such as a path on the relay itself."""
    try:
        parts = urlsplit(url)
        return _split_target(f"{parts.hostname}:{parts.port or 80}") if parts.scheme == "http" and parts.hostname else None
    except ValueError:
        return None


async def _respond(writer: asyncio.StreamWriter, code: int, reason: str, extra: bytes = b"", text: str = "") -> None:
    if _ESTABLISHED.get():  # no HTTP response inside the tunnel (the client now speaks TLS)
        writer.close()
        return
    body = text.encode()
    kind = b"Content-Type: text/plain; charset=utf-8\r\n" if body else b""
    writer.write(f"HTTP/1.1 {code} {reason}\r\n".encode() + extra + kind + b"Content-Length: %d\r\nConnection: close\r\n\r\n%s" % (len(body), body))
    try:
        await writer.drain()
    except ConnectionError:
        pass
    finally:
        writer.close()
