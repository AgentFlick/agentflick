"""AgentFlick egress PEP for Agent Substrate.

    actor ─nftables─▶ atunnel ─mTLS CONNECT IP:port─▶ SubstratePEP ─Relay.admit─▶ gate + sensor ─▶ SNI host

Install: ate-setup --no-atenet-egress --default-egress-gateway-address=<this service>:443, plus a
NetworkPolicy that lets workers reach this pod (the default one only allows app: atenet-egress, 443/8443).
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import itertools
import logging
import math
import os
import re
import ssl
import time
from collections.abc import Awaitable, Callable, Iterable, Mapping
from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any, Protocol

from agentflick.relay.addr import Resolver, canonical
from agentflick.relay.config import OWN_ZONES
from agentflick.relay.proxy import MAX_OPEN, ROOMY, Relay
from agentflick.relay.refusal import LOOK_UP_FIRST, SEARCH_FIRST, TLS_ACCESS_DENIED, explain, moved, page
from agentflick.relay.sni import client_hello_sni
from agentflick.relay.tool_door import Call
from agentflick.relay.tls import TLSParseError, TLSRecordParser

from agentflick.substrate.identity import ActorIdentity, IdentityError, actor_identity
from agentflick.substrate.policy import decide_tls, host_matches, normalize_hostname

log = logging.getLogger("agentflick.substrate")

HEAD_TIMEOUT = 10.0
HELLO_TIMEOUT = 10.0
ESTABLISHED = b"HTTP/1.1 200 Connection Established\r\n\r\n"
HEAD_LIMIT = 8192  # of the actor's own CONNECT
# Python gives each TLS connection a buffer of 256 KB for reading, lets 256 KB more wait to be read and 512 KB to be sent, and a decrypted connection has
# two such ends. One agent with 250 long answers that it did not take held 520 to 630 MB in Linux; now it is 370 MB, and no download is slower.
asyncio.sslproto.SSLProtocol.max_size = 64 * 1024
asyncio.constants.FLOW_CONTROL_HIGH_WATER_SSL_READ = asyncio.constants.FLOW_CONTROL_HIGH_WATER_SSL_WRITE = 64  # KB, as without TLS
# Before 3.12.9 and 3.13.2 Python calls None for ever when a TLS connection ends while data for it waits, and an agent can bring that about. The mistake
# is this one method. Without it the one of the class above does the work, as in later versions.
if "_write_ready" in asyncio.selector_events._SelectorSocketTransport.close.__code__.co_names:
    del asyncio.selector_events._SelectorSocketTransport.close
# After `close()` Python gives a TLS connection half a minute, and none once the client sends something more: what was still on its way to it is lost. Here
# the client gets all of it. What it sends meanwhile is thrown away, and the half minute begins when nothing waits for it here any more.
_shut_down, _time_is_up = asyncio.sslproto.SSLProtocol._do_shutdown, asyncio.sslproto.SSLProtocol._check_shutdown_timeout


def _shut_down_in_peace(self: asyncio.sslproto.SSLProtocol) -> None:
    if self._server_side:
        with contextlib.suppress(ssl.SSLError):
            while self._sslobj.read(self.max_size):
                pass
        self._control_ssl_reading()
    _shut_down(self)


def _time_is_up_when_all_is_taken(self: asyncio.sslproto.SSLProtocol) -> None:
    if self._server_side and (self._get_write_buffer_size() or self._transport.get_write_buffer_size()):
        self._shutdown_timeout_handle = self._loop.call_later(self._ssl_shutdown_timeout, self._check_shutdown_timeout)
    else:
        _time_is_up(self)


asyncio.sslproto.SSLProtocol._do_shutdown, asyncio.sslproto.SSLProtocol._check_shutdown_timeout = _shut_down_in_peace, _time_is_up_when_all_is_taken

# During a rollout the pod before this one goes on serving until this one is ready and its own grace period is over (some 20 seconds). What an
# actor read through it is unknown here. The rest is for the clocks of several ate-api pods, which differ a little.
OVERLAP = 30.0
LIVE_STATES = ("ACTOR_STATE_RESUMING", "ACTOR_STATE_RUNNING")  # placed on a worker (egress.go validateActor)


@dataclass(frozen=True, slots=True)
class ActorStatus:
    uid: str
    state: str  # ateapi ActorState enum name
    instance: str = ""  # the current activation (a new one per Run/Restore); "" until the actor is RUNNING
    fresh: bool = False  # nothing can have been carried over into this activation: no snapshot, no volume
    created: float = math.inf  # when the actor was created (Unix time; 0: the API server does not say)
    changed: float = math.inf  # when its record last changed: the current activation is at least this old
    source: str = ""  # "atespace/tag" if the actor was started from a tag, i.e. from what another actor left behind
    version: int = 0  # of its record: grows with every change
    since: float | None = None  # when this gateway started, by the clock that `created` and `changed` come from


class ActorDirectory(Protocol):
    """ate-api-server view: GetActor and GetActorEgressPolicy (see ateapi_client.AteApiDirectory)."""

    async def status(self, atespace: str, name: str) -> ActorStatus | None: ...
    async def egress_policy(self, atespace: str, name: str, uid: str = "") -> list[dict[str, Any]] | None: ...
    async def mint_actor_jwt(self, atespace: str, name: str, audiences: list[str], expiration_seconds: int) -> str: ...


class StaticDirectory:
    """In-memory directory: {(atespace, name): (ActorStatus, rules | None)}. For tests and the simulator."""

    def __init__(self, actors: dict[tuple[str, str], tuple[ActorStatus, list[dict[str, Any]] | None]]) -> None:
        self.actors = actors

    async def status(self, atespace: str, name: str) -> ActorStatus | None:
        entry = self.actors.get((atespace, name))
        return entry[0] if entry else None

    async def egress_policy(self, atespace: str, name: str, uid: str = "") -> list[dict[str, Any]] | None:
        entry = self.actors.get((atespace, name))
        return entry[1] if entry else None

    async def mint_actor_jwt(self, atespace: str, name: str, audiences: list[str], expiration_seconds: int) -> str:
        return f"actor-jwt:{atespace}/{name}:{','.join(audiences)}"


# As in Substrate's own gateway. The last two are where Amazon's and Google's machines give out their keys over IPv6; over IPv4 that is a link-local address.
NEVER = [ipaddress.ip_network(net) for net in ("0.0.0.0/8", "fd00:ec2::/32", "fd20:ce::/32")]


def never_dialled(addr: str) -> bool:
    """Substrate PEP contract: loopback, link-local, a cloud's metadata server and unspecified are never dialled."""
    try:
        ip = ipaddress.ip_address(canonical(addr))
    except ValueError:
        return True
    return ip.is_loopback or ip.is_link_local or ip.is_unspecified or any(ip in net for net in NEVER)


def pep_resolver(resolve: Resolver) -> Resolver:
    """Wraps the relay's resolver: the relay dials exactly the addresses this returns, so the contract holds in
    every relay mode and zone (a ctl mode change turns the core's own address check off)."""
    async def checked(host: str, port: int) -> list[str]:
        addrs = await resolve(host, port)
        if bad := [a for a in addrs if never_dialled(a)]:
            raise OSError(f"{host} resolves to {', '.join(bad)}: never dialled by the PEP")
        return addrs
    return checked


def server_context(cert: str, key: str | None, actor_ca: str) -> ssl.SSLContext:
    """mTLS server: our cert (must chain to a CA atunnel trusts) + Actor Identity CA (actor-id-ca-certs Secret).

    In a cluster `cert` is the servicedns.podcert.ate.dev credential bundle (key and chain in one file, key=None).
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert, key)
    ctx.load_verify_locations(actor_ca)
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.verify_flags |= ssl.VERIFY_X509_STRICT
    # shortcut: HTTP/1.1 CONNECT only; atunnel may also use h2 via ALPN. Add h2 CONNECT if atunnel insists.
    ctx.set_alpn_protocols(["http/1.1"])
    return ctx


class Fresh:
    """Stands in for what `make` made from files, and makes it again when they change: the pod certificate is short-lived, and an administrator may
    add a CA, sign with another one, or take one away. (An SSL context can learn a root, but it forgets none: hence a new one each time.)"""

    def __init__(self, make: Callable[[], Any], *paths: str) -> None:
        self.make, self.paths = make, paths
        self.times = self._times()
        self.now = make()

    def __getattr__(self, name: str) -> Any:
        return getattr(self.now, name)

    def _times(self) -> list[int]:
        return [os.stat(p).st_mtime_ns if os.path.exists(p) else 0 for p in self.paths]

    def look(self) -> None:
        try:
            if (times := self._times()) != self.times:
                self.now, self.times = self.make(), times
                log.info("loaded again: %s", ", ".join(self.paths))
        except (OSError, ValueError, LookupError, TypeError):
            log.exception("not loaded, the last one goes on: %s", ", ".join(self.paths))

    async def follow(self, interval: float = 30.0) -> None:
        while True:
            await asyncio.sleep(interval)
            self.look()


@dataclass(slots=True)
class _Past:
    activations: dict[str, None]  # ids seen, oldest first; the last is current
    starting: bool = False  # a process runs whose activation has no id yet; the session was reset for it already
    newest: tuple[float, int] = (0.0, 0)  # (created, version) of the newest record seen


class ActivationTracker:
    """What the gateway knows about each actor's past, from ate-api: shared by every front end that decides for actors."""

    def __init__(self, relay: Relay, clean_tags: Iterable[str] = (), requests_outlive: bool = False) -> None:
        self.relay = relay
        self.clean_tags = tuple(clean_tags)  # "atespace/tag" patterns whose content the operator vouches for
        self.requests_outlive = requests_outlive  # another process carries them (Substrate's Envoy): they do not end with this one
        self._start = time.time()
        self.since: float | None = None  # when this gateway began, by the clock of ate-api
        self.taken_over: float | None = None  # when the first of those began whose knowledge has come down to this one (sessions.py)
        # shortcut: about 1 KB per actor (here and in the engine) stays until a restart; when a pod sees a million actors, drop those ate-api no
        # longer knows.
        self._actors: dict[str, _Past] = {}

    def actors(self) -> list[str]:
        return list(self._actors)

    def past(self, agent: str) -> list[Any] | None:
        """What is known of this actor, as plain data."""
        past = self._actors.get(agent)
        return None if past is None else [list(past.activations), past.starting, *past.newest]

    def restore(self, agent: str, past: list[Any] | None) -> None:
        if past is not None:
            ids, starting, created, version = past
            self._actors[agent] = _Past(dict.fromkeys(ids), bool(starting), (created, version))

    def track(self, agent: str, status: ActorStatus) -> None:
        """A new activation of the same actor is the free "the process restarted" signal: reset the gate's session.

        An actor started from a tag wakes up with the files (and maybe the memory) of the actor the tag was cut from, which may have
        read anything: neither its birth nor a restart makes it clean, unless the operator vouches for the tag.
        """
        inherited = bool(status.source) and not any(fnmatchcase(status.source, p) for p in self.clean_tags)
        fresh = status.fresh and not inherited
        past = self._actors.get(agent)
        if past is None:
            past = self._actors[agent] = _Past({})
            self.since = self._start if status.since is None else status.since
            since = (self.since if self.taken_over is None else self.taken_over) + OVERLAP  # what is older has a past this gateway did not see
            # shortcut: a record changed for another reason since the start makes an old fresh activation look new; upgrade when
            # ate-api reports the activation's own start time.
            if inherited or not (status.created > since or (fresh and status.instance and status.changed > since)):
                ours = status.created > since or (status.changed > since and (status.instance or status.state == "ACTOR_STATE_RESUMING"))
                self.relay.unknown_past(agent, open_requests=self.requests_outlive and not ours)
        if (status.created, status.version) < past.newest:
            return  # answers can arrive out of order: this one is about an older record
        past.newest = (status.created, status.version)
        seen = past.activations
        if not status.instance:
            # The process of a new activation reaches the network before ate-api names the activation (that comes with RUNNING). What it
            # reads until then is its own, so the reset comes now. Never for a server that names no activation: it does not say when one ends.
            if status.state == "ACTOR_STATE_RESUMING" and seen and not past.starting:
                past.starting = True
                self._restarted(agent, status, inherited, fresh)
            return
        if status.instance in seen:
            return  # an activation id is never reused
        known, past.starting = past.starting or not seen, False
        seen[status.instance] = None
        while len(seen) > 32:
            del seen[next(iter(seen))]
        if not known:
            self._restarted(agent, status, inherited, fresh)

    def _restarted(self, agent: str, status: ActorStatus, inherited: bool, fresh: bool) -> None:
        log.info("actor %s: new activation, resetting its session (fresh=%s)", agent, fresh)
        self.relay.new_instance(agent, fresh)
        if inherited and status.fresh:  # started from the tag again: whatever was cleared since is back
            self.relay.unknown_past(agent)


class UnseenPaths:
    """Ways out that an actor's EgressPolicy opens and that no front end sees. In `strict` such an actor reaches only `trusted` and `model` hosts.

    - DNS. The worker answers the actor's questions itself and asks no gateway. Under a rule for `*` it passes on a question about any name,
      and a name can carry data to whoever runs that domain.
    - Connections under a kind of rule that is not in `watched`: Substrate relays them without asking. A kind newer than this version comes
      here as an empty rule: nobody can say what it opens, so it counts as one for `*`.
    shortcut: an actor that uses nothing else never comes past here and is not noticed; upgrade when Substrate asks about names and raw connections.
    """

    def __init__(self, relay: Relay, watched: tuple[str, ...]) -> None:
        self.relay, self.watched = relay, watched
        self._reported: set[tuple[str, str]] = set()  # (actor, pattern) already logged

    def find(self, rules: list[dict[str, Any]]) -> str | None:
        """A hostname pattern that opens such a way to a host which is not `trusted`, or None."""
        for rule in rules:
            kind, body = next(iter(rule.items()), ("", {}))
            for pattern in map(str.lower, body.get("hostnames", ["*"])):
                known = [h for h in self.relay.zones.hosts if host_matches(pattern, h)]
                if pattern == "*" or kind not in self.watched and any(
                        self.relay.effective_zone(h) != "trusted" for h in [pattern.replace("*", "any"), *known]):
                    return pattern
        return None

    def forbid(self, agent: str, host: str, rules: list[dict[str, Any]], conn: str) -> bool:
        """Logs such a way once, and says whether this actor may not reach `host` because of it."""
        relay, zone = self.relay, self.relay.effective_zone(host)
        if zone in OWN_ZONES or (pattern := self.find(rules)) is None:
            return False
        enforcing = relay.mode == "strict" and not relay.audit
        if (agent, pattern) not in self._reported:
            self._reported.add((agent, pattern))
            log.warning("%s: its EgressPolicy has a rule for %s that opens a way out AgentFlick cannot watch: list the hosts by name, in https rules",
                        agent, pattern)
            if not enforcing:
                relay.emit(ev="would_block", conn=conn, dest=host, zone=zone, mode=relay.mode, reason="unseen_path", agent=agent)
        return enforcing


def places(limit: Path = Path("/sys/fs/cgroup/memory.max")) -> int:
    """How many connections and requests an actor may have open at the same time. One whose long answer is not read takes up to 2.5 MB, with what the system holds for it, and one
    actor alone should not be able to take more than a third of what this container may have: at the limit the kernel ends the gateway, and with it the work of all."""
    try:
        return min(MAX_OPEN, max(ROOMY, int(limit.read_text()) // 3 // 2_500_000))
    except (OSError, ValueError):  # no limit: "max"
        return MAX_OPEN


def clean_source_tags(env: Mapping[str, str]) -> list[str]:
    """CLEAN_SOURCE_TAGS: comma-separated "atespace/tag" patterns (`*` allowed). One without "/" could never match: refused."""
    tags = [t.strip() for t in env.get("CLEAN_SOURCE_TAGS", "").split(",") if t.strip()]
    if bad := [t for t in tags if t.count("/") != 1]:
        raise ValueError(f"CLEAN_SOURCE_TAGS: write atespace/tag, not {', '.join(bad)}")
    return tags


def loggable(asked: str) -> str:
    """A host the actor named, for the log: no password before an @, no control characters and no pages of it."""
    return ascii(asked.rpartition("@")[2])[1:-1][:256] or "?"


UNREAD = Call(None, why="here the gateway cannot read it: the host needs an `https` rule in the policy, not `tls_passthrough`")
HTTP_READ = re.compile(rb"(?:GET|HEAD) http://([A-Za-z0-9.-]+)(?::80)?(/[\x21-\x7e]*)? HTTP/1\.[01]\r\n")  # as a proxy is asked


def cleartext_target(received: bytes) -> str | None:
    """The address in a cleartext HTTP request, which is refused but can be told why. None: this is something else."""
    parts = received.split(b"\r\n", 1)[0].decode("latin-1").split(" ")
    return parts[1] if len(parts) == 3 and parts[0].isalpha() and parts[2].startswith("HTTP/1") else None


def connect_target(head: bytes) -> tuple[str, str, int]:
    """(host:port for the log, host, port) of a CONNECT. Port 0: not a CONNECT, or no valid port."""
    parts = head.split(b"\r\n", 1)[0].decode("latin-1").split()
    target = parts[1] if len(parts) == 3 and parts[0] == "CONNECT" else ""
    host, _, port = target.rpartition(":")
    valid = port.isascii() and port.isdigit() and len(port) <= 5 and 0 < int(port) < 65536
    return loggable(target), host.removeprefix("[").removesuffix("]"), int(port) if valid else 0


class SubstratePEP:
    def __init__(self, relay: Relay, directory: ActorDirectory, mitm: Any = None, clean_tags: Iterable[str] = ()) -> None:
        if relay.mode not in ("shield", "strict") or not relay.cfg.address_check.enabled:
            # loopback/link-local/unspecified must never be dialled (contract); the core does it only here
            raise ValueError("SubstratePEP needs relay mode shield|strict with address_check enabled")
        self.relay = relay
        self.directory = directory
        self.mitm = mitm  # agentflick.substrate.mitm.Mitm, or None: https rules are forwarded as passthrough
        self._ids = itertools.count(1)
        self.activations = ActivationTracker(relay, clean_tags)
        self.unseen = UnseenPaths(relay, ("http", "https", "tls_passthrough"))

    def explain(self, reason: str, dest: str) -> str:
        ways = [SEARCH_FIRST] * self.relay.search_pages + [LOOK_UP_FIRST] * self.relay.package_pages
        return explain(reason, dest, detail=". And ".join(ways) if reason == "egress_policy_block" else "")

    async def _refuse(self, writer: asyncio.StreamWriter, conn: str, dest: str, reason: str,
                      who: ActorIdentity | None, http: bool,
                      tell: Callable[[str], Awaitable[None]] | None = None) -> None:
        self.relay.emit(ev="close", conn=conn, dest=dest, mode=self.relay.mode, decision="cut", reason=reason,
                        agent=who.agent if who else None)
        log.info("%s %s refused: %s", conn, dest, reason)
        if tell is not None:
            await tell(self.explain(reason, dest))
            return
        if http:
            writer.write(page(self.explain(reason, dest)))
            try:
                await writer.drain()
            except ConnectionError:
                pass
        writer.close()

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        conn = f"s{next(self._ids)}"
        peer = writer.get_extra_info("peername")
        source = str(peer[0]) if peer else "?"
        sslobj = writer.get_extra_info("ssl_object")
        # 1-3: certificate checks (chain/lifetime already enforced by the ssl context)
        try:
            who = actor_identity(sslobj.getpeercert(binary_form=True) if sslobj else None)
        except (IdentityError, ValueError) as exc:
            log.info("%s identity rejected: %s", conn, exc)
            await self._refuse(writer, conn, "?", "actor_identity", None, http=True)
            return
        async with self.relay.turn(who.agent, writer) as mine:
            if mine:
                await self._connection(reader, writer, conn, source, who)

    async def _connection(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, conn: str, source: str, who: ActorIdentity) -> None:
        # 4: actor exists, same UID, live
        try:
            status = await self.directory.status(who.atespace, who.name)
        except Exception as exc:  # whatever the client raises: without an answer nobody is let through, and the log says why
            log.error("%s ate-api did not answer: %s", conn, type(exc).__name__)
            await self._refuse(writer, conn, "?", "control_plane_error", who, http=True)
            return
        if status is None or status.uid != who.uid or status.state not in LIVE_STATES:
            await self._refuse(writer, conn, "?", "actor_not_live", who, http=True)
            return
        self.activations.track(who.agent, status)
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), HEAD_TIMEOUT)
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, TimeoutError, ConnectionError):
            writer.close()
            return
        target, ip, port = connect_target(head)
        try:  # atunnel always sends the IP:port the actor dialed, never a name (egress.go handleConnect)
            ipaddress.ip_address(ip)
        except ValueError:
            port = 0
        if not port:
            await self._refuse(writer, conn, target, "bad_connect", who, http=True)
            return
        try:
            rules = await self.directory.egress_policy(who.atespace, who.name, who.uid)
        except Exception as exc:
            log.error("%s ate-api did not answer: %s", conn, type(exc).__name__)
            await self._refuse(writer, conn, target, "control_plane_error", who, http=True)
            return
        if not rules:  # no policy, or one with no rules, can authorize nothing (egress.go lookupPolicy)
            await self._refuse(writer, conn, target, "no_egress_policy", who, http=True)
            return
        # 5: tunnel up, then the ClientHello decides. From here a refusal is a page under the MITM CA, or a TLS alert without one.
        writer.write(ESTABLISHED)
        await writer.drain()
        parser = TLSRecordParser()
        received = bytearray()  # everything read so far goes to the tunnel as its first bytes
        by_name = False
        try:
            records: list = []
            async with asyncio.timeout(HELLO_TIMEOUT):  # one deadline for the whole ClientHello (slow-drip)
                while not records:
                    data = await reader.read(4096)  # a ClientHello fits; more would only be more to look at before the actor's share is asked
                    if not data:
                        writer.close()
                        return
                    received += data
                    if not by_name and received.startswith(b"C"):  # no TLS starts like this
                        # The actor asks as it would ask a proxy: HTTPS_PROXY in it names some address that leads nowhere. Substrate's DNS
                        # answers only for the names of the policy; asked by name, this gateway can say and log that it refuses another one.
                        if (end := received.find(b"\r\n\r\n")) < 0:
                            if len(received) > HEAD_LIMIT:
                                raise TLSParseError("no end of the CONNECT")
                            continue
                        by_name = True
                        target, _, port = connect_target(received)  # the name itself comes from the ClientHello, as always
                        if not port:
                            await self._refuse(writer, conn, target, "bad_connect", who, http=True)
                            return
                        writer.write(ESTABLISHED)
                        await writer.drain()
                        data = bytes(received[end + 4:])
                        received = bytearray(data)
                    records = parser.feed(data)
        except (TLSParseError, TimeoutError, ConnectionError):
            # not TLS: AgentFlick forwards nothing it cannot parse ("http" rules are not supported)
            if read := HTTP_READ.match(received):  # it is judged when it comes back, as nearly every host would have it
                writer.write(moved(f"https://{read[1].decode()}{(read[2] or b'/').decode()}"))
                writer.close()
                return
            asked, reason = cleartext_target(bytes(received)), "not_tls"
            if asked and asked.startswith("http://"):  # as a proxy is asked
                target, reason = loggable(asked[7:].split("/")[0].split("?")[0].split("#")[0]), "plain_http"
            await self._refuse(writer, conn, target, reason, who, http=asked is not None)
            return
        hello = records[0].raw
        sni = client_hello_sni(hello)
        host = normalize_hostname(sni) if sni else None

        async def tell(text: str) -> None:
            if self.mitm is not None and host:
                await self.mitm.refuse(reader, writer, who.agent, host, bytes(received), text, lambda count: self.relay.small_records(who.agent, count, host, conn=conn),
                                       lambda: self.relay.place(who.agent))
                return
            writer.write(TLS_ACCESS_DENIED)
            writer.close()

        # 6: EgressPolicy over the actor-claimed name; we dial that name, never the dialled IP
        decision = decide_tls(rules, host, port) if host else None
        if decision is None and self.mitm is not None and self.relay.was_found(who.agent, host, port):
            decision = "https", {}  # its policy does not have this host: Mitm._authorize() lets only the pages through that a search has found there
        if decision is None:
            await self._refuse(writer, conn, host or target, "egress_policy_block", who, http=False, tell=tell)
            return
        if self.unseen.forbid(who.agent, host, rules, conn):
            await self._refuse(writer, conn, host, "unseen_path", who, http=False, tell=tell)
            return
        if decision[0] == "https" and self.mitm is not None:
            await self.mitm.serve(self, reader, writer, who=who, host=host, port=port, prefix=bytes(received),
                                  source=source, conn=conn)
            return
        if text := self.relay.refuse_write(who.agent, host, None, conn_id=conn):  # encrypted: which path is written to cannot be seen
            await tell(text)
            return
        if host in self.relay.tools and (text := self.relay.refuse_call(who.agent, host, UNREAD, conn_id=conn)):
            await tell(text)
            return
        # 7-8: address check, gate and sensor in the core
        await self.relay.admit(reader, writer, host, port, agent=who.agent, source=source,
                               prefix=bytes(received), established=True, on_refusal=tell, conn_id=conn)
