"""AgentFlick egress PEP for Agent Substrate.

    actor ─nftables─▶ atunnel ─mTLS CONNECT IP:port─▶ SubstratePEP ─Relay.admit─▶ gate + sensor ─▶ SNI host

Install: ate-setup --no-atenet-egress --default-egress-gateway-address=<this service>:443, plus a
NetworkPolicy that lets workers reach this pod (the default one only allows app: atenet-egress, 443/8443).
"""

from __future__ import annotations

import asyncio
import ipaddress
import itertools
import logging
import math
import os
import ssl
import time
from dataclasses import dataclass
from typing import Any, Protocol

from agentflick.relay.addr import Resolver, canonical
from agentflick.relay.proxy import Relay
from agentflick.relay.sni import client_hello_sni
from agentflick.relay.tls import TLSParseError, TLSRecordParser

from agentflick.substrate.identity import ActorIdentity, IdentityError, actor_identity
from agentflick.substrate.policy import decide_tls, normalize_hostname

log = logging.getLogger("agentflick.substrate")

HEAD_TIMEOUT = 10.0
HELLO_TIMEOUT = 10.0
CLOCK_SKEW = 5.0  # seconds the clocks of ate-api and this pod may differ
LIVE_STATES = ("ACTOR_STATE_RESUMING", "ACTOR_STATE_RUNNING")  # placed on a worker (egress.go validateActor)


@dataclass(frozen=True, slots=True)
class ActorStatus:
    uid: str
    state: str  # ateapi ActorState enum name
    instance: str = ""  # the current activation (a new one per Run/Restore); "" until the actor is RUNNING
    fresh: bool = False  # nothing can have been carried over into this activation: no snapshot, no volume
    created: float = math.inf  # when the actor was created (Unix time; 0: the API server does not say)
    changed: float = math.inf  # when its record last changed: the current activation is at least this old


class ActorDirectory(Protocol):
    """ate-api-server view: GetActor and GetActorEgressPolicy (see ateapi_client.AteApiDirectory)."""

    async def status(self, atespace: str, name: str) -> ActorStatus | None: ...
    async def egress_policy(self, atespace: str, name: str) -> list[dict[str, Any]] | None: ...
    async def mint_actor_jwt(self, atespace: str, name: str, audiences: list[str], expiration_seconds: int) -> str: ...


class StaticDirectory:
    """In-memory directory: {(atespace, name): (ActorStatus, rules | None)}. For tests and the simulator."""

    def __init__(self, actors: dict[tuple[str, str], tuple[ActorStatus, list[dict[str, Any]] | None]]) -> None:
        self.actors = actors

    async def status(self, atespace: str, name: str) -> ActorStatus | None:
        entry = self.actors.get((atespace, name))
        return entry[0] if entry else None

    async def egress_policy(self, atespace: str, name: str) -> list[dict[str, Any]] | None:
        entry = self.actors.get((atespace, name))
        return entry[1] if entry else None

    async def mint_actor_jwt(self, atespace: str, name: str, audiences: list[str], expiration_seconds: int) -> str:
        return f"actor-jwt:{atespace}/{name}:{','.join(audiences)}"


def never_dialled(addr: str) -> bool:
    """Substrate PEP contract: loopback, link-local (incl. cloud metadata) and unspecified are never dialled."""
    try:
        ip = ipaddress.ip_address(canonical(addr))
    except ValueError:
        return True
    return ip.is_loopback or ip.is_link_local or ip.is_unspecified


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


async def reload_on_change(ctx: ssl.SSLContext, cert: str, key: str | None, actor_ca: str,
                           interval: float = 30.0) -> None:
    """Reloads the serving cert and the Actor Identity CA into `ctx` when their files change; new handshakes use
    them. The podCertificate is short-lived and kubelet rotates it in place: without this the PEP keeps serving
    the old cert until it expires and atunnel refuses it. A failed reload keeps the old cert."""
    paths = tuple(p for p in (cert, key, actor_ca) if p)
    seen = tuple(os.stat(p).st_mtime for p in paths)
    while True:
        await asyncio.sleep(interval)
        try:
            now = tuple(os.stat(p).st_mtime for p in paths)
            if now != seen:
                ctx.load_cert_chain(cert, key)
                # shortcut: a rotated-out CA root stays trusted until restart (load_verify_locations only adds)
                ctx.load_verify_locations(actor_ca)
                seen = now
                log.info("serving cert / actor CA reloaded")
        except (OSError, ssl.SSLError):
            log.exception("serving cert reload failed, keeping the old one")


class ActivationTracker:
    """What the gateway knows about each actor's past, from ate-api: shared by every front end that decides for actors."""

    def __init__(self, relay: Relay) -> None:
        self.relay = relay
        self._since = time.time() + CLOCK_SKEW  # actors and activations older than this have a past this gateway did not see
        self._instances: dict[str, dict[str, None]] = {}  # agent -> activations seen, oldest first; the last is current

    def known(self, agent: str) -> bool:
        return agent in self._instances

    def track(self, agent: str, status: ActorStatus) -> None:
        """A new activation of the same actor is the free "the process restarted" signal: reset the gate's session."""
        if agent not in self._instances:
            self._instances[agent] = {}
            # shortcut: a record changed for another reason since the start makes an old fresh activation look new; upgrade when
            # ate-api reports the activation's own start time.
            if not (status.created > self._since or (status.fresh and status.changed > self._since)):
                self.relay.unknown_past(agent)
        if not status.instance:
            return
        seen = self._instances[agent]
        if status.instance in seen:
            return  # an activation id is never reused: a status for one we already saw is stale (answers can arrive out of order)
        prev = next(reversed(seen), None)
        seen[status.instance] = None
        while len(seen) > 32:
            del seen[next(iter(seen))]
        if prev:
            log.info("actor %s: new activation, resetting its session (fresh=%s)", agent, status.fresh)
            self.relay.new_instance(agent, status.fresh)


class SubstratePEP:
    def __init__(self, relay: Relay, directory: ActorDirectory, mitm: Any = None) -> None:
        if relay.mode not in ("shield", "strict") or not relay.cfg.address_check.enabled:
            # loopback/link-local/unspecified must never be dialled (contract); the core does it only here
            raise ValueError("SubstratePEP needs relay mode shield|strict with address_check enabled")
        self.relay = relay
        self.directory = directory
        self.mitm = mitm  # agentflick.substrate.mitm.Mitm, or None: https rules are forwarded as passthrough
        self._ids = itertools.count(1)
        self.activations = ActivationTracker(relay)

    async def _refuse(self, writer: asyncio.StreamWriter, conn: str, dest: str, reason: str,
                      who: ActorIdentity | None, http: bool) -> None:
        self.relay.emit(ev="close", conn=conn, dest=dest, mode=self.relay.mode, decision="cut", reason=reason,
                        agent=who.agent if who else None)
        log.info("%s %s refused: %s", conn, dest, reason)
        if http:
            writer.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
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
        parts = head.split(b"\r\n", 1)[0].decode("latin-1").split()
        target = parts[1] if len(parts) == 3 and parts[0] == "CONNECT" else ""
        ip_s, sep, port_s = target.rpartition(":")
        try:  # atunnel always sends the IP:port the actor dialed, never a name (egress.go handleConnect)
            ipaddress.ip_address(ip_s.removeprefix("[").removesuffix("]"))
        except ValueError:
            sep = ""
        if not sep or not (port_s.isascii() and port_s.isdigit() and len(port_s) <= 5 and 0 < int(port_s) < 65536):
            shown = ascii(target)[1:-1][:256] or "?"  # the actor's text goes into the log: no control characters
            await self._refuse(writer, conn, shown, "bad_connect", who, http=True)
            return
        port = int(port_s)
        try:
            rules = await self.directory.egress_policy(who.atespace, who.name)
        except Exception as exc:
            log.error("%s ate-api did not answer: %s", conn, type(exc).__name__)
            await self._refuse(writer, conn, target, "control_plane_error", who, http=True)
            return
        if not rules:  # no policy, or one with no rules, can authorize nothing (egress.go lookupPolicy)
            await self._refuse(writer, conn, target, "no_egress_policy", who, http=True)
            return
        # 5: tunnel up, then the ClientHello decides. From here a refusal is a silent close.
        writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await writer.drain()
        parser = TLSRecordParser()
        received = bytearray()  # everything read so far goes to the tunnel as its first bytes
        try:
            records: list = []
            async with asyncio.timeout(HELLO_TIMEOUT):  # one deadline for the whole ClientHello (slow-drip)
                while not records:
                    data = await reader.read(65536)
                    if not data:
                        writer.close()
                        return
                    received += data
                    records = parser.feed(data)
        except (TLSParseError, TimeoutError, ConnectionError):
            # not TLS: AgentFlick forwards nothing it cannot parse ("http" rules are not supported)
            await self._refuse(writer, conn, target, "not_tls", who, http=False)
            return
        hello = records[0].raw
        sni = client_hello_sni(hello)
        host = normalize_hostname(sni) if sni else None
        # 6: EgressPolicy over the actor-claimed name; we dial that name, never the dialled IP
        decision = decide_tls(rules, host, port) if host else None
        if decision is None:
            await self._refuse(writer, conn, host or target, "egress_policy_block", who, http=False)
            return
        if decision[0] == "https" and self.mitm is not None:
            await self.mitm.serve(self, reader, writer, who=who, host=host, port=port, prefix=bytes(received),
                                  source=source, conn=conn)
            return
        # 7-8: address check, gate and sensor in the core
        await self.relay.admit(reader, writer, host, port, agent=who.agent, source=source,
                               prefix=bytes(received), established=True, conn_id=conn)
