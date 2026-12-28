"""Address check: a connection is judged not only by the name on the CONNECT line but also by the address it goes to.

The zone is read from the name on the CONNECT line (`Zones.zone_of`). That alone is not enough: a client that connects
to a protected server under another name that is not in the zone lists (a Compose service name, a second DNS record) or
directly by IP falls into the default zone; neither the gate nor the sensor treats that connection as sensitive. So the
relay resolves the name itself and, in `shield` and `strict` modes, applies these rules:

1. Alias (`alias_block`): a protected name's address cannot be reached under a name that is not itself in a protected
   zone, or by IP. Protected zones: those raising the `sensitive` flag, `sensitive_source` and `agent`.
2. Internal address (`private_block`): a name or IP that is not in the zone lists at all cannot go to an address that is
   not routed on the public internet (private, loopback, link-local ...). Internal services are listed by name;
   an unlisted internal service (admin panel, cloud metadata endpoint) cannot be reached through the relay.
   In a real deployment (`deny_private_outside`) a name in an outside-world zone cannot resolve to an internal address either.

The relay connects to the address it resolved; the DNS answer cannot change between the check and the connection.

3. Unlisted IP (`unlisted_ip`): an IP that is in no zone list is refused on the public internet too. The alias rule knows only the
   addresses that DNS named last, and a service behind a CDN or a load balancer answers at others as well. What stays open: a name
   somebody points at such another address. Without decryption the relay cannot tell; an agent that holds no credential for the
   service gets nothing there.

4. Shared address (`shared_zone_block`): the relay sees only the name and address on the CONNECT line; the Host header
   inside TLS is invisible. If two names configured in different zones share an address (one server, the same CDN edge),
   a client can open the connection with one name and name the other inside (domain fronting): it connects as an
   allowed SaaS and asks for the poisoned page, and the session is never tainted. So if a connection's address is
   shared with a configured name in another zone, the connection is never opened. Zones that must be kept apart
   must be put on separate addresses (in the lab every zone is in its own container). It can be turned off with
   `deny_shared_zones`; when off, only a warning is written at startup.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import os
import re
import socket
import time
from collections.abc import Awaitable, Callable, Iterable, Mapping
from concurrent.futures import ThreadPoolExecutor
from contextvars import ContextVar
from dataclasses import dataclass
from functools import partial

log = logging.getLogger("relay.addr")

Resolver = Callable[[str, int], Awaitable[list[str]]]

ALIAS_BLOCK = "alias_block"
PRIVATE_BLOCK = "private_block"
UNLISTED_IP = "unlisted_ip"
SHARED_ZONE_BLOCK = "shared_zone_block"
ADDRESS_BLOCKS = (ALIAS_BLOCK, PRIVATE_BLOCK, UNLISTED_IP, SHARED_ZONE_BLOCK)


# A name keeps a thread until a name server answers or the C library gives up. These threads do nothing else, so whatever else needs one does not wait for names.
LOOKUPS = ThreadPoolExecutor(64, "names")
OWN_LOOKUPS = ThreadPoolExecutor(64, "own-names")  # the relay's own questions, for every name in the zone list: an agent's does not wait behind them
POOL: ContextVar[ThreadPoolExecutor] = ContextVar("pool", default=LOOKUPS)
# For Linux: its library asks again after five seconds, when the client already has its `502`, and gives up after ten.
os.environ.setdefault("RES_OPTIONS", "timeout:2 attempts:2")


async def system_resolve(host: str, port: int) -> list[str]:
    """Resolves the name with the operating system's resolver; returns the addresses in answer order, without duplicates."""
    infos = await asyncio.get_running_loop().run_in_executor(POOL.get(), partial(socket.getaddrinfo, host, port, type=socket.SOCK_STREAM))
    out: list[str] = []
    for info in infos:
        addr = str(info[4][0])
        if addr not in out:
            out.append(addr)
    if not out:
        raise OSError(f"address not found: {host}")
    return out


NAT64 = ipaddress.ip_network("64:ff9b::/96")  # RFC 6052: how DNS writes an IPv4 address on an IPv6-only network
OLD_IPV4 = re.compile(r"(?:0x[0-9a-f]*|[0-9]+)(?:\.(?:0x[0-9a-f]*|[0-9]+)){0,3}", re.IGNORECASE)  # 1572864003, 0x5dc00003, 93.192.3


def canonical(addr: str) -> str:
    """Brings an address into comparable form: the scope suffix is dropped; IPv4 inside IPv6 (mapped, NAT64) becomes IPv4, and so do the old
    spellings, which are names for Python and addresses for the C library that looks them up."""
    text = addr.strip().split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        try:
            return socket.inet_ntoa(socket.inet_aton(text)) if OLD_IPV4.fullmatch(text) else text.lower()
        except OSError:
            return text.lower()
    if isinstance(ip, ipaddress.IPv6Address):
        ip = ip.ipv4_mapped or (ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF) if ip in NAT64 else ip)
    return str(ip)


def client_key(addr: str) -> str:
    """The session of a client without an identity: its address. Every loopback address is one client, because a process may
    connect from any address of 127.0.0.0/8 (Linux) and would get a second, clean session."""
    addr = canonical(addr)
    return "127.0.0.1" if is_ip(addr) and ipaddress.ip_address(addr).is_loopback else addr


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(canonical(host))
    except ValueError:
        return False
    return True


def is_internal(addr: str) -> bool:
    """True if the address is not routed on the public internet: private, loopback, link-local, shared, reserved.

    An address that cannot be parsed counts as internal (fail closed).
    """
    try:
        ip = ipaddress.ip_address(canonical(addr))
    except ValueError:
        return True
    return (not ip.is_global) or ip.is_multicast or ip.is_reserved or ip.is_unspecified


@dataclass(frozen=True, slots=True)
class AddressVerdict:
    addrs: tuple[str, ...]        # addresses to connect to (in resolution order)
    reason: str | None = None     # None: passes; else one of ADDRESS_BLOCKS
    alias_of: str | None = None   # ALIAS_BLOCK, SHARED_ZONE_BLOCK: the other name sharing the address
    zone: str | None = None       # ALIAS_BLOCK, SHARED_ZONE_BLOCK: that name's zone


class AddressBook:
    """Resolved addresses of the protected names.

    Re-resolved when they expire or when the name list changes. For a name that cannot be resolved the last known addresses
    are kept: a DNS outage does not drop the protection. Retried more often while a name's address is still unknown.
    """

    RETRY_SECONDS = 2.0  # retry interval while there is a protected name whose address is unknown

    def __init__(self, resolve: Resolver, refresh_seconds: float, timeout: float) -> None:
        self.resolve = resolve
        self.refresh_seconds = refresh_seconds
        self.timeout = timeout
        self._addrs: dict[str, frozenset[str]] = {}
        self._fresh_for: frozenset[str] = frozenset()
        self._refreshed = float("-inf")
        self._lock = asyncio.Lock()
        self._background: asyncio.Task[None] | None = None
        self.unresolved: frozenset[str] = frozenset()  # protected names whose address was never known

    def _stale(self) -> bool:
        limit = min(self.refresh_seconds, self.RETRY_SECONDS) if self.unresolved else self.refresh_seconds
        return time.monotonic() - self._refreshed >= limit

    async def ensure(self, hosts: Iterable[str]) -> None:
        """Called on the connection path.

        If the name list changed (first use, a new zone from administration) it waits for the refresh: a new protected name
        must take effect at once. If the entries have just expired, it carries on with the addresses at hand and starts the refresh
        in the background; connections do not wait for slow DNS. After a quiet period it waits: the addresses may be hours old.
        """
        wanted = frozenset(hosts)
        if wanted != self._fresh_for or time.monotonic() - self._refreshed >= 2 * self.refresh_seconds:
            await self.refresh(wanted)
        elif self._stale() and (self._background is None or self._background.done()):
            self._background = asyncio.create_task(self.refresh(wanted))

    async def settled(self) -> None:
        """Waits for the refresh that ensure() has started in the background, if the addresses at hand are as old as they may get. The retry for
        a name that never had one is not worth it: with a name server that stays silent every connection would wait."""
        if self._background is not None and time.monotonic() - self._refreshed >= self.refresh_seconds:
            await asyncio.wait([self._background])

    async def refresh(self, hosts: Iterable[str], force: bool = False) -> None:
        wanted = frozenset(hosts)
        async with self._lock:  # concurrent calls wait for the same refresh
            if not force and wanted == self._fresh_for and not self._stale():
                return
            names = sorted(wanted)
            results = await asyncio.gather(*(self._one(name) for name in names))
            for name, addrs in zip(names, results, strict=True):
                if addrs is not None:
                    self._addrs[name] = addrs
            for gone in set(self._addrs) - wanted:
                del self._addrs[gone]
            unresolved = frozenset(name for name in names if name not in self._addrs)
            if unresolved != self.unresolved:
                log.info("address book: %d protected names, address unknown: %s",
                         len(names), ", ".join(sorted(unresolved)) or "none")
            self.unresolved = unresolved
            self._fresh_for, self._refreshed = wanted, time.monotonic()

    async def _one(self, host: str) -> frozenset[str] | None:
        POOL.set(OWN_LOOKUPS)  # only here: gather() in refresh() runs each of these as a task, with a context of its own
        try:
            addrs = await asyncio.wait_for(self.resolve(host, 443), self.timeout)
        except (OSError, TimeoutError):
            return None
        return frozenset(canonical(a) for a in addrs) or None

    def owners(self, addrs: Iterable[str]) -> list[str]:
        """Protected names holding at least one of the given addresses (sorted by name)."""
        target = {canonical(a) for a in addrs}
        return sorted(name for name, known in self._addrs.items() if known & target)

    def shared(self, zone_of: Mapping[str, str]) -> list[tuple[str, list[str]]]:
        """Addresses shared by protected names in different zones: [(address, names)]."""
        by_addr: dict[str, set[str]] = {}
        for name, known in self._addrs.items():
            for addr in known:
                by_addr.setdefault(addr, set()).add(name)
        out = []
        for addr, names in sorted(by_addr.items()):
            if len({zone_of.get(name) for name in names}) > 1:
                out.append((addr, sorted(names)))
        return out
