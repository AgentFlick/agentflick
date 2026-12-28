"""Relay entry point: loads the configuration, starts the proxy and the control socket."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import resource
from functools import partial
from pathlib import Path

from agentflick.relay.config import WILDCARD_HOSTS, AuthConfig, ConfigError, Zones, load_config, load_zones
from agentflick.relay.ctl import answer, serve_ctl
from agentflick.relay.sigma_detect import open_event_log
from agentflick.relay.proxy import Relay

log = logging.getLogger("relay")


def initial_zones(state_path: str | None, default: Zones) -> Zones:
    """Uses the zones saved from administration if there are any, otherwise zones.yaml. Saved zones it cannot read are an error: without
    them a private host listed in the panel would be unprotected again, and nobody would notice."""
    if not state_path or not Path(state_path).exists():
        return default
    try:
        zones = load_zones(state_path)
    except ConfigError as exc:
        raise ConfigError(f"cannot read the zones saved from administration: {exc}. Correct the file, or delete it to use zones.yaml") from exc
    log.info("loaded zones saved from administration: %s", state_path)
    if unused := sorted(h for h, z in default.hosts.items() if zones.hosts.get(h) != z):
        log.warning("NOT USED, because the saved list has them otherwise or not at all, are these entries of zones.yaml: %s. "
                    "`relay.ctl zones-reset` takes the file again and drops the saved changes", ", ".join(unused))
    return zones


async def listen(relay: Relay, hosts: tuple[str, ...], port: int,
                 wait_seconds: float = 15.0) -> list[asyncio.AbstractServer]:
    """Listens on each of the given addresses; if even one cannot be bound the relay does not start.

    Each address is opened separately: if asyncio is given the addresses in one call it silently skips an address it
    cannot bind and the relay listens somewhere other than configured. If the name cannot be resolved yet or the
    interface is not ready yet (the container just joined the network), it retries for a short while.
    """
    loop = asyncio.get_running_loop()
    deadline = loop.time() + wait_seconds
    while True:
        servers: list[asyncio.AbstractServer] = []
        try:
            for host in hosts:
                servers.append(await asyncio.start_server(relay.handle_client, host, port))
            return servers
        except OSError as exc:
            for server in servers:
                server.close()
            if loop.time() >= deadline:
                raise
            log.info("listen address not ready yet (%s), will retry", exc)
            await asyncio.sleep(0.5)
def auth_warnings(auth: AuthConfig, zones: Zones) -> list[str]:
    """Inconsistencies in the identity configuration (for the startup log). Empty list: no problems."""
    out: list[str] = []
    if auth.unauthenticated == "reject" and not auth.active:
        out.append("auth.unauthenticated=reject but no agent has a key: every connection is refused with 407")
    if not auth.active:
        return out
    passive = sorted(a.name for a in auth.agents.values() if a.token_sha256 is None)
    if passive:
        out.append(f"agents without a key cannot authenticate: {', '.join(passive)}")
    unbound = sorted(h for h, z in zones.hosts.items() if z == "agent" and auth.agent_of_host(h) is None)
    if unbound:
        out.append(f"addresses in the `agent` zone not bound to an agent identity are refused in strict mode: "
                   f"{', '.join(unbound)}")
    return out


def raise_file_limit(enough: int = 65_536) -> None:
    """Every tunnel takes two file descriptors, and many systems start a process with 1,024: a few busy agents would use them up for all."""
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    want = enough if hard == resource.RLIM_INFINITY else min(enough, hard)
    if soft != resource.RLIM_INFINITY and soft < want:
        with contextlib.suppress(ValueError, OSError):  # a system may allow less than it says; the relay runs all the same
            resource.setrlimit(resource.RLIMIT_NOFILE, (want, hard))


async def autosave(relay: Relay) -> None:
    """The byte budgets change with every record; a crash may forget at most the last second of them."""
    while True:
        await asyncio.sleep(1)
        relay.save_sessions()


async def main() -> None:
    raise_file_limit()
    cfg = load_config()
    default_zones = load_zones()
    zones = initial_zones(cfg.zones_state, default_zones)
    events = open_event_log(cfg)
    relay = Relay(cfg, zones, events, default_zones=default_zones)
    log.info(
        "configuration loaded: mode=%s, %d target zones, decision thresholds warn=%.2f cut=%.2f",
        cfg.mode, len(zones.hosts), cfg.risk.warn_at, cfg.risk.cut_at,
    )
    servers = await listen(relay, cfg.listen_hosts, cfg.listen_port)
    log.info("agent identity: unauthenticated client=%s, active agents=%s", cfg.auth.unauthenticated,
             ", ".join(sorted(a.name for a in cfg.auth.agents.values() if a.token_sha256 is not None)) or "none")
    for warning in auth_warnings(cfg.auth, zones):
        log.warning("agent identity: %s", warning)
    if cfg.mode == "strict" and not cfg.auth.active:
        log.warning("agent identity: strict without identity tracks sessions by source IP; an agent that can use a second address "
                    "gets a second, clean session. Give every agent a key (relay.ctl token) and set auth.unauthenticated: reject")
    ctl = await serve_ctl(partial(answer, relay), cfg.ctl_socket)
    bound = ", ".join(str(sock.getsockname()[0]) for server in servers for sock in server.sockets)
    log.info("relay listening: %s, port %d (control: %s)", bound, cfg.listen_port, cfg.ctl_socket)
    if WILDCARD_HOSTS & set(cfg.listen_hosts):
        log.warning("the relay listens on all interfaces; anyone reaching the outward-facing interface can use the relay. "
                    "list only the agent networks with listen.host or RELAY_LISTEN_HOSTS")
    warm = asyncio.create_task(relay.warm_addresses())
    saver = asyncio.create_task(autosave(relay))
    async with contextlib.AsyncExitStack() as stack:
        for server in (*servers, ctl):
            await stack.enter_async_context(server)
        try:
            await asyncio.gather(*(server.serve_forever() for server in (*servers, ctl)))
        finally:
            warm.cancel()
            saver.cancel()
            relay.save_sessions()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    asyncio.run(main())
