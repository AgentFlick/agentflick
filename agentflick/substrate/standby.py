"""The gateway as one of two (pair.py): what the standby does with the network, and how it gets to work."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import math
import os
import secrets
import signal
from collections.abc import Callable, Mapping
from functools import partial
from typing import Any

from agentflick.relay.ctl import answer, serve_ctl
from agentflick.relay.proxy import Relay, _settle
from agentflick.substrate.kube import Kube, Lease
from agentflick.substrate.pair import Pair, World
from agentflick.substrate.passer import carry_on, join, open_door, split_address
from agentflick.substrate.pep import ActivationTracker
from agentflick.substrate.questions import Questions
from agentflick.substrate.sessions import Sessions

log = logging.getLogger("agentflick.substrate.pair")

HOLD = 9.0  # seconds that a connection waits here while nobody is at work; atunnel gives up after 10


class Standby:
    """PAIR_LEASE names the Lease; without it this gateway is the only one, and all of this does nothing."""

    def __init__(self, env: Mapping[str, str], port: int, ctl_socket: str, linger: float = 5) -> None:
        """`linger`: for how many seconds a pod that ends goes on passing connections to the other one, because somebody may still have its address."""
        self.port, self.ctl_socket, self.linger, self.pair = port, ctl_socket, linger, None
        self.serving = False
        self.close: Callable[[], Any] = lambda: None
        self.passing: asyncio.Server | None = None
        self.passed: set[asyncio.StreamWriter] = set()  # connections that go on to another gateway
        self.background: set[asyncio.Task[None]] = set()
        if name := env.get("PAIR_LEASE"):
            host = f"[{env['POD_IP']}]" if ":" in env["POD_IP"] else env["POD_IP"]
            address = f"{host}:{env.get('PAIR_PORT', '8444')}"
            self.pair = Pair(f"{env['POD_NAME']}/{secrets.token_hex(4)}", address, f"{host}:{port}", Lease(Kube(), env["POD_NAMESPACE"], name),
                             World(address, env["ATEAPI_CLIENT_BUNDLE"], env["PAIR_CA_FILE"]))
        self.health_port = int(env.get("HEALTH_PORT") or 0)
        self.namespace = env.get("POD_NAMESPACE")

    def _go_on(self, work: Any) -> None:
        self.background.add(asyncio.create_task(work))

    async def turn(self) -> dict[str, str] | None:
        """Returns when it is this gateway's turn, with what it knows of the time before. Connections that reach it earlier go to the one at work, and so do commands."""
        if self.health_port:
            await asyncio.start_server(self._health, None, self.health_port)
        if self.pair is None:
            return None
        # The first process of a container has to say so itself. With signal.signal() a process that has stood still can notice it seconds later: then another thread gets it.
        asyncio.get_running_loop().add_signal_handler(signal.SIGTERM, self._end)
        self.passing = await asyncio.start_server(self._pass_on, None, self.port, reuse_port=True)
        ctl = await serve_ctl(self._ask, self.ctl_socket)
        texts = await asyncio.to_thread(self.pair.wait)
        ctl.close()
        return texts

    def _end(self) -> None:
        """The pod ends, and it is not this gateway's turn."""
        assert self.pair is not None
        with contextlib.suppress(OSError):
            if there := self.pair.door_there:
                carry_on(open_door(self.port), there, self.linger)
        os._exit(0)

    def begin(self, relay: Relay, activations: ActivationTracker, texts: dict[str, str] | None) -> None:
        """Before this gateway decides anything."""
        if self.pair is not None:
            loop, sessions = asyncio.get_running_loop(), Sessions(relay, activations, self.pair)
            sessions.restore(texts or {})
            self.pair.answer = lambda line: asyncio.run_coroutine_threadsafe(answer(relay, line.encode()), loop).result(10)
            self.pair.lead()
            self._go_on(sessions.follow())
            loop.add_signal_handler(signal.SIGTERM, self._leave, sessions)
        if self.namespace:
            self._go_on(Questions(relay, Kube(), self.namespace).follow())

    def open(self, close: Callable[[], Any]) -> None:
        """This gateway takes connections itself now, also those that have waited here. `close`: so that it takes no more."""
        self.serving, self.close = True, close
        if self.pair is not None and self.passing is not None:
            self.passing.close()
            self.pair.door_there = self.pair.door
            for writer in self.passed:  # that gateway may stand still, or its node be gone: nobody would answer, and nobody hang up
                writer.transport.abort()

    def _leave(self, sessions: Sessions) -> None:
        """The pod ends, and this gateway is at work. Who comes from now on waits for the other one."""
        assert self.pair is not None
        with contextlib.suppress(OSError):
            self.pair.carry_on = partial(carry_on, open_door(self.port), seconds=self.linger)
            self.close()
        sessions.leave()

    async def _health(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        """Kubernetes asks here. `/ready`: the gateway is at work, or knows enough to take over; until then the other one must not be stopped. Any other path: it is alive.
        An answer, and not only an open port: that of a process which stands still is open too."""
        with contextlib.suppress(OSError, ValueError):
            async with asyncio.timeout(5):
                ready = b"/ready" not in await reader.readline() or self.serving or self.pair is not None and self.pair.in_step
                writer.write(b"HTTP/1.0 200 OK\r\n\r\n" if ready else b"HTTP/1.0 503 Not Ready\r\n\r\n")
                await writer.drain()
        writer.close()

    async def _pass_on(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        """Byte for byte: TLS ends at the one at work, which checks the certificate."""
        assert self.pair is not None
        try:
            async with asyncio.timeout(HOLD):
                while (there := self.pair.door_there) is None:
                    await asyncio.sleep(0.05)
                there_reader, there_writer = await asyncio.open_connection(*split_address(there))
        except OSError as exc:  # also a TimeoutError
            log.info("a connection could not be passed on: %r", exc)
            writer.close()
            return
        for end in writer, there_writer:
            _settle(end, math.inf)  # it does not know whose they are, and both ends are near
        if there != self.pair.door:
            self.passed.add(writer)
        await join(reader, writer, there_reader, there_writer)
        self.passed.discard(writer)

    async def _ask(self, line: bytes) -> dict[str, Any]:
        """A command that somebody gave here."""
        assert self.pair is not None
        if (there := self.pair.there) is None:
            return {"ok": False, "error": "no gateway is at work just now: try again in a few seconds"}
        try:
            return await asyncio.to_thread(partial(self._ask_there, there, line.decode()))
        except (OSError, ValueError) as exc:
            return {"ok": False, "error": f"the gateway at work did not answer: {exc}"}

    def _ask_there(self, there: str, line: str) -> dict[str, Any]:
        assert self.pair is not None
        link = self.pair.world.call(there)
        try:
            link.send({"ctl": line})
            return link.receive(10)
        finally:
            link.close()
