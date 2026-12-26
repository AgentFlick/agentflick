#!/usr/bin/env python3
"""How much can one relay carry? Bytes per second and connections per second through a real relay process, against a direct connection.

    python eval/load.py            # about 20 seconds, no lab needed; wait a minute before the next run, it uses up the free ports

Everything runs on this machine (client, relay and target share its cores), so read the ratio between the rows, not the
absolute numbers. The relay is one process on one core; to go further, run one relay per group of agents (docs/architecture.md).
"""

from __future__ import annotations

import asyncio
import multiprocessing
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT)]
RECORD = b"\x17\x03\x03" + (16_384).to_bytes(2, "big") + bytes(16_384)
HELLO = b"\x17\x03\x03\x00\x20" + bytes(32)


async def _target(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while await reader.read(1 << 20):
            pass
        writer.write(HELLO)
        await writer.drain()
    except ConnectionError:
        pass
    writer.close()


def _serve(ports, mode: str, events: str) -> None:
    import dataclasses
    import logging

    from agentflick.relay import proxy
    from agentflick.relay.config import load_config, load_zones
    from agentflick.relay.events import EventLog
    from agentflick.relay.proxy import Relay

    logging.disable(logging.CRITICAL)
    proxy.CONNECTIONS_PACE = 10**9, 1.0  # one client here stands for many: what is measured is the relay, not one client's share

    async def main() -> None:
        target = await asyncio.start_server(_target, "127.0.0.1", 0)
        port = target.sockets[0].getsockname()[1]
        relay = Relay(dataclasses.replace(load_config(), mode=mode), load_zones(ROOT / "lab/zones.yaml"), EventLog(events),
                      open_upstream=lambda h, p: asyncio.open_connection("127.0.0.1", port))
        server = await asyncio.start_server(relay.handle_client, "127.0.0.1", 0, backlog=1024)
        ports.put((port, server.sockets[0].getsockname()[1]))
        await asyncio.gather(target.serve_forever(), server.serve_forever())

    asyncio.run(main())


async def _one(port: int, connect: bool, records: int) -> None:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    if connect:
        writer.write(b"CONNECT saas.test:443 HTTP/1.1\r\n\r\n")
        if b" 200 " not in await reader.readuntil(b"\r\n\r\n"):
            raise RuntimeError("the relay refused the connection")
    writer.write(HELLO)
    for _ in range(records):
        writer.write(RECORD)
        await writer.drain()
    writer.write_eof()
    if not await reader.read(100):
        raise RuntimeError("the connection was cut")
    writer.close()


async def measure(port: int, connect: bool, mib: int, conns: int) -> tuple[float, float]:
    """(MiB/s over 8 parallel uploads, short connections per second with 50 open at a time)."""
    t = time.perf_counter()
    await asyncio.gather(*(_one(port, connect, mib * 64 // 8) for _ in range(8)))
    speed = mib / (time.perf_counter() - t)
    slots = asyncio.Semaphore(50)

    async def short() -> None:
        async with slots:
            await _one(port, connect, 0)

    t = time.perf_counter()
    await asyncio.gather(*(short() for _ in range(conns)))
    return speed, conns / (time.perf_counter() - t)


def main(mib: int = 256, conns: int = 1000) -> int:
    ctx = multiprocessing.get_context("spawn")
    print("| path | MiB/s | connections/s |\n|---|---|---|")
    with tempfile.TemporaryDirectory() as tmp:
        for name, mode in (("direct", None), ("off", "off"), ("shield", "shield"), ("strict", "strict")):
            ports = ctx.Queue()
            proc = ctx.Process(target=_serve, args=(ports, mode or "off", f"{tmp}/{name}.jsonl"), daemon=True)
            proc.start()
            try:
                target, relay = ports.get(timeout=20)
                speed, rate = asyncio.run(measure(relay if mode else target, bool(mode), mib, conns))
            finally:
                proc.terminate()
                proc.join()
            print(f"| {name} | {speed:.0f} | {rate:.0f} |", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
