"""Passes connections on to the gateway at work, byte for byte: TLS ends there, and there the certificate is checked.

The standby does this all the time (standby.py). A pod that ends does it as a program of its own, until nobody can have its address any more (carry_on). Only the standard
library: that program has to be there before anybody gives up, and Envoy gives a connection one second.
"""

from __future__ import annotations

import asyncio
import os
import socket
import sys


def split_address(address: str) -> tuple[str, int]:
    host, _, port = address.rpartition(":")
    return host.strip("[]"), int(port)


async def join(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, there_reader: asyncio.StreamReader, there_writer: asyncio.StreamWriter) -> None:
    await asyncio.gather(_copy(reader, there_writer), _copy(there_reader, writer))
    writer.close()
    there_writer.close()


async def _copy(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
        writer.write_eof()
    except OSError:
        writer.transport.abort()  # then the other direction ends too


def open_door(port: int) -> socket.socket:
    """Another one next to that of the gateway, which can close now: new connections wait here until carry_on() takes them."""
    both = socket.has_dualstack_ipv6()
    return socket.create_server(("", port), family=socket.AF_INET6 if both else socket.AF_INET, reuse_port=True, dualstack_ipv6=both)


def carry_on(door: socket.socket, there: str, seconds: float) -> None:
    """From here on this process is another program, which only passes connections on. Everything else that is open ends."""
    door.set_inheritable(True)
    os.execv(sys.executable, [sys.executable, "-m", __name__, str(door.fileno()), there, str(seconds)])


async def _main(door: str, there: str, seconds: str) -> None:
    async def take(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            other = await asyncio.open_connection(*split_address(there))
        except OSError:
            writer.close()
        else:
            await join(reader, writer, *other)
    await asyncio.start_server(take, sock=socket.socket(fileno=int(door)))
    await asyncio.sleep(float(seconds))


if __name__ == "__main__":
    asyncio.run(_main(*sys.argv[1:]))
