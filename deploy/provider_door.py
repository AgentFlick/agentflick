"""The way out of Claude itself (deploy/try-claude-code.sh): a proxy with a password, in front of the relay.

Claude must reach its model provider without a limit. Its shell commands must not: with an API key of the attacker's own, the provider is a
place to send data to like any other, and the relay cannot see whose key a request carries. So the relay of that script treats the provider
as an outside host, and this door leads there for Claude only. Every other host it hands on to the relay, unchanged.

    PROVIDER=anthropic.com DOOR_PASSWORD=... python deploy/provider_door.py <port file> <relay port>

Two checks. The password keeps the sandbox out: Claude Code replaces the proxy settings there with its own. What Claude starts outside the
sandbox (MCP servers, hooks, `!` commands) does inherit the password, so for the provider the connection must also belong to Claude's own
process: a direct child of the script that started this door.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hmac
import os
import socket
import subprocess
import sys
from pathlib import Path

PROVIDER = tuple(os.environ.get("PROVIDER", "").lower().split())
EXPECTED = b"basic " + base64.b64encode(b"claude:" + os.environ["DOOR_PASSWORD"].encode())
RELAY = int(sys.argv[2])


def is_provider(host: str) -> bool:
    return any(host == p or host.endswith("." + p) for p in PROVIDER)


def from_claude(peer: tuple[str, int], here: tuple[str, int]) -> bool:
    """Whether the process at the other end of exactly this connection was started by the script itself. The port number alone would not
    say: another process can call from a port that Claude has in use for something else."""
    script = str(os.getppid())
    found = subprocess.run(["pgrep", "-P", script], capture_output=True, text=True, timeout=5).stdout.split()
    others = [p for p in found if p != str(os.getpid())]  # this door holds the near end of the same connection
    if not others:
        return False
    if sys.platform == "darwin":
        lsof = ["/usr/sbin/lsof", "-nP", "-a", "-p", ",".join(others), f"-iTCP:{peer[1]}", "-Fn"]
        ends = f"n{peer[0]}:{peer[1]}->{here[0]}:{here[1]}"
        return ends in subprocess.run(lsof, capture_output=True, text=True, timeout=5).stdout.splitlines()
    ends = [f"{int.from_bytes(socket.inet_aton(a), sys.byteorder):08X}:{p:04X}" for a, p in (peer, here)]  # as the kernel writes them
    inodes = {f"socket:[{f[9]}]" for f in map(str.split, Path("/proc/net/tcp").read_text().splitlines()[1:]) if f[1:3] == ends}
    for p in others:
        with contextlib.suppress(OSError):
            for fd in Path(f"/proc/{p}/fd").iterdir():
                with contextlib.suppress(OSError):
                    if os.readlink(fd) in inodes:
                        return True
    return False


async def pump(src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
    with contextlib.suppress(OSError):
        while data := await src.read(65536):
            dst.write(data)
            await dst.drain()
        dst.write_eof()


async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    up = None
    try:
        lines = (await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 30)).split(b"\r\n")
        given = [v.strip() for k, _, v in (line.partition(b":") for line in lines[1:]) if k.strip().lower() == b"proxy-authorization"]
        if len(given) != 1 or not hmac.compare_digest(given[0][:6].lower() + given[0][6:], EXPECTED):
            writer.write(b'HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm="agentflick"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
            return
        method, _, rest = lines[0].partition(b" ")
        host, _, port = rest.partition(b" ")[0].decode("ascii", "replace").lower().rpartition(":")
        if (method == b"CONNECT" and port == "443" and is_provider(host)
                and await asyncio.to_thread(from_claude, writer.get_extra_info("peername"), writer.get_extra_info("sockname"))):
            back, up = await asyncio.open_connection(host, 443)
            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        else:
            back, up = await asyncio.open_connection("127.0.0.1", RELAY)
            up.write(b"\r\n".join(line for line in lines if not line.lower().startswith(b"proxy-authorization")))
        await asyncio.gather(pump(reader, up), pump(back, writer))
    except (OSError, subprocess.SubprocessError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError):
        pass  # the client went away, sent no request, or the host cannot be reached: it sees the connection close
    finally:
        for w in filter(None, (up, writer)):
            with contextlib.suppress(OSError):
                w.close()


async def main() -> None:
    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    with open(sys.argv[1], "w", encoding="ascii") as f:
        f.write(str(server.sockets[0].getsockname()[1]))
    await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
