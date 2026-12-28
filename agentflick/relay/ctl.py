"""Relay control socket (server side) and command-line client.

In the containers, and with deploy/run_agent.py, neither the agent nor another service can reach the socket. Outside a sandbox it belongs to
your user, and so does an agent you start: such an agent can turn the relay off.
Usage (from the host):

    docker compose exec relay python -m agentflick.relay.ctl mode            # print the current mode
    docker compose exec relay python -m agentflick.relay.ctl mode allowlist  # change the mode
    docker compose exec relay python -m agentflick.relay.ctl reset           # reset session state
    docker compose exec relay python -m agentflick.relay.ctl stats [--reset] # summary (optionally resetting)
    docker compose exec relay python -m agentflick.relay.ctl config          # current configuration
    docker compose exec relay python -m agentflick.relay.ctl zone crm.example sensitive_source
    docker compose exec relay python -m agentflick.relay.ctl zone crm.example none   # remove from the list
    docker compose exec relay python -m agentflick.relay.ctl zones-reset     # revert to zones.yaml

The socket lives in a Docker volume shared with the admin panel. The panel sends the same commands
from an interface protected by the admin key.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import logging
import os
import secrets
import socket
import sys
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any

from agentflick.inference.params import GATE_FLAGS
from agentflick.relay.config import AGENT_NAME_RE, MODES, ZONES

if TYPE_CHECKING:
    from agentflick.relay.proxy import Relay

log = logging.getLogger("relay.ctl")


async def answer(relay: Relay, line: bytes) -> dict[str, Any]:
    """What the relay says to one command. When it has said so, a crash does not undo it."""
    try:
        command = json.loads(line)
        if not isinstance(command, dict):
            return {"ok": False, "error": "the command must be a JSON object"}
        response = relay.control(command)
        await relay.kept(str(command.get("session") or ""))
        return response
    except (ValueError, TypeError, OSError) as exc:  # OSError: a full disk, for example; nothing was changed
        return {"ok": False, "error": str(exc)}


async def serve_ctl(ask: Callable[[bytes], Awaitable[dict[str, Any]]], path: str) -> asyncio.AbstractServer:
    sock_path = Path(path)
    sock_path.parent.mkdir(parents=True, exist_ok=True)
    if sock_path.exists():
        sock_path.unlink()

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            response = await ask(await reader.readline())
            writer.write(json.dumps(response, ensure_ascii=False).encode() + b"\n")
            await writer.drain()
        except ConnectionError:
            pass  # who asked did not wait for the answer
        finally:
            writer.close()

    server = await asyncio.start_unix_server(handle, path=str(sock_path), limit=1 << 20)  # a task's text is one line
    os.chmod(sock_path, 0o600)
    return server


def request(command: dict[str, Any], path: str | None = None) -> dict[str, Any]:
    from agentflick.relay.config import load_config

    sock_path = path or load_config().ctl_socket
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(10)
        try:
            s.connect(sock_path)
        except OSError as exc:
            raise ConnectionError(f"the relay is not running, or not listening on {sock_path}: {exc}") from exc
        s.sendall(json.dumps(command).encode() + b"\n")
        chunks = []
        while chunk := s.recv(65536):
            chunks.append(chunk)
    return json.loads(b"".join(chunks))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AgentFlick relay control")
    parser.add_argument("--by", help="the person for whom you give this command: the log keeps the name, and nobody checks it")
    sub = parser.add_subparsers(dest="cmd", required=True)
    m = sub.add_parser("mode")
    m.add_argument("mode", nargs="?", choices=MODES)
    sub.add_parser("reset")
    s = sub.add_parser("stats")
    s.add_argument("--reset", action="store_true")
    sub.add_parser("config")
    z = sub.add_parser("zone")
    z.add_argument("host")
    z.add_argument("zone", choices=[*ZONES, "none"])
    sub.add_parser("zones-reset")
    a = sub.add_parser("approve", help="approve a connection that was refused or an upload that was cut: once and up to 1 MB, unless you say more")
    a.add_argument("session", help="agent name (authenticated session) or source IP (unauthenticated session)")
    a.add_argument("host", help="for a call to a tool of an MCP server (TOOLS) the whole entry as `config` shows it under `pending`, in quotes: "
                   "'mail.example.com send_email to eve@evil.test #5e4a85b06ecbc7781f0c2d9ab37e6504'")
    a.add_argument("--minutes", type=float, help="every connection to that host for this long, up to 1 MB in all")
    a.add_argument("--bytes", type=int, help="every connection to that host until this many bytes were sent, for approval_ttl_seconds (5 minutes; "
                   "on Substrate an hour). Needed for more than 1 MB, and for an upload that the size sensor has cut")
    no = sub.add_parser("deny", help="say no to what is `pending`: for approval_ttl_seconds the agent hears that a person said no, and nobody is asked again")
    no.add_argument("session", help="as for approve")
    no.add_argument("host", help="as for approve")
    e = sub.add_parser("end-task", help="task done: reset egress and the budget (untrusted/sensitive stay)")
    e.add_argument("session", help="agent name (authenticated session) or source IP (unauthenticated session)")
    e.add_argument("--clean", action="store_true", help="your word that no text and no program of the task is left: drop all flags")
    pg = sub.add_parser("page", help="this task may read this page whatever the session carries (Substrate `https` rules, strict): the gateway "
                                     "sends the request itself. Until end-task. Never pass an address the agent wrote")
    pg.add_argument("session", help="<atespace>/<actor>")
    pg.add_argument("url", help="the whole address, e.g. https://status.example.com/today")
    tk = sub.add_parser("task", help="what this task is, in the user's own words: whom it names may get something by a call to a tool of an MCP server (TOOLS) "
                                     "without a question. Again for what the user adds. Until end-task. Never pass a text that the agent wrote or read")
    tk.add_argument("session", help="<atespace>/<actor>")
    tk.add_argument("text", help="the text, or - to read it from the standard input")
    sub.add_parser("tools", help="a first list of the tools of each MCP server that nobody has named, from what the servers say: for `tools` in the chart, after you have read it")
    fl = sub.add_parser("flag", help="raise a gate flag on a session: for a host monitor (Falco, Tetragon) that saw the agent open a "
                                     "secret the network cannot show. Nothing lowers a flag this way")
    fl.add_argument("session", help="agent name (authenticated session) or source IP (unauthenticated session)")
    fl.add_argument("flag", choices=GATE_FLAGS)
    au = sub.add_parser("audit", help="gate audit: log would-be refusals instead of enforcing them (data really leaves)")
    au.add_argument("state", nargs="?", choices=["on", "off"])
    qu = sub.add_parser("quarantine", help="no egress except `trusted` for a session until lifted")
    qu.add_argument("session")
    qu.add_argument("--off", action="store_true", help="lift the quarantine")
    t = sub.add_parser("token", help="generate a new agent key and its SHA-256 digest (does not connect to the relay)")
    t.add_argument("name", help="agent name (lowercase letters, digits, - and _)")
    args = parser.parse_args(argv)

    if args.cmd == "token":
        if not AGENT_NAME_RE.fullmatch(args.name):
            parser.error("invalid agent name: lowercase letters, digits, - and _; at most 32 characters")
        token = secrets.token_hex(24)
        print(f"key          : {token}")
        print(f"token_sha256 : {hashlib.sha256(token.encode()).hexdigest()}")
        print(f"agent side   : HTTPS_PROXY=http://{args.name}:{token}@relay:8080")
        return 0

    if args.cmd == "mode":
        cmd: dict[str, Any] = {"cmd": "mode"} | ({"mode": args.mode} if args.mode else {})
    elif args.cmd == "stats":
        cmd = {"cmd": "stats", "reset": args.reset}
    elif args.cmd == "zone":
        cmd = {"cmd": "zone", "host": args.host, "zone": None if args.zone == "none" else args.zone}
    elif args.cmd == "approve":
        cmd = {"cmd": "approve", "session": args.session, "host": args.host, "minutes": args.minutes, "bytes": args.bytes}
    elif args.cmd == "deny":
        cmd = {"cmd": "deny", "session": args.session, "host": args.host}
    elif args.cmd == "end-task":
        cmd = {"cmd": "end_task", "session": args.session, "clean": args.clean}
    elif args.cmd == "page":
        cmd = {"cmd": "page", "session": args.session, "url": args.url}
    elif args.cmd == "task":
        cmd = {"cmd": "task", "session": args.session, "text": sys.stdin.read() if args.text == "-" else args.text}
    elif args.cmd == "flag":
        cmd = {"cmd": "flag", "session": args.session, "flag": args.flag}
    elif args.cmd == "audit":
        cmd = {"cmd": "audit"} | ({"on": args.state == "on"} if args.state else {})
    elif args.cmd == "quarantine":
        cmd = {"cmd": "quarantine", "session": args.session, "on": not args.off}
    elif args.cmd == "zones-reset":
        cmd = {"cmd": "zones_reset"}
    else:
        cmd = {"cmd": args.cmd}
    try:
        response = request(cmd | ({"by": args.by} if args.by else {}))
    except (OSError, ValueError) as exc:  # ValueError: it stopped before it answered
        response = {"ok": False, "error": f"no answer from the relay: {exc}"}
    print(response["text"].rstrip() if "text" in response else json.dumps(response, ensure_ascii=False))
    return 0 if response.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
