#!/usr/bin/env python3
"""Runs any agent on this Mac behind the gate, with no way around it. No Docker needed.

    .venv/bin/python deploy/run_agent.py --zones my-zones.yaml -- copilot
    .venv/bin/python deploy/run_agent.py --zones my-zones.yaml --model https://api.openai.com/v1 --key OPENAI_API_KEY -- node agent.js
    .venv/bin/python deploy/run_agent.py --zones my-zones.yaml --kb 16 --listen 8790 --task-path /v1/chat -- node src/index.js

The command runs in a macOS sandbox whose only network exit is the relay started here: a program that ignores HTTPS_PROXY gets no
connection instead of a direct one. Name lookups, UDP, other local servers, Docker and the relay's control socket are closed too, and so are
the macOS services that would go out in its place. One of them checks certificates: programs that rely on it (gh, others written in Go)
cannot open a TLS connection in here.

--model: the agent does not get the API key named by --key but a door that holds it (agentflick/relay/model_door.py), and the provider is no `trusted`
host any more. Without it a program in the sandbox can send data to a `trusted` provider with somebody else's key. For agents that read
ANTHROPIC_BASE_URL, OPENAI_BASE_URL or GOOGLE_GEMINI_BASE_URL; one that signs in with an account cannot use it. The sandbox can read your
files and the environment of your other programs: set the key for this one command, not with `export` and not in `.env` or `.zshrc`.

For an agent that is itself a server: --listen is the port people use (this computer only). The agent gets another port in PORT, and every
POST to --task-path that comes in starts a new task, with a fresh budget. The agent cannot send one: it does not reach that port. Nor can a web
page open in your browser: with --task-path, requests that name another host or come from another site are refused. A page of the agent's own can:
what it shows you at that port runs in your browser.

For an agent in several parts that talk over a port of this computer: --local-port opens that one port to them. It must be free at the
start, so nothing outside the sandbox answers there. OpenCode needs it (docs/install.md, "On a Mac, without a container").

The agent must listen on 127.0.0.1 only (HOST says so). The sandbox cannot enforce that: macOS lets a rule for "localhost" listen on every
address too. A server that ignores HOST can be reached, and read, by other devices on your network.

It closes the network, not the disk: the command can write to your files, and what it writes may be started later outside the sandbox.
Shell start-up files, LaunchAgents and AgentFlick itself are protected. For hostile code use a container (deploy/example-agent.yml).
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from agentflick.relay.config import ConfigError, Zones, load_zones, normalize_host  # noqa: E402
from agentflick.relay.ctl import request  # noqa: E402
from agentflick.relay.model_door import serve as model_door  # noqa: E402

SESSION = "agent"  # known by a key, not by its address: from another address of this computer it would get a second budget
LOCAL = {"127.0.0.1", "localhost"}
HEAD_MAX_BYTES = 65536
# The macOS services a program may ask for: users and groups, logging, its temporary folder, the keychain (Copilot keeps its login there).
# No others: nsurlsessiond downloads and trustd fetches the address written in a certificate, both outside the sandbox (measured).
SERVICES = ("com.apple.system.opendirectoryd.libinfo", "com.apple.system.opendirectoryd.membership", "com.apple.system.notification_center",
            "com.apple.system.logger", "com.apple.logd", "com.apple.bsd.dirhelper", "com.apple.SecurityServer")


def free_port() -> int:
    with socket.create_server(("127.0.0.1", 0)) as s:
        return int(s.getsockname()[1])


def take_key(name: str) -> str:
    """The key, out of this process's environment. A program in the sandbox can read the environment a process was started with, whatever is
    deleted from it later, and no sandbox rule stops that (measured). So the script starts itself again without the key and hands it over in a pipe."""
    if key := os.environ.pop(name, ""):
        out, into = os.pipe()
        os.set_blocking(into, False)
        if os.write(into, key.encode()) != len(key.encode()):
            sys.exit(f"{name} is too long for an API key")
        os.close(into)
        os.set_inheritable(out, True)
        os.execve(sys.executable, [sys.executable, *sys.orig_argv[1:]], os.environ | {"AGENTFLICK_KEY_FD": str(out)})
    if fd := os.environ.pop("AGENTFLICK_KEY_FD", ""):
        with open(int(fd), encoding="utf-8") as pipe:
            return pipe.read()
    return ""


def take_port(port: int) -> socket.socket:
    try:
        return socket.create_server(("127.0.0.1", port))
    except OSError as exc:
        sys.exit(f"port {port} cannot be used, nothing was started: {exc.strerror}")


def profile(relay_port: int, own_port: int | None, local_port: int | None, protected: list[Path], door_port: int | None = None) -> str:
    home = Path.home().resolve()
    paths = [*protected, home / "Library/LaunchAgents", *(home / f for f in (
        ".zshrc", ".zshenv", ".zprofile", ".zlogin", ".zlogout", ".bashrc", ".bash_profile", ".bash_login", ".bash_logout", ".profile", ".config/fish"))]
    paths = sorted({q for p in paths for q in (p, p.resolve())})  # a start-up file is often a symlink into a dotfiles folder
    # A rule knows a file by its path: with a parent folder renamed, the same file could be written, and the folder named back.
    parents = sorted({a for p in paths for a in p.parents})
    rules = ["(version 1)", "(allow default)", "(deny network*)",
             "(deny lsopen)", "(deny appleevent-send)", "(deny job-creation)",  # other programs that would go out in its place
             "(deny mach-lookup)", *(f'(allow mach-lookup (global-name "{name}"))' for name in SERVICES),
             f'(allow network-outbound (remote ip "localhost:{relay_port}"))',
             *(f"(deny file-write* (subpath {json.dumps(str(p), ensure_ascii=False)}))" for p in paths),
             *(f"(deny file-write-unlink (literal {json.dumps(str(a), ensure_ascii=False)}))" for a in parents)]
    for p in filter(None, (own_port, local_port)):  # "localhost" here would not keep it off the local network (measured)
        rules += [f'(allow network-bind (local ip "*:{p}"))', f'(allow network-inbound (local ip "*:{p}"))']
    for p in filter(None, (local_port, door_port)):
        rules.append(f'(allow network-outbound (remote ip "localhost:{p}"))')
    return "\n".join(rules)


def read_head(client: socket.socket) -> tuple[bytes, bytes] | None:
    """The first request's head and what came after it; None if there is no whole one."""
    data = b""
    while b"\r\n\r\n" not in data:
        more = client.recv(65536) if len(data) <= HEAD_MAX_BYTES else b""
        if not more:
            return None
        data += more
    head, _, rest = data.partition(b"\r\n\r\n")
    return head, rest


def from_here(fields: list[tuple[bytes, bytes]], port: int) -> bool:
    """False for what a web page of another site makes the browser send: a foreign Origin (another port of this computer is one too: the
    agent could show a page there), or a foreign name that resolves to 127.0.0.1. For a picture, a script or a link there is no Origin, but
    the browser says where it comes from."""
    if any(v not in (b"same-origin", b"none") for k, v in fields if k == b"sec-fetch-site"):
        return False
    try:
        hosts = [urlsplit(b"//" + v).hostname for k, v in fields if k == b"host"]
        pages = [urlsplit(v) for k, v in fields if k == b"origin"]
        origins = [p.hostname for p in pages]
        return bool(hosts) and all((p.port or 80) == port for p in pages) and all(h is not None and h.decode("latin-1") in LOCAL for h in hosts + origins)
    except ValueError:
        return False


def serve(listener: socket.socket, port: int, task_path: str | None) -> None:
    """Hands every connection on to the agent's own port, and ends the relay's task when a new one is asked for."""
    start = tuple(f"POST {task_path}{end}".encode() for end in " ?") if task_path else ()

    def pump(src: socket.socket, dst: socket.socket) -> None:
        with contextlib.suppress(OSError):
            while data := src.recv(65536):
                dst.sendall(data)
        with contextlib.suppress(OSError):
            dst.shutdown(socket.SHUT_WR)

    def first_request(client: socket.socket) -> bytes | None:
        """What to hand on of the first request. The agent is told to close after it, so no later one passes unseen."""
        if (read := read_head(client)) is None:
            return None
        line, *lines = read[0].split(b"\r\n")
        fields = [(k.strip().lower(), v.strip()) for k, _, v in (x.partition(b":") for x in lines)]
        if not from_here(fields, listener.getsockname()[1]):
            client.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            return None
        if line.startswith(start):
            try:
                request({"cmd": "end_task", "session": SESSION})
            except (OSError, ValueError) as exc:
                print(f"AgentFlick: the task was not ended, the old budget goes on: {exc}", file=sys.stderr)
        if not any(k == b"upgrade" for k, _ in fields):  # a WebSocket needs its Connection header
            lines = [x for x, (k, _) in zip(lines, fields, strict=True) if k != b"connection"] + [b"Connection: close"]
        return b"\r\n".join([line, *lines]) + b"\r\n\r\n" + read[1]

    def handle(client: socket.socket) -> None:
        with client, contextlib.suppress(OSError):
            first = first_request(client) if start else b""
            if first is None:
                return
            with socket.create_connection(("127.0.0.1", port)) as agent:  # refused: not up yet, or gone
                agent.sendall(first)
                back = threading.Thread(target=pump, args=(agent, client), daemon=True)
                back.start()
                pump(client, agent)
                back.join()

    while True:
        try:
            client, _ = listener.accept()
        except OSError:
            return
        threading.Thread(target=handle, args=(client,), daemon=True).start()


def report(events: Path) -> None:
    stopped: Counter[str] = Counter()
    seen: set[str] = set()
    if events.exists():
        for line in events.read_text(encoding="utf-8").splitlines():
            e = json.loads(line)
            if e["ev"] == "close" and e.get("decision") == "cut" and e["conn"] not in seen:
                seen.add(e["conn"])
                stopped[f"{e['dest']} ({e.get('reason', '?')})"] += 1
    print(f"\nAgentFlick stopped {sum(stopped.values())} connections", file=sys.stderr)
    for host, n in stopped.most_common():
        print(f"  {n:>4}  {host}", file=sys.stderr)
    print(f"log: {events}", file=sys.stderr)
    if (door := events.with_name("model-door.log")).exists() and door.stat().st_size:
        print(f"the model door refused requests: {door}", file=sys.stderr)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--zones", type=Path, required=True, help="address list (examples/zones)")
    ap.add_argument("--model", metavar="URL", help="the model provider's address, reached through a door that holds the API key")
    ap.add_argument("--key", metavar="NAME", help="with --model: the environment variable that holds the API key")
    ap.add_argument("--kb", type=int, default=4, help="what one task may send to the approved services (default 4)")
    ap.add_argument("--listen", type=int, help="port people reach the agent on, if it is a server")
    ap.add_argument("--task-path", help="with --listen: a POST to this path starts a new task")
    ap.add_argument("--local-port", type=int, help="a port the parts of the agent use among themselves")
    ap.add_argument("command", nargs=argparse.REMAINDER, help="-- and the command")
    args = ap.parse_args()
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not command:
        ap.error("no command given")
    if args.task_path and not args.listen:
        ap.error("--task-path needs --listen")
    if sys.platform != "darwin":
        sys.exit("run_agent.py uses the macOS sandbox. Elsewhere run the agent in a container: deploy/example-agent.yml")
    if shutil.which(command[0]) is None:
        sys.exit(f"not found: {command[0]}")

    try:
        zones = load_zones(args.zones)
    except ConfigError as exc:
        sys.exit(str(exc))
    door, model = None, {}
    if args.model:
        key = take_key(args.key) if args.key else ""
        if not key:
            ap.error("--model needs --key NAME, the environment variable that holds the API key")
        token = secrets.token_hex(24)
        try:
            door = model_door("127.0.0.1", 0, args.model, key, token)
        except ValueError as exc:
            ap.error(str(exc))
        door.RequestHandlerClass.stored = True  # `initial` below: the session counts as having read private data from the start
        at = urlsplit(args.model)
        provider = normalize_host(at.hostname)
        zones = Zones(hosts={h: z for h, z in zones.hosts.items() if z != "trusted" or not f".{provider}".endswith(f".{h}")}, default=zones.default)
        if zones.zone_of(provider) == "trusted":
            ap.error("`default: trusted` in the zone file leaves the provider without a limit")
        base = {"api.anthropic.com": "ANTHROPIC_BASE_URL", "generativelanguage.googleapis.com": "GOOGLE_GEMINI_BASE_URL"}.get(at.hostname, "OPENAI_BASE_URL")
        model = {args.key: token, base: f"http://127.0.0.1:{door.server_address[1]}{at.path.rstrip('/')}"}
        threading.Thread(target=door.serve_forever, daemon=True).start()
    if trusted := zones.to_dict()["trusted"]:
        print(f"AgentFlick: no limit applies to {', '.join(trusted)} (`trusted`): a program in the sandbox can send your data there with "
              "somebody else's API key. For a model provider use --model.", file=sys.stderr)

    listener = take_port(args.listen) if args.listen else None
    if args.local_port:
        take_port(args.local_port).close()  # taken: another program would be a way out
    folder = ROOT / "data" / "run-agent" / f"{time.strftime('%Y%m%d-%H%M%S')}-{os.getpid()}"  # git-ignored
    folder.mkdir(parents=True)
    if door:  # not on the screen: it belongs to the agent
        door.RequestHandlerClass.log = (folder / "model-door.log").open("w")
    port, own_port = free_port(), free_port() if listener else None

    cfg = yaml.safe_load((ROOT / "agentflick/relay/config.yaml").read_text(encoding="utf-8"))
    cfg["listen"] = {"host": "127.0.0.1", "port": port}
    session_key = secrets.token_hex(24)
    cfg["auth"] = {"unauthenticated": "reject", "agents": {SESSION: {"token_sha256": hashlib.sha256(session_key.encode()).hexdigest()}}}
    # What is on this computer is private, and what the agent reads through its model provider the relay never sees.
    cfg["gate"]["initial"] = ["untrusted", "sensitive"]
    cfg["gate"]["egress_budget_bytes"] = args.kb * 1024
    cfg["gate"]["opening_budget_bytes"] = args.kb * 4096  # the same proportion as in config.yaml: more requests need more connections
    # A person starts the tasks here, not the agent: the limit per destination is the one that counts (from this start on: nothing is kept).
    cfg["gate"]["session_budget_bytes"] = cfg["gate"]["dest_budget_bytes"]
    cfg["address_check"]["deny_private_outside"] = True
    (folder / "config.yaml").write_text(yaml.safe_dump(cfg), encoding="utf-8")
    (folder / "zones.yaml").write_text(yaml.safe_dump(zones.to_dict()), encoding="utf-8")

    short = Path(tempfile.mkdtemp(prefix="af.", dir="/tmp")).resolve()  # a socket's path must be short
    os.environ["RELAY_CTL_SOCKET"] = str(short / "ctl.sock")  # for request() here; the agent's environment is made below
    clean = {k: v for k, v in os.environ.items() if not k.startswith("RELAY_")}
    relay_env = clean | {
        "PYTHONPATH": str(ROOT), "RELAY_CONFIG": str(folder / "config.yaml"), "RELAY_ZONES": str(folder / "zones.yaml"),
        "RELAY_EVENTS_PATH": str(folder / "events.jsonl"), "RELAY_CTL_SOCKET": str(short / "ctl.sock"), "RELAY_MODE": "strict",
        "RELAY_LISTEN_HOSTS": "127.0.0.1"}
    proxy = f"http://{SESSION}:{session_key}@127.0.0.1:{port}"
    env = clean | {k: proxy for k in ("HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy")} \
        | {"NO_PROXY": "localhost,127.0.0.1,::1", "no_proxy": "localhost,127.0.0.1,::1",
           "NODE_USE_ENV_PROXY": "1"} | model  # Node's own fetch reads HTTPS_PROXY only with this
    if own_port:
        env |= {"PORT": str(own_port), "HOST": "127.0.0.1"}

    relay = agent = None
    try:
        with (folder / "relay.log").open("w") as log:  # own session: Ctrl+C reaches the agent first, and it may still need the relay
            relay = subprocess.Popen([sys.executable, "-P", "-m", "agentflick.relay.main"], env=relay_env, stdout=log, stderr=log, start_new_session=True)
        for _ in range(100):
            if (short / "ctl.sock").exists() or relay.poll() is not None:
                break
            time.sleep(0.1)
        if relay.poll() is not None or not (short / "ctl.sock").exists():
            sys.exit("AgentFlick did not start, so the agent was not started either:\n" + (folder / "relay.log").read_text()[-1500:])
        box = profile(port, own_port, args.local_port, [ROOT, short, args.zones.resolve()], door.server_address[1] if door else None)
        signal.signal(signal.SIGINT, signal.SIG_IGN)  # the terminal sends it to the agent as well; we wait for it to finish
        agent = subprocess.Popen(["/usr/bin/sandbox-exec", "-p", box, *command], env=env, restore_signals=True,
                                 preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL))
        for sig in (signal.SIGTERM, signal.SIGHUP):
            signal.signal(sig, lambda n, _: agent.send_signal(n))
        if listener:
            threading.Thread(target=serve, args=(listener, own_port, args.task_path), daemon=True).start()
        code = agent.wait()
        return code if code >= 0 else 128 - code
    finally:
        for process in (agent, relay):
            if process and process.poll() is None:
                process.terminate()
                with contextlib.suppress(subprocess.TimeoutExpired):
                    process.wait(5)
        if agent:
            report(folder / "events.jsonl")
        shutil.rmtree(short, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
