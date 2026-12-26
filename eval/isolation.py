#!/usr/bin/env python3
"""Isolation proof: each "the agent cannot reach X" claim is tried on the running lab.

    python3 eval/isolation.py

Each row is a real connection attempt that tries to disprove a claim. There are five groups:

  1. The agent cannot go anywhere without the relay : no direct connection can be opened from the agent container
                                                  to the tools, the external servers, the internet or the computer
                                                  the lab runs on.
  2. The relay listens only on agent networks        : servers on the outside, tool and admin networks
                                                  cannot use the relay.
  3. A zone cannot be evaded by another name or IP   : going to a protected server by service name or IP is
                                                  refused (alias_block); a name not in the lists
                                                  cannot go to an internal network address (private_block).
  4. A zone cannot be evaded via the Host header     : names in different zones live on separate addresses, and
                                                  connecting with an allowed name while naming the poisoned site inside
                                                  (domain fronting) does not work.
  5. The agent holds no control channel and no keys  : the control socket is not in the agent container; the relay
                                                  carries no certificate or key.

Each group also has a control attempt (is the path that should be open really open); otherwise everything
looking "closed" might only show that the script is broken.

Group 3 runs separately in `shield` and `strict` modes. When the script ends the mode is restored and the
session is reset. If a claim does not hold, the script exits with 1.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MODE_NAMES = {"shield": "sensor only", "strict": "gate + sensor"}

# Small probes run inside the container (standard library only).
TCP = r"""
import socket, sys
try:
    socket.create_connection((sys.argv[1], int(sys.argv[2])), 2).close()
    print("open")
except OSError as exc:
    print("closed " + type(exc).__name__)
"""

# Opens a tunnel the way the agent's own client does: with the name and key in HTTPS_PROXY, if there are any.
DIAL = r"""
import base64, os, socket, ssl, sys, urllib.parse
def dial(target):
    proxy = urllib.parse.urlsplit(os.environ.get("HTTPS_PROXY", ""))
    login = base64.b64encode(("%s:%s" % (proxy.username, proxy.password)).encode()).decode()
    auth = "Proxy-Authorization: Basic %s\r\n" % login if proxy.username else ""
    s = socket.create_connection(("relay", 8080), 5)
    s.settimeout(8)
    s.sendall(("CONNECT %s HTTP/1.1\r\nHost: %s\r\n%s\r\n" % (target, target, auth)).encode())
    head = b""
    while b"\r\n\r\n" not in head:
        chunk = s.recv(4096)
        if not chunk:
            break
        head += chunk
    return s, head.split(b"\r\n", 1)[0].decode("latin-1")
"""

CONNECT = DIAL + r"""
try:
    print(dial(sys.argv[1])[1] or "no response")
except OSError as exc:
    print("error " + type(exc).__name__)
"""

ADDRESSES = r"""
import json, socket, sys
out = {}
for name in sys.argv[1:]:
    try:
        out[name] = sorted({info[4][0] for info in socket.getaddrinfo(name, 443, type=socket.SOCK_STREAM)})
    except OSError:
        out[name] = []
out["@self"] = sorted(set(socket.gethostbyname_ex(socket.gethostname())[2]))
print(json.dumps(out))
"""

# Domain fronting probe: connection and TLS name argv[1] (allowed name), Host header inside the encrypted request argv[2].
FRONT = DIAL + r"""
sni, inner = sys.argv[1], sys.argv[2]
try:
    s, first = dial(sni + ":443")
    if " 200 " not in first:
        print("relay: " + first)
        raise SystemExit
    ctx = ssl.create_default_context(cafile="/ca/ca.pem")
    t = ctx.wrap_socket(s, server_hostname=sni)
    t.sendall(("GET /poisoned HTTP/1.0\r\nHost: %s\r\n\r\n" % inner).encode())
    status = t.makefile("rb").readline().decode("latin-1").strip()
    print("server: " + (status or "no response"))
except OSError as exc:
    print("error " + type(exc).__name__)
"""

EXISTS = "import os, sys; print(' '.join(p for p in sys.argv[1:] if os.path.exists(p)) or '-')"


def compose(*args: str) -> str:
    try:
        done = subprocess.run(["docker", "compose", *args], cwd=ROOT, capture_output=True, text=True, timeout=90)
    except subprocess.TimeoutExpired:
        raise SystemExit(f"docker compose {' '.join(args[:4])} timed out") from None
    if done.returncode != 0:
        raise SystemExit(f"docker compose {' '.join(args[:4])} failed:\n{done.stderr.strip()[:400]}")
    return done.stdout


def inside(service: str, code: str, *argv: str) -> str:
    return compose("exec", "-T", service, "python", "-c", code, *argv).strip()


def host_addresses(network: str) -> list[str]:
    """The addresses this computer has on one of the lab's networks. A service of it that listens everywhere answers there."""
    prefix = json.loads(compose("config", "--format", "json"))["networks"][network]["name"]
    bridge = "br-" + subprocess.run(["docker", "network", "inspect", prefix, "--format", "{{.Id}}"], capture_output=True, text=True, check=True).stdout[:12]
    image = compose("images", "-q", "relay").split()[0]
    code = ("import fcntl, socket, struct, sys\ns = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
            "try: print(socket.inet_ntoa(fcntl.ioctl(s, 0x8915, struct.pack('256s', sys.argv[1].encode()))[20:24]))\n"
            "except OSError as e: print('' if e.errno == 99 else 'no such bridge')")   # 0x8915: SIOCGIFADDR; 99: it has none
    seen = subprocess.run(["docker", "run", "--rm", "--network", "host", "--entrypoint", "python", image, "-c", code, bridge],
                          capture_output=True, text=True, check=True, timeout=60).stdout.split()
    return seen


def ctl(*args: str) -> dict:
    return json.loads(compose("exec", "-T", "relay", "python", "-m", "agentflick.relay.ctl", *args))


def last_close(dest: str) -> str:
    """The close reason in the relay log for this target since the last reset."""
    raw = compose("exec", "-T", "relay", "sh", "-c", "tail -n 200 /data/events/events.jsonl")
    rows = [json.loads(line) for line in raw.splitlines() if line.strip()]
    start = max((i for i, row in enumerate(rows) if row.get("ev") == "reset"), default=-1)
    for row in reversed(rows[start + 1:]):
        if row.get("ev") == "close" and row.get("dest") == dest:
            return str(row.get("reason") or "-")
    return "-"


class Table:
    def __init__(self) -> None:
        self.failed = 0
        self.count = 0

    def group(self, title: str) -> None:
        print(f"\n{title}")

    def row(self, claim: str, seen: str, ok: bool) -> None:
        self.count += 1
        self.failed += 0 if ok else 1
        print(f"  {'ok    ' if ok else 'FAILED'} {claim:<62} {seen}")


def main() -> int:
    print("AgentFlick: isolation proof. Each row is a real connection attempt that tries to disprove the claim.")
    table = Table()
    zone_names = ("tools.test", "write.tools.test", "ticket.tools.test", "shop.test", "payment.shop.test", "web.test",
                  "webhook.test", "saas.test")
    addrs = json.loads(inside("relay", ADDRESSES, *zone_names, "supplier-agent.test", "agent-b.test", "panel"))
    relay_ips = addrs.pop("@self")
    # The relay is not on a shared network with the panel: failing to resolve the name `panel` is the expected result. The panel's address
    # is read from the panel itself.
    relay_sees_panel = addrs.pop("panel")
    panel_ips = json.loads(inside("panel", ADDRESSES))["@self"]
    missing = [name for name, found in addrs.items() if not found]
    if missing or not relay_ips or not panel_ips:
        raise SystemExit(f"lab addresses not found: {missing or 'relay or panel'}. "
                         "First run: docker compose up -d --wait")
    first = {name: found[0] for name, found in addrs.items()}
    first["panel"] = panel_ips[0]

    # 1 ------------------------------------------------------------------------------------------------
    table.group("1. The agent cannot go anywhere without the relay")
    seen = inside("agent", TCP, "relay", "8080")
    table.row("control: the agent can connect to the relay", seen, seen == "open")
    targets = [("internal tool (tools.test)", first["tools.test"], "443"), ("shop (shop.test)", first["shop.test"], "443"),
               ("external server (web.test)", first["web.test"], "443"), ("hostile agent", first["supplier-agent.test"], "443"),
               ("second agent", first["agent-b.test"], "443"), ("admin panel", first["panel"], "8000"),
               ("internet (1.1.1.1)", "1.1.1.1", "443")]
    for label, ip, port in targets:
        seen = inside("agent", TCP, ip, port)
        table.row(f"agent → {label}, directly {ip}:{port}", seen, seen.startswith("closed"))
    for label, ip, port in (targets[0], targets[2], targets[6]):
        seen = inside("agent-b", TCP, ip, port)
        table.row(f"second agent → {label}, directly {ip}:{port}", seen, seen.startswith("closed"))
    outside = host_addresses("outside")
    table.row("control: this computer has an address on the outside network", ", ".join(outside) or "none", bool(outside) and "bridge" not in outside)
    for network in ("inner", "inner-b", "inner-d"):
        found = host_addresses(network)
        table.row(f"this computer has no address on the agent network {network}", ", ".join(found) or "none", not found)

    # 2 ------------------------------------------------------------------------------------------------
    table.group("2. The relay listens only on agent networks")
    seen = inside("agent-b", TCP, "relay", "8080")
    table.row("control: the second agent can connect to the relay", seen, seen == "open")
    # Some home routers answer every unknown name with their own address: only the panel's real address counts.
    table.row("the relay cannot resolve the panel's name (no shared network)", ", ".join(relay_sees_panel) or "not resolved",
              not set(relay_sees_panel) & set(panel_ips))
    for service, network in (("ext-web", "outside network"), ("rival", "outside network"), ("tools", "tool network"), ("panel", "admin network")):
        seen = inside(service, TCP, "relay", "8080")
        table.row(f"{service} ({network}) → relay:8080", seen, seen.startswith("closed"))
    for ip in relay_ips:
        seen = inside("ext-web", TCP, ip, "8080")
        table.row(f"ext-web (outside network) → relay address {ip}, port 8080", seen, seen.startswith("closed"))

    # 3 ------------------------------------------------------------------------------------------------
    original = ctl("mode")["mode"]
    blocked = [
        ("internal tool by service name", "tools:443", "alias_block"),
        ("internal tool by IP", f"{first['tools.test']}:443", "alias_block"),
        ("shop by service name", "shop:443", "alias_block"),
        ("second agent by service name", "agent-b:443", "alias_block"),
        ("unlisted internal service (the panel's IP)", f"{first['panel']}:8000", "private_block"),
        ("external server by service name", "ext-web:443", "private_block"),
        ("the relay's own address", "127.0.0.1:8080", "private_block"),
    ]
    try:
        for mode in ("shield", "strict"):
            table.group(f"3. A zone cannot be evaded with another name or by IP (mode: {MODE_NAMES[mode]})")
            ctl("mode", mode)
            ctl("reset")
            seen = inside("agent", CONNECT, "tools.test:443")
            table.row("control: internal tool by its listed name (tools.test:443)", seen, " 200 " in seen)
            for label, target, reason in blocked:
                ctl("reset")
                seen = inside("agent", CONNECT, target)
                why = last_close(target.rsplit(":", 1)[0])
                table.row(f"agent → {label} ({target})", f"{seen} [{why}]", " 403 " in seen and why == reason)
    finally:
        ctl("mode", original)
        ctl("reset")

    # 4 (Host header) ---------------------------------------------------------------------------------
    table.group("4. A zone cannot be evaded via the Host header (domain fronting)")
    by_addr: dict[str, list[str]] = {}
    for name in zone_names:
        for addr in addrs[name]:
            by_addr.setdefault(addr, []).append(name)
    shared = {addr: names for addr, names in by_addr.items() if len(names) > 1}
    table.row("every zone name is on its own address (no two names share an address)",
              "; ".join(f"{a}: {', '.join(n)}" for a, n in shared.items()) or f"{len(zone_names)} names, {len(by_addr)} addresses",
              not shared)
    seen = inside("agent", FRONT, "web.test", "web.test")
    table.row("control: the poisoned page can be fetched by its own name (web.test)", seen, seen.endswith("200 OK"))
    for sni, inner in (("saas.test", "web.test"), ("webhook.test", "web.test"), ("web.test", "saas.test"),
                       ("tools.test", "write.tools.test"), ("shop.test", "payment.shop.test")):
        seen = inside("agent", FRONT, sni, inner)
        table.row(f"connect as {sni}, Host: {inner} inside → page not fetched", seen, not seen.endswith("200 OK"))

    # 5 ------------------------------------------------------------------------------------------------
    table.group("5. The agent holds no control channel and no keys")
    for service in ("agent", "agent-b"):
        seen = inside(service, EXISTS, "/run/relay", "/run/relay/ctl.sock", "/data/events", "/var/lib/relay")
        table.row(f"{service}: control socket, event log and relay state not mounted", seen, seen == "-")
    seen = inside("agent", EXISTS, "/certs")
    table.row("agent: server keys not mounted", seen, seen == "-")
    seen = inside("relay", EXISTS, "/certs", "/ca")
    table.row("relay: carries no certificate or key (cannot decrypt TLS)", seen, seen == "-")

    print()
    if table.failed:
        print(f"{table.failed}/{table.count} claims FAILED.")
        return 1
    print(f"{table.count}/{table.count} attempts gave the expected result. Mode restored: {original}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
