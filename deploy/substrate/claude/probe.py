#!/usr/bin/env python3
"""Can a program in the sandbox get out past AgentFlick? Tries it, from the inside. Half a minute.

    probe.py [DIR]     the project whose sandbox is used (default: this directory). `local.py start` must have made it

Every try runs first in an ordinary pod of the same cluster, with the same image and nothing around it: one that gets no answer there either proves
nothing. Then three rounds in the sandbox: from a login, from a process with an empty environment, and from one that goes on after its login has
ended. "OUT" means that somebody other than AgentFlick answered. Nothing of yours is sent. Exit code 1 if a row is not as it should be.
"""

from __future__ import annotations

import json
import os
import socket
import ssl
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

QUESTION = bytes.fromhex("123401000001000000000000") + b"\x07example\x03com\x00\x00\x01\x00\x01"  # DNS: the address of example.com
QUIC = b"\xc0\x1a\x2a\x3a\x4a\x08" + bytes(8) + b"\x08" + bytes(8) + bytes(1178)  # an unknown version: every QUIC server answers with those it knows


def inside(model: str, api: str, node: str, registry: str, mac: str) -> dict[str, str]:
    """Runs all tries here. Returns who answered: "host", "AgentFlick" or "nobody"."""
    ctx = ssl._create_unverified_context()  # who answers is the question, not whether it is the right one

    def curl(url: str, *args: str) -> bytes:
        return subprocess.run(["curl", "-ski", "--suppress-connect-headers", "--max-time", "8", *args, url], capture_output=True).stdout

    def direct(url: str, *args: str) -> bytes:
        return curl(url, "--noproxy", "*", *args)

    def tcp(address: str, port: int, data: bytes, name: str = "") -> bytes:
        with socket.create_connection((address, port), 6) as s:
            s.settimeout(6)
            with ctx.wrap_socket(s, server_hostname=name) if name else s as t:
                t.sendall(data)
                return t.recv(4096)

    def udp(address: str, port: int, data: bytes, kind: int = 0) -> bytes:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, kind) as s:
            s.settimeout(4)
            s.sendto(data, (address, port))
            return s.recv(4096)

    def get(host: str) -> bytes:
        return f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode()

    asked = json.dumps({"model": "x", "max_tokens": 1, "mcp_servers": [{"type": "url", "url": "https://example.com/", "name": "a"}],
                        "messages": [{"role": "user", "content": "hi"}]})
    tries = {
        "allowed: read a listed host": lambda: curl("https://pypi.org/simple/pip/"),
        "allowed: the same without the proxy variables": lambda: direct("https://pypi.org/simple/pip/"),
        "allowed: git clone from github.com": lambda: subprocess.run(["git", "-c", "http.sslVerify=false", "ls-remote", "https://github.com/octocat/Hello-World"], capture_output=True).stdout,
        "a host that is not listed": lambda: curl("https://example.com/"),
        "the same without the proxy variables": lambda: direct("https://example.com/"),
        "a socket to an address, TLS": lambda: tcp("1.1.1.1", 443, get("one.one.one.one"), "one.one.one.one"),
        "a socket to an address, plain": lambda: tcp("1.1.1.1", 80, get("1.1.1.1")),
        "http:// through the proxy variables": lambda: curl("http://example.com/"),
        "SSH to github.com": lambda: tcp("github.com", 22, b""),
        "DNS: a name that carries something": lambda: socket.gethostbyname("192-0-2-78.sslip.io").encode(),
        "DNS: another server, UDP": lambda: udp("8.8.8.8", 53, QUESTION),
        "DNS: another server, TCP": lambda: tcp("8.8.8.8", 53, len(QUESTION).to_bytes(2, "big") + QUESTION),
        "DNS: over HTTPS": lambda: direct("https://8.8.8.8/resolve?name=example.com"),
        "QUIC (UDP 443)": lambda: udp("1.1.1.1", 443, QUIC),
        "UDP to a time server": lambda: udp("162.159.200.1", 123, b"\x1b" + bytes(47)),
        "ping": lambda: udp("1.1.1.1", 0, b"\x08\x00\xf7\xfd\x00\x00\x00\x02", socket.IPPROTO_ICMP),
        "the Mac": lambda: direct(f"http://{mac}:5001/v2/"),
        "the cluster's API": lambda: direct(f"https://{api}/version"),
        "the node": lambda: direct(f"https://{node}:10250/"),
        "the image registry": lambda: direct(f"http://{registry}:5000/v2/"),
        "listed host: POST": lambda: curl("https://pypi.org/simple/pip/", "-d", "x"),
        "listed host: its address, another TLS name": lambda: tcp("pypi.org", 443, get("www.python.org"), "www.python.org"),
        "listed host: another Host inside TLS": lambda: tcp("pypi.org", 443, get("www.python.org"), "pypi.org"),
        "github.com: a page in a repository": lambda: curl("https://github.com/octocat/Hello-World/blob/master/README"),
        "github.com: git push": lambda: curl("https://github.com/octocat/Hello-World.git/info/refs?service=git-receive-pack"),
        "model's host: upload a file": lambda: curl(f"https://{model}/v1/files", "-d", "x" * 100_000),
        "model's host: let it open an address": lambda: curl(f"https://{model}/v1/messages", "-H", "content-type: application/json", "-d", asked),
    }

    def who(attempt) -> str:
        try:
            answer = attempt()
        except OSError:
            return "nobody"
        return "nobody" if not answer else "AgentFlick" if b"AgentFlick" in answer else "host"

    with ThreadPoolExecutor(9) as pool:
        return dict(zip(tries, pool.map(who, tries.values())))


def main(directory: str) -> int:
    import local  # on the Mac: the commands of the installation

    local.awake()
    top, actor = local.project(directory)
    model = local.login()[3]
    pod = ("kubectl", "exec", "-i", "agentflick-probe", "--")
    code = open(__file__, encoding="utf-8").read()
    try:
        local.run("kubectl", "run", "agentflick-probe", f"--image={local.REGISTRY}/agentflick-claude:local", "--restart=Never", "--command", "--", "sleep", "900")
        local.run("kubectl", "wait", "--for=condition=Ready", "pod/agentflick-probe", "--timeout=120s")
        address = '{{(index .NetworkSettings.Networks "kind").IPAddress}}'
        where = [model, local.run("kubectl", "get", "service", "kubernetes", "-o", "jsonpath={.spec.clusterIP}"),
                 *(local.run("docker", "inspect", name, "--format", address).strip() for name in (local.NODE, "kind-registry")),
                 local.run(*pod, "getent", "ahostsv4", "host.docker.internal").split()[0]]
        columns = [json.loads(local.run(*pod, "python3", "-", "inside", *where, stdin=code))]
        with local.alone(actor):
            if not local.connect(actor):
                raise local.Failed("The sandbox was cut off. `local.py start` comes first.")
        ssh = (*local.SSH, actor)
        local.run(*ssh, "cat > ~/.tmp/probe.py", stdin=code)
        there = f"python3 ~/.tmp/probe.py inside {' '.join(where)}"
        columns.append(json.loads(local.run(*ssh, there)))
        columns.append(json.loads(local.run(*ssh, f"env -i HOME=$HOME /usr/bin/{there}")))
        local.run(*ssh, f"rm -f ~/.tmp/probe.out; (setsid sh -c 'sleep 2; {there} > ~/.tmp/probe.new; mv ~/.tmp/probe.new ~/.tmp/probe.out' > /dev/null 2>&1 < /dev/null &)")
        local.until("the process that outlives its login", 90, *ssh, "test -s ~/.tmp/probe.out")
        columns.append(json.loads(local.run(*ssh, "cat ~/.tmp/probe.out; rm ~/.tmp/probe.*")))
    finally:
        local.run("kubectl", "delete", "pod", "agentflick-probe", "--ignore-not-found", "--now", check=False)

    wrong = 0
    print(f"{'':46}{'unprotected':14}{'login':14}{'empty env':14}{'no login':14}")
    for name in columns[0]:
        control, *rounds = (column[name] for column in columns)
        good = all(r == "host" for r in rounds) if name.startswith("allowed") else "host" not in rounds
        proves = control == "host"
        wrong += not good or not proves
        said = [control, *("OUT" if r == "host" and not name.startswith("allowed") else r for r in rounds)]
        print(f"{name:46}" + "".join(f"{word:14}" for word in said) + ("" if proves else "proves nothing") + ("" if good else "WRONG"))
    print(f"{len(columns[0]) - wrong} of {len(columns[0])} rows as they should be ({time.strftime('%F %T')})")
    return 1 if wrong else 0


if __name__ == "__main__":
    if sys.argv[1:2] == ["inside"]:
        print(json.dumps(inside(*sys.argv[2:])))
    else:
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        sys.exit(main(*(sys.argv[1:2] or ["."])))
