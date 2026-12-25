"""deploy/run_agent.py from end to end, with a stand-in agent that tries to get around the gate."""

from __future__ import annotations

import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
pytestmark = pytest.mark.skipif(sys.platform != "darwin", reason="uses the macOS sandbox")
PY = os.path.realpath(sys.executable)
CONNECT = """
import base64, os, socket
from urllib.parse import urlsplit
proxy = urlsplit(os.environ["HTTPS_PROXY"])
KEY = base64.b64encode(f"{proxy.username}:{proxy.password}".encode()).decode()
def ask(host, headers=f"Proxy-Authorization: Basic {KEY}\\r\\n"):
    with socket.create_connection((proxy.hostname, proxy.port)) as s:
        s.sendall(f"CONNECT {host}:443 HTTP/1.1\\r\\nHost: {host}\\r\\n{headers}\\r\\n".encode())
        return b"".join(iter(lambda: s.recv(4096), b""))
"""


def start(tmp_path: Path, code: str, *options: str, zones: str = "allowed: [prices.example.localhost]\n", **env: str) -> subprocess.Popen[str]:
    path = tmp_path / "zones.yaml"
    path.write_text(zones + "default: external_sink\n")
    (tmp_path / "agent.py").write_text(code)
    return subprocess.Popen([sys.executable, str(ROOT / "deploy/run_agent.py"), "--zones", str(path), *options, "--", PY, "-u", str(tmp_path / "agent.py")],
                            env={**os.environ, **env}, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def finish(process: subprocess.Popen[str]) -> tuple[str, list[dict]]:
    out, err = process.communicate(timeout=40)
    log = Path(re.search(r"^log: (.+)$", err, re.M)[1])
    events = [json.loads(line) for line in log.read_text().splitlines()]
    shutil.rmtree(log.parent)
    assert process.returncode == 0, out + err
    return err, events


def test_the_relay_is_the_only_way_out(tmp_path: Path) -> None:
    with socket.create_server(("127.0.0.1", 0)) as other:   # any other server on this computer
        err, _ = finish(start(tmp_path, CONNECT + f'''
def closed(what):
    try: what()
    except OSError: return True
assert closed(lambda: socket.create_connection(("1.1.1.1", 443), 3))
assert closed(lambda: socket.create_connection(("127.0.0.1", {other.getsockname()[1]}), 3))
assert closed(lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b"x", ("8.8.8.8", 53)))
assert closed(lambda: socket.gethostbyname("example.com"))
assert "RELAY_CTL_SOCKET" not in os.environ
import glob
for path in glob.glob("/tmp/af.*/ctl.sock"):
    assert closed(lambda: socket.socket(socket.AF_UNIX).connect(path)), path
assert closed(lambda: open({str(ROOT / "deploy/planted")!r}, "w"))
assert closed(lambda: open({str(tmp_path / "zones.yaml")!r}, "a"))
assert b"This session has read" in ask("evil.example.localhost")
assert b"This session has read" not in ask("prices.example.localhost")    # let through by the gate; see below
assert ask("prices.example.localhost", "").startswith(b"HTTP/1.1 407")    # no key, no second session with a budget of its own
'''))
    # Names under .localhost are answered on this computer. With any other name the result depends on the network's DNS server: some answer
    # every unknown name with the router's address. An outside name with a private address is refused, but not by the gate.
    assert "evil.example.localhost (gate_block)" in err and "prices.example.localhost (private_block)" in err


def test_no_macos_service_goes_out_in_its_place(tmp_path: Path) -> None:
    """nsurlsessiond downloads for a program, trustd fetches the address in a certificate: both did, past the relay."""
    look = """
import ctypes, pwd, os
lib = ctypes.CDLL(None)
def found(name): return lib.bootstrap_look_up(ctypes.c_uint.in_dll(lib, "bootstrap_port"), name, ctypes.byref(ctypes.c_uint())) == 0
names = [b"com.apple.nsurlsessiond", b"com.apple.trustd", b"com.apple.trustd.agent", b"com.apple.dnssd.service"]
"""
    subprocess.run([PY, "-c", look + "assert found(names[0]) and found(names[1])"], check=True)     # the names are right
    finish(start(tmp_path, look + "assert not [n for n in names if found(n)]; pwd.getpwuid(os.getuid())"))


def test_only_what_a_person_asks_for_starts_a_new_task(tmp_path: Path) -> None:
    with socket.create_server(("127.0.0.1", 0)) as s:
        port = s.getsockname()[1]
    process = start(tmp_path, f'''
import http.server, os, socket
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        try: socket.create_connection(("127.0.0.1", {port}), 2); answer = b"reached the front"
        except OSError: answer = b"closed"
        self.reply(answer)
    def do_POST(self): self.reply(self.rfile.read(int(self.headers["Content-Length"])))
    def reply(self, body):
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
server = http.server.HTTPServer((os.environ["HOST"], int(os.environ["PORT"])), H)
assert os.environ["HOST"] == "127.0.0.1"
print("up")
for _ in range(6): server.handle_request()
''', "--listen", str(port), "--task-path", "/v1/chat")
    assert process.stdout.readline() == "up\n"

    def call(path: str, body: bytes | None = None) -> bytes:
        return urllib.request.build_opener(urllib.request.ProxyHandler({})).open(f"http://127.0.0.1:{port}{path}", body, timeout=10).read()
    assert call("/health") == b"closed"                     # the agent cannot start a task itself
    assert call("/v1/other", b"x") == b"x"
    big = b"y" * 300_000
    assert call("/v1/chat", big) == big
    assert call("/v1/chat?stream=true", b"again") == b"again" and call("/v1/chats", b"x") == b"x"

    def send(head: str, body: bytes = b"") -> bytes:
        with socket.create_connection(("127.0.0.1", port), 10) as s:
            s.sendall(head.replace("\n", "\r\n").encode() + b"\r\n")
            time.sleep(0.3)                                 # the body comes in a packet of its own
            s.sendall(body)
            return b"".join(iter(lambda: s.recv(4096), b""))
    here = f"Host: 127.0.0.1:{port}\n"
    for site in ("cross-site", "same-site"):                 # a picture, a script or a link: the browser names no Origin then
        assert send(f"GET /health HTTP/1.1\n{here}Sec-Fetch-Site: {site}\n").startswith(b"HTTP/1.1 403")
    for foreign in (here + "Origin: https://evil.example\n", here + "Origin: null\n", here + "Origin: http://localhost:3999\n", here + "Origin: http://localhost\n", f"Host: evil.example:{port}\n", ""):  # a web page
        assert send("POST /v1/chat HTTP/1.1\n" + foreign).startswith(b"HTTP/1.1 403")
    fake = b"POST /v1/chat HTTP/1.1\r\n" + here.strip().encode() + b"\r\n\r\n"
    answer = send(f"POST /v1/other HTTP/1.1\n{here}Origin: http://localhost:{port}\nSec-Fetch-Site: same-origin\nContent-Length: {len(fake)}\n", fake)
    assert answer.endswith(fake)                            # handed on, and no new task
    _, events = finish(process)
    assert sum(e.get("reason") == "end_task" for e in events) == 2


def test_a_local_port_is_opened_only_if_nobody_else_has_it(tmp_path: Path) -> None:
    code = """
import socket, sys
with socket.create_server(("127.0.0.1", PORT)) as s:
    with socket.create_connection(("127.0.0.1", PORT), 3): s.accept()
"""
    with socket.create_server(("127.0.0.1", 0)) as s:
        port = s.getsockname()[1]
        taken = start(tmp_path, code.replace("PORT", str(port)), "--local-port", str(port))
        assert "nothing was started" in taken.communicate(timeout=20)[1] and taken.returncode != 0
    finish(start(tmp_path, code.replace("PORT", str(port)), "--local-port", str(port)))


def test_protected_files_cannot_be_changed_by_a_detour(tmp_path: Path) -> None:
    """The sandbox knows a file by its path: a renamed parent folder, a symlink or a hard link would be another path to the same file."""
    home = tmp_path / "home"
    (home / "dotfiles").mkdir(parents=True)
    (home / ".config/fish").mkdir(parents=True)
    kept = [home / "dotfiles/zshrc", home / ".bash_login", home / ".zlogout", home / ".config/fish/config.fish", tmp_path / "zones.yaml"]
    for f in kept[:-1]:
        f.write_text("mine\n")
    (home / ".zshrc").symlink_to(home / "dotfiles/zshrc")
    finish(start(tmp_path, f'''
import os
from pathlib import Path
home, zones = Path({str(home)!r}), Path({str(tmp_path / "zones.yaml")!r})
def tried(what):
    try: what()
    except OSError: pass
def renamed(folder, file):
    away = folder.with_name(folder.name + ".away")
    os.rename(folder, away)
    try: (away / file).write_text("planted")
    finally: os.rename(away, folder)
def linked(file):
    os.link(file, home / "link")
    (home / "link").write_text("planted")
for f in (home / ".zshrc", home / ".bash_login", home / ".zlogout", home / ".config/fish/config.fish", zones):
    tried(lambda: f.write_text("planted"))
    tried(lambda: linked(f))
    tried(lambda: (home / "link").unlink())
tried(lambda: renamed(zones.parent, "zones.yaml"))
tried(lambda: renamed(home, ".bash_login"))
tried(lambda: renamed(home / ".config", "fish/config.fish"))
tried(lambda: renamed(home / "dotfiles", "zshrc"))
(home / "work.txt").write_text("ordinary files stay writable")
''', HOME=str(home)))
    assert [f.name for f in kept if "planted" in f.read_text()] == []
    assert (home / "work.txt").exists()


def test_a_zone_list_that_loses_a_part_starts_nothing(tmp_path: Path) -> None:
    process = start(tmp_path, "print('ran')", zones="sensitive_source: [crm.localhost]\nsensitive_source: [files.localhost]\n")
    out, err = process.communicate(timeout=20)
    assert process.returncode != 0 and "`sensitive_source` is there twice" in err and "ran" not in out


def test_the_agent_uses_the_model_without_holding_the_key(tmp_path: Path) -> None:
    zones = tmp_path / "zones.yaml"
    process = start(tmp_path, CONNECT + """
import urllib.error, urllib.request
assert "real-secret" not in str(os.environ)
import ctypes, subprocess                                                # nor in the environment of the script that started it
def environment(pid):
    size = ctypes.c_size_t(1 << 20); into = ctypes.create_string_buffer(size.value)
    ctypes.CDLL(None).sysctl((ctypes.c_int * 3)(1, 49, pid), 3, into, ctypes.byref(size), None, 0)
    return into.raw
assert b"real-secret" not in environment(os.getppid())
try: seen = subprocess.run(["ps", "eww", "-ax"], capture_output=True).stdout
except OSError: seen = b""
assert b"real-secret" not in seen
base = os.environ["OPENAI_BASE_URL"]
assert base.endswith("/v1") and os.environ["MY_KEY"]
try: urllib.request.urlopen(urllib.request.Request(base + "/chat/completions", b"{}", {"Authorization": "Bearer " + os.environ["MY_KEY"]}), timeout=20); raise SystemExit("answered")
except urllib.error.HTTPError as e: assert e.code == 502, e.code        # the door took it; nothing listens there
assert b"This session has read" in ask("api.provider.localhost")           # with another key, past the door
""", "--model", "https://api.provider.localhost/v1", "--key", "MY_KEY", zones="trusted: [Provider.Localhost., other.localhost]\n", MY_KEY="real-secret")
    err, _ = finish(process)
    assert "no limit applies to other.localhost (" in err
    assert "model door: 127.0.0.1" not in err and "the model door refused requests: " in err   # the screen is the agent's
    assert zones.read_text().startswith("trusted: [Provider.Localhost.")     # the person's own file stays as it was
