"""The relay as an operator and an agent use it: started as a process, driven through `relay.ctl` and the Claude Code hook."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
TOKEN = "k" * 32


@pytest.fixture(scope="module")
def relay():
    """`python -m agentflick.relay.main` on a free port, with one authenticated agent."""
    with tempfile.TemporaryDirectory(prefix="af-", dir="/tmp") as tmp, socket.create_server(("127.0.0.1", 0)) as s:  # short path: AF_UNIX
        port = s.getsockname()[1]
        config = Path(tmp) / "config.yaml"
        text = (ROOT / "agentflick/relay/config.yaml").read_text(encoding="utf-8")
        config.write_text(text.replace("port: 8080", f"port: {port}").replace("mode: shield", "mode: strict"), encoding="utf-8")
        s.close()
        env = {k: v for k, v in os.environ.items() if not k.startswith("RELAY_") and not k.lower().endswith("_proxy")} | {
            "PYTHONPATH": str(ROOT), "RELAY_CONFIG": str(config), "RELAY_EVENTS_PATH": f"{tmp}/events.jsonl", "RELAY_CTL_SOCKET": f"{tmp}/ctl.sock",
            "RELAY_ZONES_STATE": f"{tmp}/zones.yaml", "RELAY_LISTEN_HOSTS": "127.0.0.1", "AGENT_A_TOKEN": TOKEN}
        proc = subprocess.Popen([sys.executable, "-m", "agentflick.relay.main"], env=env, stderr=subprocess.PIPE, text=True)
        try:
            for _ in range(200):
                if Path(tmp, "ctl.sock").exists() and socket.socket().connect_ex(("127.0.0.1", port)) == 0:
                    break
                assert proc.poll() is None, proc.stderr.read()
                time.sleep(0.05)
            yield Relay(env, port, Path(tmp))
        finally:
            proc.terminate()
            _, log = proc.communicate(timeout=10)
        assert "Traceback" not in log, log


class Relay:
    def __init__(self, env, port, tmp) -> None:
        self.env, self.port, self.tmp = env, port, tmp

    def ctl(self, *args: str, code: int = 0) -> dict:
        done = subprocess.run([sys.executable, "-m", "agentflick.relay.ctl", *args], env=self.env, capture_output=True, text=True, timeout=20)
        assert done.returncode == code, done.stdout + done.stderr
        return json.loads(done.stdout)

    def events(self) -> list[dict]:
        return [json.loads(line) for line in (self.tmp / "events.jsonl").read_text().splitlines()]

    def connect(self, target: str) -> bytes:
        import base64
        auth = base64.b64encode(f"agent-a:{TOKEN}".encode()).decode()
        with socket.create_connection(("127.0.0.1", self.port), 10) as s:
            s.sendall(f"CONNECT {target} HTTP/1.1\r\nProxy-Authorization: Basic {auth}\r\n\r\n".encode())
            return s.recv(4096).split(b"\r\n")[0]


def test_mode_audit_and_statistics(relay):
    assert relay.ctl("mode")["mode"] == "strict"
    assert relay.ctl("mode", "shield")["mode"] == "shield" and relay.ctl("mode", "strict")["mode"] == "strict"
    assert relay.ctl("audit", "on")["audit"] is True and relay.ctl("audit", "off")["audit"] is False
    assert relay.ctl("stats", "--reset")["stats"]["conns"] == 0
    assert relay.ctl("reset")["ok"]


def test_the_first_list_of_tools_is_printed_as_text(relay):
    done = subprocess.run([sys.executable, "-m", "agentflick.relay.ctl", "tools"], env=relay.env, capture_output=True, text=True, timeout=20)
    assert done.returncode == 0 and done.stdout.startswith("# No agent has asked an MCP server for its tools") and done.stdout.count("\n") == 1


def test_the_words_of_a_task_come_from_the_command_line_or_a_file(relay):
    relay.connect("nobody.test:443")  # now the session is known
    assert relay.ctl("task", "agent-a", "Write to Ann")["ok"]
    long = "Ä mail to ann@example.com.\n" * 20_000
    done = subprocess.run([sys.executable, "-m", "agentflick.relay.ctl", "task", "agent-a", "-"], env=relay.env, input=long, capture_output=True, text=True, timeout=20)
    assert json.loads(done.stdout)["ok"], done.stdout + done.stderr
    assert relay.ctl("task", "agent-a", " ", code=1)["ok"] is False
    said = [e for e in relay.events() if e.get("reason") == "task"]
    assert len(said) == 2 and "ann" not in json.dumps(said).lower()  # that it was said, never what


def test_zone_changes_are_saved_and_reverted(relay):
    config = relay.ctl("zone", "crm.example", "sensitive_source")["config"]
    assert "crm.example" in config["zones"]["sensitive_source"] and "crm.example" in (relay.tmp / "zones.yaml").read_text()
    relay.ctl("zone", "crm.example", "none")
    assert relay.ctl("zone", "crm.example", "none", code=1)["ok"] is False       # not in the list any more
    relay.ctl("zone", "crm.example", "trusted")
    assert relay.ctl("zones-reset")["config"]["zones_custom"] is False
    assert not (relay.tmp / "zones.yaml").exists()


def test_refusal_approval_quarantine_and_end_of_task(relay):
    relay.ctl("reset")
    relay.ctl("approve", "agent-a", "nothing.example", code=1)
    assert relay.ctl("quarantine", "agent-a")["config"]["quarantined"] == ["agent-a"]
    assert relay.connect("a.example:443") == b"HTTP/1.1 403 Refused by AgentFlick"
    assert relay.ctl("quarantine", "agent-a", "--off")["config"]["quarantined"] == []
    assert relay.ctl("end-task", "agent-a")["ok"] and relay.ctl("end-task", "agent-a", "--clean")["ok"]
    for command in ("quarantine", "end-task"):  # "ok" for a misspelt name would look like an agent that was stopped
        assert "agent-A" in relay.ctl(command, "agent-A", code=1)["error"]


def test_the_log_keeps_the_name_of_who_gave_a_command(relay):
    relay.ctl("--by", "ann@example.com", "audit", "on")
    relay.ctl("--by", "x" * 1000, "reset")
    relay.ctl("audit", "off")
    assert relay.ctl("--by", "ann@example.com", "deny", "agent-a", "nothing.example", code=1)["error"].startswith("no pending approval")
    named = [(e["ev"], e.get("reason"), e.get("by")) for e in relay.events() if e["ev"] in ("admin", "reset")][-3:]
    assert named == [("admin", "audit_on", "ann@example.com"), ("reset", None, "x" * 500), ("admin", "audit_off", None)]


def test_bad_command_lines_do_not_reach_the_relay(relay):
    for args in (["mode", "panic"], ["zone", "a.example"], ["token", "Not A Name"], []):
        done = subprocess.run([sys.executable, "-m", "agentflick.relay.ctl", *args], env=relay.env, capture_output=True, timeout=20)
        assert done.returncode == 2


@pytest.mark.parametrize("line", [b"not json\n", b"[]\n", b"3\n", b'"mode"\n', b"{}\n", b'{"cmd": ["mode"]}\n', b'{"cmd": "end_task"}\n', b"\n"])
def test_broken_control_commands_are_answered(relay, line):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(5)
        s.connect(relay.env["RELAY_CTL_SOCKET"])
        s.sendall(line)
        assert json.loads(s.makefile().readline())["ok"] is False


def test_a_change_that_cannot_be_saved_says_why(relay):
    before, state = relay.ctl("config")["config"]["zones"], relay.tmp / "zones.yaml"
    state.mkdir()  # like a full disk: the file cannot be written
    try:
        answer = relay.ctl("zone", "crm.example", "sensitive_source", code=1)
    finally:
        state.rmdir()
    assert "zones.yaml" in answer["error"] and relay.ctl("config")["config"]["zones"] == before


def test_ctl_without_a_relay_says_so(relay):
    gone = Relay(relay.env | {"RELAY_CTL_SOCKET": str(relay.tmp / "gone.sock")}, relay.port, relay.tmp)
    assert "gone.sock" in gone.ctl("mode", code=1)["error"]


def hook(relay, tool_input: str, proxy: str | None = None) -> str:
    env = relay.env | {"HTTPS_PROXY": proxy or f"http://agent-a:{TOKEN}@127.0.0.1:{relay.port}"}
    done = subprocess.run([str(ROOT / "deploy/claude-code-hook.sh")], input=tool_input, env=env, capture_output=True, text=True, timeout=10)
    assert done.returncode == 0                              # it never blocks
    return done.stdout


@pytest.mark.parametrize("path", ["/app/.env", "/home/u/.ssh/id_ed25519", "/home/u/.aws/credentials", "server.pem",
                                  "/home/u/.config/gcloud/credentials.json", "/home/u/.git-credentials", "/home/u/.docker/config.json"])
def test_hook_raises_the_flag_for_sensitive_files(relay, path):
    relay.ctl("reset")
    assert hook(relay, json.dumps({"tool_name": "Read", "tool_input": {"file_path": path}})) == ""
    last = relay.events()[-1]
    assert last["reason"] == "signal_sensitive" and last["agent"] == "agent-a"


def test_hook_is_silent_for_ordinary_files_and_never_blocks(relay):
    relay.ctl("reset")
    assert hook(relay, '{"tool_input": {"file_path": "/app/main.py"}}') == ""
    assert relay.events()[-1]["ev"] == "reset"


def test_hook_says_when_the_relay_was_not_told(relay):
    for broken in ("http://127.0.0.1:1", f"http://agent-a:wrong@127.0.0.1:{relay.port}"):
        assert "was not told" in json.loads(hook(relay, ".env", broken))["systemMessage"]
