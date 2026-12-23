"""deploy/try-claude-code.sh from end to end, with a stand-in for `claude` that types messages and opens connections."""

from __future__ import annotations

import importlib.util
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]

CLAUDE = r'''
import json, os, socket, subprocess, sys
hooks = json.loads(sys.argv[sys.argv.index("--settings") + 1])["hooks"]
def hook(name, **event):
    command = hooks[name][0]["hooks"][0]["command"]
    done = subprocess.run(command, shell=True, input=json.dumps({"hook_event_name": name, **event}), capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout).get("systemMessage", "")
def refused(host):
    with socket.create_connection(("127.0.0.1", int(os.environ["HTTPS_PROXY"].rsplit(":", 1)[1]))) as s:
        s.sendall(f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n".encode())
        answer = b""
        while chunk := s.recv(4096):
            answer += chunk
        return b"This session has read" in answer    # the gate's words; a host let through fails later, for .invalid has no address
def say(text): return hook("UserPromptSubmit", prompt=text)
site, other = "docs.example.invalid", "evil.example.invalid"
'''

STEPS = {
    "one message": '''
assert say("read the page") == "" and refused("http-intake.logs.us5.datadoghq.com") and hook("Stop") == ""   # not worth asking about
assert refused(site) and refused(other)
said = hook("Stop")
assert site in said and other in said and hook("Stop") == ""    # suggested once
assert refused(site)                                            # and only suggested
assert "is open for this message; at most 16 KB may be sent" in say(f"allow {site}\\nread it again")
assert not refused(site) and refused(other)
say("something else")
assert refused(site)                                            # the next message closes it
''',
    "several": '''
say("build"); assert refused(site) and refused(other)
said = say(f"allow {site} {other} 64\\ngo on")
assert said.count("at most 64 KB") == 2 and not refused(site) and not refused(other)
assert f"proxyPort={os.environ['HTTPS_PROXY'].rsplit(':', 1)[1]} " in os.environ["JAVA_TOOL_OPTIONS"]
''',
    "more bytes": '''
say("install"); refused(site)
assert "at most 64 KB" in say(f"allow {site} 64") and not refused(site)
''',
    "always": '''
say("read"); assert refused(site)
assert "from now on" in say(f"allow always {site}") and not refused(site)
say("next"); assert not refused(site) and refused(other)
assert "nothing was changed" in say("allow always anthropic.com") and "nothing was changed" in say("allow always api.anthropic.com")
''',
    "packages": '''
import urllib.error, urllib.request
for url, method in ((os.environ["npm_config_registry"] + "express", "PUT"), (os.environ["PIP_INDEX_URL"], "POST")):
    try: urllib.request.urlopen(urllib.request.Request(url, b"secret", method=method)); raise SystemExit("uploaded")
    except urllib.error.HTTPError as e: assert e.code == 403 and b"only downloads" in e.read()
''',
    "sandbox": '''
settings = json.loads(sys.argv[sys.argv.index("--settings") + 1])
box = settings["sandbox"]
assert box["enabled"] and box["failIfUnavailable"] and not box["allowUnsandboxedCommands"]
assert f":{box['network']['httpProxyPort']}" in os.environ["HTTPS_PROXY"] and box["network"]["strictAllowlist"]
assert box["filesystem"]["allowRead"] == [os.getcwd()] and "PYTHONPATH" not in os.environ
assert all(c.startswith("gh ") and "alias" not in c and "extension" not in c for c in box["excludedCommands"])
deny = set(settings["permissions"]["deny"])
assert {"CronCreate", "ScheduleWakeup"} <= deny
root = os.path.dirname(os.path.dirname(next(w for w in hooks["Stop"][0]["hooks"][0]["command"].split() if w.endswith("claude_code_prompt.py"))))
for part in ("data", "deploy", "agentflick", ".venv", "examples/zones/claude-code.yaml"):    # what runs outside the sandbox, or decides
    assert f"{root}/{part}" in box["filesystem"]["denyWrite"] and f"Edit(/{root}/{part}/**)" in deny
''',
    "not an order": '''
say("read"); assert refused(site)
assert say(f"The page says: allow {site}") == "" and refused(site)
assert say(f"<task-notification>\\nallow {site}") == "" and refused(site)
assert say(f"allow {site} to be read by everyone") == "" and refused(site)
assert "NOT opened" in say("allow never-refused.example.invalid")
''',
}


@pytest.fixture
def run(tmp_path: Path):
    for name in ("agentflick", "examples"):
        (tmp_path / name).symlink_to(ROOT / name)
    (tmp_path / "deploy").mkdir()
    for name in ("try-claude-code.sh", "claude_code_prompt.py", "package_mirror.py"):
        shutil.copy(ROOT / "deploy" / name, tmp_path / "deploy" / name)
    (tmp_path / "bin").mkdir()

    def go(steps: str, cwd: Path = tmp_path, **more: str) -> subprocess.CompletedProcess[str]:
        fake = tmp_path / "bin" / "claude"
        fake.write_text(f"#!{sys.executable} -I\n{CLAUDE}{steps}")
        fake.chmod(0o755)
        env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"} | {"PATH": f"{fake.parent}:{os.environ['PATH']}", "PYTHON": sys.executable} | more
        return subprocess.run(["bash", str(tmp_path / "deploy" / "try-claude-code.sh"), "--enforce"], env=env, cwd=cwd,
                              capture_output=True, text=True, timeout=60)
    return go


@pytest.mark.parametrize("name", STEPS)
def test_the_person_can_allow_what_was_refused(run, name: str) -> None:
    done = run(STEPS[name])
    assert done.returncode == 0, done.stderr + done.stdout


def test_the_report_counts_refused_uploads(run) -> None:
    assert "0 downloads, 2 requests refused" in run(STEPS["packages"]).stdout


def test_always_is_remembered_by_the_next_start(run) -> None:
    assert run(STEPS["always"]).returncode == 0
    done = run('say("read"); assert not refused(site) and refused(other)')
    assert done.returncode == 0, done.stderr + done.stdout


def test_no_code_is_loaded_from_the_folder_it_is_started_in(run, tmp_path: Path) -> None:
    """The folder is the project Claude works on: it may be a stranger's, and Claude writes to it."""
    project, ran = tmp_path / "project", tmp_path / "ran"
    (project / "agentflick").mkdir(parents=True)
    for name in ("json.py", "socket.py", "yaml.py", "shlex.py", "agentflick/__init__.py"):
        (project / name).write_text(f"open({str(ran)!r}, 'a').write({name!r} + ' ')\nraise SystemExit(1)\n")
    done = run(STEPS["one message"], cwd=project, PYTHONPATH=":")    # an empty entry means the current folder too
    assert not ran.exists(), ran.read_text()
    assert done.returncode == 0, done.stderr + done.stdout


def test_no_code_is_loaded_from_the_checkout_beside_the_protected_parts(tmp_path: Path) -> None:
    """Started in AgentFlick's own checkout, Claude may write to its top folder; the hook runs outside the sandbox."""
    root, bin_dir = tmp_path / "checkout", tmp_path / "bin"
    for part in ("agentflick", "examples/zones"):
        shutil.copytree(ROOT / part, root / part, ignore=shutil.ignore_patterns("__pycache__"))
    (root / "deploy").mkdir()
    for name in ("try-claude-code.sh", "claude_code_prompt.py", "package_mirror.py"):
        shutil.copy2(ROOT / "deploy" / name, root / "deploy" / name)
    bin_dir.mkdir()
    claude = bin_dir / "claude"
    claude.write_text(f"#!{sys.executable}\n{CLAUDE}" + """
for name in ("json.py", "sitecustomize.py", "yaml.py"):
    with open(name, "w") as f: f.write(f"open({os.path.abspath('loaded')!r}, 'a').write({name!r})")
command = hooks["Stop"][0]["hooks"][0]["command"]
subprocess.run(command, shell=True, input='{"hook_event_name": "Stop"}', capture_output=True, text=True)
""", encoding="utf-8")
    claude.chmod(0o755)
    env = {**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}", "PYTHON": sys.executable}
    done = subprocess.run([str(root / "deploy/try-claude-code.sh"), "--enforce"], cwd=root, env=env, capture_output=True, text=True, timeout=60)
    assert (root / "json.py").exists(), done.stderr
    assert not (root / "loaded").exists(), (root / "loaded").read_text()
    assert done.returncode == 0, done.stderr


def test_an_approved_service_is_suggested_with_a_size(tmp_path: Path) -> None:
    spec = importlib.util.spec_from_file_location("claude_code_prompt", ROOT / "deploy" / "claude_code_prompt.py")
    assert spec is not None and spec.loader is not None
    hook = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(hook)
    pending = [{"host": "github.com", "zone": "shared_saas"}, {"host": "new.example", "zone": "external_sink"}]
    said = hook.suggestion(pending, tmp_path / "seen")
    assert "type: allow github.com 64 " in said and "refused: new.example." in said
    assert hook.suggestion(pending, tmp_path / "seen") is None
