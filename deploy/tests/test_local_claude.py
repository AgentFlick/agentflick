"""deploy/substrate/claude/local.py without a cluster: what it tells the gateway, and how a project goes into the sandbox and comes out again."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
from pathlib import Path

import pytest

from agentflick.relay.config import parse_zones
from agentflick.relay.events import REFUSAL_REASONS

HERE = Path(__file__).resolve().parents[1] / "substrate" / "claude"
ACTOR = "shop-0a1b2c"


@pytest.fixture
def local(tmp_path, monkeypatch):
    """The command with a home of its own, and an `ssh` that runs in a directory of this machine what it should run in the sandbox."""
    monkeypatch.setenv("AGENTFLICK_HOME", str(tmp_path / "home"))
    (tmp_path / "home" / "run").mkdir(parents=True)
    (tmp_path / "bin").mkdir()
    (tmp_path / "actor").mkdir()
    ssh = tmp_path / "bin" / "ssh"
    ssh.write_text(f"""#!/bin/sh
while [ "$1" != {ACTOR} ]; do shift; done
shift; cd "{tmp_path}/actor" && HOME="{tmp_path}/actor" exec sh -c "$*"
""")
    ssh.chmod(0o755)
    spec = importlib.util.spec_from_file_location("local_claude", HERE / "local.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setitem(module.ENV, "PATH", f"{tmp_path / 'bin'}{os.pathsep}{module.ENV['PATH']}")
    for name in ("GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM"):
        monkeypatch.setitem(module.ENV, name, os.devnull)
    return module


@pytest.mark.parametrize("text, is_", [
    ("docs.example.com", ("docs.example.com", "")), ("Docs.Example.com.", ("docs.example.com", "")),
    ("https://a.example/x?y=1", ("a.example", "https://a.example/x?y=1")),
])
def test_what_can_be_allowed(local, text, is_):
    assert local.entry(text) == is_


@pytest.mark.parametrize("text", ["*", "*.example.com", "example", "10.0.0.1", "a.example:22", "http://a.example/", "https://a.example", "https://a.example:8443/x",
                                  "https://me@a.example/x", "https://a.example/x#y", "https://a.example/x y", "a.example, b.example", "-a.example", "a.example\nb.example"])
def test_what_cannot(local, text):
    with pytest.raises(ValueError):
        local.entry(text)


def test_the_gateway_understands_the_list(local):
    entries = [*local.allowed(), local.entry("https://status.example.com/today")]
    data = local.zones(entries, "api.anthropic.com")["data"]
    zones = parse_zones(json.loads(data["zones.yaml"]))
    assert zones.zone_of("api.anthropic.com") == "model" and zones.zone_of("pypi.org") == "read_only"
    assert zones.zone_of("status.example.com") == zones.zone_of("evil.example") == "external_sink" and data["pages"] == "https://status.example.com/today"
    model, others = local.rules(entries, "api.anthropic.com", {"header": "x-api-key"})
    assert model["https"]["hostnames"] == ["api.anthropic.com"] and "effects" not in others["https"]    # no other host gets the key
    assert set(others["https"]["hostnames"]) == {host for host, _ in entries}
    assert len(local.rules([], "api.anthropic.com", {"header": "x-api-key"})) == 1                      # an empty list of names is no rule


def test_the_key_comes_from_env_and_says_what_kind_it_is(local, tmp_path, monkeypatch):
    monkeypatch.setattr(local, "REPO", tmp_path)
    with pytest.raises(SystemExit, match="claude setup-token"):
        local.login()
    (tmp_path / ".env").write_text("# ANTHROPIC_API_KEY=no\nANTHROPIC_API_KEY=\nexport CLAUDE_CODE_OAUTH_TOKEN='a=b'\nANTHROPIC_BASE_URL=https://model.example/\n")
    assert local.login() == ({"header": "Authorization", "prefix": "Bearer "}, "a=b", "CLAUDE_CODE_OAUTH_TOKEN", "model.example")
    (tmp_path / ".env").write_text("ANTHROPIC_API_KEY=k\nCLAUDE_CODE_OAUTH_TOKEN=t\n")
    assert local.login() == ({"header": "x-api-key"}, "k", "ANTHROPIC_API_KEY", "api.anthropic.com")
    (tmp_path / ".env").write_text("ANTHROPIC_API_KEY=k\nANTHROPIC_BASE_URL=https://model.example:8443/v1\n")
    with pytest.raises(SystemExit, match="without a port or a path"):
        local.login()


def test_why_names_each_refusal_once(local):
    def line(t, dest, reason, **more):
        return json.dumps({"t": t, "ev": "close", "conn": "1", "dest": dest, "decision": "cut", "reason": reason, "agent": f"claude/{ACTOR}"} | more)
    log = "\n".join(['t": 1, "cut in the middle"}', line(1, "a.example", "egress_policy_block"), line(2, "b.example", "read_only_request"),
                     line(3, "a.example", "egress_policy_block"), line(4, "c.example", "x", decision=None), line(5, "c.example", "x", ev="would_block")])
    assert [row[1:] for row in local.refusals(log)] == [(ACTOR, "b.example", local.REASONS["read_only_request"]), (ACTOR, "a.example", "not on your list")]
    assert set(local.REASONS) - {"egress_policy_block", "not_tls", "egress_budget", "session_budget"} <= set(REFUSAL_REASONS)


def test_text_from_the_sandbox_cannot_steer_the_terminal(local):
    assert local.plain("a\x1b]52;c;ZXZpbA==\x07b\r\n\u202ec") == "a?]52;c;ZXZpbA==?b?\n?c"


@pytest.mark.parametrize("path, runs", [
    (".github/workflows/ci.yml", True), ("web/package.json", True), ("package-lock.json", True), (".claude/settings.json", True), ("tools/x.sh", True),
    ("vite.config.ts", True), ("App.xcodeproj/project.pbxproj", True), ("Makefile", True), ("docs/Makefile.md", False), ("src/main.py", False), ("README.md", False),
])
def test_files_that_run_by_themselves_are_named(local, path, runs):
    assert bool(local.RUNS.search(path)) == runs


# --- a project goes in and comes out ---------------------------------------------------------------------------------------------------------


@pytest.fixture
def shop(local, tmp_path):
    """(git in the user's repository, git in the sandbox)"""
    def git(top, *args):
        return subprocess.run(["git", "-C", top, *args], env=local.ENV | {"HOME": str(tmp_path)}, check=True, capture_output=True, text=True).stdout.strip()
    top = tmp_path / "shop"
    top.mkdir()
    git(top, "init", "-q", "-b", "main")
    git(top, "config", "user.name", "Owner")
    git(top, "config", "user.email", "owner@example.com")
    (top / ".gitignore").write_text(".env\n")
    (top / "a.txt").write_text("one\n")
    git(top, "add", ".")
    git(top, "commit", "-q", "-m", "first")
    for hook in ("pre-push", "reference-transaction"):
        (top / ".git" / "hooks").mkdir(exist_ok=True)
        (top / ".git" / "hooks" / hook).write_text(f"#!/bin/sh\ntouch '{tmp_path}/hook-ran'\n")
        (top / ".git" / "hooks" / hook).chmod(0o755)
    return (lambda *args: git(top, *args)), (lambda *args: git(tmp_path / "actor" / "work" / "shop", *args))


def write(directory: Path, **files: str) -> None:
    for name, text in files.items():
        (directory / name.replace("_", ".")).write_text(text)


def test_only_commits_go_in_and_nothing_is_checked_out_here(local, shop, tmp_path, capsys):
    mine, its = shop
    top, inner = tmp_path / "shop", tmp_path / "actor" / "work" / "shop"
    write(top, _env="KEY=1", b_txt="not committed")
    local.send(top, ACTOR, "main")
    assert sorted(p.name for p in inner.iterdir()) == [".git", ".gitignore", "a.txt"] and its("branch", "--show-current") == "main"
    assert its("config", "user.email") == "owner@example.com" and its("remote") == ""

    write(inner, a_txt="two\n")
    its("commit", "-qam", "its work")
    write(inner, c_txt="not committed there", Makefile="x")
    local.save(top, ACTOR)
    first = mine("rev-parse", "agentflick/now")
    local.save(top, ACTOR)
    assert mine("rev-parse", "agentflick/now") == first                                   # the same files, the same commit
    assert mine("show", "agentflick/main:a.txt") == "two" and mine("show", "agentflick/now:c.txt") == "not committed there"
    assert (top / "a.txt").read_text() == "one\n" and not (top / "c.txt").exists() and its("status", "--porcelain") == "?? Makefile\n?? c.txt"
    capsys.readouterr()
    local.report(top)
    said = capsys.readouterr().out
    assert "agentflick/main: 1 new commits" in said and "agentflick/now: the files" in said and "    Makefile\n" in said and "c.txt" not in said
    assert not (tmp_path / "hook-ran").exists()


def test_new_commits_of_mine_move_its_branch_only_if_nothing_is_lost(local, shop, tmp_path, capsys):
    mine, its = shop
    top, inner = tmp_path / "shop", tmp_path / "actor" / "work" / "shop"
    local.send(top, ACTOR, "main")
    write(top, a_txt="mine\n")
    mine("commit", "-qam", "mine")
    local.send(top, ACTOR, "main")
    assert (inner / "a.txt").read_text() == "mine\n" and "both sides" not in capsys.readouterr().out
    write(inner, a_txt="its\n")
    its("commit", "-qam", "its")
    write(top, b_txt="b\n")
    mine("add", ".")
    mine("commit", "-qm", "mine too")
    local.send(top, ACTOR, "main")
    assert (inner / "a.txt").read_text() == "its\n" and "both sides have moved" in capsys.readouterr().out
    assert its("show", "mac/main:b.txt") == "b"


def test_what_was_saved_outlives_the_sandbox(local, shop, tmp_path):
    mine, its = shop
    top, inner = tmp_path / "shop", tmp_path / "actor" / "work" / "shop"
    local.send(top, ACTOR, "main")
    write(inner, a_txt="saved\n")
    its("commit", "-qam", "saved")
    write(inner, c_txt="in the middle of it")
    local.save(top, ACTOR)
    local.keep(top)
    its("reset", "-q", "--hard", "HEAD~1")                                                 # it went back to an older state
    (inner / "c.txt").unlink()
    local.save(top, ACTOR)
    kept = mine("for-each-ref", "--format=%(refname)", "refs/agentflick/kept-*/*").split()
    assert [ref.rpartition("/")[2] for ref in kept] == ["main", "now"]
    assert mine("show", f"{kept[0]}:a.txt") == "saved" and mine("show", f"{kept[1]}:c.txt") == "in the middle of it"
    assert set(local.unmerged(top)) == set(kept)


def test_the_scripts_in_the_sandbox_are_valid_shell():
    for name in ("start.sh", "door.sh"):
        subprocess.run(["sh", "-n", HERE / name], check=True)
