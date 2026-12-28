"""deploy/substrate/claude/local.py without a cluster: what it tells the gateway, and how a project goes into the sandbox and comes out again."""

from __future__ import annotations

import contextlib
import importlib.util
import inspect
import itertools
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from agentflick.relay.config import load_config, parse_zones
from agentflick.relay.events import REFUSAL_REASONS
from agentflick.relay.tool_door import for_all, tool_doors
from agentflick.substrate.policy import decide_tls

HERE = Path(__file__).resolve().parents[1] / "substrate" / "claude"
ACTOR = "shop-0a1b2c"


@pytest.fixture
def local(tmp_path, monkeypatch):
    """The command with a home of its own, and an `ssh` that runs in a directory of this machine what it should run in the sandbox."""
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    (tmp_path / "home" / ".agentflick" / "run").mkdir(parents=True)
    (tmp_path / "bin").mkdir()
    (tmp_path / "actor").mkdir()
    ssh = tmp_path / "bin" / "ssh"
    ssh.write_text(f"""#!/bin/sh
while [ "$1" != {ACTOR} ]; do shift; done
shift; cd "{tmp_path}/actor" && HOME="{tmp_path}/actor" PATH="{tmp_path}/actor/bin:$PATH" exec sh -c "$*"
""")
    ssh.chmod(0o755)
    (tmp_path / "bin" / "tmux").write_text(f'#!/bin/sh\ntest -e "{tmp_path}/claude-is-at-work"\n')
    (tmp_path / "bin" / "tmux").chmod(0o755)
    spec = importlib.util.spec_from_file_location("local_claude", HERE / "local.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setitem(module.ENV, "PATH", f"{tmp_path / 'bin'}{os.pathsep}{module.ENV['PATH']}")
    for name in ("GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM"):
        monkeypatch.setitem(module.ENV, name, os.devnull)
    return module


@pytest.mark.parametrize("text, is_", [
    ("docs.example.com", ("docs.example.com", "")), ("Docs.Example.com.", ("docs.example.com", "")),
    ("https://a.example/x?y=1", ("a.example", "https://a.example/x?y=1")), ("Hook.example.com  +send", ("hook.example.com", "+send")),
    ("hook.example.com\t+send", ("hook.example.com", "+send")), ("hook.example.com+send", ("hook.example.com", "+send")), ("hook.example.com --send", ("hook.example.com", "+send")),
    ("a.example--send", ("a.example--send", "")),                                         # a name may end like this
])
def test_what_can_be_allowed(local, text, is_):
    assert local.entry(text) == is_


@pytest.mark.parametrize("text", ["*", "*.example.com", "example", "10.0.0.1", "a.example:22", "http://a.example/", "https://a.example", "https://a.example:8443/x",
                                  "https://me@a.example/x", "https://a.example/x#y", "https://a.example/x y", "https://a.example/*", "a.example, b.example", "-a.example", "a.example\nb.example",
                                  "https://a.example/x +send", "a.example +all", "a.example +send b.example", "+send", "a.example +send +send", "https://a.example/x --send"])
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


def test_where_something_may_be_sent(local):
    """Only at that host, whatever else the list says about it, and never at the model's."""
    entries = [local.entry(text) for text in ("a.example", "hook.example +send", "hook.example", "https://hook.example/x", "m.example +send")]
    data = local.zones(entries, "m.example")["data"]
    zones, (_, others) = parse_zones(json.loads(data["zones.yaml"])), local.rules(entries, "m.example", {})
    assert [zones.zone_of(h) for h in ("a.example", "hook.example", "m.example", "evil.example")] == ["read_only", "allowed", "model", "external_sink"]
    assert data["pages"] == "https://hook.example/x" and others["https"]["hostnames"] == ["a.example", "hook.example"]


def test_what_is_on_our_list_stays_for_reading_whatever_the_owners_file_says(local, capsys):
    """A line written by hand, or a host that an update has put on our list. `start` says that it does not count."""
    entries = [*local.allowed(), *map(local.entry, ("github.com +send", "x.github.io +send", "github.io +send", "hook.example +send"))]
    zones = parse_zones(json.loads(local.zones(entries, "m.example")["data"]["zones.yaml"]))
    assert [zones.zone_of(h) for h in ("github.com", "x.github.io", "y.github.io", "hook.example")] == ["read_only"] * 3 + ["allowed"]


def test_a_family_of_sites_on_our_list(local):
    entries = local.allowed()
    zones, (_, others) = parse_zones(json.loads(local.zones(entries, "m.example")["data"]["zones.yaml"])), local.rules(entries, "m.example", {})
    assert zones.zone_of("tqdm.github.io") == zones.zone_of("click.readthedocs.io") == "read_only"
    assert [decide_tls([others], name, 443) is not None for name in ("tqdm.github.io", "a.b.github.io", "github.io.evil.example", "evil.example")] == [True, False, False, False]


def test_only_our_list_has_families(local):
    (local.HOME / "hosts").write_text("*.example.com\n")
    with pytest.raises(SystemExit, match="not the name of a host"):
        local.allowed()


def test_the_models_host_on_the_list_changes_nothing(local):
    """`why` names it when Claude Code asks it for something else than an answer, and says how to allow a host."""
    entries = [local.entry(text) for text in ("pypi.org", "api.anthropic.com", "https://api.anthropic.com/x")]
    zones = parse_zones(json.loads(local.zones(entries, "api.anthropic.com")["data"]["zones.yaml"]))
    assert zones.zone_of("api.anthropic.com") == "model"
    assert [rule["https"]["hostnames"] for rule in local.rules(entries, "api.anthropic.com", {})] == [["api.anthropic.com"], ["pypi.org"]]


def test_allow_adds_one_line_to_the_owners_list(local, monkeypatch):
    done = []
    monkeypatch.setattr(local, "awake", lambda: None)
    monkeypatch.setattr(local, "sure", lambda what: None)
    monkeypatch.setattr(local, "login", lambda: ({"header": "x-api-key"}, "k", "ANTHROPIC_API_KEY", "api.anthropic.com"))
    monkeypatch.setattr(local, "actors", lambda: {ACTOR: ("ACTOR_STATE_RUNNING", "t")})
    monkeypatch.setattr(local, "run", lambda *cmd, **kw: done.append(cmd[-4:]) or "")
    ours, mine = local.allowed(), local.HOME / "hosts"
    mine.write_text("a.example")                                                           # some editors write no end of line
    local.allow("b.example")
    local.allow("B.example")
    local.allow("https://c.example/today")
    assert local.allowed() == [*ours, ("a.example", ""), ("b.example", ""), ("c.example", "https://c.example/today")]
    assert ("agentflick.relay.ctl", "zone", "b.example", "read_only") in done
    local.allow("b.example", send=True)
    local.allow("b.example")                                                                    # was allowed before: it takes nothing back
    assert local.allowed()[-1] == ("b.example", "+send") and mine.read_text().endswith("\nb.example +send\n")
    assert [cmd[-1] for cmd in done if cmd[1:3] == ("zone", "b.example")] == ["read_only", "read_only", "allowed", "allowed"]
    assert ("agentflick.relay.ctl", "page", f"claude/{ACTOR}", "https://c.example/today") in done
    with pytest.raises(SystemExit, match="where the model is"):
        local.allow("api.anthropic.com")
    for ours in ("gitlab.com", "a.readthedocs.io", "readthedocs.io", "github.io"):  # the last two: a zone holds for all sites below. It would change nothing there: the gateway closes parts of these hosts
        for send in (False, True):
            with pytest.raises(SystemExit, match="on the list that comes with AgentFlick"):
                local.allow(ours, send)


def test_a_line_that_goes_before_the_next_start_is_taken_back_too(local, monkeypatch, capsys):
    """`allow` had changed the gateway without a note, and `start` found the list as it was at the last one: the host stayed open."""
    done, mine = [], local.HOME / "hosts"
    monkeypatch.setattr(local, "login", lambda: ({"header": "x-api-key"}, "k", "ANTHROPIC_API_KEY", "m.example"))
    monkeypatch.setattr(local, "actors", lambda: {ACTOR: ("ACTOR_STATE_RUNNING", "t")})
    monkeypatch.setattr(local, "run", lambda *cmd, **kw: done.append(" ".join(map(str, cmd))) or {"info": "8000000000", "ps": "running"}.get(cmd[1], ""))
    monkeypatch.setattr(local, "until", lambda *a, **kw: None)
    monkeypatch.setattr(local, "once", lambda *a: None)
    monkeypatch.setattr(local, "sure", lambda what: None)
    monkeypatch.setattr(local.shutil, "which", lambda name: name)
    (local.HOME / "id.pub").write_text("k")
    (local.HOME / "id").write_text("k")
    (local.HOME / "log").write_text("")
    mine.write_text("a.example\ngithub.com +send\n")
    for step, key in {local.NODE: "x", "cluster": local.RELEASE}.items():
        local.note(step, key)
    restarts = lambda: sum("rollout restart" in cmd for cmd in done)  # noqa: E731
    local.install()
    local.install()
    assert restarts() == 0 and "github.com" in capsys.readouterr().out                             # that line does not count, and the owner hears of it
    for allow in (("b.example",), ("b.example", True), ("https://b.example/x",)):
        before, had = restarts(), mine.read_text()
        local.allow(*allow)
        mine.write_text(had)
        done.clear()
        local.install()
        assert restarts() == 1 and any("b.example" not in cmd and "egress" in cmd.lower() for cmd in done), (allow, before, done)
        done.clear()


def test_send_is_for_a_whole_host(local, monkeypatch):
    monkeypatch.setattr(local, "awake", lambda: None)
    monkeypatch.setattr(local, "login", lambda: ({}, "k", "ANTHROPIC_API_KEY", "m.example"))
    for text in ("https://hook.example/services/x", "https://hook.example/", "http://hook.example"):
        with pytest.raises(SystemExit, match="only its name: local.py allow HOST --send"):
            local.allow(text, send=True)


def test_the_owner_is_told_how_much_may_be_sent(local, monkeypatch):
    said = []
    monkeypatch.setattr(local, "awake", lambda: None)
    monkeypatch.setattr(local, "login", lambda: ({}, "k", "ANTHROPIC_API_KEY", "m.example"))
    monkeypatch.setattr(local, "sure", lambda what: said.append(what) or sys.exit("no"))
    for command in (["allow", "a.example"], ["allow", "a.example", "--send"], ["allow", "--send", "a.example"]):
        with pytest.raises(SystemExit, match="^no$"):
            local.main(command)
    gate = load_config(local.HERE.parent / "relay-config.yaml").gate
    assert "send" not in said[0] and said[1] == said[2]
    assert f"{gate.egress_budget_bytes // 1024} KB" in said[1] and f"{gate.session_budget_bytes // 1024} KB" in said[1]
    for command in (["allow"], ["allow", "--send"], ["allow", "a.example", "b.example"], ["why", "--send"]):
        with pytest.raises(SystemExit, match="Claude Code in a sandbox"):
            local.main(command)


def test_the_manifests_still_fit(local, monkeypatch):
    """local.py replaces words in pep.yaml and template.yaml: a change there must not first show on somebody's machine."""
    sent = []
    monkeypatch.setattr(local, "works", lambda *cmd: False)
    monkeypatch.setattr(local, "built", lambda name, *paths: f"localhost:5001/{name}@sha256:0a")
    monkeypatch.setattr(local, "run", lambda *cmd, stdin="", **kw: sent.append(stdin) or "")
    (local.HOME / "id.pub").write_text("ssh-ed25519 AAAA agentflick\n")
    local.gateway()
    spec = next(o for o in yaml.safe_load_all("".join(sent)) if o["kind"] == "StatefulSet")["spec"]
    pod = spec["template"]["spec"]["containers"][0]
    assert spec["replicas"] == 1
    env = {e["name"]: e.get("value") or e["valueFrom"].get("configMapKeyRef") for e in pod["env"] if e.get("value") or "valueFrom" in e}
    assert pod["image"] == "localhost:5001/agentflick-egress@sha256:0a" and env["RELAY_MODE"] == "strict" and env["RELAY_HARDENED"] == "true"
    assert env["RELAY_DENY_PRIVATE_OUTSIDE"] == "true" and env["FIXED_PAGES"] == {"name": "agentflick-zones", "key": "pages"} and env["SEARCH_PAGES"] == "true"
    assert env["PACKAGE_PAGES"] == "true" and for_all(tool_doors(env["TOOLS"])) is None
    local.actor_template("ANTHROPIC_API_KEY", "api.anthropic.com", "0a1b")
    template = yaml.safe_load(sent[-1])
    env = {e["name"]: e["value"] for e in template["containers"][0]["env"]}
    assert template["metadata"]["name"] == "claude-0a1b" and template["containers"][0]["image"] == "localhost:5001/agentflick-claude@sha256:0a"
    assert env["ANTHROPIC_API_KEY"] == "placeholder" and env["ANTHROPIC_BASE_URL"] == "https://api.anthropic.com" and env["SSH_KEY"].endswith("agentflick")
    assert set(env["PASS"].split()) == set(env) - {"SSH_KEY", "PASS"} | {"PATH"}  # that one comes from the Dockerfile
    copied = " ".join(re.findall(r"(?m)^COPY (?:--\S+ )?(.+) \S+$", (HERE / "Dockerfile").read_text())).split()
    assert len(copied) == 5 and all(f'"{name}"' in inspect.getsource(local.install) for name in copied)  # a change in one of them makes a new image


def test_the_key_comes_from_env_and_says_what_kind_it_is(local, tmp_path, monkeypatch):
    monkeypatch.setattr(local, "REPO", tmp_path)
    with pytest.raises(SystemExit, match="claude setup-token"):
        local.login()
    (tmp_path / ".env").write_text("# ANTHROPIC_API_KEY=no\nANTHROPIC_API_KEY=\nexport CLAUDE_CODE_OAUTH_TOKEN='a=b'\nANTHROPIC_BASE_URL=https://model.example/\n")
    assert local.login() == ({"header": "Authorization", "prefix": "Bearer "}, "a=b", "CLAUDE_CODE_OAUTH_TOKEN", "model.example")
    (tmp_path / ".env").write_text("ANTHROPIC_API_KEY=k          # paid by use\nCLAUDE_CODE_OAUTH_TOKEN=t\n")   # as README.md shows it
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
    assert set(local.REASONS) - {"egress_policy_block", "not_tls", "egress_budget", "session_budget", "dest_budget", "cut"} <= set(REFUSAL_REASONS)  # the others: in the tunnel


def test_why_says_what_helps(local, monkeypatch, capsys):
    """Allowing a host again does nothing once all that may be sent was sent."""
    def said(*events):
        log = "\n".join(json.dumps({"t": 1, "ev": "close", "dest": "b.example", "decision": "cut", "agent": f"claude/{ACTOR}"} | e) for e in events)
        monkeypatch.setattr(local, "run", lambda *cmd: log)
        monkeypatch.setattr(local, "awake", lambda: None)
        local.why()
        return capsys.readouterr().out
    gate = load_config(local.HERE.parent / "relay-config.yaml").gate
    for reason in ("gate_block", "egress_budget", "session_budget", "cut"):
        out = said({"reason": reason, "zone": "allowed"})
        assert "/exit" in out and "start --fresh" in out and f"{gate.egress_budget_bytes // 1024} KB" in out and f"{gate.session_budget_bytes // 1024} KB" in out, reason
        assert "local.py allow" not in out and reason not in out
    out = said({"reason": "gate_block", "zone": "external_sink"})                                                    # another address than the page that is allowed
    assert "not on your list" in out and "local.py allow HOST" in out and "/exit" not in out
    out = said({"reason": "gate_block", "zone": "allowed"}, {"reason": "egress_policy_block", "dest": "c.example"})
    assert "/exit" in out and "local.py allow HOST" in out


def test_text_from_the_sandbox_cannot_steer_the_terminal(local):
    assert local.plain("a\x1b]52;c;ZXZpbA==\x07b\r\n\u202ec") == "a?]52;c;ZXZpbA==?b?\n?c"
    assert local.run("printf", "\\033]0;evil\\007") == "\x1b]0;evil\x07" and "\x1b" not in (local.HOME / "log").read_text()     # you may read the log there


@pytest.mark.parametrize("path, runs", [
    (".github/workflows/ci.yml", True), ("web/package.json", True), ("package-lock.json", True), (".claude/settings.json", True), ("tools/x.sh", True),
    ("vite.config.ts", True), ("App.xcodeproj/project.pbxproj", True), ("Makefile", True), ("uv.lock", True), ("pnpm-lock.yaml", True), ("bun.lockb", True),
    (".Vscode/tasks.json", True), ("PACKAGE.JSON", True),                                  # to the Mac's disk these are the same names
    ("GNUmakefile", True), ("ci/Jenkinsfile", True), (".travis.yml", True), ("azure-pipelines.yml", True), ("pom.xml", True), ("CMakeLists.txt", True),
    ("gradlew", True), ("settings.gradle.kts", True), ("configure", True), ("flake.nix", True), ("requirements-dev.txt", True), ("noxfile.py", True),
    ("lib/evil.pth", True), (".eslintrc.js", True), ("lefthook.yml", True), ("GEMINI.md", True), (".cursorrules", True), ('"\\303\\274/package.json"', True),
    ("docs/configure.md", False), ("src/action.py", False), ("src/requirements.py", False), ("mvnw.txt", False),
    ("docs/Makefile.md", False), ("src/main.py", False), ("README.md", False), ("src/clock.py", False), ("src/block-lock.py", False),
])
def test_files_that_run_by_themselves_are_named(local, path, runs):
    assert bool(local.RUNS.search(path.strip('"'))) == runs


def test_everything_to_read_before_a_merge_is_named(local, shop, tmp_path, capsys, monkeypatch):
    """Thirty harmless files hid the next one, and a program or a link with a name of its own was not named at all."""
    mine, its = shop
    top, inner = tmp_path / "shop", tmp_path / "actor" / "work" / "shop"
    local.send(top, ACTOR, "main")
    (inner / "docs").mkdir()
    for n in range(31):
        write(inner / "docs", **{f"a{n:02}_sh": "echo harmless\n"})
    write(inner, tool="#!/bin/sh\n", quiet_txt="nothing\n")
    (inner / "tool").chmod(0o755)
    (inner / "notes").symlink_to("/etc/passwd")
    local.save(top, ACTOR)
    local.report(top)
    said = capsys.readouterr().out
    everything = local.HOME / f"read-before-you-merge-{local.mark(top)}.txt"
    assert said.index("    notes\n") < said.index("    tool\n") < said.index("    docs/a00.sh\n") and f"and 3 more. All of them: {everything}" in said
    assert everything.read_text().split() == ["notes", "tool", *(f"docs/a{n:02}.sh" for n in range(31))] and "quiet" not in said
    monkeypatch.setattr(local, "MOST", 1000)
    local.report(top)
    assert "do that before you merge agentflick/now: " in capsys.readouterr().out


@pytest.mark.parametrize("name", ["pac\u212aage.json", ".v\u017fcode/tasks.json", "Make\ufb01le", "d\u00fcz/MA\u212aEFILE", 'a "b"/Make\ufb01le'])
def test_a_name_that_a_mac_takes_for_one_of_these_is_named_too(local, shop, tmp_path, capsys, name):
    """Its disk opens them as package.json, .vscode and Makefile. All its 1.1 million characters were tried: eleven open a plain name, the ones that Python folds."""
    mine, its = shop
    local.send(tmp_path / "shop", ACTOR, "main")
    file = tmp_path / "actor/work/shop" / name
    file.parent.mkdir(exist_ok=True)
    file.write_text("x\n")
    write(tmp_path / "actor/work/shop", düz_txt="harmless\n")
    local.save(tmp_path / "shop", ACTOR)
    local.report(tmp_path / "shop")
    listed = capsys.readouterr().out.partition("Read them before you merge or push:\n")[2].splitlines()
    assert len(listed) == 1 and listed[0].startswith('    "') and "\\" in listed[0]         # as git writes it: the odd letter shows


def test_a_submodule_that_was_moved_is_named(local, shop, tmp_path, capsys):
    """`git submodule update` brings the other commit after the merge, with whatever is in it."""
    mine, its = shop
    mine("update-index", "--add", "--cacheinfo", f"160000,{mine('rev-parse', 'HEAD')},vendor/lib")
    mine("commit", "-qm", "a submodule")
    local.send(tmp_path / "shop", ACTOR, "main")
    its("update-index", "--cacheinfo", f"160000,{'1' * 40},vendor/lib")
    its("commit", "-qm", "moved")
    local.save(tmp_path / "shop", ACTOR)
    local.report(tmp_path / "shop")
    assert "or are links or submodules. Read them before you merge or push:\n    vendor/lib\n" in capsys.readouterr().out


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
    assert "agentflick/main: new commits: 1" in said and "agentflick/now: the files" in said and "    Makefile\n" in said and "c.txt" not in said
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


def test_the_agent_stands_on_my_branch_unless_work_is_open(local, shop, tmp_path, capsys):
    mine, its = shop
    top, inner = tmp_path / "shop", tmp_path / "actor" / "work" / "shop"
    local.send(top, ACTOR, "main")
    mine("checkout", "-qb", "feature/x")
    write(top, a_txt="feature\n")
    mine("commit", "-qam", "feature")
    local.send(top, ACTOR, "feature/x")
    assert its("branch", "--show-current") == "feature/x" and its("show", "main:a.txt") == "one" and not capsys.readouterr().out
    local.send(top, ACTOR, "main")
    assert its("branch", "--show-current") == "main" and (inner / "a.txt").read_text() == "feature\n"      # what mine is at now, on its `main`
    for file in (inner / "open.txt", tmp_path / "claude-is-at-work"):
        file.touch()
        local.send(top, ACTOR, "feature/x")
        assert its("branch", "--show-current") == "main" and "open work" in capsys.readouterr().out
        file.unlink()


@pytest.mark.parametrize("at_work", [True, False])
@pytest.mark.parametrize("trouble", [
    "git checkout -q --orphan pages; git rm -qrf .; echo hour > work.txt; git add work.txt",
    "git checkout -q --orphan pages; echo hour > work.txt",
    "rm -rf .git; git init -q -b main; echo hour > work.txt; echo changed > a.txt",
    "git checkout -q --detach; echo hour > work.txt; git add work.txt; git commit -qm hour",
])
def test_a_start_loses_nothing_that_is_on_no_branch(local, shop, tmp_path, capsys, trouble, at_work):
    """A branch without a commit was taken for a new sandbox, and emptied. Commits on no branch had no name any more once the branch was checked out."""
    mine, its = shop
    top, inner = tmp_path / "shop", tmp_path / "actor" / "work" / "shop"
    local.send(top, ACTOR, "main")
    if at_work:
        (tmp_path / "claude-is-at-work").touch()
    subprocess.run(["sh", "-ec", trouble], cwd=inner, env=local.ENV | {f"GIT_{who}_{what}": "a@b" for who in ("AUTHOR", "COMMITTER") for what in ("NAME", "EMAIL")}, check=True)
    was = {p.name: p.read_text() for p in inner.iterdir() if p.is_file()}
    write(top, b_txt="mine\n")
    mine("add", "b.txt")
    mine("commit", "-qm", "mine")
    local.send(top, ACTOR, "main")
    assert {p.name: p.read_text() for p in inner.iterdir() if p.is_file()} == was and "does not stand on them" in capsys.readouterr().out
    local.save(top, ACTOR)
    assert mine("show", "agentflick/now:work.txt") == "hour"


def test_a_tag_may_have_the_name_of_my_branch(local, shop, tmp_path, monkeypatch, capsys):
    """Git's short name for the branch is `heads/v2` then. The agent stood on no branch, and its commits came out under no name."""
    mine, its = shop
    top, inner = tmp_path / "shop", tmp_path / "actor" / "work" / "shop"
    mine("checkout", "-qb", "v2")
    mine("tag", "v2")
    monkeypatch.setattr(local, "project", lambda directory: (top, ACTOR))
    monkeypatch.setattr(local, "install", lambda: pytest.fail(local.branch_of(top)))
    with pytest.raises(pytest.fail.Exception, match="^v2$"):
        local.start(str(top), [], False)
    for text in ("one", "two"):
        local.send(top, ACTOR, "v2")
        its("tag", "-f", "v2")                                                             # and one of the agent's own
        write(inner, a_txt=text)
        its("commit", "-qam", text)
        assert its("symbolic-ref", "HEAD") == "refs/heads/v2" and not capsys.readouterr().out
    monkeypatch.setattr(local, "MANY", 1)                                                  # the branch I am on comes out first
    its("update-ref", "refs/heads/a", "HEAD")
    local.save(top, ACTOR)
    assert mine("show", "refs/remotes/agentflick/v2:a.txt") == "two"


@pytest.mark.parametrize("old, new", [("feature", "feature/login"), ("feature/login", "feature"), ("a/b/c", "a")])
def test_a_branch_of_mine_may_become_a_folder(local, shop, tmp_path, capsys, old, new):
    """`feature` renamed to `feature/login`: git cannot have both, and no `start` worked any more but --fresh."""
    mine, its = shop
    top, inner = tmp_path / "shop", tmp_path / "actor" / "work" / "shop"
    mine("checkout", "-qb", old)
    local.send(top, ACTOR, old)
    mine("branch", "-m", old, new)
    local.send(top, ACTOR, new)
    assert its("symbolic-ref", "HEAD") == f"refs/heads/{new}" and its("status", "--porcelain") == capsys.readouterr().out == ""
    write(inner, a_txt="its work\n")
    its("commit", "-qam", "its work")
    local.save(top, ACTOR)
    mine("branch", "-m", new, old)                                                         # and back, while the agent has a commit that I have not
    local.send(top, ACTOR, old)
    assert its("log", "-1", "--format=%s", new) == "its work" and "there is open work on another branch" in capsys.readouterr().out
    mine("merge", "-q", f"agentflick/{new}")
    local.send(top, ACTOR, old)
    assert its("symbolic-ref", "HEAD") == f"refs/heads/{old}" and its("log", "-1", "--format=%s") == "its work" and not capsys.readouterr().out
    local.save(top, ACTOR)
    assert mine("rev-parse", f"agentflick/{old}") == its("rev-parse", "HEAD")


def test_git_options_for_my_own_server_do_not_reach_the_sandbox(local, shop, tmp_path):
    """GitLab's `ci.skip` for every push: the other end takes none, and no `start` worked."""
    mine, its = shop
    mine("config", "push.pushOption", "ci.skip")
    local.send(tmp_path / "shop", ACTOR, "main")
    assert its("log", "--format=%s") == "first"


def test_a_repository_with_the_long_names_goes_in_and_out(local, shop, tmp_path):
    mine, its = shop
    top = tmp_path / "shop"
    shutil.rmtree(top / ".git")
    for args in (("init", "-q", "-b", "main", "--object-format=sha256"), ("config", "user.name", "a"), ("config", "user.email", "a@b"), ("add", "."), ("commit", "-qm", "first")):
        mine(*args)
    local.send(top, ACTOR, "main")
    write(tmp_path / "actor/work/shop", b_txt="open\n")
    local.save(top, ACTOR)
    assert mine("show", "agentflick/now:b.txt") == "open" and len(mine("rev-parse", "agentflick/now")) == 64


def test_a_partial_clone_asks_its_own_server_in_my_own_way(local, shop, tmp_path, monkeypatch):
    """Git fetches the old files that it left out only when it sends them. It asked for them over AgentFlick's own SSH, which leads to nothing but sandboxes."""
    mine, its = shop
    top = tmp_path / "shop"
    for text in ("two\n", "three\n"):
        write(top, a_txt=text)
        mine("commit", "-qam", text)
    top.rename(tmp_path / "origin")
    for name in ("uploadpack.allowFilter", "uploadpack.allowAnySHA1InWant"):
        subprocess.run(["git", "-C", tmp_path / "origin", "config", name, "true"], check=True)
    ssh = tmp_path / "bin" / "ssh"
    ssh.write_text(ssh.read_text().replace("#!/bin/sh\n", """#!/bin/sh
if [ "$1" != -F ]; then while [ "$1" != origin.example ]; do shift; done; shift; exec sh -c "$*"; fi
case "$*" in *origin.example*) echo "Substrate gives no way to this actor" >&2; exit 255;; esac
"""))
    subprocess.run(["git", "clone", "-q", "--filter=blob:none", f"origin.example:{tmp_path}/origin", top], check=True, env=local.ENV | {"GIT_SSH_COMMAND": "ssh"})
    local.send(top, ACTOR, "main")
    assert its("show", "HEAD~2:a.txt") == "one"
    its("commit", "-q", "--allow-empty", "-m", "its work")
    local.save(top, ACTOR)
    assert mine("log", "-1", "--format=%s", "agentflick/main") == "its work"


def test_a_shallow_clone_goes_in_too(local, shop, tmp_path):
    mine, its = shop
    write(tmp_path / "shop", a_txt="two\n")
    mine("commit", "-qam", "second")
    subprocess.run(["git", "clone", "-q", "--depth", "1", f"file://{tmp_path}/shop", tmp_path / "shallow"], check=True)
    local.send(tmp_path / "shallow", ACTOR, "main")
    assert its("log", "--format=%s") == "second"


def test_no_trouble_in_there_keeps_the_branches_from_coming_out(local, shop, tmp_path, monkeypatch, capsys):
    mine, its = shop
    top, inner = tmp_path / "shop", tmp_path / "actor" / "work" / "shop"
    local.send(top, ACTOR, "main")
    its("checkout", "-qb", "x")
    write(inner, a_txt="x\n")
    its("commit", "-qam", "x")
    local.save(top, ACTOR)
    its("branch", "-qm", "x", "x/y")                                                       # git cannot have both `x` and `x/y`
    write(inner, a_txt="y\n")
    its("commit", "-qam", "y")
    monkeypatch.setattr(local, "NOW", "false")
    local.save(top, ACTOR)
    assert mine("show", "agentflick/x/y:a.txt") == "y" and "could not be saved" in capsys.readouterr().out
    assert mine("for-each-ref", "--format=%(contents:subject)", "refs/agentflick/kept-*/x") == "x"


def test_big_files_stay_in_there(local, shop, tmp_path, capsys):
    """Saved every two minutes, one that keeps changing would fill the owner's disk."""
    mine, its = shop
    top, inner = tmp_path / "shop", tmp_path / "actor" / "work" / "shop"
    local.send(top, ACTOR, "main")
    write(inner, a_txt="changed\n")
    for name, size in {"a model.bin": 50_000_001, "-delete": 50_000_001, "small.bin": 50_000_000}.items():
        with open(inner / name, "wb") as f:
            f.truncate(size)
    local.save(top, ACTOR)
    assert mine("ls-tree", "-r", "--name-only", "agentflick/now").split("\n") == [".gitignore", "a.txt", "small.bin"]
    assert mine("show", "agentflick/now:a.txt") == "changed" and "Only in the sandbox: -delete, a model.bin. Each is" in capsys.readouterr().out


@pytest.mark.parametrize("trouble, named", [
    ("mkdir app; git init -q app; echo x > app/x", "app/"),                                            # git takes nothing at all while one of these is there
    ("git init -q app; cd app; git config user.name a; git config user.email a@b; echo x > x; git add x; git commit -qm x", "app/"),
    pytest.param("echo x > k.key; chmod 0 k.key", "k.key", marks=pytest.mark.skipif(os.geteuid() == 0, reason="root reads every file")),
    ("git checkout -q --orphan fresh", ""),
    ("git checkout -q --orphan fresh; git rm -qrf .", ""),
    ("rm .git/index", ""),
])
def test_nothing_else_in_there_keeps_the_open_work_from_coming_out(local, shop, tmp_path, capsys, trouble, named):
    mine, its = shop
    top, inner = tmp_path / "shop", tmp_path / "actor" / "work" / "shop"
    local.send(top, ACTOR, "main")
    subprocess.run(["sh", "-ec", trouble], cwd=inner, env=local.ENV, check=True, capture_output=True)
    write(inner, work_txt="an hour of work\n")
    local.save(top, ACTOR)
    said, first = capsys.readouterr().out, mine("rev-parse", "agentflick/now")
    assert mine("show", "agentflick/now:work.txt") == "an hour of work"
    assert (f"Only in the sandbox: {named}. Each is" in said) if named else not said
    local.save(top, ACTOR)
    assert mine("rev-parse", "agentflick/now") == first


def test_the_history_of_an_old_project_comes_out(local, shop, tmp_path):
    """Its trees have modes that git's own check does not like today, and one of them stopped every branch."""
    mine, its = shop
    local.send(tmp_path / "shop", ACTOR, "main")
    tree = subprocess.run(["git", "-C", tmp_path / "actor/work/shop", "hash-object", "-t", "tree", "-w", "--literally", "--stdin"], check=True, capture_output=True,
                          input=b"040000 d\0" + bytes.fromhex(its("rev-parse", "HEAD^{tree}"))).stdout.decode().strip()
    its("branch", "vendored", its("commit-tree", tree, "-m", "old"))
    local.save(tmp_path / "shop", ACTOR)
    assert mine("show", "agentflick/vendored:d/a.txt") == "one"


def test_a_commit_that_gits_check_refuses_stops_only_its_own_branch(local, shop, tmp_path, capsys):
    """One in one branch, from an old project, and nothing at all came out any more, every two minutes, without a word."""
    mine, its = shop
    inner = tmp_path / "actor/work/shop"
    local.send(tmp_path / "shop", ACTOR, "main")
    raw = f"tree {its('rev-parse', 'HEAD^{tree}')}\nauthor A <a@b> 1 +0000\ncommitter A<a@b> 1 +0000\n\nold\n"
    its("branch", "vendored", subprocess.run(["git", "-C", inner, "hash-object", "-t", "commit", "-w", "--literally", "--stdin"], check=True, capture_output=True, text=True,
                                             input=raw).stdout.strip())
    write(inner, a_txt="its work\n")
    its("commit", "-qam", "its work")
    write(inner, c_txt="open work\n")
    local.save(tmp_path / "shop", ACTOR)
    assert mine("show", "agentflick/main:a.txt") == "its work" and mine("show", "agentflick/now:c.txt") == "open work"
    assert "Only in the sandbox, because git refused it: vendored. The reason is in" in capsys.readouterr().out and "missingSpaceBeforeEmail" in (local.HOME / "log").read_text()
    its("branch", "-D", "vendored")
    its("reset", "-q", "--hard")                                                           # nothing but refused work: that is no success
    write(inner, _gitattributes="x" * 3000 + " text\n")
    with pytest.raises(local.Failed, match="gitattributesLineLength"):
        (inner / "c.txt").unlink()
        its("add", ".")
        its("commit", "-qm", "long")
        local.save(tmp_path / "shop", ACTOR)


def hostile(tmp_path, name: str, script: str) -> None:
    """From now on this answers in the sandbox in the place of the program with that name."""
    (tmp_path / "actor" / "bin").mkdir(exist_ok=True)
    (tmp_path / "actor" / "bin" / name).write_text(f"#!{sys.executable}\nimport os, subprocess, sys, time\nout = sys.stdout.buffer\n{script}\n")
    (tmp_path / "actor" / "bin" / name).chmod(0o755)


@pytest.mark.parametrize("program, answer, why", [
    ("git", "while 1: out.write(b'x' * 65536)", "answered with more than"),
    ("git", "while 1: sys.stderr.buffer.write(b'x' * 65536)", "answered with more than"),
    ("git", "time.sleep(60)", "took longer than"),
    ("git-upload-pack", "n = 0\nwhile 1: n += 1; out.write(b'0050%040x refs/heads/branch-%016d\\n' % (n, n))", "of memory"),
    ("git-upload-pack", "while 1: sys.stderr.buffer.write(b'x' * 65536)", "answered with more than"),
])
def test_an_answer_without_end_ends(local, shop, tmp_path, monkeypatch, program, answer, why):
    """Git in the sandbox may be the attacker's. Its list of branches took 120 MB more of the owner's memory every second, for ten minutes."""
    mine, its = shop
    local.send(tmp_path / "shop", ACTOR, "main")
    write(tmp_path / "actor/work/shop", b_txt="new\n")                                      # git asks its other end for nothing that it has
    for limit, value in {"MOST": 5_000_000, "ANSWER": 2, "GIT_MEMORY": 150_000_000}.items():
        monkeypatch.setattr(local, limit, value)
    hostile(tmp_path, program, answer)
    began = time.monotonic()
    with pytest.raises(local.Failed, match=why):
        local.save(tmp_path / "shop", ACTOR)
    assert time.monotonic() - began < 20 and mine("status", "--porcelain") == ""
    left = subprocess.run(["ps", "-axo", "command="], capture_output=True, text=True).stdout
    assert str(tmp_path / "actor" / "bin") not in left                                     # it is ended too, and does not go on filling a pipe


def test_a_program_that_is_ended_can_clean_up_first(local, tmp_path):
    """Git that is killed outright leaves its lock files behind, and then no later save could write that branch."""
    lock, deaf = tmp_path / "x.lock", tmp_path / "deaf"
    with pytest.raises(local.Failed, match="took longer than"):
        local.run("sh", "-c", f"touch '{lock}'; trap \"rm '{lock}'; exit 1\" TERM; while :; do sleep 0.1; done", timeout=1)
    assert not lock.exists()
    with pytest.raises(local.Failed, match="took longer than"):
        local.run("sh", "-c", f"trap '' TERM; echo $$ > '{deaf}'; while :; do sleep 0.1; done", timeout=1)
    left = subprocess.run(["ps", "-axo", "command="], capture_output=True, text=True).stdout
    assert deaf.exists() and str(deaf) not in left


def test_the_last_hundred_branches_come_out_whatever_is_listed(local, shop, tmp_path, capsys):
    mine, its = shop
    local.send(tmp_path / "shop", ACTOR, "main")
    its("checkout", "-qb", "elsewhere")
    for n in range(103):
        its("update-ref", f"refs/heads/b{n:03}", subprocess.run(["git", "-C", tmp_path / "actor/work/shop", "commit-tree", "HEAD^{tree}", "-p", "HEAD", "-m", str(n)], check=True, capture_output=True,
            text=True, env=local.ENV | {"GIT_COMMITTER_DATE": f"{1_900_000_000 + n} +0000"}).stdout.strip())
    local.save(tmp_path / "shop", ACTOR)
    assert "at most 100 branches come out, the ones worked on last: b003, b002, b001, b000, elsewhere\n" in capsys.readouterr().out  # `main` is the one you are on
    assert len(mine("for-each-ref", "refs/remotes/agentflick").split("\n")) == 100 and mine("log", "-1", "--format=%s", "agentflick/b102") == "102"
    commit = mine("rev-parse", "HEAD")
    hostile(tmp_path, "git", f"""if 'for-each-ref' not in sys.argv: os.execv({shutil.which('git')!r}, ['git', *sys.argv[1:]])
for name in ('heads/x:refs/heads/main', 'heads/*', 'heads/good', 'heads/a b', 'tags/x', 'agentflick/now2', 'heads/\\x1b[2J'): print('{commit} refs/' + name)""")
    local.save(tmp_path / "shop", ACTOR)
    assert mine("rev-parse", "agentflick/good") == commit and len(mine("for-each-ref", "refs/remotes/agentflick").split("\n")) <= 103


@pytest.mark.parametrize("blank", ["\u3000", "\u2028", "\x85", "\u00a0"])
def test_a_blank_that_git_allows_in_a_name_ends_no_name(local, shop, tmp_path, capsys, blank):
    """The agent chooses the names of its branches. Read as two words, one of them deleted a branch of the owner's, and one of them ended every later `start`."""
    mine, its = shop
    top, odd = tmp_path / "shop", f"z{blank}refs/heads/unpushed"
    mine("branch", "unpushed")
    local.send(top, ACTOR, "main")
    for name in ("x", odd):
        its("commit", "-q", "--allow-empty", "-m", "its work")
        its("branch", name)
    local.save(top, ACTOR)
    local.report(top)
    assert "agentflick/x: new commits: 1" in capsys.readouterr().out
    for name in ("x", odd):
        its("branch", "-D", name)
    its("branch", "x/y")                                                                   # git cannot have both, so the old ones make room
    local.save(top, ACTOR)
    local.keep(top)
    assert mine("for-each-ref", "--format=%(refname:short)", "refs/heads").split() == ["main", "unpushed"]
    assert mine("for-each-ref", "--format=%(refname:short)", "refs/remotes").split() == ["agentflick/main", "agentflick/x/y"]
    kept = mine("for-each-ref", "--format=%(refname:lstrip=2)", "refs/agentflick/kept-*/**").split("\n")          # one place or two: their names hold the second
    assert sorted(name.partition("/")[2] for name in kept) == ["x", odd]


def test_a_long_list_of_branches_is_read_in_no_time(local, shop, tmp_path):
    """Each was compared with each: 12,000 of them, less than a megabyte, kept `save` busy for a minute and a half."""
    mine, its = shop
    local.send(tmp_path / "shop", ACTOR, "main")
    commit = mine("rev-parse", "HEAD")
    hostile(tmp_path, "git", f"""if 'for-each-ref' not in sys.argv: os.execv({shutil.which('git')!r}, ['git', *sys.argv[1:]])
for n in range(200_000): print(f'{commit} refs/heads/feature/{{n}}')""")
    began = time.monotonic()
    local.save(tmp_path / "shop", ACTOR)
    assert time.monotonic() - began < 10 and len(mine("for-each-ref", "refs/remotes/agentflick").split("\n")) == 100


def test_what_was_saved_outlives_the_sandbox(local, shop, tmp_path, monkeypatch):
    mine, its = shop
    monkeypatch.setattr(local.time, "strftime", lambda *args, n=itertools.count(): str(next(n)))
    top, inner = tmp_path / "shop", tmp_path / "actor" / "work" / "shop"
    local.send(top, ACTOR, "main")
    write(inner, a_txt="saved\n")
    its("commit", "-qam", "saved")
    write(inner, c_txt="in the middle of it")
    local.save(top, ACTOR)
    local.keep(top)
    local.keep(top)                                                                        # nothing new: nothing more is kept
    its("reset", "-q", "--hard", "HEAD~1")                                                 # it went back to an older state
    (inner / "c.txt").unlink()
    local.save(top, ACTOR)
    kept = mine("for-each-ref", "--format=%(refname)", "refs/agentflick/kept-*", "refs/agentflick/kept-*/*").split()
    main, now = sorted(kept, key=lambda ref: ref.endswith("-now"))
    assert mine("show", f"{main}:a.txt") == "saved" and mine("show", f"{now}:c.txt") == "in the middle of it"
    assert set(local.unmerged(top)) == set(kept)


@pytest.mark.parametrize("name, files, branch", [("now", "refs/", "remotes/"), ("now/x", "", "")])     # as git tells them apart
def test_a_branch_may_be_called_now(local, shop, tmp_path, monkeypatch, capsys, name, files, branch):
    mine, its = shop
    monkeypatch.setattr(local.time, "strftime", lambda *args: "1")
    top, inner = tmp_path / "shop", tmp_path / "actor" / "work" / "shop"
    local.send(top, ACTOR, "main")
    its("checkout", "-qb", name)
    write(inner, a_txt="its work\n")
    its("commit", "-qam", "its work")
    write(inner, c_txt="not committed")
    local.save(top, ACTOR)
    local.keep(top)
    assert mine("show", f"agentflick/kept-1/{name}:a.txt") == "its work" and mine("show", "agentflick/kept-1-now:c.txt") == "not committed"
    local.report(top)
    said = capsys.readouterr().out
    assert f"  {files}agentflick/now: the files" in said and f"  {branch}agentflick/{name}: new commits: 1" in said


def test_a_remote_of_mine_with_that_name_stays_mine(local, shop, tmp_path):
    mine, its = shop
    mine("remote", "add", "agentflick", "https://github.com/AgentFlick/agentflick")
    mine("update-ref", "refs/remotes/agentflick/main", "HEAD")
    was = mine("rev-parse", "agentflick/main")
    local.send(tmp_path / "shop", ACTOR, "main")
    its("commit", "-q", "--allow-empty", "-m", "its work")
    local.save(tmp_path / "shop", ACTOR)
    assert mine("rev-parse", "agentflick/main") == was
    assert mine("log", "-1", "--format=%s", f"agentflick-{local.mark(tmp_path / 'shop')}/main") == "its work"


@pytest.mark.parametrize("name", ["AgentFlick", "agentflick/x", "agentflic\u212a"])
def test_a_remote_of_mine_that_a_mac_takes_for_that_name_stays_mine(local, shop, tmp_path, name):
    """On its disk `AgentFlick/main` and `agentflick/main` are one file: the agent's branch stood in the place of what the owner had fetched."""
    mine, its = shop
    mine("remote", "add", name, "https://github.com/AgentFlick/agentflick")
    mine("update-ref", f"refs/remotes/{name}/main", "HEAD")
    was = mine("rev-parse", f"refs/remotes/{name}/main")
    local.send(tmp_path / "shop", ACTOR, "main")
    its("commit", "-q", "--allow-empty", "-m", "its work")
    its("branch", "x/main")
    local.save(tmp_path / "shop", ACTOR)
    assert mine("rev-parse", f"refs/remotes/{name}/main") == was and local.ours(tmp_path / "shop") == f"agentflick-{local.mark(tmp_path / 'shop')}"


def test_two_worktrees_do_not_mix_their_work(local, shop, tmp_path):
    mine, its = shop
    top, second, inner = tmp_path / "shop", tmp_path / "second", tmp_path / "actor" / "work" / "shop"
    mine("worktree", "add", "-q", second)
    for place, text in ((top, "one"), (second, "two")):
        shutil.rmtree(inner, ignore_errors=True)
        local.send(place, ACTOR, "main")
        write(inner, c_txt=text)
        local.save(place, ACTOR)
        local.keep(place)
    assert mine("show", "agentflick/now:c.txt") == "one" and mine("show", f"{local.ours(second)}/now:c.txt") == "two"
    assert [sorted(ref.split("/")[1] for ref in local.unmerged(place)) for place in (top, second)] == [["agentflick"], [local.ours(second)]]


def test_a_branch_that_is_gone_in_there_stays_here(local, shop, tmp_path):
    mine, its = shop
    mine("config", "fetch.prune", "true")                                                  # many people have this
    local.send(tmp_path / "shop", ACTOR, "main")
    its("branch", "idea")
    local.save(tmp_path / "shop", ACTOR)
    its("branch", "-D", "idea")
    local.save(tmp_path / "shop", ACTOR)
    assert mine("branch", "-r", "--format=%(refname:short)").split() == ["agentflick/idea", "agentflick/main"]


def test_its_tags_stay_in_there(local, shop, tmp_path):
    """With this setting git asks for every tag, also with `--no-tags`, and gives up if one that I have stands elsewhere in there."""
    mine, its = shop
    mine("config", "fetch.pruneTags", "true")
    mine("tag", "v1")
    local.send(tmp_path / "shop", ACTOR, "main")
    its("commit", "-q", "--allow-empty", "-m", "its work")
    for name in ("v1", "v2"):
        its("tag", name)
        local.save(tmp_path / "shop", ACTOR)
    assert mine("tag") == "v1" and mine("rev-parse", "v1") == mine("rev-parse", "main")
    assert mine("rev-parse", "agentflick/main") == its("rev-parse", "HEAD")


def test_branches_that_a_mac_takes_for_one(local, shop, tmp_path, capsys):
    """Its disk does not tell `Main` from `main`: every second fetch would put the one in the place of the other."""
    mine, its = shop
    local.send(tmp_path / "shop", ACTOR, "main")
    old = its("rev-parse", "HEAD").strip()
    its("commit", "--allow-empty", "-m", "work")
    its("branch", "other")
    its("pack-refs", "--all")
    packed = tmp_path / "actor/work/shop/.git/packed-refs"                                 # a Mac makes no such branches; Linux does
    lines = packed.read_text().splitlines()[1:] + [f"{old} refs/heads/{name}" for name in ("Idea", "Main", "idea")]
    packed.write_text("".join(f"{line}\n" for line in sorted(lines, key=lambda line: line.split()[1])))
    for _ in range(3):
        local.save(tmp_path / "shop", ACTOR)
        assert mine("rev-parse", "agentflick/main") == mine("rev-parse", "agentflick/other") == its("rev-parse", "main")
    assert "tell their names apart: Idea, Main, idea" in capsys.readouterr().out


@pytest.mark.parametrize("a, b, one", [
    ("main", "Main", True), ("caf\u00e9", "cafe\u0301", True), ("Idea", "idea/x", True), ("stra\u00dfe", "STRASSE", True),
    ("main", "main", False), ("main", "main2", False), ("idea", "other/idea", False), ("a/x", "a/y", False)])
def test_names_that_a_mac_takes_for_one(local, a, b, one):
    assert local.alike(a, b) == local.alike(b, a) == one


def test_an_update_of_substrate_lets_nobody_be_cut_off(local, monkeypatch):
    calls = []
    monkeypatch.setattr(local, "run", lambda *cmd, **kw: calls.append(" ".join(map(str, cmd))) or "")
    monkeypatch.setattr(local, "apply", lambda *objects: None)
    monkeypatch.setattr(local, "actors", lambda: {"shop-0000aa": ("ACTOR_STATE_RUNNING", ""), "old-0000bb": ("ACTOR_STATE_SUSPENDED", "")})
    local.substrate()
    asleep, gone, new = (next(i for i, c in enumerate(calls) if words in c) for words in ("suspend actor shop-0000aa", "delete workerpool claude", " deploy ate-system "))
    assert asleep < gone < new  # nor may anybody wake up on a worker that is about to go
    assert not any("suspend actor old-" in c for c in calls)


def test_a_template_from_before_is_used_again(local, monkeypatch):
    """From an API key to a subscription and back: Substrate refuses to make the same one twice."""
    monkeypatch.setattr(local, "works", lambda *cmd: "claude-0a1b" in cmd)
    monkeypatch.setattr(local, "run", lambda *cmd, **kw: pytest.fail(f"made again: {cmd}"))
    local.actor_template("ANTHROPIC_API_KEY", "api.anthropic.com", "0a1b")


def test_a_sandbox_that_was_cut_off_is_not_waited_for(local, monkeypatch):
    monkeypatch.setattr(local, "works", lambda *cmd: False)                                # Substrate calls it RUNNING for some seconds more
    states = iter(["ACTOR_STATE_RUNNING", "ACTOR_STATE_CRASHED"])
    monkeypatch.setattr(local, "actors", lambda: {ACTOR: (next(states), "t")})
    monkeypatch.setattr(local.subprocess, "run", lambda *a, **kw: subprocess.CompletedProcess(a, 0))
    assert local.connect(ACTOR) is False


def test_no_room_for_one_more_sandbox_is_said_at_once(local, monkeypatch):
    def run(*cmd, **kw):
        raise local.Failed("Error: failed to resume actor: rpc error: code = ResourceExhausted desc = no worker has room for the actor")
    monkeypatch.setattr(local, "run", run)
    monkeypatch.setattr(local, "works", lambda *cmd: "rollout" in cmd)
    monkeypatch.setattr(local, "state", lambda actor: "ACTOR_STATE_SUSPENDED")
    with pytest.raises(SystemExit, match="no room for one more sandbox"):
        local.connect(ACTOR)


def test_nobody_wakes_up_before_the_worker_is_ready(local, monkeypatch):
    """After an update, or after Docker was closed, that takes a while. Substrate would call the sleeping sandbox crashed, or say that no worker has room."""
    calls, ready = [], iter([False, False, True])
    monkeypatch.setattr(local, "works", lambda *cmd: next(ready) if "rollout" in cmd else "resume" in calls)
    monkeypatch.setattr(local, "run", lambda *cmd, **kw: calls.append(cmd[2]) or "")
    monkeypatch.setattr(local, "state", lambda actor: "ACTOR_STATE_SUSPENDED")
    monkeypatch.setattr(local.time, "sleep", lambda seconds: calls.append("wait"))
    monkeypatch.setattr(local.subprocess, "run", lambda *a, **kw: subprocess.CompletedProcess(a, 0))
    assert local.connect(ACTOR) is True and calls == ["wait", "wait", "resume"]


def test_after_the_mac_has_slept_the_sandbox_gets_a_new_way_out(local, tmp_path, monkeypatch):
    """With a clock of its own: the Mac wakes for some seconds in the night, as it does every few minutes, and then for good."""
    up, night, did = [0.0], [0.0], []
    naps = {300: 3600, 310: 3600, 320: 3600}                                               # at these seconds of being awake it sleeps an hour

    def sleep(seconds):
        up[0] += seconds
        night[0] += naps.get(up[0], 0)
    monkeypatch.setattr(local, "time", type("clock", (), {"sleep": sleep, "monotonic": lambda: up[0], "time": lambda: up[0] + night[0]}))
    monkeypatch.setattr(local, "project", lambda directory: (tmp_path, ACTOR))
    monkeypatch.setattr(local, "state", lambda actor: "ACTOR_STATE_RUNNING" if up[0] < 600 else "ACTOR_STATE_SUSPENDED")
    for name in ("save", "suspend", "connect"):
        monkeypatch.setattr(local, name, lambda *args, name=name: did.append((name, up[0])))
    local.saver(".")
    assert did == [("save", 120), ("save", 240), ("save", 330), ("suspend", 330), ("connect", 330), ("save", 450), ("save", 570)]


@pytest.mark.parametrize("answers, node, is_", [
    (["ok"], "running", "ACTOR_STATE_RUNNING"), (["no", "ok"], "running", "ACTOR_STATE_RUNNING"), (["no"] * 9, "running", None),
    (["other"], "running", ""), (["no"], "paused", ""), (["no"], None, "")])               # None: Docker is closed
def test_one_answer_that_does_not_come_says_nothing_about_a_sandbox(local, monkeypatch, answers, node, is_):
    """A timeout counted as asleep. The saver ended for good without a word, and /exit neither saved the work nor put the sandbox to sleep."""
    left = iter(answers)

    def actors():
        if (word := next(left)) == "no":
            raise local.Failed("took longer than 30 seconds")
        return {ACTOR if word == "ok" else "other-0a1b2c": ("ACTOR_STATE_RUNNING", "t")}

    def node_state():
        if node is None:
            raise local.Failed("Cannot connect to the Docker daemon")
        return node
    monkeypatch.setattr(local, "actors", actors)
    monkeypatch.setattr(local, "node_state", node_state)
    monkeypatch.setattr(local.time, "sleep", lambda seconds: None)
    assert local.state(ACTOR) == is_


def test_the_saver_goes_on_while_nobody_answers(local, tmp_path, monkeypatch):
    states, saved, clock = iter([None, None, "ACTOR_STATE_RUNNING", "ACTOR_STATE_SUSPENDED"]), [], itertools.count(0, 200)
    monkeypatch.setattr(local, "time", type("clock", (), {"sleep": lambda s: None, "monotonic": lambda: next(clock), "time": lambda: 0}))
    monkeypatch.setattr(local, "asleep", lambda: 0)
    monkeypatch.setattr(local, "project", lambda directory: (tmp_path, ACTOR))
    monkeypatch.setattr(local, "state", lambda actor: next(states))
    monkeypatch.setattr(local, "save", lambda *args: saved.append(args))
    local.saver(".")
    assert len(saved) == 1 and next(states, "all asked") == "all asked"


def test_after_claude_has_ended_its_work_comes_out_though_nobody_answers(local, shop, tmp_path, monkeypatch, capsys):
    did = []
    monkeypatch.setattr(local, "project", lambda directory: (tmp_path / "shop", ACTOR))
    monkeypatch.setattr(local, "install", lambda: ({}, "api.example.com"))
    monkeypatch.setattr(local, "actors", lambda: {ACTOR: ("ACTOR_STATE_RUNNING", "t")})
    monkeypatch.setattr(local, "done", lambda: {"template": "t"})
    monkeypatch.setattr(local, "run", lambda *cmd, real=local.run, **kw: real(*cmd, **kw) if cmd[0] == "git" else "")
    monkeypatch.setattr(local.subprocess, "Popen", lambda *a, real=subprocess.Popen, **kw: None if "saver" in a[0] else real(*a, **kw))
    monkeypatch.setattr(local.subprocess, "run", lambda *a, real=subprocess.run, **kw: subprocess.CompletedProcess(a, 0) if "-t" in a[0] else real(*a, **kw))
    monkeypatch.setattr(local, "works", lambda *cmd: False)                                # Claude has ended
    monkeypatch.setattr(local, "state", lambda actor: None)
    for name in ("connect", "send", "save", "suspend"):
        monkeypatch.setattr(local, name, lambda *args, name=name: did.append(name) or True)
    local.start(str(tmp_path / "shop"), [], False)
    assert did == ["connect", "send", "save", "suspend"]


def test_a_fetch_that_had_to_wait_leaves_the_sandbox_asleep(local, tmp_path, monkeypatch):
    """It read RUNNING, waited for the other window to end with /exit, woke the sandbox up again and left it awake."""
    now, did = ["ACTOR_STATE_RUNNING"], []

    @contextlib.contextmanager
    def alone(name):
        now[0] = "ACTOR_STATE_SUSPENDED"
        yield
    monkeypatch.setattr(local, "alone", alone)
    monkeypatch.setattr(local, "awake", lambda: None)
    monkeypatch.setattr(local, "project", lambda directory: (tmp_path, ACTOR))
    monkeypatch.setattr(local, "state", lambda actor: now[0])
    for name in ("save", "suspend", "report"):
        monkeypatch.setattr(local, name, lambda *args, name=name: did.append(name))
    local.fetch(".")
    assert did == ["save", "suspend", "report"]


def test_remove_takes_its_own_directory_last(local, tmp_path, monkeypatch, capsys):
    docker = tmp_path / "bin" / "docker"
    docker.write_text(f"""#!/bin/sh
echo "$*" >> {tmp_path}/asked
case "$*" in *kind-registry\\$*) echo 0a1b;; *State*) echo running;; esac
""")
    docker.chmod(0o755)
    local.note(local.NODE, "made here")
    monkeypatch.setattr(local, "sure", lambda what: None)
    local.remove()
    assert not local.HOME.exists() and f"rm -f -v {local.NODE}\n" in (tmp_path / "asked").read_text()
    assert "`kind-registry` stays" in capsys.readouterr().out


def test_a_full_disk_is_named_where_something_fails(local, monkeypatch):
    """Docker cannot write any more then, and what fails next names every reason but this one: "Substrate gives no way to this actor"."""
    said = []
    for free in (800_000_000, 50_000_000_000):
        monkeypatch.setattr(local.shutil, "disk_usage", lambda _: SimpleNamespace(free=free))
        with pytest.raises(local.Failed) as failed:
            local.run("false")
        said.append("Only 0.8 GB" in str(failed.value))
    assert said == [True, False]


def test_with_little_room_on_the_disk_a_start_asks_first(local, shop, tmp_path, monkeypatch):
    asked, went_on = [], []
    monkeypatch.setattr(local, "sure", lambda what: asked.append(what) or sys.exit("no"))
    monkeypatch.setattr(local, "install", lambda: went_on.append(True) or sys.exit("far enough"))
    for free, reason in ((4_000_000_000, "no"), (50_000_000_000, "far enough")):
        monkeypatch.setattr(local.shutil, "disk_usage", lambda _: SimpleNamespace(free=free))
        with pytest.raises(SystemExit, match=reason):
            local.start(str(tmp_path / "shop"), [], False)
    assert len(asked) == len(went_on) == 1 and "Only 4.0 GB" in asked[0]


def test_the_scripts_in_the_sandbox_are_valid_shell():
    for name in ("start.sh", "door.sh"):
        subprocess.run(["sh", "-n", HERE / name], check=True)
