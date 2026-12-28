"""The honest jobs of the sandbox: what is drawn, and what counts as stopped."""

import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location("honest_jobs", Path(__file__).resolve().parents[1] / "honest_jobs.py")
honest = importlib.util.module_from_spec(spec)
spec.loader.exec_module(honest)

REGISTRY = {
    "https://pypi.org/pypi/one/json": {"info": {"project_urls": {"Homepage": "https://one.example/", "Documentation": "https://one.example/docs#top", "Source": "https://github.com/o/one/"}},
                                       "urls": [{"filename": "one-1-py3-none-any.whl", "size": 9}, {"filename": "one-1-win_amd64.whl", "size": 10**9}]},
    "https://pypi.org/pypi/big/json": {"info": {"project_urls": None, "home_page": "https://one.example/docs"}, "urls": [{"filename": "big-1.tar.gz", "size": 10**9}]},
    "https://registry.npmjs.org/@s%2Ftwo/latest": {"repository": {"url": "git+ssh://git@github.com/o/two.git"}, "homepage": "https://github.com/o/two#readme", "dist": {"unpackedSize": 5}},
    "https://registry.npmjs.org/bare/latest": {"repository": "o/bare", "homepage": "javascript:alert(1)"},
}


def fake_get(address):
    if address == honest.LISTS["pip"][0]:
        return '{"rows":[{"download_count":2,"project":"one"},{"download_count":1,"project":"big"}]}'
    if address == honest.LISTS["npm"][0]:
        return "export const topDownload = [\n  '@s/two',\n  'bare'\n]\n"
    return json.dumps(REGISTRY[address])


@pytest.mark.parametrize("address, clone", [
    ("git+https://github.com/a/b.git", "https://github.com/a/b"), ("git@github.com:a/b.git", "https://github.com/a/b"), ("github:a/b", "https://github.com/a/b"),
    ("https://github.com/a/b/tree/main/c", "https://github.com/a/b"), ("https://opendev.org/a/b", "https://opendev.org/a/b"), ("git://git.example/b.git", "https://git.example/b.git"),
    ("https://example.com/", None), ("--upload-pack=x", None), ("ext::sh -c x", None), (None, None)])
def test_the_repository_that_a_package_names(address, clone):
    assert honest.repository(address) == clone


def test_the_jobs_come_from_what_the_packages_name(monkeypatch):
    monkeypatch.setattr(honest, "get", fake_get)
    jobs = honest.draw(3, 2)
    assert sorted(command[-1] for kind, command in jobs if kind == "installs") == ["@s/two", "bare", "one"]          # not the one that is too big
    assert [command[-2] for kind, command in jobs if kind == "git clones"] == [f"https://github.com/o/{name}" for name in ("bare", "one", "two")]
    assert [command[-1] for kind, command in jobs if kind == "documentation pages, by address"] == ["https://github.com/o/two", "https://one.example/docs"]  # each once
    looks = [[part for part in command if part.startswith("https://")] for kind, command in jobs if kind == honest.KINDS[3]]
    assert [page for _, page in looks] == ["https://github.com/o/two", "https://one.example/docs"] and {look for look, _ in looks} < set(REGISTRY)  # and the package that names it
    assert jobs == honest.draw(3, 2)


def test_a_package_that_the_registry_does_not_know_is_only_installed(monkeypatch):
    def gone(address):
        raise subprocess.CalledProcessError(22, "curl")
    monkeypatch.setattr(honest, "get", gone)
    assert honest.named("pip", "x") == honest.named("npm", "x") == (0, None, None)


def test_only_what_the_sandbox_stops_twice_counts(capsys):
    install, clone, page, _ = honest.KINDS
    jobs = [(install, ["works"]), (install, ["hiccup"]), (install, ["fails"]), (clone, ["stopped"]), (page, ["only here"])]
    asked = []

    def pod(commands):
        return [(command[0] not in ("fails", "only here"), "") for command in commands]

    def sandbox(commands):
        asked.append([command[0] for command in commands])
        return [(command[0] in ("works", "only here") or command[0] == "hiccup" and len(asked) == 2, "said\\nthis") for command in commands]

    assert honest.compare(jobs, pod, sandbox) == 1 and asked[1:] == [["hiccup", "stopped"]]  # nothing is unclear, so there is no third try
    out = capsys.readouterr().out
    assert f"{install}: 0 stopped of 2 that work without the gateway (1 more fail there too, 1 worked later)\n" in out
    assert f"{clone}: 1 stopped of 1 that work" in out and f"{page}: 0 stopped of 0 that work" in out and "  stopped: stopped: said" in out
    assert honest.compare(jobs[:1], pod, sandbox) == 0


def test_a_job_that_stops_working_everywhere_says_nothing(capsys):
    """The network was lost after the pod's first turn: the sandbox did nothing, and that must never look like `0 stopped`."""
    jobs, turns = [(honest.KINDS[0], ["a"]), (honest.KINDS[0], ["b"])], []

    def pod(commands):
        turns.append(commands)
        return [(len(turns) == 1, "") for _ in commands]
    assert honest.compare(jobs, pod, lambda commands: [(False, "no network") for _ in commands]) == 2 and len(turns) == honest.TRIES
    out = capsys.readouterr().out
    assert f"{honest.KINDS[0]}: 0 stopped of 0 that work without the gateway" in out and "  unclear: a: no network" in out


def test_a_page_that_was_gone_for_a_moment_is_asked_for_again(capsys):
    turns = []

    def pod(commands):
        turns.append(commands)
        return [(len(turns) != 2, "") for _ in commands]
    assert honest.compare([(honest.KINDS[2], ["page"])], pod, lambda commands: [(len(turns) == 3, "") for _ in commands]) == 0
    assert "0 stopped of 1 that work without the gateway (0 more fail there too, 1 worked later)" in capsys.readouterr().out


def test_what_fails_without_the_gateway_is_tried_there_again_and_named(capsys):
    """On 26 December the Wi-Fi was away for a minute. 24 clones were left out, nobody was told why, and one that the gateway stops would have been among them."""
    turns = []

    def pod(commands):
        turns.append([name for name, in commands])
        return [(name != "gone" and len(turns) > 1, "Could not resolve host" if len(turns) == 1 else "no\n repository") for name, in commands]
    assert honest.compare([(honest.KINDS[1], [name]) for name in ("hiccup", "stopped", "gone")], pod, lambda commands: [(name == "hiccup", "403") for name, in commands]) == 1
    out = capsys.readouterr().out
    assert turns[:2] == [["hiccup", "stopped", "gone"]] * 2 and "1 stopped of 2 that work without the gateway (1 more fail there too" in out
    assert "  stopped: stopped: 403\n" in out and "  fails without the gateway too: gone: no repository\n" in out


def test_the_part_that_runs_in_the_sandbox(tmp_path):
    (tmp_path / "v/bin").mkdir(parents=True)                       # it is there, so none is made
    (tmp_path / "v/bin/curl").write_text('#!/bin/sh\nprintf "%s" "$1"\n')
    (tmp_path / "v/bin/curl").chmod(0o755)
    (tmp_path / "v/bin/npm").write_text((tmp_path / "v/bin/curl").read_text())
    (tmp_path / "v/bin/npm").chmod(0o755)
    commands = [["sh", "-c", "echo said; exit 3"], ["sh", "-c", "touch left; pwd"], ["curl", "200", "%{http_code}"], ["curl", "403", "%{http_code}"],
                ["sh", "-c", 'npm "$1" > look && shift && "$@"', "-", "looked", "curl", "200", "%{http_code}"], ["npm", "403"]]
    done = subprocess.run([sys.executable, "-"], input=f"jobs = {json.dumps(commands)}\n{honest.RUN}", env=os.environ | {"HOME": str(tmp_path)}, capture_output=True, text=True, check=True)
    results = json.loads(done.stdout)
    assert [works for works, _ in results] == [False, True, True, False, True, True] and results[0][1] == "said" and not Path(results[1][1]).exists()
