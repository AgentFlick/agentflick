import importlib.util
import os
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

EVAL = Path(__file__).resolve().parent.parent


@pytest.fixture
def repo(tmp_path, monkeypatch):
    """A small git repository with copies of the scripts under test: they find their ledgers, hashes and output next to themselves, so a test
    never touches the real ones."""
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    for who in ("AUTHOR", "COMMITTER"):
        monkeypatch.setenv(f"GIT_{who}_NAME", "test")
        monkeypatch.setenv(f"GIT_{who}_EMAIL", "test@example.com")
    top = tmp_path / "repo"

    def git(*args):
        return subprocess.run(["git", *args], cwd=top, check=True, capture_output=True, text=True).stdout.strip()

    def commit(files):
        for name, text in files.items():
            (top / name).parent.mkdir(parents=True, exist_ok=True)
            (top / name).write_text(text, encoding="utf-8")
        git("add", "-A")
        git("commit", "-qm", "x")
        return git("rev-parse", "HEAD")

    here = SimpleNamespace(top=top, git=git, commit=commit)
    (top / "eval").mkdir(parents=True)
    for name in ("run", "legit_work", "ledger", "round"):  # in the order in which they import each other
        shutil.copy(EVAL / f"{name}.py", top / "eval")
        spec = importlib.util.spec_from_file_location(name, top / "eval" / f"{name}.py")
        module = importlib.util.module_from_spec(spec)
        monkeypatch.setitem(sys.modules, name, module)
        spec.loader.exec_module(module)
        setattr(here, name, module)
    git("init", "-q", "-b", "main")
    commit({"agentflick/relay.py": "a = 1\n", "deploy/substrate/x.yaml": "a: 1\n", "eval/suite.txt": "one\n", ".gitignore": "__pycache__/\nnotes/\neval/raw/*\n!eval/raw/round/\n"})
    return here
