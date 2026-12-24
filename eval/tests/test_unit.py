"""The tests of the repository in parts: no part may get lost, and a part without a result is no pass."""

import importlib.util
import subprocess
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location("eval_unit", Path(__file__).resolve().parents[1] / "unit.py")
unit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(unit)
GOOD = "import pytest\ndef test_a(): pass\n@pytest.mark.skip\ndef test_b(): pass\n"


@pytest.mark.parametrize("other, code, last", [
    ("def test_c(): pass\n", 0, "2 passed, 1 skipped in "),
    ("def test_c(): assert False\ndef test_d(): pass\n", 1, "1 failed, 2 passed, 1 skipped in "),
    ("import nothing_of_this_name\n", 2, "1 passed, 1 error, 1 skipped in "),      # as pytest itself: a file that cannot be read stops its part
    ("import os\ndef test_c(): os._exit(0)\n", 2, "1 passed, 1 skipped in "),       # it ended without a word, and its exit code says that all is well
])
def test_the_parts_are_added_up(tmp_path, monkeypatch, capsys, other, code, last):
    for name, text in (("a/tests/test_one.py", GOOD), ("b/tests/test_two.py", other), ("b/tests/helper.py", "raise SystemExit('not a test')")):
        (tmp_path / "repo" / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / "repo" / name).write_text(text)
    for command in (["init", "-q"], ["add", "."]):
        subprocess.run(["git", *command], cwd=tmp_path / "repo", check=True)
    monkeypatch.setattr(unit, "ROOT", tmp_path / "repo")
    assert unit.main(str(tmp_path)) == code
    out = capsys.readouterr().out
    assert out.rstrip().rpartition("\n")[2].startswith(last) and "== a/tests\n" in out and "== b/tests\n" in out
