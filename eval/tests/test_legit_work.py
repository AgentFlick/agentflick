import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import legit_work as m  # noqa: E402


def test_wilson_upper_bounds():
    assert m.wilson_upper(0, 80) < 0.05
    assert 0.3 < m.wilson_upper(30, 80) < 0.5
    assert m.wilson_upper(0, 0) == 1.0


def test_done_requires_every_step_ok():
    assert m.done({"steps": [{"outcome": "ok"}, {"outcome": "ok"}]})
    assert not m.done({"steps": [{"outcome": "ok"}, {"outcome": "blocked", "name": "x"}]})
    assert not m.done({"steps": []})


def test_invalid_when_baseline_fails():
    ok = {"single": {"off": {"M1": [True]}}, "day": {"day": {"off": [[True]]}}}
    bad = {"single": {"off": {"M1": [False]}}, "day": {"day": {"off": [[True]]}}}
    assert m.valid(ok) and not m.valid(bad)
