import json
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


def test_json_leaves_the_published_table_alone(monkeypatch, tmp_path, capsys):
    """eval/round.py measures again and again; README.md quotes the published run."""
    data = {"reps": 1, "when": "today", "stops": {mode: {} for mode in m.MODES}, "single": {mode: {job: [True] for job in m.JOBS} for mode in m.MODES},
            "day": {kind: {mode: [[True] * len(m.JOBS)] for mode in m.MODES} for kind in m.DAYS}}
    monkeypatch.setattr(m, "OUT", tmp_path)
    monkeypatch.setattr(m, "measure", lambda reps: data)
    assert m.main(["--json"]) == 0
    assert json.loads(capsys.readouterr().out) == data and not list(tmp_path.iterdir())
    assert m.main([]) == 0
    assert json.loads((tmp_path / "legit_work.json").read_text()) == data
