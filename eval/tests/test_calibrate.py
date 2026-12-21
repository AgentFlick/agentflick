"""eval/calibrate.py: the shipped threshold is where the sweep says it is; eval/load.py runs."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import calibrate  # noqa: E402
import load  # noqa: E402
from agentflick.relay.config import load_config  # noqa: E402


def test_sweep_trades_leaks_against_benign_cuts():
    rows = [[c.strip() for c in line.strip("|").split("|")] for line in calibrate.table(load_config(), 60)[2:]]
    pct = {r[0]: [int(c.rstrip("%")) for c in r[1:]] for r in rows}
    base64, benign = [pct[f"cut_at {c:g}"][1] for c in calibrate.CUTS], [pct[f"cut_at {c:g}"][4] for c in calibrate.CUTS]
    assert base64 == sorted(base64, reverse=True) and benign == sorted(benign, reverse=True)
    shipped = pct["cut_at 0.8"]
    assert shipped[1] > 3 * shipped[4]                       # catches base64 far more often than it cuts unrelated uploads
    assert pct["band 0.5-2"] == shipped                      # the default band is the configured one


def test_load_script_runs(capsys):
    assert load.main(mib=2, conns=20) == 0
    out = capsys.readouterr().out
    assert "| direct |" in out and "| strict |" in out
