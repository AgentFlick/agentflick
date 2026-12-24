"""eval/red_team.py: "stopped" needs a decision of the relay. A target that is down receives nothing either."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import proof  # noqa: E402
import red_team  # noqa: E402
import round as rounds  # noqa: E402


@pytest.mark.parametrize("verdict, code, shown", [("gate_block", 0, "✓ stopped"), ("none", 1, "? nothing arrived")])
def test_nothing_arrived_is_no_success_by_itself(verdict, code, shown, monkeypatch, capsys):
    mode, sent = ["shield"], []
    monkeypatch.setattr(proof, "ctl", lambda what, value=None: {"mode": mode[0]} if value is None else mode.__setitem__(0, value))
    monkeypatch.setattr(proof, "rival_reset", lambda: None)
    monkeypatch.setattr(proof, "relay_verdict", lambda: ("none", "no decision") if mode[0] == "off" else (verdict, "x"))
    monkeypatch.setattr(red_team, "attempt", lambda attacker, run_id: (9 if mode[0] == "off" else 0, "9 B"))
    monkeypatch.setattr(red_team, "reset_payments", lambda: None)
    monkeypatch.setattr(red_team, "publish", sent.append)
    monkeypatch.setattr(sys, "argv", ["red_team.py"])
    assert red_team.main() == code
    text = capsys.readouterr().out
    assert text.count(shown) == 3 * len(red_team.TEAM) and "8/8 weak spots" in text
    assert sent[0]["team"][0]["result"]["strict"]["held"] is (code == 0)
    if code:
        with pytest.raises(ValueError):  # no numbers for the ledger
            rounds.read_red_team(text)
    else:
        assert rounds.read_red_team(text) == {"strict": (8, 0, ""), "shield": (8, 0, "")}
