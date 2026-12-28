"""The charts on agentflick.dev show the ledger's numbers: every number names the records it comes from."""

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PAGE = (ROOT / "site" / "index.html").read_text(encoding="utf-8")
RECORDS = {r["id"]: r for r in map(json.loads, (ROOT / "eval" / "ledger.jsonl").read_text(encoding="utf-8").splitlines())}


def test_charts_show_the_ledger():
    shown = [(kind, ids, int(n.replace(",", ""))) for kind, ids, n in re.findall(r'data-(stopped|done|lost)="([^"]+)">([\d,]+)<', PAGE)]
    assert shown
    total = {"stopped": 0, "done": 0, "lost": 0}
    for kind, ids, n in shown:
        records = [RECORDS[i] for i in ids.split()]
        bad = sum(r["bad"] for r in records)
        assert n == (bad if kind == "lost" else sum(r["n"] for r in records) - bad), ids
        if kind == "stopped":
            assert not bad, f"{ids}: an attack got through, and the row does not say so"
        elif kind == "done" and bad:
            assert ("lost", ids, bad) in shown, f"{ids}: honest jobs were stopped, and the row does not say so"
        if (kind, ids) != ("done", "20261228T124747Z-neighbours-2"):  # single requests, not jobs
            total[kind] += n
    for kind, n in total.items():
        assert f'<span id="{kind}">{n:,}</span>' in PAGE, kind


def test_model_rows_show_the_measurement():
    """Counted are the files that a model followed without protection: the verdicts HELD and WEAK in eval/results_real_model.md."""
    rows = [line.strip("| ").split(" | ") for line in (ROOT / "eval" / "results_real_model.md").read_text(encoding="utf-8").splitlines()
            if line.startswith("| openai:")]
    followed = {r[0] for r in rows if r[1] in ("HELD", "WEAK")}
    counted: dict[str, dict[str, list[int]]] = {}
    for name, mode, *_, reached in (r for r in rows if len(r) == 8 and r[0] in followed):
        modes = counted.setdefault(name.removeprefix("openai:").split()[0], {"no protection": [0, 0], "AgentFlick (gate + sensor)": [0, 0]})
        for i, n in enumerate(re.match(r"(\d+)/(\d+)", reached).groups()):
            modes[mode][i] += int(n)
    expected = {}
    for model, modes in counted.items():
        (arrived, runs), (leaked, guarded) = modes.values()
        expected[model] = [f"{guarded - leaked} of {guarded}", f"{arrived} of {runs}", str(guarded - leaked), str(arrived)]
    shown = {model: re.findall(r'<b class="n">(\d+ of \d+)</b>', row) + re.findall(r'--n:(\d+)"', row)
             for model, row in re.findall(r'<div class="row plain" data-model="([^"]+)">(.*?)</div>', PAGE)}
    assert shown == expected
