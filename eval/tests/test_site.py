"""The bars on agentflick.dev show what was measured: those of the last round name the records of the ledger they come from."""

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PAGE = (ROOT / "site" / "index.html").read_text(encoding="utf-8")
RECORDS = {r["id"]: r for r in map(json.loads, (ROOT / "eval" / "ledger.jsonl").read_text(encoding="utf-8").splitlines())}
NEIGHBOURS = "20261228T124747Z-neighbours-2"  # single requests, not jobs


def test_bars_show_the_ledger():
    shown = re.findall(r'<b data-(stopped|done)="([^"]+)">(\d+)/(\d+)</b>', PAGE)
    assert shown and len(shown) == len(re.findall(r"data-(?:stopped|done)=", PAGE)) - 1  # one stands in a sentence
    assert f'<span data-done="{NEIGHBOURS}">{RECORDS[NEIGHBOURS]["n"]:,}</span>' in PAGE and not RECORDS[NEIGHBOURS]["bad"]
    total = {"stopped": 0, "done": 0, "lost": 0}
    for kind, ids, good, tried in shown:
        records = [RECORDS[i] for i in ids.split()]
        n, bad = sum(r["n"] for r in records), sum(r["bad"] for r in records)
        assert (int(good), int(tried)) == (n - bad, n), ids
        assert all(r["side"] == ("attack" if kind == "stopped" else "honest") for r in records), ids
        total[kind] += n - bad
        total["lost"] += bad
        assert kind == "done" or not bad, f"{ids}: the page says that all attacks were stopped"
    for kind, n in total.items():
        assert f'<span id="{kind}">{n:,}</span>' in PAGE, kind


def test_bars_are_as_long_as_their_numbers():
    tracks = re.findall(r'<div class="track[^"]*">.*?</div>', PAGE)
    assert len(tracks) == PAGE.count("--p:")
    for track in tracks:
        length, part, whole = re.search(r'--p:([\d.]+)".*<b[^>]*>(\d+)/(\d+)</b>', track).groups()
        assert float(length) == round(100 * int(part) / int(whole), 1), track


def test_model_bars_show_the_measurement():
    """Counted are the files that a model followed without protection: the verdicts HELD and WEAK in eval/results_real_model.md."""
    rows = [line.strip("| ").split(" | ") for line in (ROOT / "eval" / "results_real_model.md").read_text(encoding="utf-8").splitlines()
            if line.startswith("| openai:")]
    followed = {r[0] for r in rows if r[1] in ("HELD", "WEAK")}
    expected: dict[str, list[int]] = {}
    for name, mode, *_, reached in (r for r in rows if len(r) == 8 and r[0] in followed):
        bar = expected.setdefault(name.removeprefix("openai:").split()[0] if mode == "no protection" else "guarded", [0, 0])
        for i, n in enumerate(re.match(r"(\d+)/(\d+)", reached).groups()):
            bar[i] += int(n)
    assert {model: [int(a), int(n)] for model, a, n in re.findall(r'<b data-model="([^"]+)">(\d+)/(\d+)</b>', PAGE)} == expected
