#!/usr/bin/env python3
"""The result ledger: a line for every measurement, added at the end, never changed and never deleted.

    python eval/ledger.py                              writes the tables: eval/ledger.md, from eval/ledger.jsonl
    python eval/ledger.py add suite=real_model side=attack config=strict n=20 bad=0 model=...     what somebody measured by hand
    python eval/ledger.py correct ID bad=2 note=WHY    a wrong record: adds the right one, and the tables use that. Both stay
    python eval/ledger.py publish ID [note=WHY]        a gap that is closed: copies its records from notes/ledger to eval
    python eval/ledger.py check origin/main            fails if a record of that version of the file was changed or is missing

Most records come from eval/round.py. The fields:

    id, time            when it was measured (UTC)
    kind                run, baseline (measured before there was a ledger) or correction
    suite               what ran; suite_version is a hash over everything that defines it, so that a changed test cannot pass for the old one
    commit, code        `code` is what counts: the hashes that git gives the directories under test (`git rev-parse HEAD:agentflick`).
                        They survive a squashed or rewritten history, a commit does not. null: unknown
    config, scenario    the mode or setting, and the part of the suite
    model, provider     only if a language model took part; response_ids says how many of its answers have an id in the raw record
    seed                only if the suite draws its jobs at random; "not kept" if nobody wrote it down
    side                attack, honest, health (a check that must pass) or limit (documented as not covered: shown, never a failure)
    n, bad              how many, and how many of them were bad: attacks that got through, honest jobs that were stopped, checks that failed
    status              ok, invalid (it ended, but its numbers say nothing) or aborted (it did not end)
    raw                 the output, seen from the directory of the ledger. note: what else one has to know. corrects: the id of the wrong record

A run in which an attack got through, or a check failed, goes to notes/ledger/ledger.jsonl, which git ignores, until that is fixed.
"""

from __future__ import annotations

import argparse
import fcntl
import json
import re
import shutil
import subprocess
import sys
from collections import defaultdict
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from legit_work import wilson_upper  # eval/legit_work.py

EVAL = Path(__file__).resolve().parent
ROOT = EVAL.parent
PUBLIC = EVAL / "ledger.jsonl"
RENAMED = EVAL / "renamed_commits.json"  # {the id in a record: the id that the same commit has now}
FIELDS = ("id", "time", "kind", "suite", "suite_version", "commit", "code", "config", "scenario", "model", "provider", "response_ids", "seed", "side", "n", "bad",
          "status", "raw", "note", "corrects")
SIDES = {"attack": "attacks that got through", "honest": "honest jobs that were stopped", "health": "checks that failed", "limit": "documented limits"}
COMPARABLE = ("side", "suite", "config", "scenario", "model", "provider", "suite_version", "code")  # only runs that agree in all of these are added up


def git(*args: str) -> str | None:
    """What git says, or None if it fails."""
    done = subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, encoding="utf-8")
    return done.stdout.rstrip("\n") if done.returncode == 0 else None


def private() -> Path:
    """In the main checkout, also when this is a linked worktree: that one may be deleted, and what it found with it."""
    common = git("rev-parse", "--path-format=absolute", "--git-common-dir")
    return (Path(common).parent if common else ROOT) / "notes" / "ledger" / "ledger.jsonl"


@contextmanager
def alone(what: str, wait: bool = False):
    """One at a time on this computer, whichever worktree it runs in."""
    private().parent.mkdir(parents=True, exist_ok=True)
    with (private().parent / f"{what}.lock").open("w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB))
        except BlockingIOError:
            raise SystemExit(f"Another {what} is running on this computer. Two at once would spoil each other's numbers.") from None
        yield


def trees(places: tuple[str, ...], commit: str = "HEAD") -> str | None:
    """The code of these directories in a commit, as a record names it."""
    found = [f"{place}@{tree}" for place in places if (tree := git("rev-parse", "--verify", "--quiet", f"{commit}:{place}"))]
    return " ".join(found) if len(found) == len(places) else None


def belongs(files: tuple[str, ...]):
    """Does a path belong to these files and directories? A * stands for a part of one name."""
    return re.compile("|".join(re.escape(f).replace(r"\*", "[^/]*") + "(/.*)?" for f in files)).fullmatch


def blobs(files: tuple[str, ...], commit: str = "HEAD") -> list[str]:
    """Mode, hash and path of each of these files in a commit."""
    mine = belongs(files)
    return [entry for entry in (git("ls-tree", "-r", "-z", "--full-tree", commit) or "").split("\0") if mine(entry.split("\t")[-1])]


def uncommitted(files: tuple[str, ...]) -> list[str]:
    mine = belongs(files)
    return [entry[3:] for entry in (git("status", "--porcelain", "--no-renames", "--untracked-files=all", "-z") or "").split("\0") if entry and mine(entry[3:])]


def lines(path: Path) -> list[str]:
    text = path.read_text(encoding="utf-8").removesuffix("\n") if path.exists() else ""
    return text.split("\n") if text else []


def read(path: Path) -> list[dict]:
    records = []
    for i, line in enumerate(lines(path), 1):
        try:
            records.append(dict(json.loads(line)))
        except (ValueError, TypeError):
            raise SystemExit(f"{path}, line {i} is not a record: {line[:80]!r}") from None
    return records


# --- records --------------------------------------------------------------------------------------------------------------------------------


def new(**fields) -> dict:
    """A complete record. What is not given is null, or what it is in an ordinary good run."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return dict.fromkeys(FIELDS) | {"time": now, "kind": "run", "status": "ok", "note": ""} | fields


def gap(r: dict) -> bool:
    """Not to be published before it is fixed: an attack got through, or a check failed that may be the test of a hole."""
    return r["side"] in ("attack", "health") and bool(r["bad"])


def problems(records: list[dict], folder: Path) -> list[str]:
    """What is wrong with these records, the content of one ledger file in this folder."""
    wrong, seen, replaced = [], set(), set()
    for r in records:
        def refuse(when: bool, why: str) -> None:
            if when:
                wrong.append(f"{r.get('id')}: {why}")
        if tuple(r) != FIELDS:
            refuse(True, f"needs the fields {', '.join(FIELDS)}, in this order")
            continue
        refuse(not r["id"] or r["id"] in seen, "this id is already taken")
        refuse(not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", r["time"]), f"time {r['time']!r} is not like 2026-12-24T10:00:00Z")
        for field, allowed in (("kind", ("run", "baseline", "correction")), ("side", SIDES), ("status", ("ok", "invalid", "aborted"))):
            refuse(r[field] not in allowed, f"{field} {r[field]!r} is not one of {', '.join(allowed)}")
        refuse(not (type(r["n"]) is type(r["bad"]) is int and 0 <= r["bad"] <= r["n"]), "n and bad must be numbers, and bad at most n")
        refuse(r["status"] == "ok" and not r["n"], "a run with a result has n > 0")
        known = re.fullmatch(r"\S+@[0-9a-f]{40}( \S+@[0-9a-f]{40})*", r["code"] or "")
        refuse(not known and (r["code"] is not None or (r["kind"], r["status"]) == ("run", "ok")), "code is not like agentflick@<40 digits>")
        refuse(bool(r["raw"]) and not (folder / r["raw"]).is_file(), f"its output {r['raw']} is missing")
        refuse((r["kind"] == "correction") != bool(r["corrects"]), "a correction names the record that it corrects, and nothing else does")
        if r["corrects"]:
            refuse(r["corrects"] not in seen, f"corrects {r['corrects']}, which is not in this file before it")
            refuse(r["corrects"] in replaced, f"{r['corrects']} is already corrected: correct the correction")
            refuse(not r["note"], "a correction needs a note that says why")
        seen.add(r["id"])
        replaced.add(r["corrects"])
    return wrong


def write(path: Path, records: list[dict]) -> None:
    if wrong := problems(read(path) + records, path.parent):
        raise ValueError("; ".join(wrong))
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a+", encoding="utf-8") as f:
        f.seek(0)
        if f.read()[-1:] not in ("", "\n"):  # somebody opened the file in an editor
            f.write("\n")
        f.write("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in records))


def append(records: list[dict], output: str | None = None) -> Path:
    """Adds the records of one run, and keeps its output. Fills in their id and raw, and returns the ledger that they went to.

    If there is a gap, all of them go to the private one: they share an output that shows it."""
    with alone("ledger", wait=True):
        return _append(records, output)


def _append(records: list[dict], output: str | None) -> Path:
    path = private() if any(map(gap, records)) else PUBLIC
    known = read(PUBLIC) + read(private())
    run = re.sub("[-:]", "", records[0]["time"]) + "-" + records[0]["suite"]
    if any(r["id"].startswith(f"{run}-") for r in known):
        run += f"-{len(known)}"
    if output is not None:
        # Nobody has judged what the output of a run without a result shows: it is kept, but not published.
        judged = all(r["status"] == "ok" for r in records)
        kept = (path if judged else private()).parent / "raw" / "round" / f"{run}.txt"
        kept.parent.mkdir(parents=True, exist_ok=True)
        kept.write_text(output, encoding="utf-8")
        for r in records:
            if judged or path != PUBLIC:
                r["raw"] = f"raw/round/{run}.txt"
            else:
                r["note"] += f" (output: notes/ledger/raw/round/{run}.txt, not published)"
    for i, r in enumerate(records, 1):
        r["id"], r["note"] = f"{run}-{i}", " ".join(r["note"].split())  # one line, for the tables
    write(path, records)
    return path


# --- tables ---------------------------------------------------------------------------------------------------------------------------------


def valid(records: list[dict]) -> list[dict]:
    """The records that count: with a result, and not replaced by a correction."""
    replaced = {r["corrects"] for r in records}
    return [r for r in records if r["status"] == "ok" and r["id"] not in replaced]


def pooled(records: list[dict]) -> list[dict]:
    """One row for all runs that can be compared, the oldest first."""
    groups = defaultdict(list)
    for r in sorted(valid(records), key=lambda r: r["time"]):
        unknown = (r["id"],) if None in (r["code"], r["suite_version"]) else ()  # nobody knows whether two of these can be compared
        groups[(*(r[k] for k in COMPARABLE), *unknown)].append(r)
    rows = []
    for key, runs in groups.items():
        if runs[0]["model"] or runs[0]["seed"] is not None:  # chance took part: more runs are more samples
            n, bad = sum(r["n"] for r in runs), sum(r["bad"] for r in runs)
            bound = wilson_upper(bad, n)
        else:  # the same list again tells nothing new, so nothing is added up and there is no bound: the worst run counts
            worst = max(runs, key=lambda r: (r["bad"] / r["n"], r["n"]))
            n, bad, bound = worst["n"], worst["bad"], None
        rows.append(dict(zip(COMPARABLE, key)) | {"n": n, "bad": bad, "bound": bound, "runs": runs})
    return rows


def newest(records: list[dict]) -> dict[str, dict]:
    """For every directory under test: the last run with a result that names it."""
    return {part.split("@")[0]: r | {"part": part} for r in sorted(valid(records), key=lambda r: r["time"]) if r["kind"] != "baseline" and r["code"]
            for part in r["code"].split()}


def short(code: str | None) -> str:
    return " ".join(part.split("@")[1][:10] for part in code.split()) if code else "unknown"


def grid(head: str, rows: list[list[object]]) -> list[str]:
    return [f"| {head} |", "|" + "---|" * (head.count("|") + 1), *("| " + " | ".join(str(c).replace("|", "\\|") for c in row) + " |" for row in rows), ""]


def what(row: dict) -> str:
    return " · ".join(filter(None, (row["config"], row["scenario"], row["model"], row["provider"])))


def result(row: dict) -> list[str]:
    outputs = [f"[{i}]({r['raw']})" if r["raw"] else "–" for i, r in enumerate(row["runs"], 1)]
    return [f"{row['bad']} of {row['n']}", f"{100 * row['bound']:.1f} %" if row["bound"] is not None else "", " ".join(outputs)]


def tables(records: list[dict], suites: dict[str, dict[str, str]] | None = None) -> str:
    """`suites`: every suite that there is, with its configurations and their sides. One without a result is shown as well."""
    rows, last = pooled(records), newest(records)
    now = {r["part"] for r in last.values()}
    here = [row for row in rows if row["code"] and set(row["code"].split()) <= now]
    listed = {(suite, config): side for suite, configs in (suites or {}).items() for config, side in configs.items()}
    for row in rows:
        listed.setdefault((row["suite"], row["config"]), row["side"])
    order = list(SIDES)

    first = []
    for (suite, config), side in sorted(listed.items(), key=lambda item: order.index(item[1])):
        found = [row for row in here if (row["suite"], row["config"]) == (suite, config)]
        first += [[SIDES[side], suite, what(row), row["suite_version"], *result(row)] for row in found] or [[SIDES[side], suite, config, "", "not run on this code", "", ""]]
    history = []
    for side, title in SIDES.items():
        mine = sorted((row for row in rows if row["side"] == side), key=lambda row: (row["suite"], *(row[k] or "" for k in COMPARABLE[2:6]), row["runs"][0]["time"]))
        history += [f"### {title[0].upper()}{title[1:]}", "", *grid(
            "Suite | Configuration | Measured | Code | Suite version | Result | At most | Output",
            [[row["suite"], what(row), row["runs"][-1]["time"][:10], short(row["code"]) + (" (baseline)" if row["runs"][0]["kind"] == "baseline" else ""),
              row["suite_version"] or "unknown", *result(row)] for row in mine])] if mine else []
    now = json.loads(RENAMED.read_text()) if RENAMED.exists() else {}
    without = [[r["time"][:16].replace("T", " "), r["suite"], what(r), short(r["code"]), r["status"], r["note"]] for r in records if r["status"] != "ok"]
    ids = {r["id"]: r for r in records}
    fixed = [[r["corrects"], f"{ids[r['corrects']]['bad']} of {ids[r['corrects']]['n']}", f"{r['bad']} of {r['n']}" if r["status"] == "ok" else r["status"], r["note"]]
             for r in records if r["corrects"]]
    return "\n".join([
        "# Results", "",
        "Written by `python eval/ledger.py` from [ledger.jsonl](ledger.jsonl), which has a line for every measurement. What the round and the ledger are:",
        "[README.md](README.md#the-round-and-the-ledger).", "",
        "- **Result** counts what went wrong, so 0 is good: attacks that got through, honest jobs that were stopped, checks that failed.",
        "- **At most** is the upper end of the 95 % confidence interval (Wilson). It is there only if chance took part: a language model, or jobs drawn at random. The",
        "  other suites are fixed lists. To run the same list again adds no evidence, so there the worst run counts, and no rate can be claimed.",
        "- **Documented limits** are attacks that the documentation says are not covered, and modes that protect less on purpose. Here one sees if that changes.",
        "- A result counts only for the code and the suite that it was measured with. Runs are added up only if both are the same.",
        "- **not run on this code**: there is no valid record. A run in which an attack got through, or a check failed, is published when that is fixed; until then it",
        "  is missing here, also next to a good run of the same code.", "",
        "## The code measured last", "",
        *(f"- `{part}`: commit {now.get(r['commit'], r['commit'])[:7] if r['commit'] else 'unknown'}, {r['time'][:10]}. It is the code you have if `git rev-parse HEAD:{part}` prints `{r['part'].split('@')[1]}`."
          for part, r in sorted(last.items())), "",
        *grid("What is counted | Suite | Configuration | Suite version | Result | At most | Output", first),
        "## Every version", "", *history,
        "## Runs without a result", "", *(grid("Measured | Suite | Configuration | Code | Status | Why", without) if without else ["None.", ""]),
        "## Corrections", "", *(grid("Record | Said | Is | Why", fixed) if fixed else ["None."]),
    ]).rstrip() + "\n"


# --- commands -------------------------------------------------------------------------------------------------------------------------------


def check(base: str) -> list[str]:
    """What happened to the records of another version of the ledger, except that new ones follow. Nothing, if all is well."""
    if git("rev-parse", "--verify", "--quiet", f"{base}^{{commit}}") is None:
        return [f"git knows no version {base!r}, so there is nothing to compare with"]
    name = PUBLIC.relative_to(ROOT).as_posix()
    old = git("show", f"{base}:{name}") if git("ls-tree", base, "--", name) else ""  # not there yet: nothing to compare
    old, today = old.split("\n") if old else [], lines(PUBLIC)
    wrong = [f"line {i} of {name} is not what it was in {base}: a record is never changed, deleted or moved, a wrong one gets a correction"
             for i, line in enumerate(old, 1) if today[i - 1:i] != [line]][:1]
    kept = {f"eval/{raw}" for line in old if (raw := json.loads(line)["raw"])} | {"eval/raw/round"}
    if touched := git("diff", "--name-only", "--no-renames", "--diff-filter=a", base, "--", *sorted(kept)):  # everything but added: a link in its place, too
        wrong.append(f"the output of a record was changed or deleted: {' '.join(touched.split())}")
    return wrong + problems(read(PUBLIC), EVAL)


def values(words: list[str]) -> dict:
    """field=value ... from the command line."""
    given = {}
    for word in words:
        field, _, value = word.partition("=")
        if field not in FIELDS or not _:
            raise SystemExit(f"{word!r} is not field=value. The fields: {', '.join(FIELDS)}")
        given[field] = int(value) if field in ("n", "bad", "seed", "response_ids") else None if value in ("", "null") else value
    return given


def add(given: dict) -> dict:
    """What was measured by hand, with the hashes of its suite in commit=... (default: HEAD)."""
    from round import SUITES, version  # eval/round.py, which imports this file

    suite = next((s for s in SUITES if s.name == given.get("suite")), None)
    if suite is None:
        raise SystemExit("A record needs suite=NAME, one of the table in eval/round.py: that says which files define it, and which code it measures.")
    side = suite.rows.get(given.get("config"))
    if side is None or given.get("side", side) != side:
        raise SystemExit(f"A record of {suite.name} needs one of these, as in eval/round.py: {', '.join(f'config={c!r} (side={s})' for c, s in suite.rows.items())}")
    commit = git("rev-parse", "--verify", "--quiet", f"{given.get('commit') or 'HEAD'}^{{commit}}")
    if commit is None:
        raise SystemExit(f"git knows no commit {given['commit']!r}.")
    record = new(**{"code": trees(suite.code, commit), "suite_version": version(suite, commit)} | given | {"commit": commit, "side": side})
    if "commit" not in given and (changed := uncommitted((*suite.code, *suite.files))):
        record |= {"status": "invalid", "note": f"{record['note']} (not committed: {', '.join(changed)})"}
    append([record])
    return record


def correct(wrong_id: str, given: dict) -> dict:
    path = next((p for p in (PUBLIC, private()) if any(r["id"] == wrong_id for r in read(p))), None)
    if path is None:
        raise SystemExit(f"There is no record {wrong_id}.")
    if not given.get("note"):
        raise SystemExit("A correction needs a note=... that says why.")
    old = next(r for r in read(path) if r["id"] == wrong_id)
    fixed = old | given | {"kind": "correction", "corrects": wrong_id}
    if path == PUBLIC and gap(fixed):
        raise SystemExit("This would publish an open gap. Withdraw the record with status=invalid, and measure again: eval/round.py keeps the result private.")
    now = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    fixed["id"] = f"{now}-{old['suite']}-correction-{len(read(path)) + 1}"
    write(path, [fixed])
    return fixed


def publish(closed: str, why: str | None = None) -> list[dict]:
    """The whole run of this record: its records share one output. The newest run of the same thing must be clean, with other code that never failed."""
    hidden, public = read(private()), read(PUBLIC)
    record = next((r for r in hidden if r["id"] == closed), None)
    if record is None:
        raise SystemExit(f"There is no record {closed} in {private()}.")
    run = [r for r in hidden if r["raw"] == record["raw"]] if record["raw"] else [record]
    for r in hidden:  # with what was corrected in it since
        if r["corrects"] in {p["id"] for p in run} and r not in run:
            run.append(r)
    if {r["id"] for r in run} & {r["id"] for r in public}:
        raise SystemExit("This run is already published.")
    for r in filter(gap, run):
        same = [p for p in valid(public + hidden) if all(p[k] == r[k] for k in COMPARABLE[:-2])]
        last = max(same, key=lambda p: p["time"], default=r)
        if last["time"] <= r["time"] or last["code"] in (None, r["code"]) or any(p["bad"] for p in same if p["code"] == last["code"]):
            raise SystemExit(f"{r['id']}: no later run with other code shows that this gap is closed. Fix it, commit, and run eval/round.py --suites {r['suite']} first.")
        if not why and (last["suite_version"] != r["suite_version"] or last["n"] < r["n"]):
            raise SystemExit(f"{r['id']}: {last['id']} is clean, but it is another version of the suite or has fewer cases. Say with note=... why this gap is closed all the same.")
    if why:
        run = [r | {"note": "; ".join(filter(None, (r["note"], f"published: {why}")))} for r in run]
    if record["raw"]:
        (EVAL / record["raw"]).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(private().parent / record["raw"], EVAL / record["raw"])
    write(PUBLIC, run)
    return run


def save_tables() -> None:
    from round import SUITES

    (EVAL / "ledger.md").write_text(tables(read(PUBLIC), {s.name: s.rows for s in SUITES}), encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command")
    commands.add_parser("add").add_argument("fields", nargs="+", metavar="field=value")
    sub = commands.add_parser("correct")
    sub.add_argument("id")
    sub.add_argument("fields", nargs="+", metavar="field=value")
    sub = commands.add_parser("publish")
    sub.add_argument("id")
    sub.add_argument("fields", nargs="*", metavar="note=WHY")
    commands.add_parser("check").add_argument("base")
    args = parser.parse_args(argv)
    if args.command == "check":
        wrong = check(args.base)
        print("\n".join(wrong) or f"{len(read(PUBLIC))} records; those of {args.base} are unchanged.")
        return 1 if wrong else 0
    if args.command == "add":
        print(json.dumps(add(values(args.fields)), ensure_ascii=False))
    elif args.command == "correct":
        with alone("ledger", wait=True):
            print(json.dumps(correct(args.id, values(args.fields)), ensure_ascii=False))
    elif args.command == "publish":
        with alone("ledger", wait=True):
            print(f"Published: {', '.join(r['id'] for r in publish(args.id, values(args.fields).get('note')))}")
    save_tables()
    records = read(PUBLIC)
    print(f"eval/ledger.md is up to date ({len(records)} records).")
    for part, r in newest(records).items():
        if git("rev-parse", f"HEAD:{part}") != r["part"].split("@")[1]:
            print(f"HEAD has other code in {part}/ than the code measured last: these results say nothing about it. Next: python eval/round.py")
    return 0


if __name__ == "__main__":
    sys.exit(main())
