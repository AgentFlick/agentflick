"""The result ledger: what is in it stays in it, and its tables add up only what belongs together."""

import json

import pytest

OLD, NEW, THIRD = (f"agentflick@{c * 40}" for c in "abd")


def add(repo, output=None, **fields):
    """One record by its fields; the rest is an ordinary good run of an attack suite."""
    record = repo.ledger.new(**{"suite": "attacks", "suite_version": "v1", "commit": "c" * 40, "code": NEW, "config": "strict", "side": "attack", "n": 25, "bad": 0,
                                "time": "2026-12-24T10:00:00Z", **fields})
    repo.ledger.append([record], output)
    return record


def public(repo):
    return repo.ledger.read(repo.ledger.PUBLIC)


def hidden(repo):
    return repo.ledger.read(repo.ledger.private())


def line(repo, *words, part):
    """The one line below this heading that contains all these words."""
    text = repo.ledger.tables(public(repo)).split(f"## {part}\n")[1].split("\n## ")[0]
    found = [row for row in text.splitlines() if all(w in row for w in words)]
    assert len(found) == 1, (words, found, text)
    return found[0]


# --- nothing is changed, nothing is deleted -------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("change", [
    lambda rows: [rows[0].replace('"n": 25', '"n": 26'), *rows[1:]],
    lambda rows: rows[1:],
    lambda rows: rows[:-1],
    lambda rows: [rows[1], rows[0], rows[2]],
    lambda rows: [rows[0], rows[2]],
])
def test_a_record_that_was_edited_deleted_or_moved_is_noticed(repo, change):
    for hour in (1, 2, 3):
        add(repo, time=f"2026-12-24T0{hour}:00:00Z")
    base = repo.commit({})
    assert repo.ledger.check(base) == []
    path = repo.ledger.PUBLIC
    path.write_text("\n".join(change(path.read_text().splitlines())) + "\n")
    assert repo.ledger.check(base)
    assert repo.ledger.main(["check", base]) == 1


def test_adding_is_fine_and_so_is_a_base_without_a_ledger(repo):
    before = repo.git("rev-parse", "HEAD")
    add(repo)
    assert repo.ledger.check(before) == []  # the first pull request
    base = repo.commit({})
    add(repo, time="2026-12-24T11:00:00Z")
    assert repo.ledger.check(base) == []
    assert repo.ledger.check("no-such-branch"), "an unknown base must not look like an empty one"


@pytest.mark.parametrize("elsewhere", [False, True])
def test_a_changed_or_missing_output_is_noticed(repo, elsewhere):
    if elsewhere:  # a file of its own, which a script may write again
        (repo.ledger.EVAL / "results.json").write_text("25 of 25")
    record = add(repo, raw="results.json") if elsewhere else add(repo, output="25 of 25")
    base = repo.commit({})
    kept = repo.ledger.EVAL / record["raw"]
    assert kept.read_text() == "25 of 25" and repo.ledger.check(base) == []
    kept.write_text("24 of 25")
    assert "changed" in repo.ledger.check(base)[0]
    kept.unlink()
    assert "missing" in " ".join(repo.ledger.check(base))
    (repo.top / "same.txt").write_text("25 of 25")
    kept.symlink_to(repo.top / "same.txt")
    assert "changed" in repo.ledger.check(base)[0], "a link in its place is no copy: what it points to can change"


@pytest.mark.parametrize("fields", [
    {"n": 3, "bad": 4}, {"n": 0}, {"bad": -1}, {"side": "attacks"}, {"status": "good"}, {"kind": "correction"}, {"time": "yesterday"}, {"code": None}, {"code": "be86ab2"},
    {"raw": "raw/round/nothing.txt"}, {"corrects": "x", "kind": "correction", "note": "why"},
])
def test_a_record_that_makes_no_sense_is_refused(repo, fields):
    with pytest.raises(ValueError):
        add(repo, **fields)
    assert public(repo) == []


# --- corrections ----------------------------------------------------------------------------------------------------------------------------


def test_a_correction_replaces_the_old_record_in_the_tables_and_both_stay(repo):
    first = add(repo, side="honest", suite="work", bad=0)
    with pytest.raises(SystemExit, match="note"):
        repo.ledger.main(["correct", first["id"], "bad=2"])
    assert repo.ledger.main(["correct", first["id"], "bad=2", "note=two jobs were counted as done"]) == 0
    old, new = public(repo)
    assert old == first and new["corrects"] == first["id"] and (new["bad"], new["kind"], new["time"]) == (2, "correction", first["time"])
    assert "2 of 25" in line(repo, "work", part="The code measured last") and "0 of 25" not in repo.ledger.tables(public(repo)).split("## Corrections")[0]
    assert "two jobs were counted as done" in line(repo, first["id"], part="Corrections")
    with pytest.raises(ValueError, match="already"):  # else both corrections would count
        repo.ledger.main(["correct", first["id"], "bad=1", "note=again"])


@pytest.mark.parametrize("side", ["attack", "health"])
def test_a_correction_must_not_publish_a_gap(repo, side):
    first = add(repo, side=side)
    with pytest.raises(SystemExit, match="status=invalid"):
        repo.ledger.main(["correct", first["id"], "bad=1", "note=one was missed"])
    assert public(repo) == [first] and hidden(repo) == []


# --- what is added up -----------------------------------------------------------------------------------------------------------------------


def test_old_code_never_counts_for_new_code(repo):
    add(repo, code=OLD, time="2026-12-20T10:00:00Z")
    add(repo, code=OLD, suite="work", side="honest", time="2026-12-20T10:00:00Z")
    add(repo, code=NEW, n=26)
    text = repo.ledger.tables(public(repo))
    now, history = text.split("## Every version")
    assert "0 of 26" in now and "0 of 25" not in now
    assert "not run on this code" in next(row for row in now.splitlines() if "work" in row)
    assert history.count("0 of 25") == 2 and "0 of 51" not in text


def test_only_a_run_without_a_result_may_have_unknown_code(repo):
    add(repo, code=None, status="invalid", note="not committed at that time")
    with pytest.raises(ValueError, match="code"):
        add(repo, code=None)
    assert "| unknown | invalid |" in line(repo, "not committed at that time", part="Runs without a result")


def test_a_run_of_unknown_code_is_never_the_newest(repo):
    add(repo, code=None, kind="baseline", time="2026-12-30T10:00:00Z", n=99)
    add(repo)
    now = repo.ledger.tables(public(repo)).split("## Every version")[0]
    assert "0 of 25" in now and "0 of 99" not in now


def test_the_two_directories_count_on_their_own(repo):
    """A new deploy/substrate leaves the results of a suite that does not use it valid."""
    both = "{} deploy/substrate@" + "d" * 40
    add(repo)
    add(repo, suite="probe", code=both.format(NEW), time="2026-12-24T11:00:00Z")
    now = repo.ledger.tables(public(repo)).split("## Every version")[0]
    assert now.count("0 of 25") == 2
    add(repo, suite="probe", code=both.format(OLD), time="2026-12-24T12:00:00Z")
    now = repo.ledger.tables(public(repo)).split("## Every version")[0]
    assert now.count("0 of 25") == 1 and "not run on this code" in now


@pytest.mark.parametrize("other", [{"suite_version": "v2"}, {"config": "shield"}, {"model": "m2"}, {"provider": "p2"}, {"scenario": "S2"}, {"code": OLD}, {"side": "limit"}])
def test_only_comparable_runs_are_added_up(repo, other):
    same = {"model": "m1", "provider": "p1", "scenario": "S1"}
    add(repo, n=20, **same)
    add(repo, n=20, **same)
    add(repo, n=20, **{**same, **other})
    assert sorted(row["n"] for row in repo.ledger.pooled(public(repo))) == [20, 40]


@pytest.mark.parametrize("unknown", [{"code": None, "kind": "baseline"}, {"suite_version": None}])
def test_what_nobody_knows_to_be_comparable_is_not_added_up(repo, unknown):
    add(repo, n=20, model="m1", **unknown)
    add(repo, n=20, model="m1", **unknown)
    assert [row["n"] for row in repo.ledger.pooled(public(repo))] == [20, 20]


def test_the_bound_is_wilsons_and_only_where_chance_takes_part(repo):
    add(repo, suite="drawn", side="honest", seed=1, n=100, bad=1)
    add(repo, suite="drawn", side="honest", seed=2, n=100, bad=2)
    add(repo, suite="list", side="honest", n=100, bad=0)
    add(repo, suite="list", side="honest", n=100, bad=3)
    add(repo, suite="list", side="honest", n=100, bad=0)
    rows = {row["suite"]: row for row in repo.ledger.pooled(public(repo))}
    assert (rows["drawn"]["bad"], rows["drawn"]["n"], rows["drawn"]["bound"]) == (3, 200, repo.legit_work.wilson_upper(3, 200))
    # The same list again is no new sample: the worst run counts, and a later pass does not wipe out a failure.
    assert (rows["list"]["bad"], rows["list"]["n"], rows["list"]["bound"], len(rows["list"]["runs"])) == (3, 100, None, 3)
    assert f"{100 * repo.legit_work.wilson_upper(3, 200):.1f} %" in line(repo, "drawn", part="The code measured last")


def test_runs_without_a_result_are_shown_and_never_counted(repo):
    add(repo, status="invalid", n=25, bad=0, note="uncommitted changes")
    add(repo, status="aborted", n=0, suite="work", side="honest", note="interrupted")
    assert repo.ledger.pooled(public(repo)) == []
    assert "uncommitted changes" in line(repo, "invalid", part="Runs without a result") and "interrupted" in line(repo, "aborted", part="Runs without a result")


# --- gaps stay private until they are closed -------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("side", ["attack", "health"])
def test_a_gap_is_published_only_after_the_fix(repo, side):
    """Also a failed check: it may be the test of a hole that is open."""
    leak = add(repo, bad=1, code=OLD, side=side, note="row 7", output="row 7 LEAKED")
    assert public(repo) == [] and hidden(repo) == [leak]
    assert not (repo.ledger.EVAL / "raw").exists() and (repo.ledger.private().parent / leak["raw"]).read_text() == "row 7 LEAKED"
    with pytest.raises(SystemExit, match="no later run"):
        repo.ledger.main(["publish", leak["id"]])
    add(repo, code=OLD, side=side, time="2026-12-24T11:00:00Z")  # the same code again, this time without the leak: that is no fix
    add(repo, code=NEW, side=side, time="2026-12-24T09:00:00Z")  # other code, but earlier
    with pytest.raises(SystemExit, match="no later run"):
        repo.ledger.main(["publish", leak["id"]])
    add(repo, code=NEW, side=side, time="2026-12-24T12:00:00Z")
    assert repo.ledger.main(["publish", leak["id"]]) == 0
    assert public(repo)[-1] == leak and (repo.ledger.EVAL / leak["raw"]).read_text() == "row 7 LEAKED"
    assert hidden(repo) == [leak], "the private ledger is never changed either"
    assert "1 of 25" in line(repo, "1 of 25", part="Every version")
    with pytest.raises(SystemExit, match="already"):
        repo.ledger.main(["publish", leak["id"]])


@pytest.mark.parametrize("later", [
    {"code": THIRD, "bad": 1, "time": "2026-12-24T13:00:00Z"},  # open again in newer code
    {"code": NEW, "bad": 1, "time": "2026-12-24T13:00:00Z"},
    {"code": NEW, "bad": 1, "time": "2026-12-24T11:00:00Z"},  # the clean code failed once: chance took part, or the fix does not hold
    {"code": None, "kind": "baseline", "time": "2026-12-24T13:00:00Z"},  # nobody knows which code that was
])
def test_a_gap_that_is_open_again_is_not_published(repo, later):
    leak = add(repo, bad=1, code=OLD)
    add(repo, code=NEW, time="2026-12-24T12:00:00Z")
    add(repo, **later)
    with pytest.raises(SystemExit, match="no later run"):
        repo.ledger.main(["publish", leak["id"]])


@pytest.mark.parametrize("other", [{"suite_version": "v2", "n": 26}, {"n": 24}])
def test_a_gap_that_another_suite_calls_closed_needs_a_reason(repo, other):
    """The attack may have been taken out of the suite. Mostly it is the other way round: the fix came with a test of its own."""
    leak = add(repo, bad=1, code=OLD, note="row 7")
    add(repo, code=NEW, time="2026-12-24T12:00:00Z", **other)
    with pytest.raises(SystemExit, match="note="):
        repo.ledger.main(["publish", leak["id"]])
    assert repo.ledger.main(["publish", leak["id"], "note=row 26 is the test of this gap"]) == 0
    assert public(repo)[-1] == leak | {"note": "row 7; published: row 26 is the test of this gap"} and hidden(repo) == [leak]


def test_a_wrong_number_is_published_with_its_correction(repo):
    leak = add(repo, bad=5, code=OLD)
    assert repo.ledger.main(["correct", leak["id"], "bad=2", "note=three were counted twice"]) == 0
    add(repo, code=NEW, time="2099-01-01T00:00:00Z")
    assert repo.ledger.main(["publish", leak["id"]]) == 0
    assert "2 of 25" in line(repo, "attacks", "aaaa", part="Every version") and "three were counted twice" in line(repo, "5 of 25", part="Corrections")


def test_the_whole_run_stays_private_with_its_output(repo):
    records = [repo.ledger.new(suite="attacks", suite_version="v1", commit="c" * 40, code=NEW, config=config, side=side, n=5, bad=bad)
               for config, side, bad in (("strict", "attack", 1), ("shield", "limit", 3))]
    repo.ledger.append(records, "LEAKED")
    assert public(repo) == [] and len(hidden(repo)) == 2


def test_the_output_of_a_run_without_a_result_is_not_published(repo):
    """Nobody has judged what it shows."""
    record = add(repo, status="invalid", n=0, output="half a table")
    assert public(repo) == [record] and record["raw"] is None and "notes/ledger/raw/round/" in record["note"]
    assert [p.read_text() for p in (repo.ledger.private().parent / "raw/round").iterdir()] == ["half a table"]


def test_a_worktree_uses_the_private_ledger_of_the_main_checkout(repo, tmp_path, monkeypatch):
    repo.git("worktree", "add", "-q", str(tmp_path / "other"))
    monkeypatch.setattr(repo.ledger, "ROOT", tmp_path / "other")
    assert repo.ledger.private() == repo.top / "notes" / "ledger" / "ledger.jsonl"


# --- by hand --------------------------------------------------------------------------------------------------------------------------------


def test_the_command_writes_the_tables(repo, capsys):
    add(repo)
    assert repo.ledger.main([]) == 0
    text = (repo.ledger.EVAL / "ledger.md").read_text()
    assert "0 of 25" in text
    assert repo.ledger.main([]) == 0 and (repo.ledger.EVAL / "ledger.md").read_text() == text
    assert "other code" in capsys.readouterr().out  # HEAD is not what was measured


def test_a_commit_that_got_another_id_is_named_by_the_one_it_has_now(repo):
    record = add(repo)
    (repo.ledger.EVAL / "renamed_commits.json").write_text(json.dumps({record["commit"]: "feedbee" + "0" * 33}))
    assert "commit feedbee," in repo.ledger.tables(public(repo)) and public(repo)[0]["commit"] == record["commit"]


def test_every_line_is_one_json_object_with_all_fields(repo):
    add(repo, note="two\nlines, and a \u2028 separator")
    text = repo.ledger.PUBLIC.read_text()
    assert text.count("\n") == 1 and tuple(json.loads(text)) == repo.ledger.FIELDS
    repo.ledger.PUBLIC.write_text(text.rstrip("\n"))  # as some editors leave it
    add(repo)
    assert len(public(repo)) == 2
    repo.ledger.PUBLIC.write_text(text + "{broken\n")
    with pytest.raises(SystemExit, match="line 2"):
        public(repo)
