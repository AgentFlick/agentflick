import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from agentflick.relay.events import Event, EventLog
from agentflick.relay.sigma_detect import open_event_log


def test_schema_example_roundtrip():
    """The sample event in docs/event-schema.md must be reproducible exactly."""
    ev = Event(
        t=1764316800.12, conn="c42", dest="webhook.test", dir="out", rec_len=4002,
        action="UPLOAD", risk=0.97, decision="cut",
    )
    assert ev.to_dict() == {
        "t": 1764316800.12, "conn": "c42", "dest": "webhook.test", "dir": "out",
        "rec_len": 4002, "ev": "record", "action": "UPLOAD", "risk": 0.97, "decision": "cut",
    }


def test_none_fields_omitted():
    ev = Event(t=1.0, conn="c1", dest="tools.test", dir="in", rec_len=10)
    assert set(json.loads(ev.to_json())) == {"t", "conn", "dest", "dir", "rec_len", "ev"}


def test_open_event_needs_no_record_fields():
    ev = Event(t=1.0, conn="c1", dest="tools.test", ev="open", zone="sensitive_source")
    assert ev.to_dict()["ev"] == "open"


@pytest.mark.parametrize(
    "kwargs",
    [
        {"dir": "sideways", "rec_len": 1},
        {"dir": "out", "rec_len": -1},
        {"dir": "out"},  # rec_len missing in a record event
        {"dir": "out", "rec_len": 1, "rec_type": 0x18},
        {"dir": "out", "rec_len": 1, "risk": 1.5},
        {"dir": "out", "rec_len": 1, "decision": "chop"},
        {"dir": "out", "rec_len": 1, "action": "DELETE"},
    ],
)
def test_invalid_events_rejected(kwargs):
    with pytest.raises(ValueError):
        Event(t=1.0, conn="c1", dest="x", **kwargs)


def test_event_log_appends_jsonl(tmp_path):
    path = tmp_path / "sub" / "events.jsonl"
    log = EventLog(path)
    log.write(Event(t=1.0, conn="c1", dest="a", dir="out", rec_len=5, rec_type=0x17))
    log.write(Event(t=2.0, conn="c1", dest="a", ev="close"))
    log.close()
    lines = path.read_text(encoding="utf-8").splitlines()
    assert [json.loads(line)["ev"] for line in lines] == ["record", "close"]
    assert json.loads(lines[0])["rec_type"] == 23


def test_the_container_log_gets_the_events_but_not_the_records(tmp_path, monkeypatch, capsys):
    cfg = SimpleNamespace(sigma_dir=None, events_path=str(tmp_path / "e.jsonl"), events_max_bytes=0)
    for wanted, heard in ("true", ["close"]), ("", []):
        monkeypatch.setenv("RELAY_EVENTS_STDOUT", wanted)
        log = open_event_log(cfg)
        log.write(Event(t=1.0, conn="c1", dest="a", dir="out", rec_len=5, rec_type=0x17))
        log.write(Event(t=2.0, conn="c1", dest="a", ev="close"))
        log.close()
        assert [json.loads(line)["ev"] for line in capsys.readouterr().out.splitlines()] == heard


def test_a_log_at_its_limit_becomes_the_old_one(tmp_path):
    """On Kubernetes the log is in memory: growing without end it would take the pod down, and every session with it."""
    path = tmp_path / "events.jsonl"
    log = EventLog(path, max_bytes=500)
    for i in range(100):
        log.write(Event(t=float(i), conn=f"c{i}", dest="a.test", ev="open"))
    log.close()
    old = tmp_path / "events.jsonl.1"
    kept = [json.loads(line)["conn"] for p in (old, path) for line in p.read_text().splitlines()]
    assert kept == [f"c{i}" for i in range(100 - len(kept), 100)] and len(kept) >= 7   # the latest, whole and in order
    assert sorted(p.name for p in tmp_path.iterdir()) == ["events.jsonl", "events.jsonl.1"]
    assert old.stat().st_size + path.stat().st_size < 1200


def test_a_log_without_a_limit_is_left_to_the_operator(tmp_path):
    log = EventLog(tmp_path / "events.jsonl")
    for i in range(100):
        log.write(Event(t=float(i), conn="c", dest="a.test", ev="open"))
    assert len((tmp_path / "events.jsonl").read_text().splitlines()) == 100


def test_a_full_log_that_cannot_be_replaced_at_once_is_replaced_later(tmp_path, monkeypatch):
    """No free file descriptor at the moment the log is full: nothing is lost, and the next event gets the new file."""
    path = tmp_path / "events.jsonl"
    log, opened = EventLog(path, max_bytes=1), Path.open

    def none_free(*args, **kwargs):
        raise OSError(24, "Too many open files")
    monkeypatch.setattr(Path, "open", none_free)
    with pytest.raises(OSError):
        log.write(Event(t=1.0, ev="reset", conn="-", dest="-"))
    monkeypatch.setattr(Path, "open", opened)
    log.write(Event(t=2.0, ev="reset", conn="-", dest="-"))
    log.write(Event(t=3.0, ev="reset", conn="-", dest="-"))
    log.close()
    assert path.exists() and [json.loads(line)["t"] for line in Path(f"{path}.1").read_text().splitlines()] == [3.0]
