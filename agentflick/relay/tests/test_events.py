import json

import pytest

from agentflick.relay.events import Event, EventLog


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
