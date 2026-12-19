"""Prometheus counters and OTLP conversion."""

from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor

from agentflick.panel.export import READ_BYTES, Counters, Tail, to_otlp


def test_counters_count_new_events_and_never_use_host_names(tmp_path):
    log = tmp_path / "events.jsonl"
    log.write_text(json.dumps({"ev": "close", "dest": "old.example"}) + "\n")   # before the panel started: not counted
    c = Counters(log)
    with log.open("a") as fh:
        for e in ({"ev": "close", "dest": "a.example", "reason": "gate_block", "decision": "cut", "fwd_out": 10},
                  {"ev": "would_block", "dest": "b.example", "reason": "gate_block"},
                  {"ev": "close", "dest": "c.example", "reason": "gate_block", "decision": "cut"}):
            fh.write(json.dumps(e) + "\n")
        fh.write('{"ev": "clo')                                                 # half-written line waits
    text = c.render()
    assert 'agentflick_events_total{ev="close",reason="gate_block",decision="cut"} 2' in text
    assert 'agentflick_events_total{ev="would_block",reason="gate_block",decision=""} 1' in text
    assert "agentflick_forwarded_bytes_total 10" in text
    assert "example" not in text and "old" not in text


def test_tail_restarts_on_rotation(tmp_path):
    log = tmp_path / "e.jsonl"
    log.write_text("xxxxxxxxxx\n")
    t = Tail(log)
    log.write_text("one\n")                                                     # shorter than before: rotated/truncated
    assert t.read() == [b"one"]


def test_otlp_record_shape():
    body = to_otlp([{"t": 1.5, "ev": "decision", "decision": "cut", "dest": "x.test", "risk": 0.9, "m_upload": 7,
                     "components": {"tainted": 1.0}}])
    rec = body["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0]
    attrs = {a["key"]: a["value"] for a in rec["attributes"]}
    assert rec["timeUnixNano"] == "1500000000" and rec["severityText"] == "WARN"
    assert attrs["agentflick.m_upload"] == {"intValue": "7"} and attrs["agentflick.component.tainted"] == {"doubleValue": 1.0}


def test_counters_keep_up_with_a_busy_relay(tmp_path):
    """More than one read chunk arrived since the last scrape: all of it is counted at once, and only once."""
    log = tmp_path / "events.jsonl"
    log.touch()
    c = Counters(log)
    n = 3 * READ_BYTES // 100
    log.write_text((json.dumps({"ev": "close", "dest": "x" * 80, "fwd_out": 1}) + "\n") * n)
    with ThreadPoolExecutor(4) as pool:
        texts = list(pool.map(lambda _: c.render(), range(4)))
    assert all(f"agentflick_forwarded_bytes_total {n}\n" in t for t in texts)
