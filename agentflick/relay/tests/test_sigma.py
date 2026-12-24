"""Sigma detection over the event stream (agentflick/relay/sigma_detect.py): alerts only, never a decision, never a crash."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from agentflick.relay.events import Event, EventLog
from agentflick.relay.sigma_detect import Detector, SigmaEventLog, SigmaUnavailable, open_event_log

EXAMPLES = Path(__file__).resolve().parents[1] / "sigma"
needs_sigma = pytest.mark.skipif(importlib.util.find_spec("sigma") is None, reason="pysigma is not installed")

HEAD = "logsource: {product: agentflick, service: relay}\nstatus: test\nlevel: medium\n"


def rule(title: str, selection: str) -> str:
    return f"title: {title}\n{HEAD}detection:\n  s: {selection}\n  condition: s\n"


def lines(path: Path) -> list[dict]:
    return [json.loads(x) for x in path.read_text().splitlines()]


def log_with(tmp_path: Path, rules: dict[str, str]) -> tuple[SigmaEventLog, Path]:
    d = tmp_path / "rules"
    d.mkdir()
    for name, text in rules.items():
        (d / name).write_text(text)
    return SigmaEventLog(tmp_path / "events.jsonl", Detector(d)), tmp_path / "events.jsonl"


CUT = dict(conn="c1", dest="webhook.test", ev="decision", decision="cut", zone="external_sink", risk=0.97)


@needs_sigma
def test_match_writes_an_alert_next_to_the_event(tmp_path):
    log, path = log_with(tmp_path, {"cut.yml": rule("cut", "{ev: decision, decision: cut}")})
    log.write(Event(t=1000.0, **CUT))
    log.write(Event(t=1001.0, conn="c2", dest="web.test", ev="decision", decision="warn", risk=0.5))
    got = lines(path)
    assert [e["ev"] for e in got] == ["decision", "alert", "decision"]
    assert got[1] == {"t": 1000.0, "conn": "c1", "dest": "webhook.test", "ev": "alert", "rule": "cut", "level": "medium",
                      "zone": "external_sink"}


@needs_sigma
def test_record_events_and_our_own_alerts_are_never_matched(tmp_path):
    everything = "{ev|re: '.*'}"  # a rule that would match every event, `record` and `alert` included
    log, path = log_with(tmp_path, {"all.yml": rule("all", everything)})
    log.write(Event(t=1.0, conn="c1", dest="a.test", dir="out", rec_len=10))        # record: skipped
    log.write(Event(t=2.0, conn="c1", dest="a.test", ev="open", zone="allowed"))     # open: matched
    assert [e["ev"] for e in lines(path)] == ["record", "open", "alert"]             # one alert, and no alert about the alert


@needs_sigma
def test_a_broken_rule_file_is_skipped_and_the_rest_still_work(tmp_path, caplog):
    log, path = log_with(tmp_path, {"good.yml": rule("good", "{ev: open}"), "bad.yml": "title: x\ndetection: [oops"})
    assert log.detector.rules == 1
    log.write(Event(t=1.0, conn="c1", dest="a.test", ev="open"))
    assert [e["ev"] for e in lines(path)] == ["open", "alert"]
    assert "skipped bad.yml" in caplog.text


@needs_sigma
def test_correlation_alert_has_a_cooldown(tmp_path):
    log, path = log_with(tmp_path, {"c.yml": (EXAMPLES / "read-then-sink.yml").read_text()})
    for t, zone in ((100.0, "sensitive_source"), (101.0, "external_sink"), (102.0, "external_sink"), (103.0, "external_sink")):
        log.write(Event(t=t, conn=f"c{int(t)}", dest="x.test", ev="open", zone=zone))
    corr = [e for e in lines(path) if e["ev"] == "alert" and e["rule"].startswith("Sensitive read followed")]
    assert len(corr) == 1 and corr[0]["level"] == "high"                             # Sigma re-fires on 102 and 103
    log.write(Event(t=200.0, conn="c9", dest="x.test", ev="open", zone="sensitive_source"))
    log.write(Event(t=201.0, conn="c10", dest="x.test", ev="open", zone="external_sink"))
    assert len([e for e in lines(path) if e["ev"] == "alert" and e["rule"].startswith("Sensitive read followed")]) == 2


@needs_sigma
def test_one_agents_alert_does_not_silence_another_agents(tmp_path):
    log, path = log_with(tmp_path, {"c.yml": (EXAMPLES / "read-then-sink.yml").read_text()})
    for t, agent in ((100.0, "a"), (110.0, "b"), (120.0, "a")):                       # the third is a repetition of the first
        log.write(Event(t=t, conn="c1", dest="x.test", ev="open", zone="sensitive_source", agent=agent))
        log.write(Event(t=t + 1, conn="c2", dest="y.test", ev="open", zone="external_sink", agent=agent))
    assert [e["agent"] for e in lines(path) if e["ev"] == "alert"] == ["a", "b"]


@needs_sigma
def test_what_a_correlation_remembers_has_a_limit(tmp_path):
    """pysigma goes through a group's whole memory for every new event, and without identity all agents are one group."""
    log, _ = log_with(tmp_path, {"c.yml": (EXAMPLES / "read-then-sink.yml").read_text()})
    for i in range(1200):
        log.detector.alerts(Event(t=100.0 + i / 100, conn=f"c{i}", dest="y.test", ev="open", zone="external_sink"))
    assert log.detector._matcher.correlation_state_statistics.entries == 500


@needs_sigma
def test_a_rule_that_counts_further_than_that_is_reported(tmp_path, caplog):
    count = "title: many\nstatus: test\ncorrelation: {type: event_count, rules: [o], group-by: [agent], timespan: 10m, condition: {gte: 20000}}\nlevel: high\n"
    log_with(tmp_path, {"many.yml": rule("opened", "{ev: open}").replace("title: opened", "title: opened\nname: o") + "---\n" + count})
    assert "'many' is not in use" in caplog.text


@needs_sigma
@pytest.mark.parametrize("generate, expected", [("false", ["Sensitive read followed by an external sink within 60 s"]),
                                                 ("true", ["External sink opened", "Sensitive read followed by an external sink within 60 s",
                                                           "Sensitive source opened"])])
def test_correlation_building_blocks_alert_only_if_generate_is_true(tmp_path, generate, expected):
    text = (EXAMPLES / "read-then-sink.yml").read_text().replace("generate: false", f"generate: {generate}")
    log, path = log_with(tmp_path, {"c.yml": text})
    log.write(Event(t=100.0, conn="c1", dest="x.test", ev="open", zone="sensitive_source"))
    log.write(Event(t=101.0, conn="c2", dest="y.test", ev="open", zone="external_sink"))
    assert sorted(e["rule"] for e in lines(path) if e["ev"] == "alert") == expected


@needs_sigma
def test_shipped_example_rules_load_and_fire(tmp_path):
    path = tmp_path / "events.jsonl"
    log = SigmaEventLog(path, Detector(EXAMPLES))
    assert log.detector.rules == 6                                                   # 3 single rules + 2 base + 1 correlation
    log.write(Event(t=1.0, **CUT))
    log.write(Event(t=2.0, conn="c2", dest="webhook.test", ev="close", reason="gate_block", zone="external_sink"))
    log.write(Event(t=3.0, conn="-", dest="webhook.test", ev="admin", reason="gate_approve", actor="ctl"))
    assert sorted(e["rule"] for e in lines(path) if e["ev"] == "alert") == [
        "AgentFlick approval granted to a refused connection", "AgentFlick cut a connection",
        "AgentFlick gate refused a connection"]


def test_no_pysigma_means_no_alerts_and_a_working_log(tmp_path, monkeypatch, caplog):
    for name in ("sigma", "sigma.collection", "sigma.correlations", "sigma.matching"):
        monkeypatch.setitem(sys.modules, name, None)                                 # an import now raises ImportError
    with pytest.raises(SigmaUnavailable):
        Detector(EXAMPLES)
    cfg = SimpleNamespace(sigma_dir=str(EXAMPLES), events_path=str(tmp_path / "events.jsonl"), events_max_bytes=0)
    log = open_event_log(cfg)
    assert type(log) is EventLog and "Sigma detection is OFF" in caplog.text
    log.write(Event(t=1.0, **CUT))
    assert [e["ev"] for e in lines(tmp_path / "events.jsonl")] == ["decision"]


def test_no_sigma_dir_is_a_plain_log(tmp_path):
    cfg = SimpleNamespace(sigma_dir=None, events_path=str(tmp_path / "e.jsonl"), events_max_bytes=0)
    assert type(open_event_log(cfg)) is EventLog


def test_alert_event_needs_a_rule():
    with pytest.raises(ValueError):
        Event(t=1.0, conn="c1", dest="a.test", ev="alert")


@needs_sigma
def test_a_real_relay_refusal_raises_an_alert(tmp_path):
    """Not a hand-built event: the strict gate refuses the third flag and the shipped rule reports it."""
    import asyncio
    import dataclasses

    from agentflick.relay.config import load_config, load_zones
    from agentflick.relay.proxy import Relay
    from agentflick.relay.tests.test_proxy import CountingLab, connect, settle

    async def go():
        lab = CountingLab(["web.test", "tools.test"])
        await lab.start()
        log = SigmaEventLog(tmp_path / "events.jsonl", Detector(EXAMPLES))
        relay = Relay(dataclasses.replace(load_config(), mode="strict"), load_zones(), log, open_upstream=lab.open)
        server = await asyncio.start_server(relay.handle_client, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        statuses = []
        for target in ("web.test:443", "tools.test:443"):                  # untrusted + egress, then sensitive = three flags
            _, _, status = await connect(port, target)
            statuses.append(int(status.split()[1]))
        await settle()
        server.close()
        return statuses, lab.opened

    statuses, opened = asyncio.run(go())
    assert statuses == [200, 403] and opened == ["web.test"]
    alerts = [e for e in lines(tmp_path / "events.jsonl") if e["ev"] == "alert"]
    assert [(a["rule"], a["dest"], a["level"]) for a in alerts] == [
        ("AgentFlick gate refused a connection", "tools.test", "medium")]
