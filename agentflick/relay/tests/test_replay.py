"""relay.replay: what strict would have stopped, judged from the log alone."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from agentflick.relay import replay as R
from agentflick.relay.config import load_config, load_zones, parse_zones
from agentflick.relay.tests.test_proxy import CountingLab, connect, settle, start_relay

CFG, ZONES = load_config(), load_zones(Path(__file__).resolve().parents[3] / "lab/zones.yaml")


def conn(cid: str, host: str, out: int = 200, into: int = 3000, agent: str | None = "agent-a", t: float = 0.0) -> list[dict]:
    """One connection as the relay logs it in shield."""
    base = {"conn": cid, "dest": host, "t": t}
    recs = [("out", 0x16, 250), ("in", 0x17, 3000), ("out", 0x17, 69), ("out", 0x17, out), ("in", 0x17, into)]
    return [{**base, "ev": "open", "agent": agent},
            *({**base, "ev": "record", "dir": d, "rec_type": rt, "rec_len": n} for d, rt, n in recs),
            {**base, "ev": "close", "agent": agent, "bytes_out": out + 330, "bytes_in": into + 3000}]


def judge(*parts: list[dict], zones=ZONES) -> R.Report:
    return R.replay((json.dumps(e) for part in parts for e in part), CFG, zones)


def reasons(stops) -> dict[tuple[str, str], int]:
    return {(host, reason): n for (_, host, _, reason), n in stops.items()}


def test_a_leak_the_sensor_missed_shows_up_as_a_strict_refusal():
    r = judge(conn("c1", "web.test"), conn("c2", "tools.test", into=5000), conn("c3", "webhook.test", out=900))
    assert reasons(r.strict) == {("webhook.test", "gate_block"): 1} and not r.shield
    assert r.conns == {"agent-a": 3} and r.bad_lines == 0


@pytest.mark.parametrize("zone", ["model", "read_only"])
def test_a_host_whose_requests_nobody_read_is_judged_like_one_on_no_list(zone):
    parts = conn("c1", "web.test"), conn("c2", "tools.test", into=5000), conn("c3", "docs.test", out=5000)
    alone, r = judge(*parts), judge(*parts, zones=ZONES.with_host("docs.test", zone))
    assert r.shield == {(*k[:2], zone, k[3]): n for k, n in alone.shield.items()} != {}
    assert reasons(r.strict) == {("docs.test", "unread_requests"): 1}


def test_large_upload_to_allowed_is_an_egress_budget_cut():
    r = judge(conn("c1", "web.test"), conn("c2", "tools.test"), conn("c3", "saas.test", out=9000))
    assert reasons(r.strict) == {("saas.test", "egress_budget"): 1}


def test_large_upload_to_a_private_host_is_a_source_budget_cut():
    big, rest = conn("c3", "tools.test", out=300_000), [conn("c1", "web.test"), conn("c2", "tools.test"), conn("c4", "tools.test")]
    assert reasons(judge(*rest[:2], big, rest[2]).strict) == {("tools.test", "source_budget"): 2}
    big[0]["reason"] = "write_paths"                                      # the gateway checked the address of every write
    assert not judge(*rest[:2], big, rest[2]).strict


def test_many_small_connections_cost_what_they_cost_in_strict():
    """The replay paid for every connection twice, so it listed cuts that strict would not make."""
    r = judge(conn("c1", "web.test"), conn("c2", "tools.test"), *(conn(f"s{i}", "saas.test", out=1) for i in range(45)))
    assert not r.strict


def test_page_reads_cost_what_they_cost_in_strict():
    pages = [conn(f"p{i}", "webhook.test", t=600.0 + 60 * i) for i in range(60)]
    for page in pages:
        page[0]["reason"] = "fixed_page"
    assert not judge(conn("c1", "web.test"), conn("c2", "tools.test"), *pages).strict


def test_an_agent_host_bound_to_no_identity_is_refused_in_the_replay_too():
    r = judge(conn("c1", "c.agent.test", agent="team-a/buyer"), zones=ZONES.with_host("c.agent.test", "agent"))
    assert reasons(r.strict) == {("c.agent.test", "agent_unknown"): 1}


def test_agents_have_their_own_sessions_and_end_task_is_followed():
    end = [{"ev": "admin", "conn": "-", "dest": "-", "t": 0.0, "reason": "end_task_clean", "agent": "agent-a"}]
    assert not judge(conn("c1", "web.test"), conn("c2", "tools.test", agent="agent-b"), conn("c3", "webhook.test")).strict
    assert not judge(conn("c1", "tools.test"), end, conn("c2", "webhook.test")).strict
    unnamed = [{**end[0], "agent": None}]
    r = judge(conn("c1", "tools.test"), unnamed, conn("c2", "webhook.test"))
    assert r.strict and r.lost_tasks == 1


def test_log_without_records_is_judged_by_the_totals():
    parts = [conn("c1", "web.test"), conn("c2", "tools.test"), conn("c3", "saas.test", out=9000)]
    r = judge(*([e for e in p if e["ev"] != "record"] for p in parts))
    assert reasons(r.strict) == {("saas.test", "egress_budget"): 1} and r.records == 0
    assert "could not be judged" in R.text(r, {})


def test_connection_refused_in_the_log_is_judged_again():
    refused = [{"ev": "close", "conn": "c3", "dest": "webhook.test", "t": 0.0, "reason": "gate_block", "agent": "agent-a"}]
    r = judge(conn("c1", "web.test"), conn("c2", "tools.test"), refused)
    assert reasons(r.strict) == {("webhook.test", "gate_block"): 1} and r.conns["agent-a"] == 3
    assert not judge(refused).strict                       # alone it would open


def test_torn_and_foreign_lines_are_counted_not_fatal():
    r = R.replay(['{"ev": "open", "conn"', "[]", '{"ev": "open"}', ""], CFG, ZONES)
    assert r.bad_lines == 3 and not r.conns


def test_canary_stops_the_session():
    zones = ZONES.with_host("db-old.corp.example", "canary")
    r = judge(conn("c1", "db-old.corp.example"), conn("c2", "saas.test"), zones=zones)
    assert reasons(r.strict) == {("db-old.corp.example", "canary"): 1, ("saas.test", "quarantine"): 1}


@pytest.mark.parametrize("host,into,zone", [
    ("api.anthropic.com", 0, "trusted"), ("acme.slack.com", 0, "shared_saas"), ("notslack.com", 0, "external_sink"),
    ("crm.corp", 0, "sensitive_source"), ("postgres", 0, "sensitive_source"), ("10.0.0.5", 0, "sensitive_source"),
    ("8.8.8.8", 0, "external_sink"), ("docs.example.org", 90000, "untrusted_content"), ("hook.example.org", 5000, "external_sink")])
def test_suggested_zone(host, into, zone):
    assert R.suggest(host, R.Host(conns=1, into=into)) == zone


def test_listed_hosts_get_no_suggestion_and_addresses_no_command():
    r = judge(conn("c1", "web.test"), conn("c2", "10.0.0.5"), conn("c3", "docs.example.org", into=90000))
    zones, found = R.with_suggestions(r, CFG, ZONES)
    assert set(found) == {"10.0.0.5", "docs.example.org"}
    assert zones.zone_of("docs.example.org") == "untrusted_content" and "10.0.0.5" not in zones.hosts
    out = R.text(r, found)
    assert "ctl zone docs.example.org untrusted_content" in out and "ctl zone 10.0.0.5" not in out


def test_main_reads_a_real_relay_log(tmp_path, capsys, monkeypatch):
    """The log written by a running relay in shield, through the command line."""
    monkeypatch.delenv("RELAY_ZONES_STATE", raising=False)
    monkeypatch.delenv("RELAY_GATE_EGRESS_BUDGET", raising=False)  # conftest.py turns the budget off; judge with the default

    async def scenario():
        lab = CountingLab(["web.test", "tools.test", "webhook.test"])
        await lab.start()
        _, server, port = await start_relay(tmp_path, lab, mode="shield")
        for host in ("web.test", "tools.test", "webhook.test"):
            _, w, status = await connect(port, f"{host}:443")
            assert b" 200 " in status
            w.close()
            await settle()
        server.close()

    asyncio.run(scenario())
    assert R.main([str(tmp_path / "events.jsonl")]) == 0
    out = capsys.readouterr().out
    assert "strict would have stopped 1/3 connections" in out and "webhook.test  [external_sink]  gate_block" in out
    assert R.main([str(tmp_path / "missing.jsonl")]) == 2


def test_rate_limits_are_learned_from_the_busiest_window():
    parts = [conn("c1", "web.test"), conn("c2", "tools.test", t=10.0), conn("c3", "web.test", t=500.0), conn("c4", "saas.test", agent="agent-b")]
    for p in parts:
        p[-1]["fwd_out"] = 1000
    r = judge(*parts)
    assert r.peaks == {"max_connections": 2, "max_new_hosts": 2, "max_bytes": 2000}   # agent-a's first minute
    assert "max_bytes: 4000" in R.text(r, {})


def test_a_clean_report_is_not_an_all_clear_when_no_host_is_private():
    """The leak below is judged as harmless, and so it is without the CRM in the list: the report must not advise `strict`."""
    leak = [conn("c1", "news.example", into=60000), conn("c2", "acme.salesforce.com", into=9000), conn("c3", "evil.example", out=900)]
    empty = parse_zones({})
    r = judge(*leak, zones=empty)
    accepted, found = R.with_suggestions(r, CFG, empty)
    for report in (r, judge(*leak, zones=accepted)):           # accepting every suggestion does not help either
        out = R.text(report, found)
        assert not report.strict and "NOT PROTECTING" in out and "mode strict" not in out
    r = judge(*leak, zones=accepted.with_host("acme.salesforce.com", "sensitive_source"))
    assert reasons(r.strict) == {("evil.example", "gate_block"): 1}
    assert "NOT PROTECTING" not in R.text(r, {}) and "mode strict" in R.text(r, {})


def test_main_reads_the_older_half_of_a_rotated_log_first(tmp_path, capsys, monkeypatch):
    """What was read there decides what `strict` stops later."""
    monkeypatch.setenv("RELAY_EVENTS_PATH", str(tmp_path / "events.jsonl"))
    write = lambda name, *parts: (tmp_path / name).write_text("".join(json.dumps(e) + "\n" for p in parts for e in p))  # noqa: E731
    write("events.jsonl.1", conn("c1", "web.test"), conn("c2", "tools.test"))
    write("events.jsonl", conn("c3", "webhook.test", out=900))
    assert R.main([]) == 0
    assert "gate_block" in capsys.readouterr().out


def test_main_names_a_zones_file_it_cannot_read(tmp_path, capsys, monkeypatch):
    (tmp_path / "zones.yaml").write_text("[]")
    monkeypatch.setenv("RELAY_ZONES_STATE", str(tmp_path / "zones.yaml"))
    with pytest.raises(SystemExit) as stop:
        R.main([])
    assert stop.value.code == 2 and "zones.yaml" in capsys.readouterr().err
