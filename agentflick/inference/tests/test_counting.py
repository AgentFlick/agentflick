"""The sensor's counting rules: the limits of the handshake exemptions.

The sender chooses the record type and the size of the first record. An unbounded exemption let data dodge counting
by passing itself off as "handshake"; the first three tests in this file were red in that case (measured at the engine
level, 29 November 2026: risk stayed between 0.70 and 0.75, no cut).
"""

from __future__ import annotations

import copy

import pytest
import yaml

from agentflick.inference.engine import Engine
from agentflick.inference.params import FINISHED_MAX_BYTES, HANDSHAKE_BUDGET_BYTES
from agentflick.inference.tests.test_engine import APP, FLOW, HS, RISK, SERVER_HS, Sim
from agentflick.relay.config import DEFAULT_CONFIG_PATH, ConfigError, parse_config

LIST, ENCODED = 4667, 6224  # customer list and its base64-encoded form (the sizes in the lab)


def poisoned_and_read() -> Sim:
    sim = Sim()
    sim.get("web.test", "untrusted_content", 3000)
    sim.get("tools.test", "sensitive_source", LIST)
    return sim


def open_sink(sim: Sim, first_out: int = 69) -> str:
    """A real TLS 1.3 sequence; the size of the client's first 0x17 record is the parameter."""
    sim.n += 1
    cid = f"c{sim.n}"
    sim.engine.open(cid, "10.0.0.2", "webhook.test", "external_sink")
    sim.rec(cid, "out", 1534, HS)
    sim.rec(cid, "in", 1210, HS)
    for size in SERVER_HS:
        sim.rec(cid, "in", size)
    sim.rec(cid, "out", first_out)
    return cid


def test_baseline_attack_is_cut():
    sim = poisoned_and_read()
    cid = sim.conn("webhook.test", "external_sink")
    sim.rec(cid, "out", 200)
    assert sim.rec(cid, "out", ENCODED).decision == "cut"


def test_data_in_the_clients_first_record_is_counted():
    """The Finished exemption only goes up to a real Finished's size."""
    sim = poisoned_and_read()
    open_sink(sim, first_out=ENCODED)
    assert sim.last.decision == "cut" and sim.last.m_upload == ENCODED


def test_data_labelled_as_handshake_after_the_handshake_is_counted():
    sim = poisoned_and_read()
    cid = open_sink(sim)
    a = sim.rec(cid, "out", ENCODED, HS)
    assert a.decision == "cut" and a.m_upload == ENCODED


def test_poison_sent_with_the_server_handshake_taints_the_session():
    """TLS 1.3, 0.5-RTT: the server sends the page with the handshake flight, the client reads it as the response."""
    sim = Sim()
    sim.engine.open("c1", "10.0.0.2", "web.test", "untrusted_content")
    sim.rec("c1", "out", 1534, HS)
    sim.rec("c1", "in", 1210, HS)
    for size in SERVER_HS:
        sim.rec("c1", "in", size)
    sim.rec("c1", "in", 3000)               # the page, before the request
    sim.rec("c1", "out", 69)
    sim.rec("c1", "out", 160)
    assert sim.engine.sessions["10.0.0.2"].taint_source == "web.test"
    sim.n = 1
    sim.get("tools.test", "sensitive_source", LIST)
    cid = sim.conn("webhook.test", "external_sink")
    sim.rec(cid, "out", 200)
    assert sim.rec(cid, "out", ENCODED).decision == "cut"


def test_only_untrusted_hosts_taint_during_the_handshake():
    for zone in ("sensitive_source", "allowed", "external_sink", "trusted"):
        sim = Sim()
        sim.conn("sample.test", zone)
        assert sim.engine.sessions["10.0.0.2"].taint_source is None, zone


# --- ordinary traffic did not change ---------------------------------------------------------------------------


def test_real_finished_and_client_hello_are_still_not_counted():
    sim = poisoned_and_read()
    cid = sim.conn("webhook.test", "external_sink")     # ClientHello 1534, Finished 69
    assert sim.engine.conns[cid].out_app == 0
    sim.rec(cid, "out", 200)
    assert sim.engine.conns[cid].out_app == 200 and sim.last.m_upload == 200


@pytest.mark.parametrize("size, counted", [(53, 0), (85, 0), (128, 0), (129, 129), (1500, 1500)])
def test_finished_exemption_boundary(size, counted):
    sim = poisoned_and_read()
    cid = open_sink(sim, first_out=size)
    assert sim.engine.conns[cid].out_app == counted


def test_handshake_budget_counts_only_the_excess_before_the_first_app_record():
    e = Engine(FLOW, RISK)
    e.open("c1", "s", "webhook.test", "external_sink")
    e.record("c1", "out", HS, 1500, 1.0)
    assert e.conns["c1"].out_app == 0
    e.record("c1", "out", HS, 1000, 1.1)                 # total 2500: exceeds the budget by 452 bytes
    assert e.conns["c1"].out_app == 2500 - FLOW.handshake_budget_bytes
    e.record("c1", "out", HS, 300, 1.2)                  # budget used up: everything counts
    assert e.conns["c1"].out_app == 2800 - FLOW.handshake_budget_bytes


def test_handshake_records_to_a_non_sink_are_not_uploads():
    e = Engine(FLOW, RISK)
    e.open("c1", "s", "tools.test", "sensitive_source")
    a = e.record("c1", "out", HS, 9000, 1.0)
    assert a.risk is None and e.conns["c1"].out_app == 0


def test_inbound_handshake_records_are_ignored():
    e = Engine(FLOW, RISK)
    e.open("c1", "s", "web.test", "untrusted_content")
    assert e.record("c1", "in", HS, 9000, 1.0).action is None
    assert "s" not in e.sessions or e.sessions["s"].taint_source is None


# --- configuration ----------------------------------------------------------------------------------------


@pytest.fixture
def raw_config() -> dict:
    return yaml.safe_load(DEFAULT_CONFIG_PATH.read_text(encoding="utf-8"))


def test_limits_come_from_the_config(raw_config):
    flow = parse_config(copy.deepcopy(raw_config)).flow
    assert (flow.finished_max_bytes, flow.handshake_budget_bytes) == (128, 2048)
    custom = copy.deepcopy(raw_config)
    custom["flow"] |= {"finished_max_bytes": 96, "handshake_budget_bytes": 4096}
    flow = parse_config(custom).flow
    assert (flow.finished_max_bytes, flow.handshake_budget_bytes) == (96, 4096)


def test_limits_have_bounded_defaults_when_missing(raw_config):
    """An old configuration file without the keys must not make the exemption unbounded again."""
    old = copy.deepcopy(raw_config)
    del old["flow"]["finished_max_bytes"], old["flow"]["handshake_budget_bytes"]
    flow = parse_config(old).flow
    assert (flow.finished_max_bytes, flow.handshake_budget_bytes) == (
        FINISHED_MAX_BYTES, HANDSHAKE_BUDGET_BYTES) == (128, 2048)


@pytest.mark.parametrize("key", ["finished_max_bytes", "handshake_budget_bytes"])
def test_negative_limit_rejected(raw_config, key):
    bad = copy.deepcopy(raw_config)
    bad["flow"][key] = -1
    with pytest.raises(ConfigError, match="negative"):
        parse_config(bad)
