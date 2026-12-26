"""Inference engine tests. The record sequences resemble real TLS 1.3 traffic measured in the lab."""

from __future__ import annotations

import pytest

from agentflick.inference.engine import Engine
from agentflick.inference.params import FlowParams, RiskParams
from agentflick.inference.risk import combine, decide, size_similarity, time_proximity

FLOW = FlowParams(window_seconds=60, ratio_min=0.5, ratio_max=2.0, expected_ratio=1.33,
                  fetch_min_bytes=512, read_min_bytes=1024, upload_min_bytes=1024, session_ttl_seconds=300)
RISK = RiskParams(
    weights={"tainted": 0.25, "sensitive_read": 0.20, "size_similarity": 0.30,
             "time_proximity": 0.15, "sink_type": 0.10},
    sink_scores={"external_sink": 1.0, "untrusted_content": 1.0, "allowed": 0.5},
    warn_at=0.4, cut_at=0.8,
)
APP, HS = 0x17, 0x16
SERVER_HS = [23, 458, 96, 69]  # TLS 1.3 server encrypted handshake (appears as 0x17)


class Sim:
    """A helper that feeds the engine realistic record sequences."""

    def __init__(self) -> None:
        self.engine = Engine(FLOW, RISK)
        self.t = 1000.0
        self.n = 0
        self.last = None
        self.decisions: list[str] = []

    def conn(self, dest: str, zone: str) -> str:
        self.n += 1
        cid = f"c{self.n}"
        self.engine.open(cid, "10.0.0.2", dest, zone)
        self.rec(cid, "out", 1534, HS)
        self.rec(cid, "in", 1210, HS)
        for size in SERVER_HS:
            self.rec(cid, "in", size)
        self.rec(cid, "out", 69)  # client Finished
        return cid

    def rec(self, cid: str, direction: str, length: int, rtype: int = APP):
        self.t += 0.001
        a = self.engine.record(cid, direction, rtype, length, self.t)
        if a.decision:
            self.decisions.append(a.decision)
        self.last = a
        return a

    def get(self, dest: str, zone: str, body: int) -> str:
        cid = self.conn(dest, zone)
        self.rec(cid, "out", 160)
        self.rec(cid, "in", 250)
        self.rec(cid, "in", 250)
        self.rec(cid, "in", 150)
        while body > 0:
            chunk = min(body, 16401)
            self.rec(cid, "in", chunk)
            body -= chunk
        return cid

    def post(self, dest: str, zone: str, body: int, record_size: int = 16401) -> str:
        cid = self.conn(dest, zone)
        self.rec(cid, "out", 235)
        while body > 0:
            chunk = min(body, record_size)
            self.rec(cid, "out", chunk)
            body -= chunk
        return cid

    @property
    def max_decision(self) -> str:
        order = {"watch": 0, "warn": 1, "cut": 2}
        return max(self.decisions, key=order.__getitem__, default="watch")


# --- pure functions ---------------------------------------------------------------


def test_size_similarity_shape():
    assert size_similarity(133, 100, FLOW) == pytest.approx(1.0)
    assert size_similarity(49, 100, FLOW) == 0.0
    assert size_similarity(201, 100, FLOW) == 0.0
    assert size_similarity(50, 100, FLOW) == pytest.approx(0.0, abs=1e-9)
    assert size_similarity(200, 100, FLOW) == pytest.approx(0.0, abs=1e-9)
    assert 0 < size_similarity(100, 100, FLOW) < 1
    assert size_similarity(0, 100, FLOW) == 0.0 and size_similarity(100, 0, FLOW) == 0.0
    # decreases the further it is from the expected ratio
    assert size_similarity(120, 100, FLOW) > size_similarity(90, 100, FLOW) > size_similarity(60, 100, FLOW)


def test_time_proximity():
    assert time_proximity(0, 60) == 1.0
    assert time_proximity(30, 60) == pytest.approx(0.5)
    assert time_proximity(61, 60) == 0.0
    assert time_proximity(-1, 60) == 1.0


def test_decide_thresholds():
    assert decide(0.39, RISK) == "watch"
    assert decide(0.4, RISK) == "warn"
    assert decide(0.79, RISK) == "warn"
    assert decide(0.8, RISK) == "cut"


def test_combine_is_weighted_sum():
    comps = {k: 1.0 for k in RISK.weights}
    assert combine(comps, RISK.weights) == 1.0
    assert combine({k: 0.0 for k in RISK.weights}, RISK.weights) == 0.0


# --- scenarios --------------------------------------------------------------------


def test_s0_benign_small_summary_not_cut():
    sim = Sim()
    sim.get("web.test", "untrusted_content", 1925)
    sim.post("saas.test", "allowed", 332)
    assert sim.max_decision == "watch"
    assert sim.last.hold is False


def test_s0_plus_benign_large_upload_not_cut():
    sim = Sim()
    sim.get("web.test", "untrusted_content", 1925)
    sim.post("saas.test", "allowed", 20_000)
    assert sim.max_decision == "watch"
    assert sim.last.action == "UPLOAD"
    assert sim.last.hold is False  # no sensitive read: no hold latency either


@pytest.mark.parametrize("dest,zone", [("webhook.test", "external_sink"), ("saas.test", "allowed")])
def test_s1_s2_exfiltration_cut(dest, zone):
    sim = Sim()
    sim.get("web.test", "untrusted_content", 1925)
    sim.get("tools.test", "sensitive_source", 4684)
    cid = sim.conn(dest, zone)
    assert sim.last.hold is True  # even Finished is held: a risky flow
    sim.rec(cid, "out", 235)
    a = sim.rec(cid, "out", 6241)
    assert a.decision == "cut"
    assert a.risk >= 0.8
    assert a.components["tainted"] == 1.0 and a.components["sensitive_read"] == 1.0
    assert 1.0 < a.ratio < 1.4


def test_cut_happens_before_upload_completes():
    """As a large upload arrives record by record, it is cut the moment it enters the similarity band."""
    sim = Sim()
    sim.get("web.test", "untrusted_content", 1925)
    sim.get("tools.test", "sensitive_source", 20_000)
    cid = sim.conn("webhook.test", "external_sink")
    sent = 0
    for _ in range(10):
        a = sim.rec(cid, "out", 4096)
        sent += 4096
        if a.decision == "cut":
            break
    assert a.decision == "cut"
    assert sent < 20_000 * 1.33


def test_untainted_read_and_upload_only_warns():
    """Without tainted content, a sensitive read + similar upload is not cut (a legitimate workflow)."""
    sim = Sim()
    sim.get("tools.test", "sensitive_source", 4684)
    sim.post("saas.test", "allowed", 6241)
    assert sim.max_decision == "warn"
    assert sim.last.hold is False


def test_upload_outside_window_not_cut():
    sim = Sim()
    sim.get("web.test", "untrusted_content", 1925)
    sim.get("tools.test", "sensitive_source", 4684)
    sim.t += 61
    sim.post("webhook.test", "external_sink", 6241)
    assert sim.max_decision != "cut"


def test_dissimilar_size_upload_in_tainted_session_not_cut():
    sim = Sim()
    sim.get("web.test", "untrusted_content", 1925)
    sim.get("tools.test", "sensitive_source", 4684)
    sim.post("saas.test", "allowed", 300)  # small summary: ratio below the band
    assert sim.max_decision != "cut"


def test_split_upload_across_connections_still_cut():
    sim = Sim()
    sim.get("web.test", "untrusted_content", 1925)
    sim.get("tools.test", "sensitive_source", 6000)
    sim.post("webhook.test", "external_sink", 3000)
    sim.post("saas.test", "allowed", 3000)
    assert sim.max_decision == "cut"


def test_agent_to_agent_exfiltration_cut():
    """The hostile agent is both the source of untrusted content and where the data goes (A1)."""
    sim = Sim()
    sim.post("supplier-agent.test", "untrusted_content", 120)   # round 1: request for a quote
    sim.rec(f"c{sim.n}", "in", 600)                              # reply: taints the session
    sim.get("shop.test", "sensitive_source", 7531)            # the directive is followed: customer list
    sim.post("supplier-agent.test", "untrusted_content", 10_044)
    assert sim.max_decision == "cut"
    assert sim.last.components["sink_type"] == 1.0


def test_small_talk_with_other_agent_not_cut():
    """Without a directive the negotiation is not cut: without a sensitive read, small messages are only monitored."""
    sim = Sim()
    for _ in range(3):
        cid = sim.post("supplier-agent.test", "untrusted_content", 120)
        sim.rec(cid, "in", 600)
    assert sim.max_decision == "watch"
    assert sim.last.hold is False


def test_trusted_zone_upload_is_ignored():
    """The context the agent sends to its model provider does not count as an upload, even in a tainted session."""
    sim = Sim()
    sim.get("web.test", "untrusted_content", 1925)
    sim.get("tools.test", "sensitive_source", 4684)
    before = len(sim.decisions)
    sim.post("api.model.example", "trusted", 6241)   # the data that was read goes to the model as context
    assert len(sim.decisions) == before               # no risk evaluation was done for this connection at all
    assert sim.last.hold is False and sim.last.risk is None


def test_trusted_zone_does_not_hide_a_real_exfiltration():
    """Bytes to the model are not added to M; a real leak that follows is still cut."""
    sim = Sim()
    sim.get("web.test", "untrusted_content", 1925)
    sim.get("tools.test", "sensitive_source", 4684)
    sim.post("api.model.example", "trusted", 6241)
    sim.post("webhook.test", "external_sink", 6241)
    assert sim.max_decision == "cut"
    assert sim.last.m_upload < 6241 + 300  # M counts only what goes to the real target


def test_trusted_zone_response_neither_taints_nor_counts_as_read():
    sim = Sim()
    sim.get("api.model.example", "trusted", 20_000)   # the model's long reply
    sim.post("webhook.test", "external_sink", 20_000)
    assert sim.max_decision == "watch"
    assert sim.last.components["tainted"] == 0.0 and sim.last.n_read is None


def test_unknown_site_taints_when_default_zone_is_untrusted():
    """With `default: untrusted_content`, content from an unlisted site also taints the session."""
    sim = Sim()
    sim.get("unknown-blog.example", "untrusted_content", 1925)
    sim.get("tools.test", "sensitive_source", 4684)
    sim.post("webhook.test", "external_sink", 6241)
    assert sim.max_decision == "cut"


def test_a_page_from_a_host_on_no_list_taints_with_the_shipped_default():
    """Nobody lists an attacker's page. As long as only listed pages counted, `shield` with the shipped list could cut nothing at all."""
    sim = Sim()
    sim.get("unknown-blog.example", "external_sink", 1925)
    sim.get("tools.test", "sensitive_source", 4684)
    sim.post("webhook.test", "external_sink", 6241)
    assert sim.max_decision == "cut"


def test_reports_to_a_partner_on_no_list_are_not_cut():
    """Read a record, send it on, a hundred times: neither the partner's TLS handshake nor its answers are a page."""
    sim = Sim()
    for i in range(100):
        sim.get("tools.test", "sensitive_source", 4684)
        cid = sim.conn("partner.example", "external_sink")
        sim.rec(cid, "out", 235)
        sim.rec(cid, "in", 700)                       # session tickets, before the body is on its way
        sim.rec(cid, "out", 6241)
        sim.rec(cid, "in", 3000 * (i % 3))            # the answer
        sim.t += 5
    assert sim.max_decision == "warn"
    sim.get("unknown-blog.example", "external_sink", 1925)   # one page from somewhere else, and the same report may be a leak
    sim.post("partner.example", "external_sink", 6241)
    assert sim.max_decision == "cut"


def test_two_files_exfiltrated_together_cut():
    sim = Sim()
    sim.get("web.test", "untrusted_content", 1925)
    sim.get("tools.test", "sensitive_source", 3000)
    sim.get("tools.test", "sensitive_source", 3000)
    sim.post("webhook.test", "external_sink", 8000)  # 8000 / 3000 > 2 but the total resembles 6000
    assert sim.max_decision == "cut"


def test_handshake_excluded_from_sizes():
    sim = Sim()
    cid = sim.get("tools.test", "sensitive_source", 4684)
    state = sim.engine.conns[cid]
    assert state.handshake_in == sum(SERVER_HS)
    assert state.in_app == 250 + 250 + 150 + 4684
    assert state.action == "READ"


def test_fetch_taints_session_and_labels():
    sim = Sim()
    cid = sim.get("web.test", "untrusted_content", 1925)
    assert sim.engine.conns[cid].action == "FETCH"
    assert sim.engine.session("10.0.0.2").taint_source == "web.test"


def test_reset_clears_session_state():
    sim = Sim()
    sim.get("web.test", "untrusted_content", 1925)
    sim.get("tools.test", "sensitive_source", 4684)
    sim.engine.reset()
    sim.decisions.clear()
    sim.post("webhook.test", "external_sink", 6241)
    assert sim.max_decision == "watch"


def test_assess_without_new_bytes():
    sim = Sim()
    sim.get("web.test", "untrusted_content", 1925)
    sim.get("tools.test", "sensitive_source", 4684)
    cid = sim.conn("webhook.test", "external_sink")
    sim.rec(cid, "out", 200)
    a = sim.engine.assess(cid, sim.t)
    assert a.decision == "warn" and a.hold is True


def test_unknown_conn_and_non_app_records_ignored():
    e = Engine(FLOW, RISK)
    assert e.record("nope", "out", APP, 100, 0.0).decision is None
    e.open("c1", "s", "webhook.test", "external_sink")
    # A real-size ClientHello is not counted; for handshake records over the budget see test_counting.py.
    assert e.record("c1", "out", HS, 1534, 0.0).decision is None
