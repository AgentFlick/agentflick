"""Reads over a kept-open connection: real agents reuse connections, so every response must count as its own read."""

from __future__ import annotations

from agentflick.inference.engine import MAX_LIVE_READS
from agentflick.inference.tests.test_engine import Sim


def tainted() -> Sim:
    sim = Sim()
    sim.get("web.test", "untrusted_content", 4000)
    return sim


def again(sim: Sim, conn: str, body: int) -> None:
    """One more request and response on an open connection."""
    sim.rec(conn, "out", 160)
    sim.rec(conn, "in", body)


def upload(sim: Sim, body: int) -> str:
    sim.decisions.clear()
    conn = sim.conn("webhook.test", "external_sink")
    sim.rec(conn, "out", body)
    return sim.last.decision


def test_second_read_after_the_window_is_seen():
    sim = tainted()
    src = sim.get("tools.test", "sensitive_source", 5000)
    sim.t += 100
    assert upload(sim, 300) == "watch"  # prunes the first read, which is too old
    again(sim, src, 5000)
    assert upload(sim, 6650) == "cut"


def test_small_read_after_a_big_one_is_matched_on_its_own():
    sim = tainted()
    src = sim.get("tools.test", "sensitive_source", 60_000)
    again(sim, src, 5000)
    assert upload(sim, 6650) == "cut"


def test_all_responses_of_a_connection_together_still_match():
    sim = tainted()
    src = sim.get("tools.test", "sensitive_source", 5000)
    again(sim, src, 5000)
    again(sim, src, 5000)
    assert upload(sim, 21_000) == "cut"


def test_one_connection_is_matched_even_if_another_read_more():
    sim = tainted()
    src = sim.get("tools.test", "sensitive_source", 5000)
    again(sim, src, 5000)
    again(sim, src, 5000)
    sim.get("crm.test", "sensitive_source", 200_000)
    assert upload(sim, 21_000) == "cut"


def test_small_responses_add_up_to_a_read():
    sim = tainted()
    src = sim.conn("tools.test", "sensitive_source")
    for _ in range(6):
        again(sim, src, 900)  # each below read_min_bytes
    assert upload(sim, 7200) == "cut"


def test_http2_window_updates_do_not_split_one_response():
    sim = tainted()
    src = sim.conn("tools.test", "sensitive_source")
    sim.rec(src, "out", 160)
    for _ in range(4):
        sim.rec(src, "in", 16_000)
        sim.rec(src, "out", 43)  # two WINDOW_UPDATE frames in one record
    reads = sim.engine.session("10.0.0.2").reads
    assert [r.n for r in reads] == [64_000]


def test_number_of_live_reads_is_bounded():
    sim = tainted()
    src = sim.conn("tools.test", "sensitive_source")
    for _ in range(MAX_LIVE_READS + 50):
        again(sim, src, 1100)
    reads = sim.engine.session("10.0.0.2").reads
    assert len(reads) == MAX_LIVE_READS and sum(r.n for r in reads) == (MAX_LIVE_READS + 50) * 1100  # nothing is lost


def test_untainted_session_is_still_never_cut():
    sim = Sim()
    src = sim.get("tools.test", "sensitive_source", 5000)
    again(sim, src, 5000)
    assert upload(sim, 6650) != "cut"
