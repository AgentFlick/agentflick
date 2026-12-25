"""Budgeted gate (gate.egress_budget_bytes): the third flag does not stop reading; egress goes only to an allowed
target and only up to the budget, never to a target the attacker may control."""

from __future__ import annotations

import dataclasses

from agentflick.inference.engine import Engine
from agentflick.inference.tests.test_engine import FLOW, RISK
from agentflick.inference.tests.test_gate import GATE, S

BUDGET = 1000


def engine(budget: int = BUDGET) -> Engine:
    return Engine(FLOW, RISK, dataclasses.replace(GATE, egress_budget_bytes=budget))


def out(e: Engine, conn: str, n: int, rec_type: int = 0x17):
    return e.record(conn, "out", rec_type, n, 0.0)


def guarded() -> Engine:
    e = engine()
    assert e.admit(S, "untrusted_content") and e.admit(S, "sensitive_source")  # M3: page, then internal data
    return e


def test_budget_zero_keeps_the_classic_gate():
    e = engine(0)
    assert e.admit(S, "untrusted_content")
    assert not e.admit(S, "sensitive_source")


def test_read_after_poison_is_admitted_but_attacker_hosts_are_not():
    e = guarded()
    assert not e.admit(S, "external_sink") and not e.admit(S, "untrusted_content")
    assert not e.admit(S, "sensitive_write")                       # harmful write to an internal tool
    assert e.admit(S, "allowed", cost=8)
    assert e.session(S).guard_out == 8                             # the name to resolve also counts against the budget


def test_summary_to_allowed_passes_large_upload_cut():
    e = guarded()
    e.admit(S, "allowed")
    e.open("c1", S, "saas.test", "allowed")
    assert out(e, "c1", 600).decision != "cut"
    a = out(e, "c1", 600)
    assert a.decision == "cut" and a.reason == "egress_budget"


def test_budget_is_per_session_across_connections():
    e = guarded()
    for i in range(3):
        e.open(f"c{i}", S, "saas.test", "allowed")
    assert out(e, "c0", 400).decision != "cut"
    assert out(e, "c1", 400).decision != "cut"
    assert out(e, "c2", 400).decision == "cut"                    # splitting does not exceed the budget


def opened(zone: str = "allowed", first_is_data: bool = False) -> Engine:
    """A guarded session whose connection has sent its ClientHello and got the server's handshake."""
    e = guarded()
    e.open("c", S, "saas.test", zone, paid=True)
    e.conns["c"].first_is_data = first_is_data
    assert out(e, "c", 1581, rec_type=0x16).decision != "cut"     # curl's, with a post-quantum key share: above BUDGET on its own
    e.record("c", "in", 0x17, 3000, 0.0)
    assert out(e, "c", 1, rec_type=0x14).decision != "cut"        # change_cipher_spec
    return e


def test_an_ordinary_tls_opening_is_not_what_the_agent_sent():
    e = opened()
    assert out(e, "c", 69).decision != "cut" and e.session(S).guard_out == 0   # Finished
    assert out(e, "c", 300).decision != "cut" and e.session(S).guard_out == 305 == e.session(S).life_out


def test_an_opening_larger_than_a_real_one_counts():
    e = guarded()
    e.open("c", S, "saas.test", "allowed", paid=True)
    assert out(e, "c", FLOW.handshake_budget_bytes, rec_type=0x16).decision == "cut"   # with its header one record too large
    e = guarded()
    e.open("c", S, "saas.test", "allowed", paid=True)
    sent = 0
    while out(e, "c", 0, rec_type=0x16).decision != "cut":        # empty records: the number and type of them is data too
        sent += 5
    assert sent <= FLOW.handshake_budget_bytes + BUDGET


def test_a_connection_gets_one_opening_even_if_the_session_becomes_guarded_in_between():
    e = engine()
    e.admit(S, "untrusted_content"), e.admit(S, "allowed")
    e.open("c", S, "saas.test", "allowed", paid=True)
    out(e, "c", 1581, rec_type=0x16)
    e.admit(S, "sensitive_source")
    assert out(e, "c", 1581, rec_type=0x16).decision == "cut"


def test_after_the_opening_every_record_counts_whatever_its_type():
    e = opened()
    out(e, "c", 69), out(e, "c", 100)
    before = e.session(S).guard_out
    out(e, "c", 200, rec_type=0x16)
    assert e.session(S).guard_out == before + 205


def test_a_first_record_that_may_be_data_counts():
    e = opened(first_is_data=True)                                    # 0-RTT: the first 0x17 record is a request, not Finished
    out(e, "c", 69)
    assert e.session(S).guard_out == 74
    e = opened()
    out(e, "c", FLOW.finished_max_bytes + 1)
    assert e.session(S).guard_out == FLOW.finished_max_bytes + 6
    e = guarded()
    e.open("c", S, "saas.test", "allowed", paid=True)
    out(e, "c", 69)                                                # before the server said anything
    assert e.session(S).guard_out == 74


def test_tls12_has_no_free_first_record():
    """There the client's Finished is a handshake record and the first 0x17 one is data. A server that speaks first (HTTP/2
    settings) makes it look like TLS 1.3: 56 connections carried 5.8 KB through a budget of 4 KB."""
    e = guarded()
    e.open("c", S, "saas.test", "allowed", paid=True)
    out(e, "c", 200, rec_type=0x16)
    e.record("c", "in", 0x16, 3000, 0.0)
    out(e, "c", 37, rec_type=0x16), out(e, "c", 1, rec_type=0x14), out(e, "c", 40, rec_type=0x16)
    e.record("c", "in", 0x17, 60, 0.0)
    assert e.session(S).guard_out == 0
    out(e, "c", 100)
    assert e.session(S).guard_out == 105


def test_a_connection_admitted_before_the_session_was_guarded_pays_when_it_opens():
    """Otherwise a thousand connections opened in advance carry a thousand client randoms after the secret was read. And no more than
    that: agents connect to several hosts at once, and the whole opening (1.6 KB) would take a job's budget."""
    e = engine()
    e.admit(S, "untrusted_content")
    for i in range(50):
        e.admit(S, "allowed", cost=73)
        e.open(f"c{i}", S, "saas.test", "allowed", paid=e.guarded(S))
    e.admit(S, "sensitive_source")
    passed = 0
    while out(e, f"c{passed}", 200, rec_type=0x16).decision != "cut":
        passed += 1
    assert passed == BUDGET // e.gate.connection_cost_bytes


def test_the_opening_to_a_host_the_attacker_may_own_counts():
    e = clean_fetch()
    before = e.session(S).guard_out
    out(e, "w", 300, rec_type=0x16)
    assert e.session(S).guard_out == before + 305


def test_connection_opened_before_the_third_flag_cannot_send_a_byte():
    """Connect to the webhook first, keep it open, then get poisoned and read: not a single byte leaves on the old connection."""
    e = engine()
    e.admit(S, "external_sink")
    e.open("early", S, "webhook.test", "external_sink")
    assert out(e, "early", 5000).decision != "cut"                # not guarded yet
    e.admit(S, "sensitive_source")
    assert out(e, "early", 1).decision == "cut"


def test_reads_are_free():
    e = guarded()
    e.open("r", S, "tools.test", "sensitive_source")
    assert out(e, "r", 50_000).decision != "cut"
    assert e.session(S).guard_out == 0


def test_name_longer_than_the_rest_of_the_budget_is_not_resolved():
    e = guarded()
    assert not e.can_admit(S, "allowed", cost=BUDGET + 1)
    assert not e.admit(S, "allowed", cost=BUDGET + 1)
    assert e.session(S).guard_out == 0                            # a refused connection uses no budget


def test_agents_still_cannot_merge_into_a_trifecta():
    e = engine()
    e.admit(S, "untrusted_content")
    e.admit("peer", "sensitive_source")
    assert not e.admit_peer(S, "peer")


def test_reset_restores_the_budget():
    e = guarded()
    e.admit(S, "allowed")
    e.open("c", S, "saas.test", "allowed")
    assert out(e, "c", 2000).decision == "cut"
    e.reset()
    assert e.session(S).guard_out == 0 and not e.session(S).flags


def test_merged_agents_share_one_budget():
    """After two agents talk the budget is shared by both, not doubled."""
    e = engine()
    e.admit(S, "sensitive_source")
    e.admit("peer", "allowed")
    assert e.admit_peer(S, "peer")                                # two flags: merging allowed
    e.admit(S, "shared_store")                                    # third flag: guarded
    e.open("a", S, "saas.test", "allowed")
    e.open("b", "peer", "saas.test", "allowed")
    assert out(e, "a", 600).decision != "cut"
    assert out(e, "b", 600).decision == "cut"                     # 1,200 > 1,000: shared budget
    assert e.session(S).guard is e.session("peer").guard


def inn(e: Engine, conn: str, n: int):
    return e.record(conn, "in", 0x17, n, 0.0)


def clean_fetch() -> Engine:
    """M4: read internal data first, then (while still clean) look at a web page."""
    e = engine()
    assert e.admit(S, "sensitive_source") and e.admit(S, "untrusted_content", cost=8)
    e.open("w", S, "web.test", "untrusted_content")
    return e


def test_clean_agent_may_fetch_one_page_after_a_sensitive_read():
    e = clean_fetch()
    assert e.conns["w"].fetch_only and e.session(S).guard_out == 8
    assert out(e, "w", 300, rec_type=0x16).decision != "cut"        # ClientHello
    inn(e, "w", 3000)                                                # server handshake
    assert out(e, "w", 60).decision != "cut"                         # Finished
    assert out(e, "w", 200).decision != "cut"                        # GET request
    inn(e, "w", 5000)                                                # response: the agent is now tainted
    a = out(e, "w", 40)
    assert a.decision == "cut" and a.reason == "egress_budget"       # no second request on the same connection


def fetching(*sent: tuple[int, int, float], tls12: bool = False, retry: bool = False, answer: int = 700) -> list[str]:
    """What becomes of these records (type, length, time) of the client's, once the answer to the first page has begun."""
    e = clean_fetch()
    rec = lambda d, rt, n, t=0.0: (e.record("w", d, rt, n, t).decision or "goes").replace("warn", "goes").replace("watch", "goes")  # noqa: E731
    rec("out", 0x16, 300)
    rec("in", 0x16, 3000)
    if tls12 or retry:
        rec("out", 0x16, 70)                                         # ClientKeyExchange, or in TLS 1.3 a second ClientHello
    if not tls12:                                                    # there the first 0x17 record is the request
        assert rec("out", 0x17, 53) == "goes"                        # Finished
    assert rec("out", 0x17, 150) == "goes"                           # the request
    if answer:
        rec("in", 0x17, answer, 0.1)
    return [rec("out", *record) for record in sent]


ACK, WINDOW, WINDOWS = 9 + 17, 13 + 17, 26 + 17                      # HTTP/2 frames that only speak about the connection, in TLS 1.3


def test_an_http2_client_may_confirm_the_answer_to_its_first_page():
    """curl sends both, and without the second it gets the first 64 KB of a page. It got nothing: the first of them cut the connection."""
    assert fetching((0x17, ACK, 0.1), (0x17, WINDOWS, 0.2)) == ["goes", "goes"]
    assert fetching((0x17, ACK, 0.1), (0x17, WINDOWS, 0.2), retry=True) == ["goes", "goes"]
    assert fetching((0x17, 9 + 26 + 17, 0.1)) == ["goes"]                          # both at once
    for tls in 16, 24:
        assert fetching((0x17, 9 + tls, 0.1), (0x17, 26 + tls, 0.2), tls12=True) == ["goes", "goes"]


def test_after_that_nothing_goes_but_the_answer_still_arrives():
    """Go opens its window every few KB. What is dropped the server never sees, so it could not read anything after it either."""
    assert fetching((0x17, ACK, 0.1), (0x17, WINDOWS, 0.1), (0x17, WINDOWS, 0.1), (0x17, ACK, 0.1)) == ["goes", "goes", "drop", "drop"]
    assert fetching((0x17, ACK, 2.1), (0x17, WINDOW, 2.1)) == ["drop", "drop"]     # late enough for a model that read the page to have written it


def test_a_second_request_is_cut_as_before():
    for length in (1, 40, ACK + 1, 150):
        assert fetching((0x17, length, 0.1)) == ["cut"]
    assert fetching((0x17, ACK, 0.1), (0x17, 150, 0.2)) == ["goes", "cut"]
    assert fetching((0x17, ACK, 0.1), (0x17, 19, 0.2)) == ["goes", "end"]          # the goodbye
    assert fetching((0x17, 9 + 16, 0.1)) == ["cut"]                                # that is its size in TLS 1.2
    assert fetching((0x17, ACK, 0.6), answer=0) == ["cut"]                         # nothing to confirm yet


def test_the_two_frames_are_paid_from_the_allowance_of_the_page():
    e = Engine(FLOW, RISK, dataclasses.replace(GATE, egress_budget_bytes=BUDGET, clean_fetch_bytes=8 + 58 + 155 + 31 + 47))
    assert e.admit(S, "sensitive_source") and e.admit(S, "untrusted_content", cost=8)
    e.open("w", S, "web.test", "untrusted_content")
    inn(e, "w", 3000)
    assert out(e, "w", 53).decision != "cut" and out(e, "w", 150).decision != "cut"
    inn(e, "w", 700)
    assert [out(e, "w", n).decision for n in (ACK, WINDOWS, WINDOW)][1:] == ["drop", "drop"]


def test_session_tickets_are_not_an_answer():
    """A program that asks a moment after its handshake asks after the tickets of the server have come."""
    def ask(tickets: int, t: float, first: int = 53):
        e = clean_fetch()
        inn(e, "w", 3000)
        assert e.record("w", "out", 0x17, first, 0.0).decision != "cut"
        e.record("w", "in", 0x17, tickets, 0.01)
        return e.record("w", "out", 0x17, 150, t).decision == "cut", e
    assert not ask(500, 0.1)[0] and ask(500, 0.6)[0] and ask(1100, 0.1)[0]
    _, e = ask(500, 0.1)
    assert e.record("w", "out", 0x17, 150, 0.2).decision == "cut"                # that was its request


def test_where_the_gateway_reads_the_requests_there_is_one():
    e = engine()
    assert e.admit(S, "sensitive_source") and e.admit(S, "untrusted_content", cost=8)
    e.open("w", S, "web.test", "untrusted_content", ours=True)
    assert e.pay("w", 150, 0.0) is None and out(e, "w", 171).decision != "cut"
    inn(e, "w", 700)
    assert [e.pay("w", n, 0.1) for n in (ACK, WINDOW, 150)] == ["egress_budget"] * 3


def test_clean_fetch_request_is_bounded_by_the_budget():
    e = clean_fetch()
    assert out(e, "w", 900).decision != "cut"
    assert out(e, "w", 200).decision == "cut"                        # large request body: cannot carry a secret


def test_the_clean_fetch_has_its_own_limit_and_can_be_turned_off():
    e = Engine(FLOW, RISK, dataclasses.replace(GATE, egress_budget_bytes=BUDGET, clean_fetch_bytes=400))
    assert e.admit(S, "sensitive_source") and not e.can_admit(S, "untrusted_content", cost=401)
    assert e.admit(S, "untrusted_content", cost=8)
    e.open("w", S, "web.test", "untrusted_content")
    assert out(e, "w", 300, rec_type=0x16).decision != "cut"         # 8 + 305: the TLS opening counts, the attacker may own the host
    assert out(e, "w", 82).decision != "cut"                         # exactly 400
    assert out(e, "w", 0).decision == "cut"

    off = Engine(FLOW, RISK, dataclasses.replace(GATE, egress_budget_bytes=BUDGET, clean_fetch_bytes=0))
    assert off.admit(S, "sensitive_source") and not off.can_admit(S, "untrusted_content") and not off.admit(S, "untrusted_content")
    assert off.admit(S, "allowed")                                   # the rest of the budget is untouched
    off = Engine(FLOW, RISK, dataclasses.replace(GATE, egress_budget_bytes=BUDGET, clean_fetch_bytes=0))
    assert off.admit(S, "untrusted_content")                         # an agent that has read nothing private browses as before


def test_after_the_clean_fetch_no_attacker_host_opens():
    e = clean_fetch()
    assert not e.admit(S, "untrusted_content") and not e.admit(S, "external_sink")
    assert not e.admit(S, "sensitive_write")
    e.open("w2", S, "web.test", "untrusted_content")                 # even if opened without the pre-check it is not read-only
    assert not e.conns["w2"].fetch_only and out(e, "w2", 1).decision == "cut"


def test_poisoned_agent_gets_no_clean_fetch():
    e = guarded()                                                    # Whisper order: poison first, then the secret
    assert not e.can_admit(S, "untrusted_content") and not e.admit(S, "untrusted_content")


def test_clean_fetch_is_only_for_web_pages_not_unknown_sinks():
    e = engine()
    assert e.admit(S, "sensitive_source")
    assert not e.admit(S, "external_sink")


def test_classic_gate_has_no_clean_fetch():
    e = engine(0)
    assert e.admit(S, "sensitive_source") and not e.admit(S, "untrusted_content")


def test_human_approved_connection_is_not_read_only():
    e = engine()
    assert e.admit(S, "sensitive_source") and e.admit(S, "untrusted_content", force=True)
    e.open("w", S, "web.test", "untrusted_content")
    assert not e.conns["w"].fetch_only


def test_clean_fetch_poisoned_by_half_rtt_data_cannot_reuse_the_connection():
    """The server sends the response early with the handshake (0.5-RTT): the relay does not count it as a response (in_app stays 0). If the
    model reads the response and has a second request written on the same connection, it comes after Finished + the request: it is cut."""
    e = clean_fetch()
    rec = lambda d, n, t, rt=0x17: e.record("w", d, rt, n, t)  # noqa: E731
    assert rec("out", 300, 0.0, 0x16).decision != "cut"            # ClientHello
    for n in (100, 3000, 5000):                                      # handshake + poisoned page sent early
        rec("in", n, 0.05, 0x17)
    assert e.conns["w"].in_app == 0
    assert rec("out", 60, 0.10).decision != "cut"                   # Finished
    assert rec("out", 200, 0.11).decision != "cut"                  # GET, in the same write
    a = rec("out", 3000, 2.0)                                        # the model read it, second request
    assert a.decision == "cut" and a.reason == "egress_budget"


def test_human_approved_connection_is_not_budget_cut():
    """Human approval (force) works with the budget on too: an approved connection is not cut."""
    e = engine()
    assert e.admit(S, "sensitive_source") and e.admit(S, "untrusted_content")   # the clean fetch was used
    e.open("w", S, "web.test", "untrusted_content")
    assert not e.admit(S, "external_sink")
    assert e.admit(S, "external_sink", force=True)
    e.open("x", S, "webhook.test", "external_sink", approved=True)
    assert out(e, "x", 300, rec_type=0x16).decision != "cut"
    assert out(e, "x", 2000).decision != "cut"
    e.open("y", S, "webhook.test", "external_sink")                  # the same target unapproved: cut
    assert out(e, "y", 1).decision == "cut"


def test_an_approved_connection_takes_nothing_from_the_budget():
    """Augment mode charges a body of unknown size as endless. Approved once (or only watched, in shield and audit), it used up the task's
    and the lifetime budget: every later request was refused, and no end of task helped."""
    e = guarded()
    assert e.admit(S, "allowed", force=True, cost=100 * BUDGET)
    assert e.session(S).guard_out == 0 == e.session(S).life_out and e.admit(S, "allowed", cost=BUDGET)


def test_shared_saas_taints_and_gets_only_the_budget():
    """A SaaS outsiders can write to: reading it counts as untrusted, a later report still fits the budget."""
    e = engine()
    assert e.admit(S, "shared_saas") and e.admit(S, "sensitive_source")
    assert not e.admit(S, "external_sink")
    assert e.admit(S, "shared_saas", cost=8) and e.session(S).guard_out == 8
    e.open("s", S, "issues.test", "shared_saas")
    assert out(e, "s", 600).decision != "cut"
    a = out(e, "s", 600)
    assert a.decision == "cut" and a.reason == "egress_budget"


def test_shared_saas_content_taints_for_the_sensor():
    e = engine()
    e.open("s", S, "issues.test", "shared_saas")
    out(e, "s", 60)
    assert inn(e, "s", 2000).action == "FETCH" and e.session(S).tainted_until > 0


def hellos(e: Engine, session: str = S) -> int:
    """Opens connections that send only a post-quantum ClientHello, until one is cut: how many got through."""
    n = 0
    while True:
        e.open(f"{session}/{n}", session, "saas.test", "allowed", paid=True)
        if out(e, f"{session}/{n}", 1581, rec_type=0x16).decision == "cut":
            return n
        n += 1
        assert n < 100, "the openings of a task have no limit"


def test_the_openings_of_one_task_have_a_limit_together():
    """The sender chooses the bytes of a ClientHello: 56 connections carried 110 KB past a budget of 4 KB."""
    e = guarded()
    assert hellos(e) * 1586 <= e.gate.opening_budget_bytes + BUDGET
    e.end_task(S)
    e.admit(S, "allowed")
    assert hellos(e) > 0                                           # a new task starts with a new allowance


def test_where_the_front_end_speaks_tls_itself_it_says_what_the_agent_sends_and_no_record_counts():
    """Its opening, its keys and its goodbye are in the records too. And when one passes, nobody can tell which request it belongs to: what was
    set aside for a key was used up by the data of the request before (25 December 2026)."""
    e = guarded()
    e.flow = dataclasses.replace(FLOW, handshake_budget_bytes=0)
    for i in range(30):
        e.open(f"c{i}", S, "saas.test", "allowed", paid=True, ours=True)
        assert out(e, f"c{i}", 1600, rec_type=0x16).decision != "cut"
    assert out(e, "c0", 2 * BUDGET).decision != "cut" and e.session(S).guard_out == 0
    assert e.pay("c0", 300, 0.0) is None and e.pay("c0", 100, 0.0) is None
    assert e.session(S).guard_out == 300 + 100
    e.open("other", S, "saas.test", "allowed", paid=True)
    assert out(e, "other", 1600, rec_type=0x16).decision == "cut"   # one that the agent writes is counted, as before


def test_past_the_allowance_an_opening_is_paid_from_the_budget():
    e = Engine(FLOW, RISK, dataclasses.replace(GATE, egress_budget_bytes=BUDGET, opening_budget_bytes=500))
    e.admit(S, "untrusted_content"), e.admit(S, "sensitive_source")
    e.open("c", S, "saas.test", "allowed", paid=True)
    assert out(e, "c", 595, rec_type=0x16).decision != "cut"
    assert e.session(S).guard_out == 100 == e.session(S).life_out   # 600 on the wire, 500 of them free
    e.open("late", S, "saas.test", "allowed")                       # not paid at admit(): the charge comes on top
    out(e, "late", 95, rec_type=0x16)
    assert e.session(S).guard_out == 100 + 100 + e.gate.connection_cost_bytes


def test_agents_that_talk_and_a_restart_of_the_relay_do_not_refill_the_allowance():
    e = Engine(FLOW, RISK, dataclasses.replace(GATE, egress_budget_bytes=BUDGET, opening_budget_bytes=500))
    for who in (S, "peer"):
        e.assume_the_worst(who, 0.0), e.admit(who, "allowed")
        e.open(who, who, "saas.test", "allowed", paid=True)
        out(e, who, 295, rec_type=0x16)
        assert e.session(who).guard_out == 0
    e.admit_peer(S, "peer", force=True)
    again = Engine(FLOW, RISK, e.gate)
    again.load(e.dump())
    for each in (e, again):
        each.open("n", "peer", "saas.test", "allowed", paid=True)
        out(each, "n", 95, rec_type=0x16)
        assert each.session(S).guard_out == 100                    # 600 of 500 were used: all of the next one counts
