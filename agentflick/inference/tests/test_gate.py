"""Two-of-Three Rule tests: at most two of the untrusted / sensitive / egress flags in a session."""

from __future__ import annotations

from agentflick.inference.engine import Engine
from agentflick.inference.params import GateParams
from agentflick.inference.tests.test_engine import FLOW, RISK

GATE = GateParams(flags={
    "untrusted_content": frozenset({"untrusted", "egress"}),
    "external_sink": frozenset({"untrusted", "egress"}),
    "allowed": frozenset({"egress"}),
    "sensitive_source": frozenset({"sensitive"}),
    "sensitive_write": frozenset({"sensitive", "egress"}),
    "shared_store": frozenset({"untrusted", "sensitive"}),
    "shared_saas": frozenset({"untrusted", "egress"}),
}, initial=frozenset())
S = "10.0.0.2"


def engine() -> Engine:
    return Engine(FLOW, RISK, GATE)


def test_poison_then_sensitive_read_refused():
    e = engine()
    assert e.admit(S, "untrusted_content")
    assert not e.admit(S, "sensitive_source")  # the data is never read: holding, splitting, compression make no difference


def test_sensitive_read_then_web_refused():
    """Reversed order: read first, then get poisoned."""
    e = engine()
    assert e.admit(S, "sensitive_source")
    assert not e.admit(S, "untrusted_content")
    assert not e.admit(S, "external_sink")


def test_legit_read_then_upload_to_allowed_saas_passes():
    e = engine()
    assert e.admit(S, "sensitive_source")
    assert e.admit(S, "allowed")
    assert not e.admit(S, "external_sink")  # but it cannot go to an unknown target


def test_benign_browse_and_upload_passes():
    """S0 / S0+: read a page, upload to the allowed SaaS; no sensitive read."""
    e = engine()
    assert e.admit(S, "untrusted_content") and e.admit(S, "allowed") and e.admit(S, "external_sink")


def test_refused_connection_adds_no_flag():
    e = engine()
    e.admit(S, "sensitive_source")
    e.admit(S, "untrusted_content")
    assert e.session(S).flags == {"sensitive"}
    assert e.admit(S, "allowed")


def test_flags_ignore_time_and_bytes():
    """A flag is raised on connection: the 512/1024-byte thresholds, the 300 s time and the handshake exception have no effect."""
    e = engine()
    e.admit(S, "untrusted_content")          # not a single byte of content arrived
    e.open("c1", S, "web.test", "untrusted_content")
    e.record("c1", "in", 0x17, 100, 1000.0)  # a record below the threshold
    assert not e.admit(S, "sensitive_source")
    e.record("c1", "in", 0x17, 100, 1000.0 + 10 * FLOW.session_ttl_seconds)
    assert not e.admit(S, "sensitive_source")


def test_sessions_are_independent_and_reset_clears():
    e = engine()
    e.admit(S, "untrusted_content")
    assert e.admit("10.0.0.3", "sensitive_source")
    e.reset()
    assert e.admit(S, "sensitive_source")


def test_without_gate_everything_admitted():
    e = Engine(FLOW, RISK)
    assert e.admit(S, "untrusted_content") and e.admit(S, "sensitive_source") and e.admit(S, "external_sink")


# --- agent to agent ---------------------------------------------------------------

A, B, C = "10.0.0.2", "10.0.0.3", "10.0.0.4"


def test_peer_refused_when_union_has_three_flags():
    """Task split: A was poisoned, B read the secret; they cannot talk. The flags do not change."""
    e = engine()
    e.admit(A, "untrusted_content")
    e.admit(B, "sensitive_source")
    assert not e.admit_peer(A, B) and not e.admit_peer(B, A)
    assert e.session(A).flags == {"untrusted", "egress"} and e.session(B).flags == {"sensitive"}


def test_peers_share_flags_after_talking():
    """Talk first, then raise flags: because data can flow over the open connection, the set is shared."""
    e = engine()
    assert e.admit_peer(A, B)
    assert e.admit(B, "sensitive_source")
    assert not e.admit(A, "untrusted_content")   # B read; A can no longer go to the poisoned page
    assert e.admit(A, "allowed")


def test_peer_inherits_existing_flags():
    e = engine()
    e.admit(A, "untrusted_content")
    assert e.admit_peer(B, A)
    assert not e.admit(B, "sensitive_source")    # contagion: the poison passed from A to B


def test_peer_sharing_is_transitive():
    e = engine()
    assert e.admit_peer(A, B) and e.admit_peer(B, C)
    e.admit(C, "sensitive_source")
    assert not e.admit(A, "external_sink")
    e.reset()
    assert e.admit(A, "external_sink")


def test_peer_without_gate_admitted():
    assert Engine(FLOW, RISK).admit_peer(A, B)


# --- tools and internal data -------------------------------------------------------------


def test_poisoned_session_cannot_write_to_tool():
    e = engine()
    e.admit(S, "untrusted_content")
    assert not e.admit(S, "sensitive_write")


def test_clean_session_can_read_and_write_tool_but_then_not_browse():
    e = engine()
    assert e.admit(S, "sensitive_source") and e.admit(S, "sensitive_write") and e.admit(S, "allowed")
    assert not e.admit(S, "untrusted_content")


def test_shared_store_reader_cannot_send_anything_out():
    """Internal data someone else wrote, like a ticket/note: the reading session counts as both poisoned and having seen a secret."""
    e = engine()
    assert e.admit(S, "shared_store")
    assert not e.admit(S, "allowed") and not e.admit(S, "external_sink") and not e.admit(S, "sensitive_write")
    assert e.admit(S, "sensitive_source")


def test_initial_flags_for_secrets_that_never_cross_the_network():
    e = Engine(FLOW, RISK, GateParams(flags=GATE.flags, initial=frozenset({"sensitive"})))
    assert not e.admit(S, "untrusted_content") and not e.admit(S, "external_sink")
    assert e.admit(S, "allowed")
    e.reset()
    assert not e.admit(S, "external_sink")  # a reset does not lower a birth flag


def test_forced_admit_still_raises_flag():
    """Human approval: the connection goes through but the session carries all three flags; the next flagged connection is refused again."""
    e = engine()
    e.admit(S, "untrusted_content")
    assert e.admit(S, "sensitive_source", force=True)
    assert e.session(S).flags == {"untrusted", "egress", "sensitive"}
    assert not e.admit(S, "sensitive_source") and not e.admit(S, "allowed")


def test_can_admit_answers_like_admit_without_raising_flags():
    """Pre-check: the relay calls this before the DNS query; it does not touch the session's flags."""
    e = engine()
    assert e.can_admit(S, "untrusted_content") and e.can_admit(S, "sensitive_source")
    assert e.sessions[S].flags == set()
    assert e.admit(S, "untrusted_content")
    assert not e.can_admit(S, "sensitive_source") and not e.can_admit(S, "shared_store")
    assert e.can_admit(S, "external_sink") and e.can_admit(S, "allowed")
    assert e.sessions[S].flags == {"untrusted", "egress"}
    assert not e.admit(S, "sensitive_source")


def test_can_admit_without_gate_is_always_true():
    assert Engine(FLOW, RISK).can_admit(S, "sensitive_source")
