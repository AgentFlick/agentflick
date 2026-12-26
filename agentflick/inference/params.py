"""Inference parameters. Values come from agentflick/relay/config.yaml; there are no defaults here."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

RISK_COMPONENTS = ("tainted", "sensitive_read", "size_similarity", "time_proximity", "sink_type")
GATE_FLAGS = ("untrusted", "sensitive", "egress")  # Two-of-Three Rule: at most two in one session
# Limits of the handshake exemptions; these apply if the configuration does not set them (an exemption is never unbounded).
FINISHED_MAX_BYTES = 128
HANDSHAKE_BUDGET_BYTES = 2048


@dataclass(frozen=True, slots=True)
class FlowParams:
    window_seconds: float        # longest time between READ and UPLOAD (T)
    ratio_min: float             # lower bound of the M/N similarity band
    ratio_max: float             # upper bound of the M/N similarity band
    expected_ratio: float        # expected M/N (~1.33 for base64)
    fetch_min_bytes: int         # minimum response total to count as FETCH
    read_min_bytes: int          # minimum response total to count as READ (N)
    upload_min_bytes: int        # minimum outgoing total for the UPLOAD label (M)
    session_ttl_seconds: float   # how long the session stays "tainted"
    # Limits of the handshake exemptions. The sender chooses the record type and the size of the first record; an unbounded
    # exemption would let data dodge counting by being labelled "handshake".
    finished_max_bytes: int = FINISHED_MAX_BYTES          # the client's first 0x17 record counts as Finished only up to this size
    handshake_budget_bytes: int = HANDSHAKE_BUDGET_BYTES  # handshake bytes not counted until the client's first 0x17 record


@dataclass(frozen=True, slots=True)
class RiskParams:
    weights: Mapping[str, float]       # RISK_COMPONENTS -> weight (sum 1)
    sink_scores: Mapping[str, float]   # zone counted as an upload target -> target-type score (0-1)
    warn_at: float
    cut_at: float


@dataclass(frozen=True, slots=True)
class GateParams:
    flags: Mapping[str, frozenset[str]]  # zone -> the flags connecting to that zone raises on the session
    initial: frozenset[str]              # flags every session carries from birth (for a secret that does not come over the network)
    # 0: a connection that would raise the third flag is refused. >0: the session becomes guarded. Connections that do
    # not send data out (reads) open; up to this budget in bytes may go to egress-only zones (allowed target);
    # nothing ever goes to targets the attacker may control or to internal-tool writes.
    egress_budget_bytes: int = 0
    # What a new connection takes from the budget, besides the name to resolve: stands for what a host may show of a TLS
    # opening to its users. The opening itself is not counted, up to flow.handshake_budget_bytes (Engine._opening).
    connection_cost_bytes: int = 64
    # What all TLS openings of one guarded task together may carry uncounted; past it they take from the budget. 0: every one does.
    opening_budget_bytes: int = 16384
    # >0: a second budget over the session's whole life. end_task never resets it (not even clean=True: that is only
    # the orchestrator's claim); only a real restart of the agent does (Engine.forget). 0: off.
    session_budget_bytes: int = 0
    # What the clean first fetch (Engine._clean_fetch) may send, TLS opening included. None: the whole egress budget. 0: there is none.
    clean_fetch_bytes: int | None = None
    # What all guarded sessions together may send to one destination; it refills evenly over dest_budget_seconds. 0: not counted.
    dest_budget_bytes: int = 0
    dest_budget_seconds: float = 86400.0
    dest_budget_enforce: bool = False  # False: a full destination is only reported (an `anomaly` event)
    # What a session that has seen outside content and private data may send, per task, to the hosts that hold private data (zones that raise
    # `sensitive` and not `egress`): with a key of the attacker's own such a host is the attacker's account. 0: no limit.
    source_budget_bytes: int = 0
    # True: the gate decides as usual but refuses nothing; a would-be refusal is only logged (`would_block` event).
    # The data really leaves in this mode. Use it to measure the cost of strict on your own traffic before enforcing.
    audit: bool = False
    # Pending approvals: how long a refusal stays in the queue and how long a granted approval stays usable, and how many
    # refused hosts one session can keep in the queue (the agent can create entries, so the list is bounded).
    approval_ttl_seconds: float = 300.0
    max_pending_per_session: int = 20
    # >0: a session whose connections were cut this many times is quarantined (no egress except `trusted`) until a human lifts it.
    quarantine_after_cuts: int = 0
