"""Event schema and JSONL logger. Schema: docs/event-schema.md.

Events contain metadata only: record size, direction, time, target name. Content bytes are never written.
"""

from __future__ import annotations

import json
import threading
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Literal, TextIO

Direction = Literal["out", "in"]
EventKind = Literal["open", "record", "action", "decision", "close", "reset", "admin", "would_block", "anomaly", "alert", "tool"]
Action = Literal["FETCH", "READ", "UPLOAD"]
Decision = Literal["watch", "warn", "cut"]

DIRECTIONS = ("out", "in")
EVENT_KINDS = ("open", "record", "action", "decision", "close", "reset", "admin", "would_block", "anomaly", "alert", "tool")
ACTIONS = ("FETCH", "READ", "UPLOAD")
DECISIONS = ("watch", "warn", "cut")
TLS_RECORD_TYPES = (0x14, 0x15, 0x16, 0x17)
# Cases where the relay refuses a connection without ever opening it to the target (reason in the close event). The panel explains all of them.
REFUSAL_REASONS = ("allowlist_block", "gate_block", "agent_unknown", "alias_block", "private_block", "unlisted_ip",
                   "shared_zone_block", "auth_required", "auth_failed", "auth_conflict", "quarantine", "canary", "write_path",
                   "write_paths_unset", "unseen_path", "model_request", "read_only_request", "tool_call", "tool_message", "unread_requests", "open_requests", "source_budget", "state_unsaved", "plain_http",
                   "package_pages")
# Reasons of a cut at a limit: what was sent up to it did leave, and a human may allow more. The panel explains all of them.
LIMIT_REASONS = ("egress_budget", "session_budget", "dest_budget", "source_budget", "approval_limit")


@dataclass(frozen=True, slots=True)
class Event:
    t: float
    conn: str
    dest: str
    dir: Direction | None = None
    rec_len: int | None = None
    ev: EventKind = "record"
    rec_type: int | None = None
    zone: str | None = None
    action: Action | None = None
    risk: float | None = None
    decision: Decision | None = None
    held: bool | None = None                    # whether the record was held
    components: dict[str, float] | None = None  # risk components (0-1, unweighted)
    n_read: int | None = None                   # size of the matching READ (N)
    m_upload: int | None = None                 # upload total after the READ (M)
    ratio: float | None = None                  # M/N
    bytes: int | None = None                    # in an action event, the connection's total in the relevant direction
    bytes_out: int | None = None                # at close: total bytes from the agent
    bytes_in: int | None = None                 # at close: total bytes from the target
    fwd_out: int | None = None                  # at close: bytes actually forwarded to the target
    dropped: int | None = None                  # on a cut: held bytes that never went to the target
    mode: str | None = None
    reason: str | None = None
    actor: str | None = None                    # in an admin event: the way by which the change came (ctl, panel, kubernetes)
    by: str | None = None                       # and the person: with `kubernetes` as the API server knows them, with `panel` whose key it was, with `ctl` what was said there
    prev: str | None = None                     # in an admin event: previous value (mode or zone)
    alias_of: str | None = None                 # alias_block, shared_zone_block: the other name that owns the address
    agent: str | None = None                    # name of the authenticated agent (not written for an unauthenticated session)
    tool: str | None = None                     # tool_call, the approval of one, and a call that passes: the tool, and who gets something by it
    count: int | None = None                    # anomaly event: the measured value in the window (connections, hosts or bytes); record: how many
    limit: int | None = None                    # anomaly event: the configured limit it exceeded
    minutes: float | None = None                # gate_approve: how long it lasts; None: it is for one connection
    rule: str | None = None                     # alert event: title of the Sigma rule that matched (agentflick/relay/sigma_detect.py)
    level: str | None = None                    # alert event: the rule's level (informational, low, medium, high, critical)

    def __post_init__(self) -> None:
        if self.ev not in EVENT_KINDS:
            raise ValueError(f"invalid ev: {self.ev!r}")
        if self.dir is not None and self.dir not in DIRECTIONS:
            raise ValueError(f"invalid dir: {self.dir!r}")
        if self.ev == "record" and (self.dir is None or self.rec_len is None):
            raise ValueError("dir and rec_len are required in a record event")
        if self.ev == "alert" and not self.rule:
            raise ValueError("rule is required in an alert event")
        for name in ("rec_len", "bytes", "bytes_out", "bytes_in", "fwd_out", "dropped", "n_read", "m_upload", "count", "limit"):
            value = getattr(self, name)
            if value is not None and value < 0:
                raise ValueError(f"{name} cannot be negative")
        if self.rec_type is not None and self.rec_type not in TLS_RECORD_TYPES:
            raise ValueError(f"invalid rec_type: {self.rec_type!r}")
        if self.action is not None and self.action not in ACTIONS:
            raise ValueError(f"invalid action: {self.action!r}")
        if self.risk is not None and not 0.0 <= self.risk <= 1.0:
            raise ValueError("risk must be between 0 and 1")
        if self.decision is not None and self.decision not in DECISIONS:
            raise ValueError(f"invalid decision: {self.decision!r}")

    def to_dict(self) -> dict[str, object]:
        """Converts to a dict, skipping empty (None) fields."""
        return {k: v for k, v in asdict(self).items() if v is not None}

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, separators=(",", ":"))


class EventLog:
    """Appends events line by line to a JSONL file. Thread-safe. A file that reaches `max_bytes` becomes `<path>.1`; 0: no limit."""

    def __init__(self, path: str | Path, max_bytes: int = 0) -> None:
        self.path, self.max_bytes = Path(path), max_bytes
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._fh: TextIO = self.path.open("a", encoding="utf-8")
        self._lock = threading.Lock()
        self.echo = False  # to the standard output too, all but the records: there is one for each piece of TLS

    def write(self, event: Event) -> None:
        line = event.to_json() + "\n"
        with self._lock:
            self._fh.write(line)
            self._fh.flush()
            if self.max_bytes and self._fh.tell() >= self.max_bytes:
                if self.path.exists():  # not if the new file could not be opened last time: then only that is left to do
                    self.path.replace(f"{self.path}.1")
                full, self._fh = self._fh, self.path.open("a", encoding="utf-8")
                full.close()
        if self.echo and event.ev != "record":
            print(line, end="", flush=True)

    def close(self) -> None:
        with self._lock:
            self._fh.close()
