"""Event log -> Prometheus (`/metrics`), OpenTelemetry (OTLP/HTTP logs) and a chat webhook for what a human must decide.

All read the relay's event log read-only, like the rest of the panel. They live here and not in the relay on purpose: the
relay is fail-closed and has no business waiting on a collector or a scraper. Events are metadata only (docs/event-schema.md),
so nothing sensitive is exported; labels are limited to small fixed sets (never host names, so a hostile agent cannot grow
the series count by connecting to many names).

shortcut: counters are "since the panel started" and kept in memory; OTLP batches are dropped (with a warning) if the collector
is down, there is no retry queue. Add a queue if the export becomes an audit trail.
"""

from __future__ import annotations

import asyncio
import contextlib
import itertools
import json
import logging
import os
import threading
import time
import urllib.request
from collections import Counter
from collections.abc import Iterator
from pathlib import Path
from typing import Any

log = logging.getLogger("panel.export")

LINE_MAX_BYTES = 1 << 20
READ_BYTES = 1 << 20
READ_CHUNKS_MAX = 64  # per scrape or export round, so that a flood cannot keep one busy without end
OTLP_ENDPOINT = os.environ.get("PANEL_OTLP_ENDPOINT", "").strip().rstrip("/")  # e.g. http://collector:4318
OTLP_INTERVAL_SECONDS = float(os.environ.get("PANEL_OTLP_INTERVAL", "5"))
OTLP_BATCH = 500
# Event types worth shipping. `record` is one line per TLS record: too chatty for a log backend (it stays in the panel).
OTLP_KINDS = frozenset({"open", "action", "decision", "close", "reset", "admin", "would_block", "anomaly", "alert", "tool"})

WEBHOOK_URL = os.environ.get("PANEL_WEBHOOK_URL", "").strip()  # Slack-compatible: receives {"text": ...}. The URL is a secret
WEBHOOK_REPEAT_SECONDS = 600  # the agent decides how often it is refused: the same line at most this often
WEBHOOK_LINES = 10            # per message
WEBHOOK_NAME_CHARS = 60       # of a host name: it can carry text the agent wrote


def end_of_full_log(path: Path, file: tuple[int, int] | None, pos: int) -> bytes:
    """The relay calls a full log `<path>.1` and begins a new one. What `file` (device, inode) has after `pos`, if it is that log."""
    with contextlib.suppress(OSError), open(f"{path}.1", "rb") as fh:
        info = os.fstat(fh.fileno())
        if (info.st_dev, info.st_ino) == file:
            fh.seek(pos)
            return fh.read(READ_BYTES)
    return b""


class Tail:
    """Returns the complete lines added to a file since the last call. Starts at the end of the file when created."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._file: tuple[int, int] | None = None
        self._pos = 0
        self._carry = b""
        try:
            info = path.stat()
            self._file, self._pos = (info.st_dev, info.st_ino), info.st_size
        except OSError:
            pass

    def read_all(self) -> Iterator[bytes]:
        """Everything new, chunk by chunk. One chunk per scrape would fall behind a busy relay for good."""
        for _ in range(READ_CHUNKS_MAX):
            lines = self.read()
            if not lines:
                return
            yield from lines

    def read(self) -> list[bytes]:
        try:
            with self.path.open("rb") as fh:
                info = os.fstat(fh.fileno())
                file = info.st_dev, info.st_ino
                chunk = b"" if file == self._file else end_of_full_log(self.path, self._file, self._pos)
                if not chunk:
                    if file != self._file or info.st_size < self._pos:
                        self._file, self._pos, self._carry = file, 0, b""
                    fh.seek(self._pos)
                    chunk = fh.read(READ_BYTES)
        except OSError:
            return []
        self._pos += len(chunk)
        *lines, self._carry = (self._carry + chunk).split(b"\n")
        if len(self._carry) > LINE_MAX_BYTES:
            self._carry = b""
        return [line for line in lines if line]


class Counters:
    """Counts events by small label sets; `render()` is the Prometheus text format."""

    def __init__(self, path: Path) -> None:
        self.tail = Tail(path)
        self.events: Counter[tuple[str, str, str]] = Counter()  # (ev, reason, decision)
        self.bytes_out = 0
        self.bytes_in = 0
        self._lock = threading.Lock()  # every scrape runs in its own thread; two must not count the same lines

    def update(self) -> None:
        for line in self.tail.read_all():
            try:
                e = json.loads(line)
            except ValueError:
                continue
            if not isinstance(e, dict) or not isinstance(e.get("ev"), str):
                continue
            self.events[(e["ev"], str(e.get("reason") or ""), str(e.get("decision") or ""))] += 1
            if e["ev"] == "close":
                self.bytes_out += int(e.get("fwd_out") or 0)
                self.bytes_in += int(e.get("bytes_in") or 0)

    def render(self) -> str:
        with self._lock:
            self.update()
            return self._text()

    def _text(self) -> str:
        out = ["# HELP agentflick_events_total Relay events by type, reason and decision (since the panel started).",
               "# TYPE agentflick_events_total counter"]
        for (ev, reason, decision), n in sorted(self.events.items()):
            out.append(f'agentflick_events_total{{ev="{_esc(ev)}",reason="{_esc(reason)}",decision="{_esc(decision)}"}} {n}')
        out += ["# HELP agentflick_forwarded_bytes_total Bytes forwarded agent -> target (counted at connection close).",
                "# TYPE agentflick_forwarded_bytes_total counter", f"agentflick_forwarded_bytes_total {self.bytes_out}",
                "# HELP agentflick_received_bytes_total Bytes received from targets (counted at connection close).",
                "# TYPE agentflick_received_bytes_total counter", f"agentflick_received_bytes_total {self.bytes_in}"]
        return "\n".join(out) + "\n"


def _esc(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")[:64]


def _attr(key: str, value: Any) -> dict[str, Any] | None:
    if isinstance(value, bool):
        v: dict[str, Any] = {"boolValue": value}
    elif isinstance(value, int):
        v = {"intValue": str(value)}
    elif isinstance(value, float):
        v = {"doubleValue": value}
    elif isinstance(value, str):
        v = {"stringValue": value}
    else:  # nested values (risk components) are flattened by the caller
        return None
    return {"key": key, "value": v}


def to_otlp(events: list[dict[str, Any]]) -> dict[str, Any]:
    """OTLP/HTTP JSON `ExportLogsServiceRequest`: one log record per event, every field an `agentflick.*` attribute."""
    records = []
    for e in events:
        flat = {k: v for k, v in e.items() if k != "components"} | {
            f"component.{k}": v for k, v in (e.get("components") or {}).items()}
        attrs = [a for k, v in flat.items() if k != "t" and (a := _attr(f"agentflick.{k}", v))]
        warn = e.get("decision") in ("warn", "cut") or e["ev"] in ("would_block", "anomaly", "alert")
        records.append({"timeUnixNano": str(int(float(e.get("t", 0)) * 1e9)), "severityText": "WARN" if warn else "INFO",
                        "body": {"stringValue": f"agentflick.{e['ev']}"}, "attributes": attrs})
    return {"resourceLogs": [{"resource": {"attributes": [_attr("service.name", "agentflick")]},
                              "scopeLogs": [{"scope": {"name": "agentflick.relay"}, "logRecords": records}]}]}


def _post(url: str, payload: dict[str, Any]) -> None:
    req = urllib.request.Request(url, json.dumps(payload).encode(), {"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=5):  # noqa: S310 - the endpoint is operator configuration, not agent input
        pass


def _new_events(tail: Tail) -> list[dict[str, Any]]:
    events = []
    for line in tail.read_all():
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if isinstance(e, dict) and e.get("ev") in OTLP_KINDS:
            events.append(e)
    return events


async def otlp_loop(path: Path) -> None:
    """Ships new events to PANEL_OTLP_ENDPOINT every few seconds. Never raises: an export problem must not hurt the panel."""
    tail = Tail(path)
    url = f"{OTLP_ENDPOINT}/v1/logs"
    log.info("OTLP export on: %s", url)
    while True:
        await asyncio.sleep(OTLP_INTERVAL_SECONDS)
        events = await asyncio.to_thread(_new_events, tail)
        for i in range(0, len(events), OTLP_BATCH):
            try:
                await asyncio.to_thread(_post, url, to_otlp(events[i:i + OTLP_BATCH]))
            except Exception as exc:  # noqa: BLE001 - see docstring
                log.warning("OTLP export failed, %d events dropped: %s", len(events) - i, exc)
                break


def notice(e: dict[str, Any]) -> tuple[int, str] | None:
    """(urgency, one line for a human), 0 first; None if the event needs nobody. Names and reasons only, like the log itself.

    The agent chose the host name: it is cut short and written so that no chat service opens it or makes a link of it.
    """
    who, ev, reason = e.get("agent") or "an agent without identity", e.get("ev"), e.get("reason")
    dest = str(e.get("dest"))
    dest = (dest if len(dest) <= WEBHOOK_NAME_CHARS else "..." + dest[-WEBHOOK_NAME_CHARS:]).replace(".", "[.]")
    if ev == "close" and reason == "canary":
        return 0, f"{who} used a planted credential ({dest}): session quarantined"
    if ev == "admin" and reason == "quarantine" and e.get("actor") == "auto":
        return 0, f"{who} was quarantined after repeated cuts"
    if ev == "decision" and e.get("decision") == "cut":
        return 1, f"{who} was cut while sending to {dest} ({e.get('zone')}, {reason})"
    if ev == "close" and reason == "gate_block":
        return 2, f"{who} was refused {dest} ({e.get('zone')}): waiting for approval"
    return None


async def webhook_loop(path: Path) -> None:
    """Tells a chat channel about refusals, cuts and quarantines. Never raises; a message that cannot be sent is dropped."""
    tail = Tail(path)
    sent: dict[str, float] = {}
    log.info("webhook notifications on")
    while True:
        await asyncio.sleep(OTLP_INTERVAL_SECONDS)
        now = time.monotonic()
        sent = {line: t for line, t in sent.items() if now - t < WEBHOOK_REPEAT_SECONDS}
        by_agent: list[dict[Any, dict[str, None]]] = [{}, {}, {}]
        for e in await asyncio.to_thread(_new_events, tail):
            if (n := notice(e)) and n[1] not in sent:
                by_agent[n[0]].setdefault(e.get("agent"), {})[n[1]] = None
        # The most urgent first, then one line of each agent in turn: an agent that causes a hundred refusals must not hide the others'.
        lines = [line for agents in by_agent for turn in itertools.zip_longest(*agents.values()) for line in turn if line]
        if not lines:
            continue
        sent |= dict.fromkeys(lines[:WEBHOOK_LINES], now)  # what is left out here is told when it happens again
        more = f"\n... and {len(lines) - WEBHOOK_LINES} more, see the panel" if len(lines) > WEBHOOK_LINES else ""
        try:
            await asyncio.to_thread(_post, WEBHOOK_URL, {"text": "AgentFlick\n" + "\n".join(lines[:WEBHOOK_LINES]) + more})
        except Exception as exc:  # noqa: BLE001 - see docstring; the exception text may hold the URL, so only its type is logged
            log.warning("webhook failed, %d lines dropped: %s", len(lines), type(exc).__name__)
