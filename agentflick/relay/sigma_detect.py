"""Sigma rules over the event stream: a match adds an `alert` event. Detection only, never enforcement.

    relay ─emit─▶ SigmaEventLog.write ─▶ events.jsonl
                       └─ every event but `record`/`alert` ─▶ pysigma matcher ─▶ `alert` event (same file)

The gate and the sensor decide, deterministically and in-process; a rule only reports (a rule can be wrong, an attacker adapts
to a known pattern). So a missing pysigma, a broken rule or a matcher error costs the alerts and nothing else: the relay
keeps running and the problem is logged. `record` events (71% of the stream, one per TLS record) are not matched.

pysigma is optional and LGPL-2.1: it is imported here, lazily, and is not in any requirements file. Measured on 74,907 real
events: about 0.5 us per rule per event, +26 MB RSS, 0.4 s import (docs/architecture.md, "Sigma rules").
shortcut: rules must declare `logsource: {product: agentflick, service: relay}`; one matcher, one lock (the relay is one event
loop); the rule set is read once at start, restart to reload. Correlation alerts repeat per window, so they get a cooldown.
"""

from __future__ import annotations

import datetime as dt
import logging
import os
import threading
from pathlib import Path
from typing import Any

from agentflick.relay.events import Event, EventLog

log = logging.getLogger("relay.sigma")

LOGSOURCE = {"product": "agentflick", "service": "relay"}
SKIPPED_KINDS = ("record", "alert")  # record: hot path; alert: our own output must never be matched again
CORRELATION_COOLDOWN = 60.0  # seconds between two alerts of a correlation rule for the same group (Sigma re-fires on every event)
# Events a correlation remembers per group. pysigma goes through all of them for every new event, on the relay's only core: with its own
# limit (10,000) a busy relay slowed down to a fifth. shortcut: a fixed number, make it a setting when somebody's rule counts further.
CORRELATION_MEMORY = 500


class SigmaUnavailable(RuntimeError):
    """pysigma is not installed (or too old to have `sigma.matching`)."""


class Detector:
    def __init__(self, rules_dir: str | Path) -> None:
        try:
            from sigma.collection import SigmaCollection
            from sigma.correlations import SigmaCorrelationRule
            from sigma.matching import Event as SigmaEvent
            from sigma.matching import EventLogSource, SigmaMatcher
            from sigma.matching.correlation_matcher import reference_key, rule_keys
        except ImportError as exc:  # also covers an old pysigma without sigma.matching
            raise SigmaUnavailable("pysigma >= 2.4 is needed for Sigma rules (pip install pysigma)") from exc
        self._event, self._source, self._correlation = SigmaEvent, EventLogSource(**LOGSOURCE), SigmaCorrelationRule
        self._rule_keys = rule_keys
        files = sorted(Path(rules_dir).glob("*.yml")) + sorted(Path(rules_dir).glob("*.yaml"))
        collection = self._load(SigmaCollection, files)
        self.rules = len(collection.rules)
        # pysigma parses a correlation rule's `generate: false` (the default) but its matcher still returns the base rules'
        # matches, one per event: hide those, or every base rule alerts on its own all day.
        self._hidden = {reference_key(r.reference) for c in collection.rules
                        if isinstance(c, SigmaCorrelationRule) and not c.generate for r in (c.rules or [])}
        self._matcher = SigmaMatcher(collection, collect_errors=True, max_correlation_state=CORRELATION_MEMORY)
        self._lock = threading.Lock()
        self._last_alert: dict[str, float] = {}
        self._failed = False
        self._report()
        log.info("Sigma: %d rules from %s", self.rules, rules_dir)

    @staticmethod
    def _load(collection_cls: Any, files: list[Path]) -> Any:
        """All files as one collection (correlation rules may name rules in another file); if that fails, file by file."""
        try:
            return collection_cls.from_yaml("\n---\n".join(f.read_text(encoding="utf-8") for f in files))
        except Exception as exc:
            log.error("Sigma: the rule set did not load as a whole (%s); loading file by file, bad files are skipped", exc)
        good: list[Any] = []
        for f in files:
            try:
                good.extend(collection_cls.from_yaml(f.read_text(encoding="utf-8")).rules)
            except Exception as exc:
                log.error("Sigma: skipped %s: %s", f.name, exc)
        return collection_cls(good)

    def _report(self) -> None:
        """pysigma skips a rule it cannot use, or that fails on an event, and tells only this list (once per rule)."""
        while self._matcher.errors:
            bad = self._matcher.errors.pop()
            log.error("Sigma: rule %r is not in use: %s", bad.rule.title, bad.error)

    def alerts(self, event: Event) -> list[Event]:
        if event.ev in SKIPPED_KINDS:
            return []
        data = event.to_dict()
        sigma_event = self._event(timestamp=dt.datetime.fromtimestamp(event.t, dt.timezone.utc),
                                  logsource=self._source, data=data)
        try:
            with self._lock:
                matches = self._matcher.match(sigma_event)
                self._report()
        except Exception:  # detection must never take the relay down
            if not self._failed:
                log.exception("Sigma: matching failed; alerts for this event are lost")
                self._failed = True
            return []
        out: list[Event] = []
        for m in matches:
            if self._rule_keys(m.rule) & self._hidden:
                continue
            title = m.rule.title
            if isinstance(m.rule, self._correlation):
                group = f"{title} {m.group_values}"        # one agent's alert must not silence another's
                if event.t - self._last_alert.get(group, float("-inf")) < CORRELATION_COOLDOWN:
                    continue
                if len(self._last_alert) >= 10_000:         # a rule may group by what an agent makes up; at worst an alert comes twice
                    self._last_alert.clear()
                self._last_alert[group] = event.t
            level = m.rule.level.name.lower() if m.rule.level is not None else None
            out.append(Event(t=event.t, conn=event.conn, dest=event.dest, ev="alert", rule=title, level=level,
                             zone=event.zone, agent=event.agent))
        return out


class SigmaEventLog(EventLog):
    """EventLog that also writes an `alert` event for every rule an event matches."""

    def __init__(self, path: str | Path, detector: Detector, max_bytes: int = 0) -> None:
        super().__init__(path, max_bytes)
        self.detector = detector

    def write(self, event: Event) -> None:
        super().write(event)
        for alert in self.detector.alerts(event):
            super().write(alert)


def open_event_log(cfg: Any) -> EventLog:
    """The relay's event log; with `sigma_dir` set it also raises alerts. Falls back to a plain log, loudly, on any problem.
    RELAY_EVENTS_STDOUT=true: the events also go where the container's log goes."""
    events = None
    if cfg.sigma_dir:
        try:
            events = SigmaEventLog(cfg.events_path, Detector(cfg.sigma_dir), cfg.events_max_bytes)
        except Exception as exc:
            log.error("Sigma detection is OFF: %s", exc)
    events = events or EventLog(cfg.events_path, cfg.events_max_bytes)
    events.echo = os.environ.get("RELAY_EVENTS_STDOUT") == "true"
    return events
