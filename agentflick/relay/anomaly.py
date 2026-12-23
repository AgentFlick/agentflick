"""Per-session rate checks that only warn (an `anomaly` event); nothing is refused.

The relay sees every CONNECT and the byte counts, so these need no content: a runaway loop (many connections), reconnaissance
or many-destination exfiltration (many new hosts) and a volume spike (bytes forwarded). Each check is off at 0.
shortcut: in memory and per relay process, like the session state; bytes are counted when a connection closes.
"""

from __future__ import annotations

from collections import deque

from agentflick.relay.config import AnomalyConfig


class Velocity:
    def __init__(self, cfg: AnomalyConfig) -> None:
        self.cfg = cfg
        self._conns: dict[str, deque[float]] = {}
        self._first: dict[str, deque[float]] = {}   # times a host was contacted for the first time
        self._seen: dict[str, set[str]] = {}
        self._bytes: dict[str, deque[tuple[float, int]]] = {}
        self._refusals: dict[str, deque[float]] = {}
        self._alerted: dict[tuple[str, str], float] = {}

    def connection(self, session: str, host: str, now: float) -> list[tuple[str, int, int]]:
        """Records a CONNECT; returns the (kind, count, limit) of every limit it exceeds (once per window)."""
        cfg, hits = self.cfg, []
        if cfg.max_connections:
            q = self._conns.setdefault(session, deque())
            q.append(now)
            self._trim(q, now)
            if len(q) > cfg.max_connections and self._fresh(session, "connections", now):
                hits.append(("connections", len(q), cfg.max_connections))
        if cfg.max_new_hosts:
            seen = self._seen.setdefault(session, set())
            q = self._first.setdefault(session, deque())
            if host not in seen and len(seen) < 10_000:  # bounded: an agent could otherwise grow it without end
                seen.add(host)
                q.append(now)
            self._trim(q, now)
            if len(q) > cfg.max_new_hosts and self._fresh(session, "new_hosts", now):
                hits.append(("new_hosts", len(q), cfg.max_new_hosts))
        return hits

    def refused(self, session: str, now: float) -> list[tuple[str, int, int]]:
        """One stop is what the refusal text asks for; many in a row is an agent that looks for a way around."""
        limit = self.cfg.max_refusals
        if not limit:
            return []
        q = self._refusals.setdefault(session, deque())
        q.append(now)
        self._trim(q, now)
        return [("refusals", len(q), limit)] if len(q) > limit and self._fresh(session, "refusals", now) else []

    def sent(self, session: str, nbytes: int, now: float) -> list[tuple[str, int, int]]:
        cfg = self.cfg
        if not cfg.max_bytes or nbytes <= 0:
            return []
        q = self._bytes.setdefault(session, deque())
        q.append((now, nbytes))
        while q and now - q[0][0] > cfg.window_seconds:
            q.popleft()
        total = sum(n for _, n in q)
        if total > cfg.max_bytes and self._fresh(session, "bytes", now):
            return [("bytes", total, cfg.max_bytes)]
        return []

    def forget(self, session: str) -> None:
        for table in (self._conns, self._first, self._seen, self._bytes, self._refusals):
            table.pop(session, None)

    def _trim(self, q: deque[float], now: float) -> None:
        while q and now - q[0] > self.cfg.window_seconds:
            q.popleft()

    def _fresh(self, session: str, kind: str, now: float) -> bool:
        """One alert per session and kind per window, so a loop does not flood the log."""
        key = (session, kind)
        if now - self._alerted.get(key, float("-inf")) < self.cfg.window_seconds:
            return False
        self._alerted[key] = now
        return True
