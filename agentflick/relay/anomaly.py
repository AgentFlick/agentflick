"""How much one client does: `Velocity` only warns (an `anomaly` event), `Pace` keeps one client from taking what is there for all.

The relay sees every CONNECT and the byte counts, so the warnings need no content: a runaway loop (many connections), reconnaissance
or many-destination exfiltration (many new hosts) and a volume spike (bytes forwarded). Each check is off at 0.
shortcut: in memory and per relay process, like the session state; bytes are counted when a connection closes.
"""

from __future__ import annotations

import math
from collections import deque

from agentflick.relay.config import AnomalyConfig


class Pace:
    """`burst` turns at once for each client, then `rate` a second. One number per client: when its whole burst is there again."""

    def __init__(self, burst: int, rate: float) -> None:
        self.burst, self.rate = burst, rate
        self._whole: dict[str, float] = {}

    def wait(self, who: str, now: float, longest: float = math.inf, turns: int = 1) -> float | None:
        """Takes a turn (or several); returns the seconds until it comes. None, and none is taken, if that is more than `longest`."""
        whole = max(self._whole.get(who, 0.0), now) + turns / self.rate
        wait = max(0.0, round(whole - now - self.burst / self.rate, 6))  # the clock is a rounded number: 0 can come out as 1e-11
        if wait > longest:
            return None
        if len(self._whole) >= 10_000:
            self._whole = {k: t for k, t in self._whole.items() if t > now}
        self._whole[who] = whole
        return wait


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
        self._alerted = {key: at for key, at in self._alerted.items() if key[0] != session}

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
