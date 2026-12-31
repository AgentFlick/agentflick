"""What would `strict` have stopped on your own traffic? Replays the relay's event log through the engine, offline.

    docker compose exec relay python -m agentflick.relay.replay                 # the live log, configuration and zones
    python -m agentflick.relay.replay events.jsonl --config new.yaml            # try other thresholds on the same traffic
    python -m agentflick.relay.replay events.jsonl --suggested                  # as if the suggested zones were accepted

Record a normal week in `shield` (the trial mode), then run this before switching to `strict`: it lists the connections strict
would have refused or cut, and suggests a zone for every host that is in none. It changes nothing; a human runs the printed
commands. The log holds metadata only, and so does the report.

Limits: a refused connection is dropped with everything on it, but the agent's later steps are replayed as they were recorded,
although a refused agent may have done something else. Address checks and identity refusals are not replayed. Agents without an
identity share one session here (their address is not in the log), and a restart of the relay is not visible in it: both make
the replay stricter than the real thing. In a log written in `off` or `allowlist` there are no records, so only the gate and the
budget (from each connection's total) can be judged; the total includes the TLS opening, which `strict` does not count.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter, deque
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agentflick.inference.engine import APPLICATION_DATA, FIXED_PAGE, FIXED_PAGE_COST, Engine
from agentflick.relay.addr import is_internal, is_ip
from agentflick.relay.config import NOTHING_SENSITIVE, OWN_ZONES, REQUEST_ZONES, ConfigError, RelayConfig, Zones, load_config, load_zones
from agentflick.relay.main import initial_zones

NO_IDENTITY = "(no identity)"
# Only a starting point for a human: nothing is ever applied from here. A model provider is counted as `trusted`, which is what a door in
# front of it comes to, but the report never advises that zone: no limit applies there.
KNOWN_HOSTS = {
    "trusted": ("api.anthropic.com", "api.openai.com", "generativelanguage.googleapis.com", "openrouter.ai", "api.groq.com",
                "api.mistral.ai"),
    "shared_saas": ("github.com", "gitlab.com", "slack.com", "notion.com", "notion.so", "atlassian.net", "zendesk.com",
                    "linear.app", "gmail.googleapis.com", "graph.microsoft.com"),
}
DOOR = "let a door hold its key (docs/install.md, \"The model provider without `trusted`\"). Counted above as if it had one"
INTERNAL_SUFFIXES = (".local", ".internal", ".svc", ".corp", ".lan", ".intranet")
PAGE_MIN_BYTES = 16 * 1024  # per connection; well above a TLS handshake, whose certificates count as incoming bytes too
BY_REQUEST = ("tool_call", "tool_message", "write_path", "write_paths_unset", "model_request", "read_only_request")  # judged by what a request says, which is not in the log
REFUSED = ("gate_block", "source_budget", "quarantine", "canary", "allowlist_block")  # the log has a `close` for these but no `open`


@dataclass
class Host:
    conns: int = 0
    out: int = 0
    into: int = 0
    agents: set[str] = field(default_factory=set)


@dataclass
class Report:
    conns: Counter[str] = field(default_factory=Counter)                       # agent -> connections judged
    strict: Counter[tuple[str, str, str, str]] = field(default_factory=Counter)  # (agent, host, zone, reason) -> stopped
    shield: Counter[tuple[str, str, str, str]] = field(default_factory=Counter)
    requests: Counter[tuple[str, str, str, str]] = field(default_factory=Counter)  # (agent, host, reason, tool) -> what the relay itself says strict would have stopped
    hosts: dict[str, Host] = field(default_factory=dict)
    records: int = 0
    bad_lines: int = 0
    peaks: dict[str, int] = field(default_factory=dict)  # anomaly limit -> the most any agent did in one window
    nothing_sensitive: bool = False  # the zone list names no private data: "0 stopped" then means nothing
    lost_tasks: int = 0  # end_task events that do not say whose task ended


def suggest(host: str, seen: Host) -> str:
    """A zone for a host that is in none. In doubt the stricter one."""
    for zone, names in KNOWN_HOSTS.items():
        if any(host == n or host.endswith("." + n) for n in names):
            return zone
    if ("." not in host and ":" not in host) or host.endswith(INTERNAL_SUFFIXES) or (is_ip(host) and is_internal(host)):
        return "sensitive_source"
    return "untrusted_content" if seen.into >= PAGE_MIN_BYTES * seen.conns else "external_sink"


class Replay:
    def __init__(self, cfg: RelayConfig, zones: Zones) -> None:
        self.cfg, self.zones = cfg, zones
        self.engines = {"strict": Engine(cfg.flow, cfg.risk, cfg.gate), "shield": Engine(cfg.flow, cfg.risk)}
        self.engines["strict"].dest_key = lambda host: zones.match(host) or "*"
        self.live: dict[str, tuple[str, str, str]] = {}  # connection -> (agent, host, zone)
        self.with_records: set[str] = set()
        self.quarantined: set[str] = set()               # strict only: a canary was touched
        self.report = Report(nothing_sensitive=zones.nothing_sensitive(cfg.gate))
        self.windows: dict[tuple[str, str], deque[tuple[float, int]]] = {}

    def _peak(self, limit: str, agent: str, t: float, amount: int) -> None:
        """The same sums as anomaly.Velocity, kept as a maximum instead of compared with a limit."""
        q = self.windows.setdefault((limit, agent), deque())
        q.append((t, amount))
        while t - q[0][0] > self.cfg.anomaly.window_seconds:
            q.popleft()
        self.report.peaks[limit] = max(self.report.peaks.get(limit, 0), sum(n for _, n in q))

    def _zone(self, host: str) -> str:
        return "agent" if self.cfg.auth.hosts and self._peer(host) else self.zones.zone_of(host)

    def _peer(self, host: str) -> str | None:
        name = host
        while name:
            if name in self.cfg.auth.hosts:
                return self.cfg.auth.hosts[name]
            _, _, name = name.partition(".")
        return None

    def _stop(self, mode: str, conn: str, reason: str) -> None:
        getattr(self.report, mode)[(*self.live[conn], reason)] += 1
        self.engines[mode].close(conn)

    def _open(self, e: dict[str, Any]) -> None:
        conn, host = e["conn"], e["dest"]
        agent, zone = e.get("agent") or NO_IDENTITY, self._zone(host)
        fixed, named = e.get("reason") == "fixed_page", e.get("reason") == "write_paths"  # the gateway wrote that request, or checked its address
        for engine in self.engines.values():
            engine.close(conn)  # the relay restarted: it numbers its connections from 1 again
        self.with_records.discard(conn)
        self.live[conn] = (agent, host, zone)
        self.report.conns[agent] += 1
        seen = self.report.hosts.setdefault(host, Host())
        self._peak("max_connections", agent, e["t"], 1)
        if agent not in seen.agents:
            self._peak("max_new_hosts", agent, e["t"], 1)
        seen.conns += 1
        seen.agents.add(agent)
        if zone == "canary":
            self.quarantined.add(agent)
            self._stop("strict", conn, "canary")
            self._stop("shield", conn, "canary")
            return
        unread = zone in REQUEST_ZONES and e.get("reason") not in REQUEST_ZONES  # the relay that wrote this log could not read requests
        self.engines["shield"].open(conn, agent, host, self.zones.default if unread else zone)
        strict, peer = self.engines["strict"], self._peer(host)
        if agent in self.quarantined and zone not in OWN_ZONES:
            self._stop("strict", conn, "quarantine")
        elif unread:
            self._stop("strict", conn, "unread_requests")
        elif zone == "agent" and peer is None and agent != NO_IDENTITY:
            self._stop("strict", conn, "agent_unknown")
        else:
            asked = {"cost": FIXED_PAGE_COST if fixed else len(host) + strict.gate.connection_cost_bytes, "dest": host, "t": e["t"], "named": named}
            why = strict.why_not(agent, FIXED_PAGE if fixed else zone, **asked)
            if why or not strict.admit(agent, FIXED_PAGE if fixed else zone, **asked, quiet=e.get("reason") == "by_message") or (peer and not strict.admit_peer(agent, peer)):
                self._stop("strict", conn, why or "gate_block")
            else:
                strict.open(conn, agent, host, zone, approved=fixed or named, paid=strict.guarded(agent))

    def _record(self, conn: str, direction: str, rec_type: int, length: int, t: float, modes: tuple[str, ...]) -> None:
        for mode in modes:
            engine = self.engines[mode]
            if conn in engine.conns and (a := engine.record(conn, direction, rec_type, length, t)).decision == "cut":
                self._stop(mode, conn, a.reason or "flow_rule")

    def _admin(self, e: dict[str, Any]) -> None:
        reason, agent = str(e.get("reason")), e.get("agent")
        if reason in ("end_task", "end_task_clean"):
            if agent is None:
                self.report.lost_tasks += 1
                return
            for engine in self.engines.values():
                engine.end_task(agent, clean=reason == "end_task_clean")
        elif reason.startswith("signal_"):
            self.engines["strict"].raise_flag(agent or NO_IDENTITY, reason.removeprefix("signal_"))
        elif reason == "unknown_past" and agent:
            self.engines["strict"].assume_the_worst(agent, e["t"])

    def event(self, e: dict[str, Any]) -> None:
        kind, conn = e.get("ev"), e.get("conn")
        if kind == "open":
            self._open(e)
        elif kind == "record" and conn in self.live:
            self.with_records.add(conn)
            self.report.records += 1
            self._record(conn, e["dir"], e["rec_type"], e["rec_len"], e["t"], ("strict", "shield"))
        elif kind == "close":
            if conn not in self.live:
                if e.get("reason") not in REFUSED:
                    return
                self._open(e)  # refused when it was recorded: judge it again with this configuration
            sent, got = e.get("bytes_out") or 0, e.get("bytes_in") or 0
            if conn not in self.with_records and sent:
                self._record(conn, "out", APPLICATION_DATA, sent, e["t"], ("strict",))
            host = self.report.hosts[e["dest"]]
            host.out, host.into = host.out + sent, host.into + got
            self._peak("max_bytes", self.live[conn][0], e["t"], e.get("fwd_out") or 0)
            for engine in self.engines.values():
                engine.close(conn)
            self.live.pop(conn)
            self.with_records.discard(conn)
        elif kind == "would_block" and e.get("reason") in BY_REQUEST:
            self.report.requests[(e.get("agent") or NO_IDENTITY, e["dest"], e["reason"], str(e.get("tool") or "").partition(" #")[0])] += 1
        elif kind == "admin":
            self._admin(e)
        elif kind == "reset":
            self.quarantined.clear()
            for engine in self.engines.values():
                engine.reset()


def replay(lines: Iterable[str], cfg: RelayConfig, zones: Zones) -> Report:
    r = Replay(cfg, zones)
    for line in lines:
        if not line.strip():
            continue
        try:
            r.event(json.loads(line))
        except (ValueError, KeyError, TypeError, AttributeError):  # the last line may be half written; a foreign line is not an event
            r.report.bad_lines += 1
    return r.report


def with_suggestions(report: Report, cfg: RelayConfig, zones: Zones) -> tuple[Zones, dict[str, str]]:
    found = {h: suggest(h, seen) for h, seen in sorted(report.hosts.items())
             if zones.match(h) is None and h not in cfg.auth.hosts}
    # An address cannot be written into the zone lists; it stays an external target.
    return Zones(zones.hosts | {h: z for h, z in found.items() if not is_ip(h)}, zones.default), found  # type: ignore[dict-item]


def text(report: Report, found: dict[str, str]) -> str:
    total = sum(report.conns.values())
    out = [f"{total} connections, {report.records} records, {len(report.hosts)} hosts"]
    if report.nothing_sensitive:
        out += ["", f"{NOTHING_SENSITIVE}. The numbers below say nothing about your leaks until then."]
    for mode in ("strict", "shield"):
        stops = getattr(report, mode)
        out += ["", f"{mode} would have stopped {sum(stops.values())}/{total} connections"]
        out += [f"  {n:>5} x  {agent} -> {host}  [{zone}]  {reason}" for (agent, host, zone, reason), n in stops.most_common()]
    if report.requests:
        out += ["", f"strict would have stopped {sum(report.requests.values())} more for what the request says; a `tool_call` waits for a person's yes"]
        out += [f"  {n:>5} x  {agent} -> {host}  {reason}  {tool}".rstrip() for (agent, host, reason, tool), n in report.requests.most_common()]
    if found:
        out += ["", "Hosts in no zone (they count as the default zone). Check each one, then run what is right.",
                "Which of them hold your data only you know: a public name is never suggested as `sensitive_source`."]
        for host, zone in found.items():
            h = report.hosts[host]
            size = f"# {h.conns} connections, {h.out} B out, {h.into} B in, by {', '.join(sorted(h.agents))}"
            out.append(f"  {size}\n  " + (f"# {host} is an address: give the service a name" if is_ip(host)
                                         else f"# {host} is a model provider: {DOOR}" if zone == "trusted"
                                         else f"python -m agentflick.relay.ctl zone {host} {zone}"))
    if report.peaks:
        out += ["", "Rate warnings: twice the busiest window in this log, for `anomaly:` in config.yaml (warns only, off by default)"]
        out += [f"  {limit}: {2 * n}" for limit, n in report.peaks.items() if n]
    if not report.records and total:
        out += ["", "No record events (the log was written in `off` or `allowlist`): the size sensor could not be judged."]
    if NO_IDENTITY in report.conns:
        out += ["", "Some agents had no identity and were judged as one session; give each a key (docs/install.md)."]
    if report.lost_tasks:
        out += ["", f"{report.lost_tasks} end-of-task events name no agent and were ignored."]
    if report.bad_lines:
        out += ["", f"{report.bad_lines} lines could not be read."]
    if report.nothing_sensitive:
        return "\n".join(out)  # no advice to switch to strict: it would change nothing
    out += ["", "If the strict list holds only what you want stopped:  python -m agentflick.relay.ctl mode strict",
            "(until the next restart; to keep it set RELAY_MODE=strict in .env)"]
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="replay an event log: what would strict have stopped?")
    parser.add_argument("log", nargs="*", help="events.jsonl, oldest first if rotated (default: the configured log)")
    parser.add_argument("--config", help="judge with this config.yaml (default: the relay's)")
    parser.add_argument("--zones", help="judge with this zones.yaml (default: the relay's, with changes made in the panel)")
    parser.add_argument("--suggested", action="store_true", help="judge as if the suggested zones were accepted")
    args = parser.parse_args(argv)
    try:
        cfg = load_config(args.config)
        zones = load_zones(args.zones) if args.zones else initial_zones(cfg.zones_state, load_zones())
    except ConfigError as exc:
        parser.error(str(exc))
    older = Path(f"{cfg.events_path}.1")

    def lines() -> Iterable[str]:
        for path in args.log or [*([older] if older.exists() else []), cfg.events_path]:
            with open(path, encoding="utf-8", errors="replace") as fh:
                yield from fh

    try:
        report = replay(lines(), cfg, zones)
        accepted, found = with_suggestions(report, cfg, zones)
        if args.suggested:
            report = replay(lines(), cfg, accepted)
    except OSError as exc:
        print(f"cannot read the log: {exc}", file=sys.stderr)
        return 2
    print(text(report, found))
    return 0


if __name__ == "__main__":
    sys.exit(main())
