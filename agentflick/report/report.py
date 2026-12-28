"""What did each agent send out, and where? Read from the log that the gateway in front of the agents already writes.

Two gateways are known: agentgateway (its text and its JSON log) and Envoy as Agent Substrate sets it up (one JSON object per request). The file
is only read: nothing is written, sent or stopped. The log is written by a program, but names, hosts and paths in it are the agent's own words.

A number here is the least that can have left: the length of the path and the body. Headers are in neither log.
"""

from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from agentflick.relay.addr import is_internal, is_ip
from agentflick.relay.config import normalize_host
from agentflick.relay.replay import INTERNAL_SUFFIXES, KNOWN_HOSTS
from agentflick.scanner.scan import printable

PAIR = re.compile(r'(?<!\S)([\w.]+)=("(?:[^"\\]|\\.)*"|\S*)')  # only after a space: a path may hold `?ate.actor.name=other`
OTEL = {"server.address": "http.host", "http.request.method": "http.method", "client.address": "src.addr", "url.path": "http.path",
        "http.response.status_code": "http.status"}  # the names of agentgateway's `preset: otel`
READS = {"GET", "HEAD", "OPTIONS"}
LARGE, DAY = 4096, 256 * 1024  # what the gate lets one task send, and all of them to one place in a day (agentflick/relay/config.yaml)
SHOWN = 20  # places for each agent


@dataclass(frozen=True, slots=True)
class Request:
    log: str  # which kind of log it was read from
    when: datetime | None
    agent: str
    by_address: bool  # the log has no name for the agent
    host: str
    sent: bool  # it left the gateway. What the service itself refused did
    opened: bool  # False: a TLS connection of which the gateway saw only the name
    size: int
    sized: bool
    model: bool


@dataclass
class Report:
    requests: int = 0
    refused: int = 0
    other_lines: int = 0
    unopened: Counter[str] = field(default_factory=Counter)
    logs: set[str] = field(default_factory=set)
    by_address: bool = False
    first: datetime | None = None
    last: datetime | None = None
    agents: set[str] = field(default_factory=set)
    out: dict[str, dict[str, list[int]]] = field(default_factory=lambda: defaultdict(lambda: defaultdict(lambda: [0, 0, 0])))  # bytes, requests, of them without a size
    inside: list[int] = field(default_factory=lambda: [0, 0])  # requests, bytes
    model: list[int] = field(default_factory=lambda: [0, 0])
    large: Counter[str] = field(default_factory=Counter)
    days: Counter[tuple[str, str]] = field(default_factory=Counter)


def _host(authority: Any) -> str:
    try:
        return normalize_host(urlsplit(f"//{authority}").hostname or "") if authority else ""
    except ValueError:
        return ""


def _time(text: Any) -> datetime | None:
    try:
        when = datetime.fromisoformat(str(text))
        return when.astimezone(UTC) if when.tzinfo else when.replace(tzinfo=UTC)
    except (ValueError, OverflowError):  # a time in the year 1, seen from another time zone
        return None


def _pairs(line: str) -> dict[str, Any] | None:
    f: dict[str, Any] = {"time": line.split(None, 1)[0] if line.strip() else ""}
    for key, value in PAIR.findall(line):
        key = OTEL.get(key, key)
        value = value[1:-1] if len(value) > 1 and value[0] == value[-1] == '"' else value
        if f.setdefault(key, value) != value:
            return None  # two answers to one question: one of them stands in a name that the agent chose
    return f


def internal(host: str) -> bool:
    return is_internal(host) if is_ip(host) else "." not in host or host.endswith(INTERNAL_SUFFIXES)


def within(host: str, names: Iterable[str]) -> bool:
    return any(host == n or host.endswith("." + n) for n in names)


def read(line: str, inside: Iterable[str] = ()) -> Request | None:
    """The request in this line; None if there is none, or it cannot be read."""
    kind = "text"
    if line.lstrip().startswith("{"):
        try:
            f = json.loads(line)
        except (ValueError, RecursionError):
            return None
        kind = "envoy" if "leg" in f else "json"
    elif (f := _pairs(line)) is None:
        return None
    model = by_address = False
    if kind == "envoy":
        agent = "/".join(str(f.get("actor") or "").split("/")[-2:])
        opened = f["leg"] in ("mitm", "cleartext")
        host, reached = _host(f.get("authority") if opened else f.get("sni")), ""
        method, path, size, sent = f.get("method"), f.get("path"), f.get("bytes_rcvd"), f.get("upstream") not in (None, "", "-")
    else:
        f |= {name: f[other] for other, name in OTEL.items() if f.get(other)}
        if f.get("url.query"):
            f["http.path"] = f"{f.get('http.path', '')}?{f['url.query']}"
        opened = bool(f.get("http.host"))
        host, reached = _host(f.get("http.host") or f.get("tls.sni")), _host(f.get("endpoint"))
        method, path, size, sent = f.get("http.method"), f.get("http.path"), f.get("http.request.size"), "endpoint" in f
        agent = f"{f.get('ate.atespace')}/{f['ate.actor.name']}" if f.get("ate.actor.name") else str(f.get("agent") or "").strip("/")
        if not agent:
            agent, by_address = _host(f.get("src.addr")), True
        model = bool(f.get("gen_ai.provider.name"))
        if f.get("mcp.target") or f.get("protocol") == "mcp":  # the agent spoke to the gateway: where the server behind it stands, only the owner knows
            host, reached = f"mcp/{f.get('mcp.target') or '?'}".lower(), ""
            # such a line has no endpoint. "MCP": the server failed, or was not there. In a text log a tool's name can bring a `reason`, but no second status
            sent = f.get("reason") in (None, "MCP") or str(f.get("http.status")).startswith("2")
        elif internal(host) and not within(host, inside) and reached and not internal(reached):
            host = reached  # a name of the gateway's own, for a place outside
    if not agent or not host:
        return None
    sized = str(size).isascii() and str(size).isdigit() and len(str(size)) <= 15  # as in substrate/extproc.py; Python reads no number of 5,000 digits
    return Request(kind, _time(f.get("time")), agent, by_address, host, sent, opened, len(str(path or "")) + (int(size) if sized else 0),
                   sized or str(method) in READS, model)


def make(lines: Iterable[str], inside: Iterable[str] = ()) -> Report:
    r, inside = Report(), [normalize_host(n) for n in inside]
    for line in lines:
        q = read(line, inside)
        if q is None:
            r.other_lines += bool(line.strip())
            continue
        r.logs.add(q.log)
        r.agents.add(q.agent)
        r.by_address |= q.by_address
        if q.when:
            r.first, r.last = min(r.first or q.when, q.when), max(r.last or q.when, q.when)
        if not q.opened:
            r.unopened[q.host] += q.sent
            continue
        r.requests += 1
        if not q.sent:
            r.refused += 1
            continue
        own = within(q.host, inside) or within(q.host.removeprefix("mcp/"), inside)
        if own or q.model or within(q.host, KNOWN_HOSTS["trusted"]) or not q.host.startswith("mcp/") and internal(q.host):
            group = r.model if not own and (q.model or within(q.host, KNOWN_HOSTS["trusted"])) else r.inside
            group[0] += 1
            group[1] += q.size
            continue
        place = r.out[q.agent][q.host]
        for i, n in enumerate((q.size, 1, not q.sized)):
            place[i] += n
        r.large[q.agent] += q.size > LARGE
        r.days[q.agent, str(q.when and q.when.date())] += q.size
    return r


def count(number: int, word: str) -> str:
    return f"{number:,} {word}{'' if number == 1 else 's'}"


def _name(text: str) -> str:
    text = printable(text)
    return text if len(text) <= 60 else text[:59] + "…"


def show(r: Report) -> str:
    period = "At no known time"
    if r.first and r.last:
        period = f"{r.first:%Y-%m-%d %H:%M:%S} to {r.last:{'%H:%M:%S' if r.first.date() == r.last.date() else '%Y-%m-%d %H:%M:%S'}} UTC"
    out = [f"{period}, {count(r.requests, 'request')} from {count(len(r.agents), 'agent')}." + (f" The gateway refused {r.refused:,} of them: not counted." if r.refused else ""), ""]
    totals = {agent: [sum(p[i] for p in places.values()) for i in range(3)] for agent, places in r.out.items()}
    wide = max((len(_name(host)) for places in r.out.values() for host in places), default=0)
    for agent, (size, _, unsized) in sorted(totals.items(), key=lambda x: (-x[1][0], x[0])):
        places = sorted(r.out[agent].items(), key=lambda x: (-x[1][0], x[0]))
        out.append(f"{_name(agent)}: {count(size, 'byte')}{' or more' if unsized else ''} to {count(len(places), 'place')} outside")
        for host, (n, requests, missing) in places[:SHOWN]:
            out.append(f"{f'{n:,}' + '+' * bool(missing):>14}   {_name(host):{wide}}   {count(requests, 'request')}" + (f" ({missing:,} without a size)" if missing else ""))
        if rest := places[SHOWN:]:
            out.append(f"{sum(p[0] for _, p in rest):>14,}   in {count(len(rest), 'more place')}")
        out.append("")
    if not totals:
        out += ["No request went to a place outside.", ""]
    out.append(f"Not counted above: {count(r.inside[0], 'request')} ({count(r.inside[1], 'byte')}) to your own places, {r.model[0]:,} ({count(r.model[1], 'byte')}) to a model.")
    if large := +r.large:
        out.append(f"{count(large.total(), 'request')} larger than 4 KB: " + ", ".join(f"{_name(a)} {n:,}" for a, n in large.most_common(SHOWN))
                   + ". AgentFlick's gate would have asked a person\nabout each, and about small ones too once they add up.")
    much = sorted({a for (a, _), n in r.days.items() if n > DAY})
    out.append(f"More than 256 KB in one day (UTC): {', '.join(map(_name, much[:SHOWN])) or 'nobody'}.")
    out += ["", "What this log does not show:", "- Headers. The bytes are the path of the address and the body, so more left than stands here."]
    if r.unopened:
        out.append(f"- The size of {count(r.unopened.total(), 'connection')} that the gateway did not open: only the name is known. " + ", ".join(_name(h) for h, _ in r.unopened.most_common(SHOWN)))
    if missing := sum(t[2] for t in totals.values()):
        out.append(f"- The size of {count(missing, 'request')} (`+`)." + (" agentgateway writes it only if you add the field `http.request.size`, and never for a body sent in pieces (docs/report.md)." if r.logs & {"text", "json"} else ""))
    if r.by_address:
        out.append("- The name of some agents: they are listed by network address, which another one can have later (docs/report.md: the field `agent`).")
    if "envoy" in r.logs:
        out.append("- Most requests, perhaps: Envoy under Substrate writes the errors and 1 % of the rest unless it was told to write all, and a file cannot tell\n"
                   "  which (docs/report.md). What stands behind the `?` of an address is never in it.")
    if "text" in r.logs:
        out.append("- Whether each line is true: in the text log of agentgateway up to 1.8 an agent can write a line of its own into a name. Use\n"
                   "  `logging.format: json`.")
    if r.other_lines:
        out.append(f"- {count(r.other_lines, 'line')} that {'is' if r.other_lines == 1 else 'are'} no request, or could not be read.")
    return "\n".join([*out, "", "This is a report. It stopped nothing and protects nothing."])
