"""What a message to an MCP server does: whether it only reads, and if not, who gets something by it. A gateway that knows only hosts sees no difference
between a mail to a customer and one to an attacker: both go to the mail server. The owner says which tools and which receivers need nobody's word
(TOOLS, docs/substrate.md); everything else waits for a person once the session has read something from outside."""

from __future__ import annotations

import base64
import hashlib
import html
import json
import re
from collections.abc import Callable, Container, Iterator, Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote

from agentflick.relay.config import ConfigError, parse_page
from agentflick.relay.model_door import MAX_PARTS, once
from agentflick.relay.refusal import page
from agentflick.scanner.scan import printable

# What a client says beside its calls. Reading a resource or a prompt is among it: the zone of the host says what may come back.
TALK = re.compile(r"initialize|ping|server/discover|completion/complete|logging/setLevel|subscriptions/listen|notifications/.+|(?:tools|prompts|resources|resources/templates|roots|tasks)"
                  r"/(?:list|get|read|result|cancel|subscribe|unsubscribe)")
OUTER, INNER = ("jsonrpc", "id", "method", "params", "result", "error"), ("name", "uri", "arguments")  # the names that count here, in a message and in its `params`
MAIL = re.compile(r"[\w.+'-]+@([\w.-]+)", re.ASCII)  # one plain address: `eve%evil.test@example.com` is none
NAMED_MAIL = re.compile(r"(?:[^<>@]*<)?\s*([^\s@,;<>\"]+@[^\s@,;<>\"]+)\s*>?")  # also `Eve <eve@evil.test>`
# In a text: `https:` with or without slashes, `//host`, `www.host`, and `host.test` with a path. Not `report.pdf`, nor what stands behind an @. The name goes on to a sign
# that browsers take in none: `docs.test'x.evil.test` is one name for them.
ADDRESS = re.compile(r"(?:(?:https?|wss?|ftp):[/\\]*|(?<![/\\])[/\\]{2,})([^\s/?#<>|^]+)"
                     r"|(?<![@\w.-])(www\.[\w.-]+|(?:[\w-]+\.)+[^\W\d_]{2,}(?=(?::\d+)?(?:/|\?\S)))", re.I)
QUOTED = re.compile(r"""=\s*(?:"([^"]*)"|'([^']*)')""")  # the value of an attribute in HTML
PLACE_MAX, SHOWN_MAX, ARGUMENT_MAX = 200, 4000, 1000
MESSAGE_MAX = 4 * 1024 * 1024  # more than a model writes in one call. The worst text of this size takes 2 s to look through


@dataclass(frozen=True)
class Tools:
    """What the owner says about the tools of one MCP server."""

    free: tuple[str, ...] = ()  # names of tools that need nobody's word (one that is in `to` as well: as long as it names nobody); `*` at the end stands for any ending
    to: Mapping[str, frozenset[str]] | None = None  # tool -> its arguments that say who gets something, as _plain() writes them
    known: frozenset[str] = frozenset()  # receivers that need nobody's word, in lower case; `@example.com`: everybody there


@dataclass(frozen=True)
class Call:
    """What a person has to allow, or (`why`) what nobody can."""

    number: Any  # of the message: the answer has it too. None: it has none
    place: str = ""  # the tool, who gets something by it, and a digest: a yes is good for exactly this call, or the agent could send another text than the person saw
    shown: str = ""  # the call as the person sees it
    why: str = ""


def tool_doors(text: str) -> dict[str, dict[str, Tools]]:
    """host -> path -> its tools, from {"https://mail.example.com/mcp": {"free": ["search_*"], "to": {"send_email": ["recipients", "cc"]}, "known": ["@example.com"]}}."""
    out: dict[str, dict[str, Tools]] = {}
    try:
        for url, said in json.loads(text or "{}", object_pairs_hook=once).items():
            host, port, target = parse_page(url)
            free, to, known = said.pop("free", []), said.pop("to", {}), said.pop("known", [])
            if said or port != 443 or "?" in target:
                raise ConfigError(f"{url}: a whole https address without a port or a query, and below it only `free`, `to` and `known`")
            for names in (free, known, *to.values()):
                if not isinstance(names, list) or not all(isinstance(name, str) and name for name in names):
                    raise ConfigError(f"{url}: `free` and `known` are lists of names, and `to` has one for each tool")
            if bad := next((name for name in (*free, *to) if "*" in name[:-1] or name in to and "*" in name), None):
                raise ConfigError(f"{url}: `{bad}`: a `*` can only end a name in `free`")
            out.setdefault(host, {})[target.rstrip("/")] = Tools(tuple(free), {tool: frozenset(map(_plain, names)) for tool, names in to.items()}, frozenset(map(str.lower, known)))
    except (ValueError, AttributeError) as exc:  # a ConfigError is a ValueError
        raise ConfigError(f"TOOLS: {exc}") from exc
    return out


def read(body: bytes, headers: Mapping[str, str], tools: Tools, strange: Callable[[str], bool]) -> tuple[bytes, Call | None]:
    """The message as the gateway sends it on, and what in it needs a person's yes, if anything does. ValueError: it cannot be read, or in more than one way.
    `strange`: whether a host may belong to a stranger (config.STRANGERS)."""
    if len(body) > MESSAGE_MAX or sum(map(body.count, (b"{", b"[", b","))) > MAX_PARTS:
        raise ValueError(f"it has more than {MESSAGE_MAX >> 20} MB, or more parts than the gateway looks through")
    try:
        m = json.loads(body.decode("utf-8"), object_pairs_hook=_no_twins)
        written = json.dumps(m, allow_nan=False).encode()  # anew: the server must not read another message in it
    except (ValueError, RecursionError):
        raise ValueError("it is not one JSON message in UTF-8 with each name once") from None
    if not isinstance(m, dict) or m.get("jsonrpc") != "2.0":
        raise ValueError("it is not one JSON-RPC message")  # a list of them, too: no client of today sends one
    method, params, number = m.get("method"), m.get("params", {}), m.get("id")
    if not isinstance(params, dict) or any(_plain(name) in ours and name not in ours for said, ours in ((m, OUTER), (params, INNER)) for name in said):
        raise ValueError("it is not a JSON-RPC message that every server reads alike")
    if "method" not in m and ("result" in m or "error" in m):
        return written, None  # the answer to something that the server has asked
    if not isinstance(method, str):
        raise ValueError("it is not a JSON-RPC message that a server would take")
    name, arguments = params.get("uri" if method.startswith("resources/") else "name"), params.get("arguments") or {}
    # Newer clients repeat these in headers, and what stands between here and the server may go by the headers.
    for header, truth in ("mcp-method", method), ("mcp-name", name):
        if header in headers and _decoded(headers[header]) != truth:
            raise ValueError(f"the header {header} says something else than the body")
    if (repeated := {_decoded(value) for key, value in headers.items() if key.startswith("mcp-param-")}) and not repeated <= {text for text, _, _ in _parts(arguments)}:
        raise ValueError("a header repeats an argument that the body does not have")
    if TALK.fullmatch(method):
        if method.startswith("resources/") and isinstance(name, str) and (web := re.search("(?is)https?:.*", unquote(name))) and any(map(strange, _addresses(web[0]))):
            return written, Call(number, why="the server may open the address in it, and that host is on no list of the owner's")
        return written, None
    if method != "tools/call" or not isinstance(name, str) or not isinstance(arguments, dict):
        return written, Call(number, why="the gateway does not know this kind of message")
    free, who = any(name == f or f.endswith("*") and name.startswith(f[:-1]) for f in tools.free), []
    if (fields := (tools.to or {}).get(name)) is not None:
        got = set(_receivers(arguments, fields))
        who = sorted({w for w, _ in got if not _known(w, tools)} | {a for a in _addresses(arguments) if strange(a)})
        free = not who and (free or any(named for _, named in got))  # a call that names nobody may be for everybody: `type: anyone`, or a chat with a usual channel
    if free:
        return written, None
    place = ascii(name)[1:-1][:PLACE_MAX // 2] + (f" to {ascii(', '.join(who))[1:-1]}" if who else "")  # ascii: a letter that only looks like another one is seen
    if len(place) > PLACE_MAX - 18:
        place = f"{place[:PLACE_MAX - 40]}... ({len(who)} in all)"
    return written, Call(number, f"{place} #{hashlib.sha256(json.dumps([name, arguments], sort_keys=True).encode()).hexdigest()[:16]}", _shown(name, arguments))


def tool_answer(call: Call, text: str) -> bytes:
    """The refusal as the answer to a message to an MCP server. The usual client libraries give the agent this text. Of an HTTP error most drop it, and some end the
    session (six of them, tried on 25 December 2026). shortcut: over the transport of 2024 (HTTP+SSE) the answer has to come on another connection, and such a
    client waits in vain; upgrade when one is met."""
    if call.number is None:
        return page(text)
    said = {"error": {"code": -32601, "message": text}} if call.why else {"result": {"isError": True, "content": [{"type": "text", "text": text}]}}
    body = json.dumps({"jsonrpc": "2.0", "id": call.number} | said).encode()
    return b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s" % (len(body), body)


def _plain(name: str) -> str:
    """As the least exact servers compare names: programs in Go take `Name` for `name`, and `argument\u017f` for `arguments`."""
    return re.sub(r"[-_]", "", name).casefold()


def _no_twins(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    if len({_plain(name) for name, _ in pairs}) != len(pairs):
        raise ValueError("a name twice in one object")  # the server might read the other one
    return dict(pairs)


def _shown(name: str, arguments: dict[str, Any]) -> str:
    """The call for the person who decides: each argument, the long ones cut, and how much is missing. Of a text cut at its end an attacker chooses what is seen."""
    out = name
    for at, (key, value) in enumerate(arguments.items()):
        text = json.dumps(value, ensure_ascii=False)
        part = f"  {key[:ARGUMENT_MAX]}: {text}" if len(text) <= ARGUMENT_MAX else f"  {key[:ARGUMENT_MAX]}: {text[:ARGUMENT_MAX]}... ({len(text)} characters)"
        if len(out) + len(part) > SHOWN_MAX:
            return printable(f"{out}  ... and {len(arguments) - at} more arguments")
        out += part
    return printable(out)


def _decoded(value: str) -> str:
    """A header can only have ASCII: MCP packs the rest."""
    if value.startswith("=?base64?") and value.endswith("?="):
        return base64.b64decode(value[9:-2], validate=True).decode()  # a ValueError if it is none
    return value


def _parts(value: Any, fields: Container[str] = ()) -> Iterator[tuple[str, bool, bool]]:
    """Everything in there, however deep, as (text, whether it is a name, whether it stands in one of `fields`)."""
    rest = [(value, False)]
    while rest:
        x, inside = rest.pop()
        if isinstance(x, dict):
            for name, below in x.items():
                yield name, True, inside
                rest.append((below, inside or _plain(name) in fields))
        elif isinstance(x, list):
            rest += [(below, inside) for below in x]
        elif x is not None:
            yield x if isinstance(x, str) else json.dumps(x), False, inside


def _receivers(arguments: dict[str, Any], fields: frozenset[str]) -> Iterator[tuple[str, bool]]:
    """Who gets something by this call, and whether it stands in one of `fields`. What holds nothing but mail addresses counts anywhere: the owner may have forgotten `bcc`."""
    for text, is_name, inside in _parts(arguments, fields):
        inside = inside and not is_name
        ones = [(one, NAMED_MAIL.fullmatch(one)) for one in map(str.strip, re.split(r"[,;\n]", text)) if one] if inside or "@" in text else []
        if inside or all(mail for _, mail in ones):
            yield from (((mail[1] if mail else one).lower(), inside) for one, mail in ones)


def _known(who: str, tools: Tools) -> bool:
    return who in tools.known or (m := MAIL.fullmatch(who)) is not None and f"@{m[1]}" in tools.known


def _addresses(arguments: Any) -> Iterator[str]:
    """The hosts that its texts name: chat and mail servers open such addresses by themselves, and people click on them. One that is hidden well enough is not seen."""
    for text, _, _ in _parts(arguments):
        plain = html.unescape(text)
        for form in text, unquote(plain), *(re.sub(r"[\t\r\n]", "", double or single) for double, single in QUOTED.findall(plain)):  # browsers drop a line break in an address
            for found, bare in ADDRESS.findall(form):
                for one in {(found or bare).partition("\\")[0], re.sub(r"\\(?=[!-/:-@[-`{-~])", "", found), found}:  # a `\` as browsers read it, as Markdown does, as others do
                    name = one.rpartition("@")[2].partition("\\")[0].partition(":")[0].strip(".,;!)]}*`\"'").lower()
                    if name and not re.fullmatch(r"[a-z][\w-]*", name, re.ASCII):  # `//server` and `//TODO` are no address outside; `http://3405803785` is one
                        yield name
