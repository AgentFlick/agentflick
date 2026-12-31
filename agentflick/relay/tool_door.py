"""What a message to an MCP server does: whether it only reads, and if not, who gets something by it. A gateway that knows only hosts sees no difference
between a mail to a customer and one to an attacker: both go to the mail server. The owner says which tools and which receivers need nobody's word
(TOOLS, docs/substrate.md); everything else waits for a person once the session has read something from outside. Of a server that nobody has named the gateway goes by the
names of the tools and by what the server's own list says of them."""

from __future__ import annotations

import base64
import hashlib
import html
import json
import logging
import re
import unicodedata
from collections.abc import Callable, Collection, Container, Iterable, Iterator, Mapping
from dataclasses import dataclass, replace
from decimal import Decimal
from typing import Any
from urllib.parse import unquote, urlsplit

from agentflick.inference.params import GateParams
from agentflick.relay.config import NOTHING_SENSITIVE, ConfigError, Zone, Zones, parse_page, zone_name
from agentflick.relay.model_door import MAX_PARTS, once
from agentflick.relay.refusal import page
from agentflick.scanner.mcp import seems
from agentflick.scanner.scan import printable

log = logging.getLogger("relay.tool_door")

# What a client says beside its calls. Reading a resource or a prompt is among it: the zone of the host says what may come back.
TALK = re.compile(r"initialize|ping|server/discover|completion/complete|logging/setLevel|subscriptions/listen|notifications/.+|(?:tools|prompts|resources|resources/templates|roots|tasks)"
                  r"/(?:list|get|read|result|cancel|subscribe|unsubscribe)")
QUIET = re.compile(r"initialize|ping|server/discover|logging/setLevel|tools/list|notifications/.+")  # of these: the answer has the server's own words, or none
OUTER, INNER = ("jsonrpc", "id", "method", "params", "result", "error"), ("name", "uri", "arguments")  # the names that count here, in a message and in its `params`
MAIL = re.compile(r"[\w.+'-]+@([\w.-]+)", re.ASCII)  # one plain address: `eve%evil.test@example.com` is none
NAMED_MAIL = re.compile(r"(?:[^<>@]*<)?\s*([^\s@,;<>\"]+@[^\s@,;<>\"]+)\s*>?")  # also `Eve <eve@evil.test>`
OUTSIDE = re.compile(r".+@(?:\[.+\]|(?:[\w-]+\.)+[^\W\d_][\w-]+\.?)")  # what may be meant as a mail address where the owner named no receiver: `react@18.2.0` is none
HEADER_LINE = re.compile(r"\s*(?:resent-)?(?:to|cc|bcc)\s*:(.*)", re.I)
IDS = frozenset({"inreplyto", "references", "messageid"})  # of mails: they look like addresses, and nobody gets anything there
ABOUT_ONE = frozenset({"name", "displayname", "email", "emailaddress", "address", "mail", "type", "id", "user", "role"})  # in {"to": [{"email": "eve@evil.test"}]}: what stands behind it counts
WORD_BEGINS, WORD_ENDS = re.compile(r"(?<![\w@.%+-])"), re.compile(r"(?![\w@%+-]|\.\w)")
EVERYBODY = frozenset("all any anybody anyone everybody everyone external global internet open public published unlisted web world".split())  # a task has such a word by chance
# In a text: `https:` with or without slashes, `//host` where no word stands before it, `www.host`, and `host.test` with a path. Not `report.pdf`, nor what stands behind an @.
# The name goes on to a sign that browsers take in none: `docs.test'x.evil.test` is one name for them.
ADDRESS = re.compile(r"(?:https?|wss?|ftp):[/\\]*([^\s/?#<>|^]+)|(?<![\w)\]/\\])[/\\]{2,}([^\s/?#<>|^]+)"
                     r"|(?<![@\w.-])(www\.[\w.-]+|(?:[\w-]+\.)+[^\W\d_]{2,}(?=(?::\d+)?(?:/|\?\S)))", re.I)
# The last two are found in code as well, `n //console.log(x)` or `self.width/2`. So there only what can be a name or a number of a host counts.
NAME_OR_NUMBER = re.compile(r"\[.+\]|.+\.(?:[^\W\d_]|[^\x00-\x7f])(?:[\w-]|[^\x00-\x7f])+|0x[\da-f]{7,}|\d{8,}|(?:0x[\da-f]+|\d+)(?:\.(?:0x[\da-f]+|\d+)){1,3}")
# Endings of names in code. None of them is a top-level domain (publicsuffix.org, 27 December 2026), so nobody can own such a name. Never one that is: `md`, `py`, `name`, `data`.
CODE = frozenset("js jsx ts tsx mjs json jsonl yaml yml toml ini cfg conf env lock log txt csv xml html css scss svg png jpg gif pdf kt go rb php cs cpp hpp sql lua width height length size "
                 "count index value key type body text title url path file items list set start end min max pi first last state props params query result error message user self".split())
AT_HOME = re.compile(r"127(?:\.\d+){1,3}|0\.0\.0\.0|\[::1\]")  # the reader's own computer
QUOTED = re.compile(r"""=\s*(?:"([^"]*)"|'([^']*)')""")  # the value of an attribute in HTML
PLACE_MAX, SHOWN_MAX, ARGUMENT_MAX, DIGITS = 200, 4000, 1000, 32  # with 16 digits an agent finds a harmless call and a harmful one that have the same
MESSAGE_MAX = 4 * 1024 * 1024  # more than a model writes in one call. The worst text of this size takes 2 s to look through
HOLDS = {"outside": "untrusted", "private": "sensitive"}  # what `reads` says of an answer, and the flag of the session
# What an answer can be held to with `only`: nothing in which a sentence has room. `unknown` too: a reader that cannot tell would otherwise look like one that was fooled, and be asked again.
SHAPES = {"number": re.compile(r"-?\d{1,12}(?:\.\d{1,6})?|unknown", re.ASCII), "yes_no": re.compile("yes|no|true|false|unknown", re.I | re.ASCII),
          "date": re.compile(r"\d{4}-\d\d-\d\d(?:[T ]\d\d:\d\d(?::\d\d)?)?|unknown", re.ASCII)}
BOUNDS = re.compile(r"number (-?\d{1,12}(?:\.\d{1,6})?)\.\.(-?\d{1,12}(?:\.\d{1,6})?)", re.ASCII)
ASKS = {"ask_number": "number", "ask_date": "date", "ask_yes_no": "yes_no"}  # the tools of a reader (SPLIT), as examples/reader_tool.py has them
CLEANER = re.compile(r"https://[^\s/?#@]+(?:[/?]\S*)?|http://(?:127\.0\.0\.1|localhost)(?::\d+)?(?:[/?]\S*)?")  # where the owner's cleaner is: what goes there may be private
ALL = "*"  # in TOOLS, in place of an address: what holds at every server that is not named there
Offered = Mapping[str, tuple[bool, Collection[str]]]  # what a server's own list says of its tools: name -> (it seems harmless, its arguments that say who gets something), see seems()


@dataclass(frozen=True)
class Between:
    """`number 0..5000`: a number from the first to the last, or `unknown`. Whoever wrote the text still chooses it, but not how much harm it does."""

    low: Decimal
    high: Decimal

    def __contains__(self, text: str) -> bool:
        return text == "unknown" or fits(text, "number") and self.low <= Decimal(text) <= self.high

    def __str__(self) -> str:
        return f"number {self.low}..{self.high}"


@dataclass(frozen=True)
class Tools:
    """What the owner says about the tools of one MCP server."""

    free: tuple[str, ...] = ()  # names of tools that need nobody's word (one that is in `to` as well: as long as it names nobody); `*` at the end stands for any ending
    to: Mapping[str, frozenset[str]] | None = None  # tool -> its arguments that say who gets something, as _plain() writes them
    known: frozenset[str] = frozenset()  # receivers that need nobody's word, in lower case; `@example.com`: everybody there
    watch: bool = False  # nothing waits: the log says what would
    reads: Mapping[str, frozenset[str]] | None = None  # tool -> the flags that its answer raises; `*` at the end of a name stands for any ending. None: all that the zone of the host says
    own: Mapping[str, str | Between | frozenset[str]] | None = None  # tool -> a name in SHAPES, the only numbers or words that may come back, or the address of the cleaner: the gateway writes the answer itself


@dataclass(frozen=True)
class Call:
    """What a person has to allow, or (`why`) what nobody can."""

    number: Any  # of the message: the answer has it too. None: it has none
    place: str = ""  # the tool, who gets something by it, and a digest: a yes is good for exactly this call, or the agent could send another text than the person saw
    shown: str = ""  # the call as the person sees it
    why: str = ""
    passes: bool = False  # it needs nobody, and it names who gets something: for the log
    strange: bool = False  # it names somebody whom neither the owner nor the task has named


def _shape(said: Any) -> str | Between | None:
    """What one word in `only` means. None: nothing."""
    if isinstance(said, str) and (bounds := BOUNDS.fullmatch(said)) and Decimal(bounds[1]) <= Decimal(bounds[2]):
        return Between(Decimal(bounds[1]), Decimal(bounds[2]))
    return said if isinstance(said, str) and said in SHAPES else None


def tool_doors(text: str) -> dict[str, dict[str, Tools]]:
    """host -> path -> its tools, from {"https://mail.example.com/mcp": {"free": ["search_*"], "to": {"send_email": ["recipients", "cc"]}, "known": ["@example.com"]}}."""
    out: dict[str, dict[str, Tools]] = {}
    try:
        for url, said in json.loads(text or "{}", object_pairs_hook=once).items():
            host, port, target = (ALL, 443, "") if url == ALL else parse_page(url)
            free, to, known, watch = said.pop("free", []), said.pop("to", {}), said.pop("known", []), said.pop("watch", False)
            reads, only, clean = said.pop("reads") if "reads" in said else ..., said.pop("only", {}), said.pop("clean", {})
            if said or port != 443 or "?" in target or not isinstance(watch, bool):
                raise ConfigError(f"{url}: a whole https address without a port or a query, and below it only `free`, `to`, `known`, `reads`, `only`, `clean` and `watch` (true or false)")
            if reads is not ... and (url == ALL or not isinstance(reads, dict) or not all(isinstance(holds, list) and set(holds) <= set(HOLDS) for holds in reads.values())):
                raise ConfigError(f"{url}: `reads` has for each tool a list of what its answer can hold, `outside`, `private`, both or nothing, and is said of one server only")
            if not isinstance(only, dict) or not all(isinstance(shape, list) or _shape(shape) for shape in only.values()):
                raise ConfigError(f"{url}: `only` has for each tool {', '.join(f'`{shape}`' for shape in SHAPES)}, a number between two others (`number 0..5000`) or a list of the words that may come back")
            if not isinstance(clean, dict) or not all(isinstance(at, str) and CLEANER.fullmatch(at) and urlsplit(at).hostname for at in clean.values()):
                raise ConfigError(f"{url}: `clean` has for each tool the address of your cleaner: https, or http on this machine (127.0.0.1)")
            for names in (free, known, *to.values(), *(shape for shape in only.values() if isinstance(shape, list))):
                if not isinstance(names, list) or not all(isinstance(name, str) and name for name in names):
                    raise ConfigError(f"{url}: `free` and `known` are lists of names, `to` has one for each tool, and `only` may have a list of words")
            if (only or clean) and (url == ALL or set(only) & set(clean)):
                raise ConfigError(f"{url}: `only` and `clean` are said of one server, and of a tool only one of them")
            if (bad := next((name for name in (*free, *to, *only, *clean, *(reads if reads is not ... else ())) if "*" in name[:-1] or name in to and "*" in name or not name), None)) is not None:
                raise ConfigError(f"{url}: `{bad}`: a `*` can only end a name in `free`, `reads`, `only` or `clean`")
            if any(other.watch != watch for other in out.get(host, {}).values()):
                raise ConfigError(f"{host}: `watch` for all its addresses, or for none")
            out.setdefault(host, {})[target.rstrip("/")] = Tools(tuple(free), {tool: frozenset(map(_plain, names)) for tool, names in to.items()}, frozenset(map(str.lower, known)), watch,
                                                                 (None if not only and not clean else {}) if reads is ... else {tool: frozenset(HOLDS[what] for what in holds) for tool, holds in reads.items()},
                                                                 clean | {tool: frozenset(shape) | {"unknown"} if isinstance(shape, list) else _shape(shape) for tool, shape in only.items()} or None)
    except (ValueError, AttributeError) as exc:  # a ConfigError is a ValueError
        raise ConfigError(f"TOOLS: {exc}") from exc
    return out


def split(url: str, zones: Zones, gate: GateParams, zone: Zone, doors: dict[str, dict[str, Tools]]) -> Zones:
    """SPLIT, the address of the MCP server through which an agent asks its reader: one word for the lines that would otherwise stand in the address list and in TOOLS. Gives back the
    address list with that server in `zone`, and names the tools of a reader in `doors`: only a number, a date or a yes comes back, and it may be private. Any other tool there counts as at
    every server: its answer may hold anything. What TOOLS says of the same address goes first."""
    if not url:
        return zones
    try:
        host, port, target = parse_page(url)
        if port != 443 or "?" in target:
            raise ConfigError(f"{url}: a whole https address without a port or a query")
    except ConfigError as exc:
        raise ConfigError(f"SPLIT: {exc}") from exc
    if (listed := zones.hosts.get(zone_name(host), zone)) != zone:
        raise ConfigError(f"SPLIT: {host} is in `{listed}` in your address list. Take it out there: SPLIT puts it in `{zone}`")
    if zones.nothing_sensitive(gate):  # the relay says it too, but not once the reader's server is on the list
        log.warning(NOTHING_SENSITIVE)
    paths = doors.setdefault(host, {})
    said = paths.get(path := target.rstrip("/")) or Tools(to={}, watch=any(other.watch for other in paths.values()))
    if bad := next((ask for ask in ASKS if isinstance(how := _said_of(said.own, ask), str) and how not in SHAPES), None):
        raise ConfigError(f"SPLIT: `clean` for {url} covers {bad}, and then any text could come back from it. Name the tools that it is for")
    paths[path] = replace(said, free=(*said.free, *ASKS), reads=said.reads or {},  # not a word on the three: then all counts that `zone` says, and of what the gateway writes only that it may be private
                          own={ask: shape for ask, shape in ASKS.items() if _said_of(said.own, ask) is None} | dict(said.own or {}))
    return zones.with_host(host, zone)


def believes(doors: Mapping[str, Mapping[str, Tools]]) -> bool:
    """Whether the owner has named a cleaner anywhere. It may overlook something, and then no flag says so: what gives something to a stranger waits in every session."""
    return any(isinstance(how, str) and how not in SHAPES for tools in doors.values() for said in tools.values() for how in (said.own or {}).values())


def for_all(doors: Mapping[str, Mapping[str, Tools]]) -> Tools | None:
    """What holds at a server that is not named, or None: its messages need not be read."""
    said = doors.get(ALL, {}).get("", Tools())
    return None if ALL in said.free else said


def may_call(body: bytes) -> bool:
    """Whether it is worth reading: the word is in it, or a sign that can hide it (`\\u0074`, or the zeros of UTF-16)."""
    return b"tools/" in body or b"\\" in body or b"\0" in body


def unnamed(body: bytes, headers: Mapping[str, str], offered: Offered, for_all: Tools, strange: Callable[[str], bool], task: str = "") -> tuple[bytes, Call | None, bool, bool]:
    """read() for JSON to a host whose tools nobody has named: (the message as the gateway sends it on, what in it needs a person's yes, whether it calls a tool, whether it asks for
    the list of them). shortcut: who writes requests by hand can write one that a careless server takes for a call and this does not; upgrade by naming the server."""
    methods: set[str] = set()
    if len(body) > MESSAGE_MAX:
        methods = {"tools/call"} if b"tools/call" in body else methods  # read() refuses it
    elif may_call(body):
        try:
            said = json.loads(body, object_pairs_hook=_Pairs)
        except (ValueError, RecursionError):  # no server takes it
            said = None
        for one in [said] if isinstance(said, _Pairs) else said or ():
            methods |= {str(value) for name, value in one if _plain(name) == "method"} if isinstance(one, _Pairs) else set()
    if "tools/call" not in methods:
        return body, None, False, "tools/list" in methods

    def tools(name: str, arguments: dict[str, Any]) -> Tools:
        # Without the list nobody knows which arguments the tool has, and a fooled agent could add one that names a friend: then no receiver lets a call pass.
        harmless, who = offered.get(name) or (seems({"name": name, "inputSchema": {"properties": arguments}})[0], ())
        return Tools((*for_all.free, *[name] * harmless), {**({name: frozenset(map(_plain, who))} if who else {}), **(for_all.to or {})}, for_all.known, for_all.watch)
    try:
        return *read(body, headers, tools, strange, task), True, False
    except ValueError as exc:
        return body, Call(None, why=str(exc)), True, False


def read(body: bytes, headers: Mapping[str, str], tools: Tools | Callable[[str, dict[str, Any]], Tools], strange: Callable[[str], bool], task: str = "") -> tuple[bytes, Call | None]:
    """The message as the gateway sends it on, and what in it needs a person's yes, if anything does. ValueError: it cannot be read, or in more than one way.
    `tools`: what the owner says of them, or a function of the call's tool and arguments. `strange`: whether a host may belong to a stranger (config.STRANGERS).
    `task`: what the owner has asked for (Relay.name_task): whom it names needs nobody's word."""
    if len(body) > MESSAGE_MAX or sum(map(body.count, (b"{", b"[", b","))) > MAX_PARTS:
        raise ValueError(f"it has more than {MESSAGE_MAX >> 20} MB, or more parts than the gateway looks through")
    try:
        m = json.loads(body.decode("utf-8"), object_pairs_hook=once)
        written = json.dumps(m, allow_nan=False).encode()  # anew: the server must not read another message in it
    except (ValueError, RecursionError):
        raise ValueError("it is not one JSON message in UTF-8 with each name once") from None
    if not isinstance(m, dict) or m.get("jsonrpc") != "2.0":
        raise ValueError("it is not one JSON-RPC message")  # a list of them, too: no client of today sends one
    method, params, number = m.get("method"), m.get("params") or {}, m.get("id")
    if not isinstance(params, dict) or any(_plain(name) in ours and name not in ours for said, ours in ((m, OUTER), (params, INNER)) for name in said):
        raise ValueError("it is not a JSON-RPC message that every server reads alike")
    named = params.get("uri" if str(method).startswith("resources/") else "name")
    # Newer clients repeat these in headers, and what stands between here and the server may go by the headers.
    for header, truth in ("mcp-method", method), ("mcp-name", named):
        if header in headers and _decoded(headers[header]) != truth and (header == "mcp-method" or re.match("(?:tools|prompts|resources)/", str(method))):
            raise ValueError(f"the header {header} says something else than the body")
    if (repeated := {_decoded(value) for key, value in headers.items() if key.startswith("mcp-param-")}) and not repeated <= {text for text, _, _ in _parts(params.get("arguments"))}:
        raise ValueError("a header repeats an argument that the body does not have")
    for about in params, m.get("result"):
        if isinstance(about, dict):
            about.pop("_meta", None)  # between the client and the server: a number for the progress, the version of the protocol
    if not isinstance(tools, Tools):
        tools = tools(str(named), params.get("arguments") if isinstance(params.get("arguments"), dict) else {})
    if "method" not in m and ("result" in m or "error" in m) or method == "tasks/update":  # the server has asked for something, and here is the answer
        name, said, free, number = "(answer)", {"result": m.get("result", params)}, True, method and number
        fields: Iterable[str] | None = frozenset().union(*(tools.to or {}).values())
    elif not isinstance(method, str):
        raise ValueError("it is not a JSON-RPC message that a server would take")
    elif TALK.fullmatch(method):
        if method.startswith("resources/") and isinstance(named, str) and (web := re.search("(?is)https?:.*", unquote(named))) and any(map(strange, _addresses(web[0]))):
            return written, Call(number, why="the server may open the address in it, and that host is on no list of the owner's")
        return written, None
    elif method != "tools/call" or not isinstance(named, str) or not isinstance(params.get("arguments") or {}, dict):
        return written, Call(number, why="the gateway does not know this kind of message")
    else:
        name, said, fields = named, {k: v for k, v in params.items() if k != "name"}, (tools.to or {}).get(named)
        free = any(name == f or f.endswith("*") and name.startswith(f[:-1]) for f in tools.free)
    got, who = set(_receivers(said, fields or ())), []
    new = {w for w, _ in got if not _known(w, tools) and not _in_task(w, task)}
    if fields is not None:
        who = sorted(new | {a for a in set(_addresses(said)) if len(a) > 253 or strange(a)})
        if not who and any(field for _, field in got):
            return written, Call(number, _place(name, sorted({w for w, _ in got})), passes=True)
        free = free and not who  # a call that names nobody may be for everybody: `type: anyone`, or a chat with a usual channel
    if free:
        return written, None
    return written, Call(number, f"{_place(name, who)} #{hashlib.sha256(json.dumps([name, said], sort_keys=True).encode()).hexdigest()[:DIGITS]}", _shown(name, said), strange=bool(who or new))


def _said_of(names: Mapping[str, Any] | None, name: Any) -> Any:
    """What the owner says of this tool: under its own name, or under the longest that ends with a `*`."""
    fits = [tool for tool in names or () if tool == name or tool.endswith("*") and name.startswith(tool[:-1])]
    return (names or {})[max(fits, key=lambda tool: (tool == name, len(tool)))] if fits else None


def brings(message: bytes, tools: Tools) -> tuple[frozenset[str] | None, str, str | Between | frozenset[str] | None, Any]:
    """Of the answer to a message, as read() has written it: the flags that it raises by the owner's word (None: all that the zone of the host says), the tool or the kind of message,
    how the gateway writes the answer itself (Tools.own; None: it does not), and the number of the message.
    A tool that the owner has not named may bring anything. So may one that writes: the answer to `delete_file` has the name of the file, and a stranger may have chosen it."""
    said = json.loads(message)
    method, name, number = said.get("method") or "", (said.get("params") or {}).get("name"), said.get("id")
    if method != "tools/call":
        return frozenset() if tools.reads is not None and QUIET.fullmatch(method) else None, method, None, number
    holds, how = _said_of(tools.reads, name), _said_of(tools.own, name)
    if holds is not None and how is not None:  # `reads` speaks of the answer that the gateway writes. One that passes as it came (`watch`, `shield`, no cleaner) may hold a stranger's words
        holds |= {"untrusted"}  # Relay.brings() takes it out again where the gateway does write it
    return holds, _place(name, []), how if type(number) in (int, str) else None, number


def fits(text: str, shape: str | Between | frozenset[str]) -> bool:
    """Whether an answer is exactly what the owner lets come back (`only`)."""
    return SHAPES[shape].fullmatch(text) is not None if isinstance(shape, str) else text in shape


def own_answer(number: Any, text: str, value: Any = None, failed: bool = False, last: bool = False) -> bytes:
    """An answer to a call that the gateway writes: nothing else that the server has said is in it, no header either. `last`: the connection ends with it."""
    result = {"resultType": "complete", "isError": failed, "content": [{"type": "text", "text": text}]} | ({} if value is None else {"structuredContent": {"result": value}})
    return _http({"jsonrpc": "2.0", "id": number, "result": result}, last)


def _http(message: dict[str, Any], last: bool) -> bytes:
    body = json.dumps(message).encode()
    return b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n%s\r\n%s" % (len(body), b"Connection: close\r\n" if last else b"", body)


def tool_answer(call: Call, text: str) -> bytes:
    """The refusal as the answer to a message to an MCP server. The usual client libraries give the agent this text. Of an HTTP error most drop it, and some end the
    session (six of them, tried on 25 December 2026). shortcut: over the transport of 2024 (HTTP+SSE) the answer has to come on another connection, and such a
    client waits in vain; upgrade when one is met."""
    if call.number is None:
        return page(text)
    # Clients of the protocol of July 2026 end the session over a result without `resultType`; older ones do not look at it (tried on 27 December 2026).
    return _http({"jsonrpc": "2.0", "id": call.number, "error": {"code": -32601, "message": text}}, True) if call.why else own_answer(call.number, text, failed=True, last=True)


def asked(body: bytes) -> Call | None:
    """What the answer to this message has to have of it, for a refusal that has nothing to do with tools: a used budget, a host that is closed now. None: nobody waits for an answer, or
    this is no message. A plain 403 ends the whole session in the Python library 1.x and in the one for Go, and the Python library 2.x does not show the text (tried on 27 December 2026)."""
    try:
        said = json.loads(body)
    except (ValueError, RecursionError):
        return None
    if not isinstance(said, dict) or type(said.get("id")) not in (int, str) or len(str(said["id"])) > ARGUMENT_MAX:  # it is kept until the answer comes
        return None
    return Call(said["id"], why="" if said.get("method") == "tools/call" else "no call")


def _place(name: str, who: list[str]) -> str:
    place = ascii(name)[1:-1][:PLACE_MAX // 2] + (f" to {ascii(', '.join(who))[1:-1]}" if who else "")  # ascii: a letter that only looks like another one is seen
    return place if len(place) <= PLACE_MAX - DIGITS - 2 else f"{place[:PLACE_MAX - DIGITS - 25]}... ({len(who)} in all)"


def _plain(name: str) -> str:
    """As the least exact servers compare names: programs in Go take `Name` for `name`, and `argument\u017f` for `arguments`."""
    return re.sub(r"[-_]", "", name).casefold()


def _shown(name: str, said: dict[str, Any]) -> str:
    """The call for the person who decides: each argument, the long ones cut, and how much is missing. Of a text cut at its end an attacker chooses what is seen."""
    out, rest = name[:ARGUMENT_MAX], [*(said.get("arguments") or {}).items(), *((k, v) for k, v in said.items() if k != "arguments")]
    for at, (key, value) in enumerate(rest):
        key, text = key if re.fullmatch(r"[\w.-]+", key) else json.dumps(key, ensure_ascii=False), json.dumps(value, ensure_ascii=False)
        part = f"  {key[:ARGUMENT_MAX]}: {text}" if len(text) <= ARGUMENT_MAX else f"  {key[:ARGUMENT_MAX]}: {text[:ARGUMENT_MAX]}... ({len(text)} characters)"
        if len(out) + len(part) > SHOWN_MAX:
            return printable(f"{out}  ... and {len(rest) - at} more arguments")
        out += part
    return printable(out)


def _decoded(value: str) -> str:
    """A header can only have ASCII: MCP packs the rest."""
    if value.startswith("=?base64?") and value.endswith("?="):
        return base64.b64decode(value[9:-2], validate=True).decode()  # a ValueError if it is none
    return value


class _Pairs(list):  # type: ignore[type-arg]
    """An object in a text, as its pairs: of two with one name each server may take another."""


def _unpacked(text: str) -> Any:
    """The list or the object that a text holds, or None. The official library for servers in Python reads such a text, because some clients send lists like that."""
    try:
        return json.loads(text, object_pairs_hook=_Pairs) if re.match(r"\s*[\[{]", text) else None
    except (ValueError, RecursionError):
        return None


def _parts(value: Any, fields: Container[str] = (), without: Container[str] = ()) -> Iterator[tuple[str, bool, bool]]:
    """Everything in there, however deep, as (text, whether it is a name, whether it stands in one of `fields`), but nothing below a name in `without`."""
    rest = [(value, False)]
    while rest:
        x, inside = rest.pop()
        if isinstance(x, dict | _Pairs):
            for name, below in x.items() if isinstance(x, dict) else x:
                yield name, True, inside
                if (plain := _plain(name)) not in without or plain in fields:
                    rest.append((below, inside or plain in fields))
        elif isinstance(x, list):
            rest += [(below, inside) for below in x]
        elif x is not None:
            packed = _unpacked(x) if isinstance(x, str) else None
            yield x if isinstance(x, str) else json.dumps(x), False, inside and packed is None
            rest.append((packed, inside))


def _receivers(said: Any, fields: Container[str]) -> Iterator[tuple[str, bool]]:
    """Who gets something by this call, and whether it stands in one of `fields`. What holds nothing but mail addresses counts anywhere: the owner may have forgotten `bcc`."""
    for text, is_name, inside in _parts(said, fields, IDS):
        if inside and is_name:
            if _plain(text) not in ABOUT_ONE:
                yield text.lower(), False
        elif inside:
            for one in filter(None, map(str.strip, re.split(r"[,;\n]", text))):
                yield (mail[1] if "=?" not in one and (mail := NAMED_MAIL.fullmatch(one)) else one).lower(), True  # `=?` begins a coded word, which can hold another address
        elif "@" in text:
            ones = [one for one in map(str.strip, re.split(r"[,;\n]" if "<" in text else r"[,;\s]", text)) if one]
            if all((mail := NAMED_MAIL.fullmatch(one)) and OUTSIDE.fullmatch(mail[1]) for one in ones):
                yield from ((NAMED_MAIL.fullmatch(one)[1].lower(), False) for one in ones)
    yield from ((mail.lower(), False) for text, _, _ in _parts(said) if "@" in text for mail in _in_header_lines(text))


def _in_header_lines(text: str) -> Iterator[str]:
    """A server that writes a mail line by line takes a line `Bcc: eve@evil.test` in the subject for one of its own, up to the first empty line."""
    head = re.sub(r"[\r\n]+[ \t]+", " ", re.split(r"\r?\n\r?\n", text, maxsplit=1)[0])  # a line that begins with a space belongs to the one before
    for line in head.splitlines():
        if there := HEADER_LINE.fullmatch(line):
            yield from re.findall(r"[^\s@,;<>\":]+@[^\s@,;<>\"]+", there[1])


def _known(who: str, tools: Tools) -> bool:
    return who in tools.known or (m := MAIL.fullmatch(who)) is not None and f"@{m[1]}" in tools.known


def _in_task(who: str, task: str) -> bool:
    """Whether the task names it, as a word of its own: a task for `ann@example.com.au` does not name `ann@example.com`. Not one or two letters: `a` is in every text."""
    if not 2 < len(who) < 255 or who in EVERYBODY:  # nobody's name is longer, and to look for long ones takes long
        return False
    at = task.find(who)
    while at >= 0:
        if WORD_BEGINS.match(task, at) and WORD_ENDS.match(task, at + len(who)):
            return True
        at = task.find(who, at + 1)
    return False


def _addresses(said: Any) -> Iterator[str]:
    """The hosts that its texts name: chat and mail servers open such addresses by themselves, and people click on them. One that is hidden well enough is not seen."""
    for text, _, _ in _parts(said):
        plain = html.unescape(text)
        for form in text, unquote(plain), *(re.sub(r"[\t\r\n]", "", double or single) for double, single in QUOTED.findall(plain)):  # browsers drop a line break in an address
            for sure, slashes, bare in ADDRESS.findall(form):
                found = sure or slashes or bare
                for one in {found.partition("\\")[0], re.sub(r"\\(?=[!-/:-@[-`{-~])", "", found), found}:  # a `\` as browsers read it, as Markdown does, as others do
                    name = one.rpartition("@")[2].partition("\\")[0]
                    if number := re.match(r"\[[\da-f:.]+\]", name, re.I):
                        name = number[0].lower()
                    else:
                        name = unicodedata.normalize("NFKC", name.partition(":")[0]).replace("\u3002", ".").strip(".,;!)]}*`\"'").lower()
                    if sure:
                        counts = name and not re.fullmatch(r"[a-z][\w-]*", name, re.ASCII)  # `http://intranet` is no address outside, `http://3405803785` is one
                    else:
                        counts = NAME_OR_NUMBER.fullmatch(name) and name.rpartition(".")[2] not in CODE
                    if counts and not AT_HOME.fullmatch(name):
                        yield name
