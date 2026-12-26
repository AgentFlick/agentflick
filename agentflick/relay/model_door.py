"""The model provider for an agent that does not hold the API key: this door holds it, and nothing else of the agent's gets through.

A `trusted` host has no limit, and the relay cannot see whose API key a request carries: with a key of the attacker's own, the provider is a
place to send data to like any other. Behind this door the provider need not be `trusted`. The agent talks to the door in plain HTTP; the
door sends the request to one host only, with the owner's key, and drops every key, cookie and unknown header or parameter the agent sent.
The agent shows MODEL_TOKEN as its API key: a web page or another program that finds the port gets nothing.

    MODEL_URL=https://api.anthropic.com MODEL_KEY=... MODEL_TOKEN=... python agentflick/relay/model_door.py <address> <port>

deploy/run_agent.py --model starts it by itself; for Docker see deploy/model-door.yml, which mounts this one file: it needs nothing but
Python. Under Substrate the gateway asks the same questions about a host in the zone `model` (agentflick/substrate/mitm.py).

Only questions to the model, the list of models and an organization's settings for Claude Code pass (ASKS): the owner's key can do more,
such as reading the batches and files of everybody in the same account. A request that makes the provider itself go to an address (MCP
servers, web fetch, pictures and files by address) is refused: it would carry data out from the provider's network. That is a list of the
fields known today; a provider can add one, and a model that searches by itself is not seen. Of the web searches only Anthropic's passes
(SEARCH): there the model gives words, and whoever runs the search reads them.
So is one that names something stored at the provider by its number (an earlier answer, a file, a container): it may be private data of
another agent with the same account, and nobody would know that this one has read it. That too is a list of the fields known today (STORED).
Every refusal is one line on stderr. One door serves one agent: nothing here keeps two apart.
"""

from __future__ import annotations

import hmac
import http.client
import json
import os
import re
import ssl
import sys
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit

PASSED = ("accept", "anthropic-version", "anthropic-beta")  # of the request; the answer's headers all go back but HOP
PARAMETERS = {"alt", "beta", "limit", "after_id", "before_id", "pageSize", "pageToken"}  # not `key`: Gemini takes an API key there
HOP = {"connection", "keep-alive", "transfer-encoding", "content-length", "set-cookie"}
ADDRESS = ("url", "urls", "uri", "uris")  # how such a field ends. All names here without `_` and in lower case: Gemini takes both spellings
GOES_OUT = {"mcpservers", "connectorid", "networkpolicy", "websearchoptions", "googlesearch", "googlesearchretrieval", "enterprisewebsearch",
            "googlemaps", "urlcontext", "searchparameters", "xsearch", "browsersearch", "plugins", "webhook", "webhookurl", "webhookconfig"}
# Anthropic's own search and what comes back from it. The other providers' searches also open pages that the model names.
SEARCH = {"web_search_20250305", "web_search_20260209", "web_search_20260318", "web_search_tool_result", "web_search_tool_result_error",
          "web_search_result", "web_search_result_location"}
# Fields that hold the number of something the provider keeps, and those that may hold it in an object: which field of that.
STORED = {"previousresponseid", "fileid", "fileids", "containerid", "vectorstoreids", "skillid", "cachedcontent", "filesearchstorenames"}
HOLDS = {"conversation": "id", "container": "id", "prompt": "id", "audio": "id", "thread": "previous_message_id"}
WHOLE = {"image_generation_call": "result", "reasoning": "encrypted_content"}  # what such a part of an earlier answer says itself
SCHEMAS = {"inputschema", "parameters", "parametersjsonschema", "schema"}
# After the path of MODEL_URL, which may or may not end in the version.
ASKS = {"POST": re.compile(r"(?:/v\d\w*)?(?:/openai)?/(?:messages(?:/count_tokens)?|(?:chat/)?completions|responses(?:/(?:compact|input_tokens))?|embeddings|"
                           r"models/[\w-][\w.-]*:(?:generateContent|streamGenerateContent|countTokens|embedContent|batchEmbedContents))", re.ASCII),
        # The last two: what an organization sets for Claude Code. Without an answer it asks before every step instead of using its auto mode.
        "GET": re.compile(r"(?:/v\d\w*)?(?:/openai)?/models(?:/[\w-][\w.:-]*){0,2}|/api/claude_code/(?:settings|policy_limits)", re.ASCII)}
MAX_BODY = 32 * 1024 * 1024  # what Anthropic takes
MAX_PARTS = 1_000_000  # commas and brackets. A question of a million tokens has fewer; 32 MB of nothing else took 3.5 s and 490 MB to read
ONLY_JSON, ONLY_QUESTIONS = "only JSON", "only questions to the model, the list of models and an organization's settings for Claude Code"
TLS = ssl.create_default_context()


def key_header(host: str, key: str) -> tuple[str, str]:
    if host == "api.anthropic.com":
        return "x-api-key", key
    if host == "generativelanguage.googleapis.com":
        return "x-goog-api-key", key
    return "Authorization", f"Bearer {key}"  # OpenAI and everything that speaks its format


def once(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    if len(found := dict(pairs)) != len(pairs):
        raise ValueError("a name twice in one object")  # the provider might read the other one
    return found


def plain(name: str) -> str:
    return name.replace("_", "").casefold()  # not lower(): a server in Go reads `mcp_\u017fervers` as `mcp_servers`, too


def strings(v: Any) -> Iterator[str]:
    rest = [v]  # no recursion: a long list inside a thousand others would be copied a thousand times
    while rest:
        if isinstance(x := rest.pop(), list):
            rest += x
        elif isinstance(x, str):
            yield x


def agents_own(name: str, x: dict[str, Any], under: str) -> bool:
    """Whether this field is what the agent's own tools take and give, where any name may occur: the provider only shows it to the model.
    By its place, not its name alone: elsewhere the same name hides nothing. `under`: the field that holds x, empty for the whole request."""
    if not under:
        return False
    return (name in SCHEMAS and (isinstance(x.get("name"), str) or x.get("type") == "json_schema") or name == "input" and x.get("type") == "tool_use"
            or (under, name) in {("functioncall", "args"), ("functionresponse", "response"), ("generationconfig", "responseschema"),
                                 ("generationconfig", "responsejsonschema"), ("safeguards", "classifiercontext")})  # Claude Code's auto mode


def asks_the_model(method: str, path: str, base: str) -> bool:
    return method in ASKS and path.startswith(base) and ASKS[method].fullmatch(path[len(base):]) is not None


def known(query: str) -> str:
    return urlencode([(k, v) for k, v in parse_qsl(query) if k in PARAMETERS])


def goes_out(x: Any, host: str, under: str = "") -> str | None:
    """The field that makes the provider connect to somewhere, if there is one."""
    if isinstance(x, list):
        return next((f for v in x if (f := goes_out(v, host, under or "list"))), None)
    if not isinstance(x, dict):
        return None
    kind = x.get("type")
    if other := next((k for k in x if k != "type" and plain(k) == "type"), None):
        return other  # a server in Go reads `Type` as `type`, others do not: nobody can say what this asks for
    searching = isinstance(kind, str) and kind in SEARCH and host == "api.anthropic.com"
    if isinstance(kind, str) and not searching and ((name := plain(kind)) in GOES_OUT or name.startswith(("mcp", "websearch", "webfetch"))):
        return kind  # a tool is named by its type or by its field, depending on the provider
    for k, v in x.items():
        name = plain(k)
        if searching and k == "url" and kind.startswith("web_search_result"):
            continue  # where a page was found, shown to the model again
        if name in GOES_OUT or name.endswith(ADDRESS) and any(not a.startswith(("data:", f"https://{host}/")) for a in strings(v)):
            return k
        if agents_own(name, x, under):
            continue
        if found := goes_out(v, host, name):
            return found
    return None


def names_stored(x: Any, host: str, under: str = "") -> str | None:
    """The field that names something stored at the provider, if there is one. Not every number does: `diagnostics` compares with an earlier
    question and shows nothing of it, and what the model wrote before says where a sentence or a file came from."""
    if isinstance(x, list):
        return next((f for v in x if (f := names_stored(v, host, under or "list"))), None)
    if not isinstance(x, dict):
        return None
    kind, said = x.get("type"), {plain(k): v for k, v in x.items()}
    if under == "content" and isinstance(kind, str) and kind.endswith("code_execution_output"):
        return None
    if under == "input" and said.get("id") and (kind == "item_reference" or kind is None and not (isinstance(x.get("role"), str) and x.get("content"))
            or isinstance(kind, str) and kind in WHOLE and not (isinstance(whole := x.get(WHOLE[kind]), str) and whole)):
        return "id"  # a part of an earlier answer without what it says: OpenAI looks it up
    for k, v in x.items():
        name = plain(k)
        if agents_own(name, x, under) or under == "content" and kind == "output_text" and name == "annotations":
            continue
        if name in STORED and any(strings(v)) and not (name == "skillid" and kind == "anthropic"):  # Anthropic's own skills
            return k
        if name in HOLDS and ({plain(k): w for k, w in v.items()}.get(plain(HOLDS[name])) if isinstance(v, dict) else isinstance(v, str) and v and name in ("conversation", "container")):
            return k
        if name.endswith(ADDRESS) and any(a.startswith(f"https://{host}/") for a in strings(v)):
            return k  # Gemini names a file by its address
        if found := names_stored(v, host, name):
            return found
    return None


def asks_elsewhere(body: bytes, host: str) -> tuple[str | None, str | None]:
    """(why this body may not go to the provider at `host`, or None; the field that names something stored there, or None). Each is said whatever
    the other is: where nothing is enforced the body goes all the same. One that cannot be read may name anything."""
    if sum(map(body.count, (b"{", b"[", b","))) > MAX_PARTS:
        return "too many parts to look through", "body"
    try:
        question = json.loads(body.decode("utf-8"), object_pairs_hook=once)
        field = goes_out(question, host)
        return field and f"`{field}` makes the provider connect to another address, and your data could leave that way", names_stored(question, host)
    except (ValueError, RecursionError):
        return ONLY_JSON, "body"  # uploads too: a batch file is a list of requests nobody looked at


class Door(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 60  # for a client that says nothing: each connection holds a thread
    host, port, base, key, token = "", 443, "", "", ""
    stored = False  # whether a question may name something stored at the provider: only where the session counts as having read private data anyway
    log = None  # a file for the refusals; without one they go to stderr

    def forward(self) -> None:
        self.close_connection = True  # one request per connection: nothing can hide behind the first one
        shown = (self.headers.get("x-api-key"), self.headers.get("x-goog-api-key"), self.headers.get("Authorization", "").removeprefix("Bearer "))
        if not any(hmac.compare_digest((s or "").encode(), self.token.encode()) for s in shown):
            return self.refuse(401, "the API key of this door is MODEL_TOKEN")
        path, _, query = self.path.partition("?")
        length = self.headers.get("Content-Length", "0")
        # One reading of the request only: the provider must not see another one in the same bytes.
        if "Transfer-Encoding" in self.headers or len(self.headers.get_all("Content-Length", [])) > 1 or not (length.isascii() and length.isdigit()):
            return self.refuse(411, "send a Content-Length")
        if int(length) > MAX_BODY:
            return self.refuse(413, "too large")
        if not asks_the_model(self.command, path, self.base):
            return self.refuse(403, f"{ONLY_QUESTIONS}, under {self.base or '/'}")
        body = self.rfile.read(int(length))
        if self.command == "POST":
            why, stored = asks_elsewhere(body, self.host)
            if stored and not why and not self.stored:
                why = f"`{stored}` names something stored at the provider, which may be another agent's: send the whole conversation (OpenAI: `store: false`)"
            if why:
                return self.refuse(415 if why == ONLY_JSON else 403, why)
        kept = known(query)
        headers = {k: self.headers[k] for k in PASSED if k in self.headers} | dict([key_header(self.host, self.key), ("Content-Type", "application/json")])
        up = self.connect()
        started = False
        try:
            up.request(self.command, path + (f"?{kept}" if kept else ""), body if self.command == "POST" else None, headers)
            answer = up.getresponse()
            self.send_response(answer.status)
            started = True
            for k, v in answer.getheaders():
                if k.lower() not in HOP:
                    self.send_header(k, v)
            self.send_header("Connection", "close")  # the end of the connection is the end of the answer
            self.end_headers()
            while chunk := answer.read1(65536):  # as it comes: answers are streamed
                self.wfile.write(chunk)
        except (OSError, http.client.HTTPException) as exc:
            if not started:
                self.refuse(502, f"the provider could not be reached: {type(exc).__name__}")
        finally:
            up.close()

    do_GET = do_POST = forward

    def connect(self) -> http.client.HTTPConnection:
        return http.client.HTTPSConnection(self.host, self.port, timeout=600, context=TLS)

    def refuse(self, status: int, why: str) -> None:
        # The name of a field is the agent's own text: no line breaks and no pages of it in the log.
        print(f"AgentFlick model door: {self.client_address[0]} {self.command} {status}, {ascii(why[:200])[1:-1]}", file=self.log or sys.stderr, flush=True)
        text = f"AgentFlick model door: {why}\n".encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(text)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(text)

    def log_message(self, *args: object) -> None:
        pass


def serve(address: str, port: int, url: str, key: str, token: str) -> ThreadingHTTPServer:
    at = urlsplit(url)
    if at.scheme != "https" or not at.hostname or at.query or at.username or not key or not token:
        raise ValueError("MODEL_URL must be https://<host>[/path], and MODEL_KEY and MODEL_TOKEN must be set")
    door = type("Door", (Door,), {"host": at.hostname, "port": at.port or 443, "base": at.path.rstrip("/"), "key": key, "token": token})
    server = ThreadingHTTPServer((address, port), door)
    server.daemon_threads = True
    return server


if __name__ == "__main__":
    try:
        server = serve(sys.argv[1], int(sys.argv[2]), os.environ.get("MODEL_URL", ""), os.environ.get("MODEL_KEY", ""), os.environ.get("MODEL_TOKEN", ""))
    except ValueError as exc:
        sys.exit(str(exc))
    print(server.server_address[1], flush=True)
    server.serve_forever()
