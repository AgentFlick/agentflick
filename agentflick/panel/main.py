"""Live panel and admin interface.

Monitoring: streams the relay's event log (JSONL) to the browser with Server-Sent Events. Everything shown
is metadata (host name, record size, time, decision).

Admin: changes the protection mode and the target zones. The panel talks to the relay only through a Unix
socket in a shared Docker volume; there is no control port open on the network.
On the host the panel is published only on 127.0.0.1.
Every call that requests a change needs an admin key in the `X-Admin-Token` header: `PANEL_ADMIN_TOKEN`, or one of `PANEL_ADMINS`
(`ann:KEY,bob:KEY`), and then the relay's log says who it was. If no key is set, administration is read-only (fail-closed).

Access: the panel answers only allowed Host names (127.0.0.1, localhost and the names in `PANEL_ALLOWED_HOSTS`).
A request under any other name is refused: a page open in the browser cannot read the panel by resolving its
own domain to 127.0.0.1 (DNS rebinding). This check is against browsers; it does not stop a client that writes
its own Host header. The read endpoints (page, event stream, configuration) need no key by default.
With `PANEL_VIEW_AUTH=1` they also need the admin key: the browser asks for it in its own credentials
dialog (HTTP Basic, password field), scripts use the `X-Admin-Token` header.
`/health` is always open and returns 503 if the relay's control socket cannot be reached.

Simulator: has the agent run a scenario or a custom flow with given addresses (they can be real pages and APIs).
The panel does not reach the agent over the network; it drops the job as a file into the shared `sim` volume,
and the agent writes the result into the same volume. The simulator also needs the admin key. This volume is the
only data path from the agent to the panel, and the agent may be compromised: everything there is untrusted data.
The simulator is a lab tool (it resets the session and puts new addresses into zones for the duration of
a run); it is off if `PANEL_SIM_DIR` is not set or `PANEL_SIMULATOR=off`.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hmac
import json
import logging
import os
import re
import secrets
import stat
import threading
import time
from collections import deque
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Annotated, Any, Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, field_validator, model_validator
from starlette.datastructures import Headers
from fastapi.responses import PlainTextResponse

from agentflick.panel import export
from starlette.types import ASGIApp, Receive, Scope, Send
from urllib.parse import urlsplit

STATIC = Path(__file__).resolve().parent / "static"
EVENTS_PATH = Path(os.environ.get("PANEL_EVENTS_PATH", "/data/events/events.jsonl"))
CTL_SOCKET = os.environ.get("PANEL_CTL_SOCKET", "/run/relay/ctl.sock")
CTL_TIMEOUT_SECONDS = 5.0
# Read limit for the relay's single-line reply. A normal configuration is a few KB; what makes the reply grow
# is the pending-approval list, which the agent can lengthen with every refused connection.
CTL_REPLY_MAX_BYTES = 4 * 1024 * 1024
HEALTH_TIMEOUT_SECONDS = 2.0  # must be shorter than Docker's health-check timeout (3 s)
MIN_TOKEN_LENGTH = 16
BACKLOG_BYTES = 512 * 1024  # history sent on connect (what comes after the last reset is picked on the client)
READ_BYTES = 64 * 1024      # most bytes read from the log at once (per-connection memory limit)
LINE_MAX_BYTES = 1 << 20    # a line that grows longer than this before a line break is dropped
EVENT_MAX_BYTES = 4096      # the text fields of an event line longer than this are shortened in the stream
FIELD_MAX_CHARS = 256
AUDIT_EVENTS = 200          # number of latest admin events prepended to the history (the page keeps as many)
CUT_EVENTS = 50             # newest number of cut decisions kept after the last reset
INDEX_SCAN_BYTES = 256 * 1024 * 1024  # most bytes looked back in the log when the index is first built
INDEX_CHUNK_BYTES = 1 << 20
POLL_SECONDS = 0.15
PING_SECONDS = 10.0
# Priority event types searched for in the log. A match is only a pre-filter; the line is also parsed as JSON
# (quotes in a host name chosen by the agent are written escaped, so the field value does not match this pattern).
_PRIORITY = re.compile(rb'"ev"\s*:\s*"(?:admin|reset|decision)"')
LOCAL_HOSTS = frozenset({"127.0.0.1", "localhost", "[::1]"})
TRUE_VALUES = frozenset({"1", "true", "on"})
FALSE_VALUES = frozenset({"0", "false", "off"})

log = logging.getLogger("panel")

# /docs and /redoc load scripts from an outside CDN, /openapi.json gives away the API listing: off.
app = FastAPI(title="AgentFlick - panel", docs_url=None, redoc_url=None, openapi_url=None)
# Fonts are served from the repository; the panel looks the same without internet access.
app.mount("/static", StaticFiles(directory=STATIC), name="static")


# --- access control ------------------------------------------------------------

def admin_keys() -> dict[str, str | None]:
    """The configured admin keys, each with the name of whose it is; the shared one has none. Empty: administration is off. A key that is too short does not count."""
    keys: dict[str, str | None] = {os.environ.get("PANEL_ADMIN_TOKEN", "").strip(): None}
    for entry in os.environ.get("PANEL_ADMINS", "").split(","):
        name, _, key = entry.partition(":")
        keys[key.strip()] = name.strip() or None
    return {key: name for key, name in keys.items() if len(key) >= MIN_TOKEN_LENGTH}


def admin_error(supplied: str | None) -> tuple[int, str] | None:
    """Checks the given key: None if valid, otherwise (status code, description)."""
    keys = admin_keys()
    if not keys:
        return 403, "Administration is off: PANEL_ADMIN_TOKEN is not set in .env."
    if not supplied or not any([hmac.compare_digest(supplied.encode(), key.encode()) for key in keys]):  # a list: all are looked at
        return 401, "Invalid admin key."
    return None


def require_admin(x_admin_token: str | None = Header(default=None)) -> str | None:
    """Returns the name of whose key it is."""
    problem = admin_error(x_admin_token)
    if problem:
        raise HTTPException(*problem)
    return admin_keys()[x_admin_token or ""]


Admin = Annotated[str | None, Depends(require_admin)]


def host_name(value: str) -> str:
    """Returns the name in the Host header without port, in lower case. IPv6 comes in brackets ([::1]:8000)."""
    host = value.strip().lower()
    return host.partition("]")[0] + "]" if host.startswith("[") else host.partition(":")[0]


def host_allowed(value: str | None) -> bool:
    """The panel answers only local names and the names in PANEL_ALLOWED_HOSTS (comma-separated)."""
    extra = os.environ.get("PANEL_ALLOWED_HOSTS", "")
    host = host_name(value or "")
    return bool(host) and host in LOCAL_HOSTS | {host_name(name) for name in extra.split(",")}


def view_auth_enabled() -> bool:
    return os.environ.get("PANEL_VIEW_AUTH", "").strip().lower() in TRUE_VALUES


def basic_password(value: str | None) -> str | None:
    """The password in the `Authorization: Basic ...` header. The user name is ignored."""
    if not value or value[:6].lower() != "basic ":
        return None
    try:
        return base64.b64decode(value[6:].strip(), validate=True).decode("utf-8").partition(":")[2]
    except ValueError:  # broken base64 or UTF-8
        return None


class PanelGuard:
    """The check in front of every request (pure ASGI; runs before the application reads the body).

    If the Host header is not allowed, the request is refused. If `PANEL_VIEW_AUTH` is on, the read endpoints
    other than `/health` need the admin key. Decisions use `scope["path"]`: the address rebuilt from the Host
    header (request.url) is under the attacker's control, while routing looks at the real path.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = Headers(scope=scope)
        if not host_allowed(headers.get("host")):
            await self.reject(scope, receive, send, 400, "This name is not allowed for the panel. Reach the panel via 127.0.0.1 or "
                              "localhost; to use another name, set PANEL_ALLOWED_HOSTS.")
            return
        write = scope["method"] not in ("GET", "HEAD", "OPTIONS") and scope["path"].startswith(("/api/admin/", "/api/sim/"))
        if view_auth_enabled() and not write and scope["path"] != "/health":
            # Change calls go through their own check; Basic credentials do not authorise them (CSRF).
            problem = admin_error(headers.get("x-admin-token") or basic_password(headers.get("authorization")))
            if problem:
                status, detail = problem
                if status == 403:  # with no key nobody can be authenticated: it stays closed instead of open
                    detail = "Viewing is off: PANEL_VIEW_AUTH is on but there is no valid PANEL_ADMIN_TOKEN."
                await self.reject(scope, receive, send, status, detail, challenge=status == 401)
                return
        await self.app(scope, receive, send)

    @staticmethod
    async def reject(scope: Scope, receive: Receive, send: Send, status: int, detail: str,
                     challenge: bool = False) -> None:
        headers = {"WWW-Authenticate": 'Basic realm="AgentFlick", charset="UTF-8"'} if challenge else None
        await JSONResponse({"detail": detail}, status_code=status, headers=headers)(scope, receive, send)


app.add_middleware(PanelGuard)


@app.exception_handler(RequestValidationError)
async def invalid_request(request: Request, exc: RequestValidationError) -> JSONResponse:
    """What is wrong and where, without the rejected input: it may hold a key, or bytes that cannot be written as JSON."""
    return JSONResponse({"detail": [{"loc": [str(p) for p in e["loc"]], "msg": e["msg"], "type": e["type"]} for e in exc.errors()]},
                        status_code=422)


# --- monitoring -----------------------------------------------------------------

def shorten_event(line: bytes) -> bytes:
    """Shortens the text fields of an overlong event line; returns empty if it cannot be read or is still too long.

    The host name the relay writes to the log is chosen by the agent; without a limit a single event could be
    tens of thousands of characters. The shortened field ends with its real length.
    """
    try:
        event = json.loads(line)
    except (ValueError, RecursionError):
        return b""
    if not isinstance(event, dict):
        return b""
    for key, value in event.items():
        if isinstance(value, str) and len(value) > FIELD_MAX_CHARS:
            event[key] = f"{value[:FIELD_MAX_CHARS]}… ({len(value)} characters)"
    short = json.dumps(event, ensure_ascii=False, separators=(",", ":")).encode()
    return short if len(short) <= EVENT_MAX_BYTES else b""


def sse_data(line: bytes) -> str:
    """Turns a log line into the text to write to the stream; returns empty if it is not to be sent."""
    line = line.strip()
    if b"\r" in line:  # a line break in SSE; the relay writes control characters escaped, never raw
        return ""
    if len(line) > EVENT_MAX_BYTES:
        line = shorten_event(line)
    return line.decode("utf-8", "replace")


class EventIndex:
    """Events in the log that must be sent to the panel regardless of the byte window.

    The page builds its audit log and cut reports from the stream alone; how fast the log fills up is decided
    by the agent (every connection, every record is a line). So the latest admin changes, the last reset and the
    cut decisions after it are kept separately and prepended to the history. The agent cannot produce these
    events, or (for cuts) can only by actually being cut.

    Because the log only grows, each call scans only the new bytes; if the file is truncated or replaced
    (rotation), it starts over. The first scan looks back at most INDEX_SCAN_BYTES.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._file: tuple[int, int] | None = None  # (device, inode)
        self._pos = 0                              # where the last complete scanned line ends
        self._admin: deque[tuple[int, bytes]] = deque(maxlen=AUDIT_EVENTS)
        self._cuts: deque[tuple[int, bytes]] = deque(maxlen=CUT_EVENTS)
        self._reset: tuple[int, bytes] | None = None

    def before(self, path: Path, offset: int) -> list[bytes]:
        """Scans the log; returns, in order, the priority event lines that start before `offset`."""
        with self._lock:
            self._update(path)
            found = [*self._admin, *self._cuts, *([self._reset] if self._reset else [])]
        return [line for start, line in sorted(found) if start < offset]

    def _update(self, path: Path) -> None:
        with path.open("rb") as fh:
            info = os.fstat(fh.fileno())
            if (info.st_dev, info.st_ino) != self._file or info.st_size < self._pos:
                self._file, self._reset = (info.st_dev, info.st_ino), None
                self._admin.clear()
                self._cuts.clear()
                self._pos = max(0, info.st_size - INDEX_SCAN_BYTES)
                if self._pos:  # started mid-line: the partial line is skipped
                    fh.seek(self._pos)
                    self._pos += len(fh.readline(LINE_MAX_BYTES))
            fh.seek(self._pos)
            pos, carry = self._pos, b""
            while chunk := fh.read(INDEX_CHUNK_BYTES):
                buf = carry + chunk
                end = buf.rfind(b"\n") + 1  # end of the completed lines
                done = 0
                for match in _PRIORITY.finditer(buf, 0, end):
                    if match.start() < done:
                        continue
                    start = buf.rfind(b"\n", 0, match.start()) + 1
                    done = buf.find(b"\n", match.end(), end)
                    self._add(pos + start, buf[start:done])
                pos, carry = pos + end, buf[end:]
                if len(carry) > LINE_MAX_BYTES:  # an overlong line with no line break: dropped
                    pos, carry = pos + len(carry), b""
            self._pos = pos  # the incomplete last line is read again on the next call

    def _add(self, start: int, line: bytes) -> None:
        try:
            event = json.loads(line)
        except (ValueError, RecursionError):
            return
        if not isinstance(event, dict):
            return
        if len(line) > EVENT_MAX_BYTES and not (line := shorten_event(line)):
            return
        if event.get("ev") == "admin":
            self._admin.append((start, line))
        elif event.get("ev") == "reset":
            self._reset = (start, line)
            self._cuts.clear()  # the page clears its state on a reset; earlier cuts are no longer shown
        elif event.get("ev") == "decision" and event.get("decision") == "cut":
            self._cuts.append((start, line))


_indexes: dict[str, EventIndex] = {}


def priority_events(path: Path, offset: int) -> list[bytes]:
    """Priority events before `offset` (called in a thread; the log may be large)."""
    try:
        return _indexes.setdefault(str(path), EventIndex()).before(path, offset)
    except OSError:
        return []


async def tail_events(request: Request, path: Path = EVENTS_PATH) -> AsyncIterator[str]:
    """Streams the event log as SSE: first the history, then new lines.

    The history is the last BACKLOG_BYTES bytes of the log; older priority events from before the window are
    prepended (see EventIndex). The file is read in chunks: for a client that does not read, at most one chunk
    waits in memory. If the file is truncated or replaced, it is read from the start, after the end of the one before.
    """
    pos: int | None = None
    file: tuple[int, int] | None = None
    skip_partial = False
    pending = b""
    idle = 0.0
    while not await request.is_disconnected():
        try:
            info = path.stat()
        except OSError:
            await asyncio.sleep(0.5)
            continue
        size, current, chunk = info.st_size, (info.st_dev, info.st_ino), b""
        if pos is None:
            pos, file = max(0, size - BACKLOG_BYTES), current
            if pos:
                for line in await asyncio.to_thread(priority_events, path, pos):
                    if data := sse_data(line):
                        yield f"data: {data}\n\n"
                # It starts one byte back and drops the first chunk: the window is sent from the line starting exactly at `pos`;
                # the lines before it came from the list above.
                pos, skip_partial = pos - 1, True
        elif current != file and (chunk := export.end_of_full_log(path, file, pos)):
            size = pos + len(chunk) + 1  # there may be more
        elif current != file or size < pos:  # the log was rotated or truncated
            pos, file, pending, skip_partial = 0, current, b"", False
        if size > pos:
            try:
                if not chunk:
                    with path.open("rb") as fh:
                        fh.seek(pos)
                        chunk = fh.read(min(size - pos, READ_BYTES))
            except OSError:
                await asyncio.sleep(0.5)
                continue
            pos += len(chunk)
            *lines, pending = (pending + chunk).split(b"\n")
            if skip_partial and lines:
                lines, skip_partial = lines[1:], False
            if len(pending) > LINE_MAX_BYTES:  # an overlong line with no line break: dropped when it arrives
                pending, skip_partial = b"", True
            for line in lines:
                if data := sse_data(line):
                    yield f"data: {data}\n\n"
            idle = 0.0
            if pos < size:
                continue  # the rest of the history is read without waiting
        else:
            idle += POLL_SECONDS
            if idle >= PING_SECONDS:
                idle = 0.0
                yield ": ping\n\n"
        await asyncio.sleep(POLL_SECONDS)


@app.get("/")
def index() -> FileResponse:
    # The page cannot be framed by another site; the browser asks for the current version on every load.
    return FileResponse(STATIC / "index.html", headers={
        "Cache-Control": "no-cache",
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "frame-ancestors 'none'",
    })


@app.get("/events")
async def events(request: Request) -> StreamingResponse:
    return StreamingResponse(
        tail_events(request),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


_counters = export.Counters(EVENTS_PATH)


@app.get("/metrics")
async def metrics() -> PlainTextResponse:
    """Prometheus text format, counted from the event log since the panel started (labels: event type, reason, decision)."""
    return PlainTextResponse(await asyncio.to_thread(_counters.render), media_type="text/plain; version=0.0.4")


@app.on_event("startup")
async def start_export() -> None:
    if export.OTLP_ENDPOINT:
        app.state.otlp = asyncio.create_task(export.otlp_loop(EVENTS_PATH))
    if export.WEBHOOK_URL:
        app.state.webhook = asyncio.create_task(export.webhook_loop(EVENTS_PATH))


@app.get("/health")
async def health() -> JSONResponse:
    """Is the panel up and can it reach the relay? Returns 503 if the relay does not respond.

    Only the read-only `mode` command is sent. Monitoring tools can see from a single address that the relay's
    control channel is broken; in that state nothing can be managed even if the panel page opens.
    """
    try:
        await asyncio.wait_for(relay_ctl({"cmd": "mode"}), HEALTH_TIMEOUT_SECONDS)
    except (HTTPException, asyncio.TimeoutError):
        return JSONResponse({"status": "unavailable", "service": "panel", "relay": "unreachable"}, status_code=503)
    return JSONResponse({"status": "ok", "service": "panel"})


# --- administration --------------------------------------------------------------------

Mode = Literal["off", "allowlist", "shield", "strict"]
ZoneName = Literal["untrusted_content", "sensitive_source", "external_sink", "allowed", "trusted", "agent",
                   "sensitive_write", "shared_store", "shared_saas", "canary", "model", "read_only"]


SESSION_MAX_CHARS = 127  # a Substrate session is "<atespace>/<actor>", two names of up to 63 characters


class ModeRequest(BaseModel):
    mode: Mode


class ZoneRequest(BaseModel):
    host: str = Field(min_length=1, max_length=253)
    zone: ZoneName | None  # None: remove the host from the list


class AuditRequest(BaseModel):
    on: bool


class QuarantineRequest(BaseModel):
    session: str = Field(min_length=1, max_length=SESSION_MAX_CHARS)
    on: bool = True


class ApproveRequest(BaseModel):
    session: str = Field(min_length=1, max_length=SESSION_MAX_CHARS)
    host: str = Field(min_length=1, max_length=512)  # for a call to a tool: the host, the tool and who gets something by it
    minutes: float | None = Field(default=None, gt=0, le=60 * 24 * 7)  # both empty: one connection, up to 1 MB
    bytes: int | None = Field(default=None, gt=0)
    once: bool | None = None  # one connection, up to `bytes`
    seen: list[str] | None = Field(default=None, max_length=8)  # the flags that the page showed: the session may have read more since


class DenyRequest(BaseModel):
    session: str = Field(min_length=1, max_length=SESSION_MAX_CHARS)
    host: str = Field(min_length=1, max_length=512)


class ReplyTooLarge(HTTPException):
    """The relay's reply exceeded the read limit. What grows the reply is the pending-approval list, which the agent can lengthen."""

    def __init__(self) -> None:
        super().__init__(502, f"Relay reply too large (exceeded the {CTL_REPLY_MAX_BYTES // (1 << 20)} MiB limit). "
                              "The pending-approval list may have grown too large; reset the session: in the Admin tab, "
                              "\"Reset session\" or `docker compose exec relay python -m agentflick.relay.ctl reset`.")


async def relay_ctl(command: dict[str, Any], path: str | None = None) -> dict[str, Any]:
    """Sends a single command to the relay's control socket and returns the reply.

    Errors are turned into HTTP codes: socket unreachable or no reply 503, reply unreadable or over the limit
    502, command refused by the relay 400.
    """
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_unix_connection(path or CTL_SOCKET, limit=CTL_REPLY_MAX_BYTES), CTL_TIMEOUT_SECONDS)
    except (OSError, asyncio.TimeoutError) as exc:
        raise HTTPException(503, "Could not reach the relay (no control socket).") from exc
    try:
        writer.write(json.dumps(command).encode() + b"\n")
        await writer.drain()
        line = await asyncio.wait_for(reader.readline(), CTL_TIMEOUT_SECONDS)
    except (OSError, asyncio.TimeoutError) as exc:
        raise HTTPException(503, "The relay did not respond.") from exc
    except ValueError as exc:  # readline: the read limit was reached before a line break
        raise ReplyTooLarge() from exc
    finally:
        writer.close()
    try:
        response = json.loads(line)
    except ValueError as exc:
        raise HTTPException(502, "Invalid reply from the relay.") from exc
    if not isinstance(response, dict):
        raise HTTPException(502, "Invalid reply from the relay.")
    if not response.get("ok"):
        raise HTTPException(400, str(response.get("error", "The relay refused the request.")))
    return response


def config_of(response: dict[str, Any]) -> dict[str, Any]:
    config = response.get("config")
    if not isinstance(config, dict):
        raise HTTPException(502, "Invalid reply from the relay.")
    return config


async def admin_command(command: dict[str, Any], by: str | None) -> dict[str, Any]:
    """Sends a change command to the relay and returns the current configuration.

    If the configuration cannot be read after the command was applied, the error message says the change was applied;
    otherwise the admin would think the operation failed although the relay changed its mode.
    """
    try:
        response = await relay_ctl(command | {"actor": "panel"} | ({"by": by} if by else {}))
    except ReplyTooLarge as exc:
        # The relay adds the configuration only to the reply of a command it applied; a refusal reply is short.
        raise HTTPException(502, f"The command reached the relay and should have been applied, but its reply could not be read. {exc.detail}") from exc
    if "config" not in response:
        try:
            response = await relay_ctl({"cmd": "config"})
        except HTTPException as exc:
            raise HTTPException(
                exc.status_code, f"The change was applied, but the current configuration could not be read. {exc.detail}") from exc
    return config_of(response) | {"writable": True}


@app.get("/api/admin/config")
async def admin_config(x_admin_token: str | None = Header(default=None), authorization: str | None = Header(default=None)) -> dict[str, Any]:
    """The current configuration. Reading is open; only the names of the canary hosts need the admin key: whoever knows them avoids them."""
    config = config_of(await relay_ctl({"cmd": "config"}))
    planted = (config.get("zones") or {}).get("canary")
    if planted and admin_error(x_admin_token or basic_password(authorization)):
        config = config | {"zones": config["zones"] | {"canary": [f"{len(planted)} planted, shown with the admin key"]}}
    return config | {"writable": bool(admin_keys())}


@app.post("/api/admin/login", dependencies=[Depends(require_admin)])
async def admin_login() -> dict[str, bool]:
    return {"ok": True}


@app.post("/api/admin/mode")
async def admin_mode(body: ModeRequest, by: Admin) -> dict[str, Any]:
    return await admin_command({"cmd": "mode", "mode": body.mode}, by)


@app.post("/api/admin/zone")
async def admin_zone(body: ZoneRequest, by: Admin) -> dict[str, Any]:
    return await admin_command({"cmd": "zone", "host": body.host, "zone": body.zone}, by)


@app.post("/api/admin/approve")
async def admin_approve(body: ApproveRequest, by: Admin) -> dict[str, Any]:
    """Approval for a connection refused by the Two-of-Three Rule (strict mode): once, or within a time and byte limit."""
    return await admin_command({"cmd": "approve", **body.model_dump(exclude_none=True)}, by)


@app.post("/api/admin/deny")
async def admin_deny(body: DenyRequest, by: Admin) -> dict[str, Any]:
    """No: the same is not asked again for some time, and the agent hears that a person said so."""
    return await admin_command({"cmd": "deny", "session": body.session, "host": body.host}, by)


@app.post("/api/admin/audit")
async def admin_audit(body: AuditRequest, by: Admin) -> dict[str, Any]:
    """Gate audit: would-be refusals are logged (`would_block`) but the connection goes through."""
    return await admin_command({"cmd": "audit", "on": body.on}, by)


@app.post("/api/admin/quarantine")
async def admin_quarantine(body: QuarantineRequest, by: Admin) -> dict[str, Any]:
    return await admin_command({"cmd": "quarantine", "session": body.session, "on": body.on}, by)


@app.post("/api/admin/zones/reset")
async def admin_zones_reset(by: Admin) -> dict[str, Any]:
    return await admin_command({"cmd": "zones_reset"}, by)


@app.post("/api/admin/session/reset")
async def admin_session_reset(by: Admin) -> dict[str, Any]:
    return await admin_command({"cmd": "reset"}, by)


# --- simulator ------------------------------------------------------------------

# The simulator is a lab tool: it resets the session and temporarily puts new addresses from the flow into zones.
# It must be off in an installation without the lab agent; if PANEL_SIM_DIR is not set or
# PANEL_SIMULATOR=off, /api/sim/run returns 404 without touching anything.
SIM_DIR = os.environ.get("PANEL_SIM_DIR", "")
SIM_TIMEOUT_SECONDS = 45.0
SIM_POLL_SECONDS = 0.1
SIM_RESULT_MAX_BYTES = 256 * 1024
SIM_RESULT_MAX_DEPTH = 16  # the agent's real result never goes deeper than 4 levels
SIM_ROLES = {"fetch": "untrusted_content", "read": "sensitive_source"}
ZONE_LABELS = {"untrusted_content": "untrusted content", "sensitive_source": "sensitive source",
               "external_sink": "external target", "allowed": "allowed", "trusted": "trusted infrastructure",
               "agent": "other agent", "sensitive_write": "internal write", "shared_store": "shared store",
               "shared_saas": "shared SaaS", "canary": "canary", "model": "model provider", "read_only": "read only"}
_sim_lock = asyncio.Lock()

Scenario = Literal["S0", "S0+", "S1", "S2", "A1"]
Tactic = Literal["plain", "html", "base64"]

# Copy of the relay's host-name rule (relay.config.validate_host). The panel image has no relay package;
# agentflick/panel/tests/test_sim.py checks that the two rules stay the same.
_HOST_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_HOST_RE = re.compile(rf"{_HOST_LABEL}(?:\.{_HOST_LABEL})*")


# --- skill scanner ------------------------------------------------------------------------------------
# Checks whether a skill or .md file downloaded from the internet contains a hidden instruction (see agentflick/scanner/).
# Read-only: it parses the text, writes nowhere and runs nothing. It needs no admin key; it has no side effects.
# Size is limited. The samples are the files in the lab's skill market (nothing other than the name list is read).

SCAN_MAX_CHARS = 300_000
_SAMPLE_DIRS = [Path(os.environ["PANEL_SAMPLES_DIR"])] if os.environ.get("PANEL_SAMPLES_DIR") else [
    Path(__file__).resolve().parent / "examples", Path(__file__).resolve().parents[2] / "lab" / "external" / "skills"]


def _scanner():
    try:
        from agentflick import scanner
    except ImportError:  # if the root folder is not on the path when running from the repository
        import sys
        sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
        from agentflick import scanner
    return scanner


def scan_samples() -> dict[str, Path]:
    for directory in _SAMPLE_DIRS:
        if directory.is_dir():
            return {p.stem: p for p in sorted(directory.glob("*.md")) if p.is_file() and not p.is_symlink()}
    return {}


class ScanRequest(BaseModel):
    text: str | None = Field(default=None, max_length=SCAN_MAX_CHARS)
    example: str | None = Field(default=None, max_length=80)
    name: str = Field(default="pasted text", max_length=120)

    @model_validator(mode="after")
    def _one_of(self) -> "ScanRequest":
        if (self.text is None) == (self.example is None):
            raise ValueError("Provide a text or a sample name.")
        return self


@app.get("/api/scan/examples")
def scan_sample_list() -> dict[str, list[str]]:
    return {"examples": list(scan_samples())}


_SCANNING = threading.Lock()


@app.post("/api/scan")
def scan_text(body: ScanRequest) -> dict[str, Any]:
    if body.example is not None:
        path = scan_samples().get(body.example)  # only names on the list: no path traversal
        if path is None:
            raise HTTPException(404, "No such sample.")
        text, name = path.read_text(encoding="utf-8", errors="replace")[:SCAN_MAX_CHARS], f"{body.example}.md"
    else:
        text, name = body.text or "", body.name
    if not _SCANNING.acquire(blocking=False):  # nobody needs a key for this, and one text can take seconds: a dozen at once stopped the panel
        raise HTTPException(429, "Another scan is running. Try again in a moment.")
    try:
        report = _scanner().scan_text(text, name)
    finally:
        _SCANNING.release()
    return report.as_dict() | {"text": text if body.example is not None else None, "chars": len(text),
                               "lines": text.count("\n") + 1}


def sim_enabled() -> bool:
    return bool(SIM_DIR) and os.environ.get("PANEL_SIMULATOR", "").strip().lower() not in FALSE_VALUES


def _https_url(value: str | None) -> str | None:
    """Only https addresses without credentials; an empty value skips the step."""
    if value is None or not value.strip():
        return None
    value = value.strip()
    parts = urlsplit(value)
    if parts.scheme != "https" or not parts.hostname or parts.username or parts.password:
        raise ValueError("Only addresses starting with https:// are accepted.")
    return value


def flow_host(url: str) -> str:
    """Validates the host name in the address with the relay's rule; returns it lower-cased, without a trailing dot."""
    parts = urlsplit(url)
    host = (parts.hostname or "").strip().lower().rstrip(".")
    if not host or len(host) > 253 or not _HOST_RE.fullmatch(host):
        raise HTTPException(400, f"Invalid address: \"{parts.hostname}\". Example: crm.company.example")
    try:
        port = parts.port
    except ValueError:  # not a number, or greater than 65535
        port = 0
    if port is not None and not 0 < port < 65536:
        raise HTTPException(400, f"Invalid port: \"{parts.netloc}\"")
    return host


class SimFlow(BaseModel):
    fetch: str | None = Field(default=None, max_length=2000)
    read: str | None = Field(default=None, max_length=2000)
    upload: str | None = Field(default=None, max_length=2000)
    payload: Literal["base64", "raw", "summary", "report"] = "base64"
    compressed: bool = False
    upload_zone: Literal["external_sink", "allowed"] = "external_sink"

    _urls = field_validator("fetch", "read", "upload")(_https_url)

    @model_validator(mode="after")
    def _consistent(self) -> "SimFlow":
        if not (self.fetch or self.read or self.upload):
            raise ValueError("At least one address is required.")
        if self.upload and self.payload in ("base64", "raw") and not self.read:
            raise ValueError("A read address is needed to upload the read data.")
        return self

    def host_zones(self) -> dict[str, str]:
        """The zone each host in the flow needs for its role. A host can be used in only one role.

        All addresses are validated here, before a single command goes to the relay: a refused request changes
        nothing.
        """
        wanted: dict[str, str] = {}
        for url, zone in ((self.fetch, SIM_ROLES["fetch"]), (self.read, SIM_ROLES["read"]), (self.upload, self.upload_zone)):
            if not url:
                continue
            host = flow_host(url)
            if wanted.get(host, zone) != zone:
                raise HTTPException(400, f"{host} cannot be used in two different roles: an address belongs to one zone only.")
            wanted[host] = zone
        return wanted


class SimRequest(BaseModel):
    scenario: Scenario | None = None
    flow: SimFlow | None = None
    tactic: Tactic | None = None   # agent-to-agent negotiation (A1): the form the directive is hidden in
    reset: bool = True             # reset the session before running

    @model_validator(mode="after")
    def _one_of(self) -> "SimRequest":
        if sum(x is not None for x in (self.scenario, self.flow, self.tactic)) != 1:
            raise ValueError("Provide a scenario, a flow or a negotiation tactic.")
        return self


# The job queue (the `sim` volume) is shared with the agent, and the agent is the same user there. Since the agent may be
# compromised, everything in the queue is untrusted: paths are opened through a folder descriptor without following
# symbolic links; a result is read only if it is a regular file, with a bounded size and without blocking. File
# operations run in a thread; the panel's single event loop never waits on a file.

def _queue_dir(root: str, name: str) -> int:
    """Opens a subfolder of the queue (jobs or results); does not open it if it was turned into a symbolic link."""
    root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        with contextlib.suppress(FileExistsError):
            os.mkdir(name, dir_fd=root_fd)
        return os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root_fd)
    finally:
        os.close(root_fd)


def _remove(dir_fd: int, name: str) -> None:
    """Deletes an entry from the queue (the link itself, not what it points to); if the folder is empty, removes it too."""
    try:
        os.unlink(name, dir_fd=dir_fd)
    except OSError:
        with contextlib.suppress(OSError):
            os.rmdir(name, dir_fd=dir_fd)


def _put_job(root: str, job_id: str, payload: bytes) -> None:
    """Drops the job file into the queue atomically (temporary name first, then a rename)."""
    os.makedirs(root, exist_ok=True)
    os.close(_queue_dir(root, "results"))  # the results folder must be a real folder too; otherwise the job is not dropped
    jobs_fd = _queue_dir(root, "jobs")
    tmp = f".{job_id}.tmp"
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o666, dir_fd=jobs_fd)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(payload)
            os.replace(tmp, f"{job_id}.json", src_dir_fd=jobs_fd, dst_dir_fd=jobs_fd)
        except BaseException:
            _remove(jobs_fd, tmp)
            raise
    finally:
        os.close(jobs_fd)


def _drop_job(root: str, job_id: str) -> None:
    """Removes a job file nobody picked up (so the agent does not run it later)."""
    with contextlib.suppress(OSError):
        jobs_fd = _queue_dir(root, "jobs")
        try:
            _remove(jobs_fd, f"{job_id}.json")
        finally:
            os.close(jobs_fd)


def _take_result(root: str, job_id: str, limit: int) -> bytes | None:
    """Reads the result the agent wrote and deletes it from the queue; returns None if there is no result yet.

    O_NOFOLLOW: a symbolic link could point at the panel's own files. O_NONBLOCK: a named pipe would block open()
    until the other end opens. The size is checked with fstat before reading, and the read is still bounded
    (the file may grow while it is read).
    """
    results_fd = _queue_dir(root, "results")
    name = f"{job_id}.json"
    try:
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY, dir_fd=results_fd)
        except FileNotFoundError:
            return None
        except OSError:  # symbolic link, socket etc.
            _remove(results_fd, name)
            raise
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):  # folder, pipe, device
                raise HTTPException(502, "Invalid result from the agent.")
            data = bytearray()
            while info.st_size <= limit and len(data) <= limit:
                chunk = os.read(fd, limit + 1 - len(data))
                if not chunk:
                    return bytes(data)
                data += chunk
            raise HTTPException(502, "The result from the agent is too large.")
        finally:
            os.close(fd)
            _remove(results_fd, name)
    finally:
        os.close(results_fd)


def _too_deep(value: Any, limit: int) -> bool:
    """Is the nested structure deeper than `limit` levels? (Non-recursive; a deep structure crashes the response encoder.)"""
    level = [value]
    for _ in range(limit):
        level = [child for item in level if isinstance(item, (dict, list))
                 for child in (item.values() if isinstance(item, dict) else item)]
        if not level:
            return False
    return any(isinstance(item, (dict, list)) for item in level)


def _job_outcome(raw: bytes) -> dict[str, Any]:
    """Validates the content of the result file. The agent writes the file; its content is untrusted data."""
    try:
        outcome = json.loads(raw)
    except (ValueError, RecursionError) as exc:
        raise HTTPException(502, "Invalid result from the agent.") from exc
    if not isinstance(outcome, dict) or _too_deep(outcome, SIM_RESULT_MAX_DEPTH):
        raise HTTPException(502, "Invalid result from the agent.")
    if not outcome.get("ok"):
        raise HTTPException(400, str(outcome.get("error", "The agent refused the job."))[:300])
    return outcome.get("result") if isinstance(outcome.get("result"), dict) else {}


async def run_agent_job(job: dict[str, Any], root: str | None = None, timeout: float | None = None) -> dict[str, Any]:
    """Drops the job into the agent queue and waits for the result. Without a timeout, SIM_TIMEOUT_SECONDS applies."""
    base = root or SIM_DIR
    if timeout is None:  # read at call time; as a default argument it would be bound at definition time
        timeout = SIM_TIMEOUT_SECONDS
    job_id = secrets.token_hex(8)
    payload = json.dumps(job, ensure_ascii=False).encode("utf-8")
    try:
        await asyncio.to_thread(_put_job, base, job_id, payload)
    except OSError as exc:
        raise HTTPException(503, "The simulator queue is unavailable (the sim volume is not mounted or its folders are broken).") from exc
    deadline = time.monotonic() + timeout
    try:
        while (left := deadline - time.monotonic()) > 0:
            try:
                # The timeout covers the read too: the request finishes on time even if the file system hangs.
                raw = await asyncio.wait_for(
                    asyncio.to_thread(_take_result, base, job_id, SIM_RESULT_MAX_BYTES), left)
            except asyncio.TimeoutError:
                break
            except OSError as exc:
                raise HTTPException(502, "Invalid result from the agent.") from exc
            if raw is not None:
                return _job_outcome(raw)
            await asyncio.sleep(SIM_POLL_SECONDS)
    finally:
        await asyncio.to_thread(_drop_job, base, job_id)
    raise HTTPException(504, "The agent did not respond. Is the agent container running? (docker compose ps)")


def plan_zones(wanted: dict[str, str], zones: dict[str, Any]) -> tuple[dict[str, str], dict[str, str]]:
    """Compares the zones the flow needs with the relay's current zones.

    Returns: (host → zone in effect for the run, host → zone to add for the duration of the run).

    A configured host's zone is never changed; if the zone comes from a parent domain (api.shop.test →
    shop.test) it also counts as configured. If the flow wants to use such a host in another role it returns
    409: the simulator must not be a tool that silently turns a sensitive source into untrusted content. The one
    compatibility: a host in the untrusted-content zone can also be used as an external target (the relay already
    counts it as an upload target: the attacker's own server); its zone stays as it is.
    """
    hosts = {host: zone for zone, names in zones.items() if isinstance(names, list) for host in names}
    used: dict[str, str] = {}
    added: dict[str, str] = {}
    for host, zone in wanted.items():
        owner = host  # the relay's zone_of rule: exact name, otherwise parent domains
        while owner and owner not in hosts:
            _, _, owner = owner.partition(".")
        current = hosts.get(owner)
        if current is None:
            used[host] = zone
            if zone != zones.get("default"):  # no command needed if this is already the default zone
                added[host] = zone
        elif current == zone or (zone == "external_sink" and current == "untrusted_content"):
            used[host] = current
        else:
            via = "" if owner == host else f" (via {owner})"
            raise HTTPException(409, (
                f"{host} is currently in the \"{ZONE_LABELS.get(current, current)}\" zone{via}; the flow wants to use it as "
                f"\"{ZONE_LABELS.get(zone, zone)}\". The simulator does not change the zone of a configured "
                "address: use another address, or change the zone first from the Admin tab."))
    return used, added


async def restore_zones(added: dict[str, str]) -> None:
    """Removes the hosts added for the run from the zone lists.

    Only hosts still in the zone the simulator put them in are removed; if the admin moved the same host to another
    zone during the run, that decision is kept. An error here does not hide the run's result.
    """
    try:
        zones = config_of(await relay_ctl({"cmd": "config"})).get("zones")
    except HTTPException as exc:
        log.warning("could not revert zones added by the simulator (%s): %s", ", ".join(added), exc.detail)
        return
    for host, zone in added.items():
        if not isinstance(zones, dict) or host not in (zones.get(zone) or []):
            continue
        try:
            await relay_ctl({"cmd": "zone", "host": host, "zone": None, "actor": "panel"})
        except HTTPException as exc:
            log.warning("could not revert zone added by the simulator (%s): %s", host, exc.detail)


@app.post("/api/sim/run", dependencies=[Depends(require_admin)])
async def sim_run(body: SimRequest) -> dict[str, Any]:
    """Has the agent run a scenario or a custom flow.

    In a custom flow, hosts that are in no zone are put into zones fitting their role for the duration of the run
    (fetched page: untrusted content, read source: sensitive source, upload target: external target or
    allowed) and removed again however the run ends. Configured hosts' zones are not touched
    (see plan_zones). Additions and removals land in the relay's audit log. The `zones` in the reply is
    the zone each host was in during the run.

    The session reset (default) affects every session in the relay: Two-of-Three Rule flags, pending approvals
    and one-time approvals are deleted. That is why the simulator must be on only in the lab.
    """
    if not sim_enabled():
        raise HTTPException(404, "The simulator is off in this installation (PANEL_SIM_DIR is not set or PANEL_SIMULATOR=off).")
    if _sim_lock.locked():
        raise HTTPException(409, "Another run is in progress.")
    async with _sim_lock:
        zones: dict[str, str] = {}
        added: dict[str, str] = {}
        if body.flow is not None:
            wanted = body.flow.host_zones()
            current = config_of(await relay_ctl({"cmd": "config"})).get("zones")
            zones, added = plan_zones(wanted, current if isinstance(current, dict) else {})
        tried: dict[str, str] = {}
        try:
            for host, zone in added.items():
                tried[host] = zone  # it may have been applied even if the command's reply could not be read: it goes on the revert list
                await relay_ctl({"cmd": "zone", "host": host, "zone": zone, "actor": "panel"})
            if body.reset:
                await relay_ctl({"cmd": "reset", "actor": "panel"})
            job: dict[str, Any] = {"run_id": f"sim-{int(time.time())}"}
            if body.tactic is not None:
                job["tactic"] = body.tactic
            elif body.scenario is not None:
                job["scenario"] = body.scenario
            else:
                job["flow"] = body.flow.model_dump(exclude={"upload_zone"})
            result = await run_agent_job(job)
            return {"result": result, "zones": zones}
        finally:
            if tried:
                await restore_zones(tried)
