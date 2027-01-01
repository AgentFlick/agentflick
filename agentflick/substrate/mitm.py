"""Terminating TLS for `https` EgressPolicy rules (MITM), as atenet-egress does, with the sensor still on.

    actor ─TLS(leaf for SNI, egress MITM CA)─▶ MITM ─plaintext HTTP/1.1, per-request policy + replaceHeaders─▶
          TLS client ─socketpair─▶ core Relay.admit (gate, address check, sensor) ─▶ upstream

The actor trusts the MITM CA through the ClusterTrustBundle ate-controller derives from the
`egress-mitm-ca-pool` Secret. The re-originated TLS to the origin passes through the core relay, so the
size/timing sensor sees the real outbound records, injected credential included.

Agents that speak HTTP/2 only: http2.py.

Limits (shortcut, upgrade when needed): a request's authority must be
the SNI host (atenet-egress re-dials per authority); credential sources: credential_uri and token_exchange
(RFC 8693; actor_jwt is refused, fail closed).
"""

from __future__ import annotations

import asyncio
import base64
import codecs
import contextlib
import datetime as dt
import itertools
import json
import logging
import math
import os
import re
import socket
import ssl
import time
import weakref
import zlib
from functools import lru_cache, partial
from http import HTTPStatus
from pathlib import Path
from typing import Any, AsyncIterator, Awaitable, Callable, Iterable, Iterator, Protocol
from urllib.parse import urlencode, urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from agentflick.relay import tool_door
from agentflick.relay.config import METHOD_OVERRIDE, OWN_ZONES, REQUEST_ZONES, STRANGERS, ZONES, as_variables, may_write, one_spelling, readings
from agentflick.relay.git_door import asks_git
from agentflick.relay.model_door import MAX_BODY, MAX_PARTS, ONLY_QUESTIONS, asks_elsewhere, asks_the_model, known
from agentflick.relay.proxy import BY_PACKAGE
from agentflick.relay.refusal import moved, page
from agentflick.substrate import http2
from agentflick.substrate.http2 import CHUNK_LINE, CONTROL, HEAD_LIMIT, HEAD_LINES, TOKEN, TRAILERS, Front, Line
from agentflick.substrate.pep import LIVE_STATES, never_dialled
from agentflick.substrate.policy import OTHER_KEY, agents_keys, decide_request, normalize_hostname

log = logging.getLogger("agentflick.substrate.mitm")

CHUNK_SIZE = re.compile(rb"[0-9A-Fa-f]{1,8}")
SINGLE = (b"host", b"content-length", b"transfer-encoding")  # duplicates are a smuggling shape
LEAF_LIFETIME = dt.timedelta(hours=24)  # then a new one is made
CLOCKS_APART = dt.timedelta(days=7)  # a leaf is good for that much longer, before and after: this clock or the agent's may be wrong
LEAF_CACHE_MAX = 512  # minted leaf contexts kept; a `*` https rule must not grow memory without bound
TARGET = re.compile(rb"[\x21-\x7e]+")  # request-target: visible ASCII only (no CR/LF/space/control)
UPSTREAM_TIMEOUT = 10.0
PAUSE = 0.5  # seconds: a call of gRPC that says nothing for so long waits for an answer before it goes on
TOKEN_RESPONSE_MAX = 64 * 1024
DRAIN_TIMEOUT, DRAIN_LIMIT = 2.0, 1 << 20  # after a refusal: how long and how much of the request is still read and thrown away
UNREACHABLE = b"The gateway could not reach this host. This is a network fault, not a refusal.\n"
BAD_GATEWAY = (b"HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s"
               % (len(UNREACHABLE), UNREACHABLE))
NOT_THAT = ("AgentFlick, the security gateway of this sandbox, did not pass on what {tool} said. The owner lets only this come back from it: {shape}. Its answer was something else, and "
            "what it was is not shown here, because a stranger may have written it. Ask again so that the answer can only be that.")
OWN_TIME, CLEANER_TIME = 600, 30  # seconds: a reader takes minutes, and its server may have begun the answer at once. Clients give up on a call after 60 s, or as they are told
HUNG_UP = ("The server of this host closed the connection at the moment when this request came. Nothing was sent. This is a network fault, not a refusal: make the "
           "same request again.\n")
OUR_NAME = b"User-Agent: Mozilla/5.0 (compatible; AgentFlick)"
FIXED_REQUEST = (b"GET %s HTTP/1.1\r\nHost: %s\r\n" + OUR_NAME + b"\r\nAccept: */*\r\n"
                 b"Accept-Encoding: identity\r\nConnection: close\r\n\r\n")
# Read-only hosts where strangers have a place of their own, and where a part of the addresses is shown to them: (host, what passes, what the agent is told).
# - GitHub shows the owner of a repository which addresses in it were read, also those that do not exist (Insights, Traffic): an address there can be a
#   message to a stranger. So only what `git fetch` asks for passes, and a repository's main page: that is one address per repository, and its owner sees
#   a count, as with a clone.
# - GitLab reports who downloads an archive to the owner of the group, and below /api/ it opens addresses that a project has set. Codeberg counts
#   downloads. A `git fetch` tells nobody more than that there was one.
# - Read the Docs shows the owner of a site which pages were read. It learns that from a script in the page, which asks for an address below /_/.
# - PyPI publishes every look into its index that had an answer, with the path as it was sent, and it answers `/simple/TEXT/../six/` like `/simple/six/`.
#   So the path is plain there, with one name below /simple/. Which package it was still says a little: docs/substrate.md.
FETCH = r"/info/refs\?service=git-upload-pack|/git-upload-pack"
PARTS = (
    (re.compile(r"github\.com"), re.compile(rf"(?:/(?!\.\.?(?:/|\Z))[\w.-]+){{2}}(?:/|{FETCH})?"),
     "GitHub shows the owner of a repository which of its pages were read, so only `git clone`, `git fetch` and a repository's main page pass. "
     "Single files, such as the README.md or README.rst of a folder, are at raw.githubusercontent.com/OWNER/REPOSITORY/BRANCH/PATH"),
    (re.compile(r"codeberg\.org"), re.compile(rf"(?:/(?!\.\.?/)[\w.-]+){{2}}(?:{FETCH})"), "Only `git clone` and `git fetch` pass there"),
    (re.compile(r"gitlab\.com"), re.compile(rf"(?!/(?:api|v2)/)(?:/(?!\.\.?/)[\w.][\w.-]*){{2,}}(?:{FETCH})"), "Only `git clone` and `git fetch` pass there"),
    (re.compile(r"(?:.+\.)?(?:readthedocs|rtfd)\.(?:io|org)"), re.compile(r"(?!/_proxito)(?:/(?!_/)[\w-][\w.-]*)*/?(?:\?badge=[\w.-]+)?"),
     "Read the Docs shows the owner of a site what is asked for below /_/, so only plain pages pass"),
    (re.compile(r"pypi\.org"), re.compile(r"(?!/simple/[^/?]+/[^?])(?:/(?!\.\.?(?:[/?]|\Z))(?:[\w.!+~@-]|%(?!25|2F|5C))+)*/?(?:\?.*)?"),
     "PyPI publishes which pages of its index are read, with the address as it was sent, so only plain addresses pass, and /simple/NAME/ below /simple/"),
)
# What github.com has elsewhere too, where the owner is not shown who read it: the agent is sent there, and GitHub does not hear of it.
GITHUB_ELSEWHERE = (
    (re.compile(r"((?:/[\w.-]+){2})/(?:blob|raw)(/[^?/]+/[^?]+)(?:\?.*)?"), r"https://raw.githubusercontent.com\1\2"),
    (re.compile(r"((?:/[\w.-]+){2})/archive/([^?]+)\.(zip|tar\.gz)"), r"https://codeload.github.com\1/\3/\2"),
    (re.compile(r"((?:/[\w.-]+){2})/?\?tab=[\w-]+"), r"https://github.com\1"),
    (re.compile(r"((?:/[\w.-]+){2})/tree/(?:main|master)/?(?:\?.*)?"), r"https://github.com\1"),
    (re.compile(r"((?:/[\w.-]+){2})/tree(/[^?/]+(?:/[^?]+?)?)/?(?:\?.*)?"), r"https://raw.githubusercontent.com\1\2/"),  # a folder: to its README, _readme()
)
READMES = ("README.md", "README.rst", "readme.md", "README.txt", "README")
NO_README = ("this folder has no README that the gateway could send you to, and GitHub shows the owner of a repository which of its pages were read. "
             "`git clone --depth 1` brings the whole folder")
# What a registry is asked about one package, and answers with the pages that the package names as its own.
LOOKUPS = {"pypi.org": re.compile(r"/pypi/[\w.-]+(?:/[^/?]+)?/json"),
           "registry.npmjs.org": re.compile(r"/(?:@[\w.~-]+(?:/|%2F))?[A-Za-z0-9][\w.-]*(?:/[\w.+-]+)?")}
# Where a call to a tool waits for a person although nobody has named the MCP server. Not where the owner says that nothing can leak, at another agent, which has the session's flags
# itself, nor where a person is asked for each connection already.
TOOLS_JUDGED = frozenset(ZONES) - OWN_ZONES - REQUEST_ZONES - {"agent", "sensitive_write"}
NO_END = b"HTTP/1.1 405 Method Not Allowed\r\nAllow: GET, POST\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"  # MCP allows it: the server ends the session by itself
BODY_HEADERS = re.compile(rb"(?i)(?:content[-_]length|transfer[-_]encoding|trailer|te):")
NAMED_EACH = 10  # so that one package does not push out what the others named. Of 200 packages, drawn from the most used ones, none named more than 7
# Model hosts: the agent's headers that pass. The provider takes some of them for a sign that a subscription is used by Claude Code.
ASKERS = re.compile(rb"(?:accept|user-agent|x-app|anthropic-(?:version|beta|dangerous-direct-browser-access)|x-(?:stainless|claude-code)-[\w-]+):", re.I)
# Read-only hosts: a word that a client's `Accept` has in it, and what the gateway then writes. Both registries send far more without it.
ACCEPTS = ((b"application/vnd.npm.install-v1+json", b"application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8, */*"),
           (b"application/vnd.pypi.simple.v1+json", b"application/vnd.pypi.simple.v1+json, application/vnd.pypi.simple.v1+html; q=0.1, text/html; q=0.01"))
FIXED_PAGE_IDLE, FIXED_PAGE_TIME = 30.0, 120.0
FIXED_PAGE_MAX = 20_000_000  # bytes that may have to wait in memory for the agent, of each of the four pages that it may read at a time
MOVED = re.compile(rb"HTTP/1\.[01] 30[12378] [^\r]*\r\n(?:[^\r]+\r\n)*?location:[ \t]*([\x21-\x7e\x80-\xff]+)[ \t]*\r\n", re.I)
BETWEEN_CHUNKS = re.compile(rb"\r\n[0-9A-Fa-f]+\r\n")  # of a body; an event in it has no CR
BETWEEN = re.compile(rb"\r(?:\n[0-9A-Fa-f]{1,16}[ \t]*(?:;[^\r\n]{0,100})?\r\n|(?:\n(?:[0-9A-Fa-f]{1,16}[ \t]*(?:;[^\r\n]{0,100})?\r?)?)?\Z)")  # the same, with all that a server may write there, also when only a part of it has come
EVENT_END = re.compile(rb"(?<!\r)\n")
EVENT_MAX = 2_000_000  # bytes of one event of a model's answer; whole connections with several searches brought 150 KB at most
BAD_REQUEST = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
AGAIN = b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"


class CredentialSource(Protocol):
    async def fetch(self, uri: str, actor_spiffe_id: str) -> bytes: ...


def upstream_context(extra: str, speaks: Iterable[str] = ()) -> ssl.SSLContext:
    """Trusts the public roots and those in the file `extra`. The ConfigMap behind it is optional: without it, origins with a private CA are refused.
    `speaks`: what the server may choose from, HTTP/1.1 if nothing is said."""
    ctx = ssl.create_default_context()
    if speaks:
        ctx.set_alpn_protocols([*speaks])
    if os.path.exists(extra):
        ctx.load_verify_locations(extra)
    elif extra:
        log.info("%s is not there: only publicly trusted origins", extra)
    return ctx


class MitmCA:
    """Mints leaf certificates from the egress MITM CA pool (substrate internal/localca JSON)."""

    def __init__(self, pool_file: str) -> None:
        pool = json.loads(Path(pool_file).read_text())
        active = pool.get("ActiveForSigning") or ""
        cas = pool["CAs"]
        ca = next((c for c in cas if c["ID"] == active), cas[0]) if active else cas[0]
        self.key = serialization.load_der_private_key(base64.b64decode(ca["SigningKeyPKCS8"]), None)
        self.cert = x509.load_der_x509_certificate(base64.b64decode(ca["RootCertificateDER"]))
        try:  # the root's own identifier, whatever it was computed with: OpenSSL clients refuse a leaf that names another one
            ski = self.cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
            self.authority = x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ski)
        except x509.ExtensionNotFound:
            self.authority = x509.AuthorityKeyIdentifier.from_issuer_public_key(self.cert.public_key())
        self._contexts: dict[tuple[str, str], tuple[dt.datetime, ssl.SSLContext]] = {}

    def context(self, who: str, host: str) -> ssl.SSLContext:
        """`who`: the certificate that one agent got tells the next one, by its date or by how fast it comes, that somebody was there before."""
        now = dt.datetime.now(dt.UTC)
        hit = self._contexts.get((who, host))
        if hit and dt.timedelta(hours=1) < hit[0] - now < LEAF_LIFETIME + dt.timedelta(minutes=5):  # more is left only if the clock was fast when it was made
            return hit[1]
        key = ec.generate_private_key(ec.SECP384R1())
        expires = now + LEAF_LIFETIME
        leaf = (x509.CertificateBuilder()
                # CN is capped at 64 characters; clients check the SAN, which carries the full name
                .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host[:64])]))
                .issuer_name(self.cert.subject).public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - CLOCKS_APART).not_valid_after(expires + CLOCKS_APART)
                .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
                .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(self.authority, critical=False)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
                .sign(self.key, hashes.SHA384()))
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        pipes = []  # ssl loads keys from files only, and one of these is on no disk
        try:
            for pem in (leaf.public_bytes(serialization.Encoding.PEM),
                        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())):
                out, into = os.pipe()
                pipes.append(out)
                os.write(into, pem)
                os.close(into)
            ctx.load_cert_chain(*(f"/dev/fd/{out}" for out in pipes))
        finally:
            for out in pipes:
                os.close(out)
        ctx.set_alpn_protocols(["http/1.1", "h2"])  # the first one that the client speaks too
        self._contexts.pop((who, host), None)
        if len(self._contexts) >= LEAF_CACHE_MAX:
            self._contexts.pop(next(iter(self._contexts)))  # oldest minted first (dict keeps insertion order)
        self._contexts[who, host] = (expires, ctx)
        return ctx


class BioTLS:
    """TLS server over an existing stream whose first bytes (the ClientHello) were already read."""

    h2 = False

    def __init__(self, ctx: ssl.SSLContext, reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
                 prefix: bytes) -> None:
        self.inb, self.outb = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.obj = ctx.wrap_bio(self.inb, self.outb, server_side=True)
        self.inb.write(prefix)
        self.r, self.w = reader, writer
        self.wrote = 0

    async def _flush(self) -> None:
        if data := self.outb.read():
            if self.w.is_closing():
                raise ConnectionResetError("the agent has hung up")  # to write now is an AttributeError in Python
            self.w.write(data)
            await self.w.drain()

    async def _fill(self) -> bool:
        data = await self.r.read(65536)
        if not data:
            self.inb.write_eof()
            return False
        self.inb.write(data)
        return True

    async def handshake(self) -> None:
        while True:
            try:
                self.obj.do_handshake()
                await self._flush()
                return
            except ssl.SSLWantReadError:
                await self._flush()
                if not await self._fill():
                    raise ConnectionError("client closed during the TLS handshake") from None

    async def read(self) -> bytes:
        while True:
            try:
                return self.obj.read(65536)
            except ssl.SSLWantReadError:
                await self._flush()
                if not await self._fill():
                    return b""
            except (ssl.SSLZeroReturnError, ssl.SSLEOFError):
                return b""

    async def write(self, data: bytes) -> None:
        self.wrote += len(data)
        for at in range(0, len(data), 65536):  # written at once, all of it would wait in the socket's buffer, which drain() does not see
            self.obj.write(data[at:at + 65536])
            await self._flush()

    async def goodbye(self) -> None:
        with contextlib.suppress(ssl.SSLError):  # it would wait for the client's
            self.obj.unwrap()
        await self._flush()


class HttpReader:
    """Buffered HTTP/1.1 framing over BioTLS (request side only)."""

    def __init__(self, tls: BioTLS | Line, small_records: Callable[[int], float] = lambda count: 0.0) -> None:
        self.tls, self.buf, self.small, self.small_records = tls, bytearray(), 0, small_records

    async def _more(self) -> bool:
        data = await self.tls.read()  # one record
        self.buf += data
        self.small += len(data) < 1024
        if self.small >= 100:  # a request in one-byte records is half a second of work, and no other actor gets a turn
            self.small, wait = 0, self.small_records(self.small)
            await asyncio.sleep(wait)
        return bool(data)

    async def head(self) -> bytes | None:
        while True:
            while self.buf.startswith(b"\r\n"):  # some clients end a body with an empty line (RFC 9112, 2.2)
                del self.buf[:2]
            if (i := self.buf.find(b"\r\n\r\n")) >= 0:
                break
            if len(self.buf) > HEAD_LIMIT:
                raise ValueError("request head too large")
            if not await self._more():
                if self.buf:
                    raise ValueError("truncated request head")
                return None
        head, self.buf = bytes(self.buf[:i + 4]), self.buf[i + 4:]
        if head.count(b"\r\n") > HEAD_LINES:
            raise ValueError("a request head of so many lines")
        line, rest = head.split(b"\r\n", 1)
        return re.sub(rb"[\x80-\xff]", lambda m: b"%%%02X" % m[0][0], line) + b"\r\n" + rest  # curl sends letters outside ASCII as they are typed

    async def exactly(self, n: int):
        while n:
            if not self.buf and not await self._more():
                raise ValueError("truncated body")
            part = bytes(self.buf[:n])
            del self.buf[:len(part)]
            n -= len(part)
            yield part

    async def line(self) -> bytes:
        while (i := self.buf.find(b"\r\n")) < 0:
            if len(self.buf) > HEAD_LIMIT or not await self._more():
                raise ValueError("bad chunk line")
        line, self.buf = bytes(self.buf[:i + 2]), self.buf[i + 2:]
        return line

    async def chunked(self, trailers_pass: bool = True):
        """The body as the origin must read it. Anything two parsers could split differently ends the stream: a bare LF in an
        extension or a trailer would otherwise let the origin find a second request here, one no policy has seen. In HTTP/2 both sides may talk at the same
        time: an empty part says that this one has made a pause between two chunks."""
        while True:
            if self.tls.h2 and not self.buf:
                try:
                    await asyncio.wait_for(self._more(), PAUSE)
                except TimeoutError:
                    yield b""
            raw, _, extension = (await self.line())[:-2].partition(b";")
            if not CHUNK_SIZE.fullmatch(raw) or CONTROL.search(extension):
                raise ValueError("bad chunk size line")
            size = int(raw, 16)
            if size == 0:
                break
            self.small += size < 1024
            out = raw + b"\r\n"  # extensions are for this hop only (RFC 9112, 7.1.1)
            async for part in self.exactly(size):
                out += part
                if len(self.buf) < 2:  # otherwise the line break behind it leaves with it: one record, not three
                    yield out
                    out = b""
            if b"".join([part async for part in self.exactly(2)]) != b"\r\n":
                raise ValueError("chunk data without its CRLF")
            yield out + b"\r\n"
        trailers = b""
        while (line := await self.line()) != b"\r\n":
            name = _field(line[:-2])[0]
            trailers += line
            if name in SINGLE or not trailers_pass or len(trailers) > HEAD_LIMIT:
                raise ValueError("trailer not allowed")
        yield b"0\r\n" + trailers + b"\r\n"  # only now: a body with a bad trailer is never completed


def unchunked(raw: bytes | bytearray, partly: bool = False) -> bytes:
    """The body that came in these chunks. ValueError if they are none: `int` alone would take a size with a minus, and this would never end. `partly`: what is here of it."""
    out, at = [], 0
    while line := CHUNK_LINE.match(raw, at):
        if not (size := int(line[1], 16)):
            return b"".join(out)
        out.append(raw[line.end():line.end() + size])
        at = line.end() + size + 2
    if partly and re.fullmatch(rb"[0-9A-Fa-f]{0,16}[ \t]*(?:;[^\r\n]*)?\r?", raw[at:]):
        return b"".join(out)
    raise ValueError("not the size of a chunk")


def _sanitize(secret: bytes) -> bytes:
    secret = secret.strip()
    if not secret or any(b < 0x20 or b == 0x7F for b in secret):
        raise ValueError("credential is empty or has control characters")
    return secret


def redact(buf: bytes, secrets: Iterable[bytes], sent: int = 0, last: bool = False) -> tuple[bytes, bytes, int]:
    """(bytes to send now, tail to put before what comes next, how much of the tail has been sent): an origin that echoes the injected credential
    must not hand it to the actor. It may be cut up by the framing of chunks, as an agent can choose what stands before it in the answer.

    Same-length `*` fill keeps Content-Length and chunk framing intact. The tail is only what may be the begin of a secret, so
    streams (SSE) are not delayed otherwise. `last`: nothing follows, so there is none. Many an answer ends with the character that a key begins with,
    and its client would wait until the origin closes the connection: so of keys of 16 characters or more up to three pass, and what follows them is masked.
    shortcut: a secret re-encoded by the origin (gzip, base64) is not found; upgrade by
    stripping Accept-Encoding on the forwarded head and scanning decoded bodies.
    """
    secrets, out, tail, hold = list(secrets), bytearray(buf), len(buf), 0
    found = []
    for s in secrets:
        for start in _begins(s[:32]).finditer(buf):
            at, left, pieces = start.start(), s, []
            while left and (piece := buf[at:at + len(left)].partition(b"\r")[0]) and left.startswith(piece):
                pieces.append((at, at + len(piece)))
                at, left = at + len(piece), left[len(piece):]
                if left and (between := BETWEEN.match(buf, at)):
                    at = between.end()
            if not left:
                found.append(pieces)
            elif at == len(buf) and not last:
                tail, hold = min(tail, start.start()), max(hold, len(s) - len(left))
    for start, end in itertools.chain(*found):
        out[start:end] = b"*" * (end - start)
    # A whole secret passes masked, also where the tail begins inside it.
    upto = len(buf) if hold <= 3 and all(len(s) >= 16 for s in secrets) else max([tail, *(p[-1][1] for p in found if p[0][0] < tail < p[-1][1])])
    return bytes(out[sent:upto]), buf[tail:], max(upto, sent) - tail


@lru_cache(maxsize=1000)
def _begins(first: bytes) -> re.Pattern[bytes]:
    """Where a secret with these first bytes may begin: they are there, or as many of them as come before the end of a chunk, or of what has come so far."""
    then = b""
    for n in range(len(first) - 1, 0, -1):
        then = b"(?:%s%s|\\r|\\Z)" % (re.escape(first[n:n + 1]), then)
    return re.compile(b"%s(?=%s)" % (re.escape(first[:1]), then))


class Room:
    """Memory for the questions of one actor. One that does not fit waits until others have been sent on, in the order in which they came."""

    def __init__(self, size: int) -> None:
        self.size = self.free = size
        self._first, self._more = asyncio.Lock(), asyncio.Event()

    async def take(self, n: int) -> Callable[[], None]:
        """Returns what gives it back."""
        n = min(n, self.size)
        async with self._first:
            while self.free < n:
                self._more.clear()
                await self._more.wait()
            self.free -= n
        return partial(self._give, n)

    def _give(self, n: int) -> None:
        self.free += n
        self._more.set()


class Mitm:
    def __init__(self, ca: MitmCA, upstream_ctx: ssl.SSLContext, credentials: CredentialSource | None,
                 never_dial: Callable[[str], bool] = never_dialled, upstream_h2: ssl.SSLContext | None = None) -> None:
        """`upstream_h2`: the same roots, for the requests of agents that speak HTTP/2. None: they are asked in HTTP/1.1 too."""
        self.ca, self.upstream_ctx, self.credentials, self.never_dial = ca, upstream_ctx, credentials, never_dial
        self.upstream_h2 = upstream_h2 or upstream_ctx
        # Questions to a model are read whole. One of all actors' is looked through at a time, and an actor has one place in that queue.
        self._asking: weakref.WeakValueDictionary[str, Room] = weakref.WeakValueDictionary()  # gone with its last user
        self._looking = asyncio.Lock()
        self._place: weakref.WeakValueDictionary[str, asyncio.Lock] = weakref.WeakValueDictionary()
        self._reading: weakref.WeakValueDictionary[str, asyncio.Semaphore] = weakref.WeakValueDictionary()
        self._asked_there: weakref.WeakValueDictionary[str, asyncio.Semaphore] = weakref.WeakValueDictionary()  # answers that the gateway writes itself

    async def serve(self, pep: Any, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, *, who: Any,
                    host: str, port: int, prefix: bytes, source: str, conn: str) -> None:
        try:
            tls = BioTLS(self.ca.context(who.agent, host), reader, writer, prefix)
            await asyncio.wait_for(tls.handshake(), UPSTREAM_TIMEOUT)
        except (ssl.SSLError, ConnectionError, TimeoutError, ValueError) as exc:
            log.info("%s %s actor TLS handshake failed (does it trust the MITM CA?): %s", conn, host, exc)
            writer.close()
            return
        requests = partial(self._requests, pep, who=who, host=host, port=port, source=source)
        if tls.obj.selected_alpn_protocol() != "h2":
            await requests(tls, conn=conn)
            return
        try:
            await Front(tls, lambda line, number: requests(line, conn=f"{conn}h{number}"), lambda count: pep.relay.small_records(who.agent, count, host, conn=conn),
                        lambda: pep.relay.place(who.agent)).run()
        except OSError as exc:
            log.info("%s %s HTTP/2 connection ended: %s", conn, host, exc)
        finally:
            writer.close()

    async def _requests(self, pep: Any, tls: BioTLS | Line, *, who: Any, host: str, port: int, source: str, conn: str) -> None:
        """Those of one connection, one after the other, or of one line of a connection in HTTP/2."""
        http = HttpReader(tls, lambda count: pep.relay.small_records(who.agent, count, host, conn=conn))
        upstream: tuple[asyncio.StreamReader, asyncio.StreamWriter] | None = None
        pipe: asyncio.Task | None = None
        admit: asyncio.Task | None = None
        injected: set[bytes] = set()  # the keys put into the requests so far, read live by the response pipe
        asking: Callable[[], None] | None = None  # gives back the room of the question in memory
        had: int | None = None  # how much the agent had got when its last request was sent
        packages: list[Callable[[bytes], Any]] = []  # what the response pipe does with the next answer, if that is about a package or one that the gateway writes itself
        lists: list[Callable[[bytes], Awaitable[bool]]] = []  # who hears what the answer to this request says, if that is a list of tools
        message: tool_door.Call | None = None  # the last request, if it was one to an MCP server and the sensor may cut it
        size, piped, cut = 0.0, False, False  # how much was written at once for it, whether the one before it had no answer yet, and whether the relay has cut the connection

        def ask(size: int, now: bool = False) -> bytes | None:
            """The refusal, if the session may not send so much there: before anything leaves, and again when it is written."""
            text = pep.relay.refuse_request(who.agent, host, _wire_size(size), agent=who.agent, conn_id=conn, now=now)
            return None if text is None else page(text)

        async def cut_off(server_gone: bool = False) -> bool:
            """Whether the relay has ended the connection to the server. Then the agent gets the reason, if it still waits for an answer: without a word it looks like a
            network fault, agents try again for minutes, and the client library of an MCP server ends the whole session. Where the server has hung up, other clients
            know best what to do with a connection that ends: many ask again by themselves."""
            nonlocal cut
            if server_gone:
                pep.relay.hung_up(conn)
            if (why := pep.relay.cuts.pop(conn, None)) is not None:
                partly = why[1] < size
                cut = why[0] != "hung_up" or message is not None and not partly
                text = HUNG_UP if why[0] == "hung_up" else pep.relay.explain(who.agent, host, pep.relay.effective_zone(host), why[0], partly=partly)
                if cut and had == tls.wrote and not piped:
                    await tls.write(page(text) if message is None else tool_door.tool_answer(message, text))
                elif cut and tls.h2:
                    tls.cut(text)
            return cut

        async def told(head: bytes) -> bytes:
            """The head of a request whose body has to be here before any of it leaves. A client that waits for the word to send it gets it."""
            if _headers(head).get(b"expect", b"").lower() != b"100-continue":
                return head
            if had is not None:
                await self._answered(pipe, tls, had)  # that comes first
            await tls.write(b"HTTP/1.1 100 Continue\r\n\r\n")
            return b"\r\n".join(line for line in head.split(b"\r\n") if not line.lower().startswith(b"expect:"))

        try:
            while (head := await http.head()) is not None and not cut:
                await pep.relay.request_turn(who.agent, host)
                changed = pep.relay.changes_from_now(who.agent, host)
                question, server = None, None
                keys: list[bytes] = []  # put into this request
                rule: dict[str, Any] = {}  # the one by which it passes
                package = False  # whether it asks about one
                forward, refusal = await self._judge(pep, who, host, port, head, keys, rule, conn)
                injected.update(keys)
                if keys:
                    pep.relay.sets_key(who.agent, host)
                target = head.split(b" ", 2)[1].decode("latin-1") if head.startswith((b"GET ", b"HEAD ")) else ""
                if refusal is None and (text := pep.relay.refuse_write(who.agent, host, _request(head), conn_id=conn)):
                    refusal = page(text)
                zone = pep.relay.effective_zone(host) if pep.relay.mode in ("shield", "strict") else ""
                fixed = refusal is None and pep.relay.is_fixed_page(who.agent, host, port, target)
                # The owner says what the tools there bring: then the connection alone brings nothing. At a stranger's it does, or a session that knows something could write there without a limit.
                by_message = zone not in STRANGERS and any(tools.reads is not None for tools in pep.relay.tools.get(host, {}).values())
                holds: tuple[frozenset[str] | None, str | None] = None, None  # what the answer to this request holds, and by which tool
                ours: tuple[Any, str | tool_door.Between | frozenset[str]] | None = None  # the number of the call and Tools.own, if the gateway writes the answer to it
                stream = by_message and _asks_for_stream(head, pep.relay.tools[host])
                if refusal is None and not fixed and zone in REQUEST_ZONES:
                    forward, sent = await told(forward), _headers(head)
                    enforcing = pep.relay.mode == "strict" and not pep.relay.audit
                    size = MAX_BODY if b"transfer-encoding" in sent else int(sent.get(b"content-length", b"0"))
                    if zone == "model":
                        asking = await self._asking.setdefault(who.agent, Room(MAX_BODY)).take(size)
                        written, question, detail, stored = await self._question(http, head, forward, host, keys, pep.relay, who.agent)
                    else:
                        written = _read_head(head, host if port == 443 else f"{host}:{port}")
                        detail = next((why for name, _, why in PARTS if name.fullmatch(host)), "")
                        if written is not None and head.startswith(b"POST "):
                            asking = await self._asking.setdefault(who.agent, Room(MAX_BODY)).take(size)
                            written, question = await self._git_question(http, head, written, pep.relay, who.agent, host)
                    if written is None and enforcing and host == "github.com":
                        to = next((m.expand(there) for here, there in GITHUB_ELSEWHERE if (m := here.fullmatch(target))), None)
                        if to is not None and to.endswith("/"):
                            to, detail = await self._readme(pep, who, to, source, conn), NO_README
                        refusal = None if to is None else moved(to)
                    if refusal is not None:
                        pass
                    elif written is not None:
                        if enforcing or (zone == "read_only" and question is not None):  # the body of a git fetch was unpacked
                            forward = written
                        package = enforcing and pep.relay.package_pages and _about_a_package(written, host)
                        if not enforcing and zone == "read_only" and any(OTHER_KEY.match(name.decode("latin-1")) for name in sent):
                            pep.relay.refuse_kind(who.agent, host, "it has a key, which `strict` leaves out", conn_id=conn)
                    elif text := pep.relay.refuse_kind(who.agent, host, detail, conn_id=conn):
                        refusal = page(text)
                    if refusal is None and zone == "model" and stored:  # it passes, perhaps only because nothing is enforced
                        pep.relay.read_private(who.agent, host, stored)
                elif refusal is None and not fixed and zone and (doors := pep.relay.tools.get(host)) and not _only_reads(head, doors):
                    sent = _headers(head)
                    asking = await self._asking.setdefault(who.agent, Room(MAX_BODY)).take(MAX_BODY if b"transfer-encoding" in sent else int(sent.get(b"content-length", b"0")))
                    forward, question, refusal, holds, ours = await self._message(http, head, await told(forward), doors, pep.relay, who.agent, host, conn)
                elif refusal is None and not fixed and zone in TOOLS_JUDGED and host not in pep.relay.tools and (others := tool_door.for_all(pep.relay.tools)) and (length := _json_to_read(head)):
                    asking = await self._asking.setdefault(who.agent, Room(MAX_BODY)).take(length)
                    forward, question, refusal, server = await self._unnamed(http, head, await told(forward), others, pep.relay, who.agent, host, conn)
                if fixed:
                    await self._fixed_page(pep, who, host, port, head, target, source, conn, tls)
                    return
                if refusal is None:
                    headers = _headers(forward)
                    own = 0 if zone in REQUEST_ZONES else sum(map(len, keys))  # in it; the agent does not pay for them
                    declared = int(headers.get(b"content-length", b"0"))
                    bodies = self._body(http, forward, trailers_pass=not _sets(rule))  # a key of the agent's could be in one
                    message, watched = None, _message_to_tools(head) if pep.relay.sensor_looks(who.agent, host) else 0
                    paused = False  # the agent waits for an answer to what it has sent so far
                while refusal is None:  # once, or once more when the server is there: by then an approval may be used up, or the session know a secret
                    if question is None or upstream is None or by_message:  # `by_message`: the session may know a secret since the connection opened
                        refusal = ask(len(forward) - own + declared)
                    if refusal is None and question is None and not paused and (watched or conn in pep.relay.engine.holds):
                        if watched and asking is None:
                            asking = await self._asking.setdefault(who.agent, Room(MAX_BODY)).take(watched)
                        # A budget applies, or the sensor may cut a message that has to be answered: all of the request is here before any of it leaves. In pieces it could be cut in the middle, when others
                        # have used up the rest, and each piece would have 22 bytes more around it.
                        forward = await told(forward)
                        whole, question = bytearray(forward), b""
                        for body in bodies:
                            async for part in body:
                                whole += part
                                if not declared:  # in chunks: only now it is known how long it is
                                    refusal, paused = ask(len(whole) - own), not part
                                    if paused or conn not in pep.relay.engine.holds:  # or refused, or no budget applies any more: the rest is not kept here
                                        question = None
                                        break
                        forward, declared = bytes(whole), 0
                    if refusal is None and watched and question is not None and message is None:
                        message = await self._look_through(pep.relay, who.agent, host, tool_door.asked, question or forward[-watched:])
                    if refusal is None and by_message and upstream is not None and (lists or not stream):  # `lists`: a stream still runs on this connection
                        pep.relay.brings(who.agent, host, None if lists else holds[0], holds[1], ours=ours is not None and not lists)
                    if refusal is None:  # what the request means for the session, or the approval that it has used up
                        await pep.relay.kept(who.agent)
                    # While the body came the task may have ended, or the host have another zone now, or another rule, or none.
                    if refusal is None and (why := await self._policy_now(pep, who, host, port, rule)):
                        refusal = self._refused(pep, who, host, conn, *why)
                    if refusal is None and (why := changed()):
                        refusal = self._refused(pep, who, host, conn, why, None if why == "quarantine" else AGAIN)
                    if refusal is not None or upstream is not None:
                        break
                    upstream, admit = await self._open(pep, who, host, port, source, conn, h2=tls.h2, quiet=by_message)
                    if isinstance(upstream, bytes):  # refused, or no server there, or not opened because of such a change
                        refusal, upstream = AGAIN if upstream is BAD_GATEWAY and changed() not in (None, "quarantine") else upstream, None
                    else:
                        found = partial(pep.relay.found_page, who.agent) if zone == "model" and pep.relay.search_pages else None
                        pipe = asyncio.create_task(self._pipe_back(upstream, tls, injected, found, packages, partial(cut_off, True), lists))
                if refusal is None:
                    refusal = ask(len(forward) - own + len(question or b""), now=True)
                if refusal is not None:
                    if refusal.startswith(b"HTTP/1.1 403 ") and (length := _message_to_tools(head)):
                        if asking is None:
                            asking = await self._asking.setdefault(who.agent, Room(MAX_BODY)).take(length)
                        # Not read yet, or read into `question`, or, where a budget applies, behind the head.
                        said = forward[-length:] if question == b"" else question or b"".join([part async for part in http.exactly(length)])
                        if (call := await self._look_through(pep.relay, who.agent, host, tool_door.asked, said)) is not None:
                            refusal = tool_door.tool_answer(call, refusal.partition(b"\r\n\r\n")[2].decode())
                    pep.relay.request_over(conn)
                    if had is not None:  # some clients ask again before they have the answer: that one comes first
                        await self._answered(pipe, tls, had)
                    await _last_answer(tls, refusal)
                    return
                up_w, piped, had, size = upstream[1], had == tls.wrote, tls.wrote, len(forward) + len(question or b"")
                lists[:] = ([partial(self._says, pep.relay, who.agent, host, bytearray())] if stream else
                            [partial(self._aside, pep.relay, who.agent, host, bytearray(), itertools.count())] if by_message and holds[0] is not None and ours is None else
                            [] if server is None else [partial(self._offered, pep.relay, who.agent, host, server, bytearray(), itertools.count())])
                if package:
                    packages.append(partial(self._package, pep.relay, who.agent, host, upstream[0]))
                if ours is not None:
                    packages.append(partial(self._own, pep.relay, who.agent, host, upstream[0], holds, *ours))
                up_w.write(forward)
                if question:
                    up_w.write(question)
                for body in bodies if question is None else ():
                    async for part in body:
                        if not part:
                            continue
                        size = math.inf  # in pieces: nobody can tell any more whether all of it was dropped
                        if pep.relay.leaves(conn, _wire_size(len(part))):  # a budget applies since it began to send, and this is more
                            await cut_off()
                            await _last_answer(tls, b"")
                            return
                        up_w.write(part)
                        await up_w.drain()
                await up_w.drain()
                question = None
                if asking is not None:
                    asking()
                    asking = None
        except (ValueError, OSError) as exc:
            log.info("%s %s MITM stream ended: %s", conn, host, exc)
            with contextlib.suppress(OSError):
                await (_last_answer(tls, b"") if await cut_off() else tls.write(BAD_REQUEST))
        finally:
            pep.relay.request_over(conn)
            if asking is not None:
                asking()
            if had is not None and not tls.h2:  # the agent may have closed only its own side: what is on its way still reaches it. A line ends on both at once
                await self._answered(pipe, tls, had)
            if pipe is not None:
                pipe.cancel()
                await asyncio.gather(pipe, return_exceptions=True)
            if upstream is not None:
                upstream[1].close()
            if admit is not None:
                await asyncio.gather(admit, return_exceptions=True)
            pep.relay.cuts.pop(conn, None)
            tls.w.close()

    async def _fixed_page(self, pep: Any, who: Any, host: str, port: int, head: bytes, target: str, source: str, conn: str, tls: BioTLS | Line) -> None:
        """Reads a page whose address was fixed in advance, for an agent that may be hijacked. The request is written here: none of the
        agent's headers, cookies or body leaves, no credential is added, and it is the same for every agent. A redirect goes back
        to the agent as it is; following it is a new request, which has to be a fixed page too: with SEARCH_PAGES or PACKAGE_PAGES it is one, for
        the site knew nothing but this request when it named the address. One page per connection, and it is read at the gateway's own pace
        and to its end, whatever the agent does: how fast and how far the agent reads, and that it wanted only the head, would be a message too."""
        async with self._reading.setdefault(who.agent, asyncio.Semaphore(4)):
            up, admit = (await self._judge(pep, who, host, port, head, [], {}, conn))[1], None  # again: while it waited, the policy may have changed
            if up is None and not pep.relay.is_fixed_page(who.agent, host, port, target):      # or the task ended
                up = self._refused(pep, who, host, conn, "egress_policy_block")
            if up is None and (sends_on := pep.relay.takes_page(who.agent, host, port, target)) is None:
                up = self._refused(pep, who, host, conn, "package_pages")
            if up is None:
                up, admit = await self._open(pep, who, host, port, source, f"{conn}p", fixed_page=True)
            if admit is None:
                await _last_answer(tls, up)
                return
            came: asyncio.Queue[bytes] = asyncio.Queue()
            whole = False

            async def read() -> None:
                nonlocal whole
                left = FIXED_PAGE_MAX
                try:
                    async with asyncio.timeout(FIXED_PAGE_TIME):
                        up[1].write(FIXED_REQUEST % (one_spelling(target).encode("latin-1"), (host if port == 443 else f"{host}:{port}").encode()))
                        await up[1].drain()
                        pieces = _one_answer(up[0])
                        data = await asyncio.wait_for(anext(pieces), FIXED_PAGE_IDLE)
                        if (pep.relay.search_pages or pep.relay.package_pages) and (moved := MOVED.match(data)):
                            pep.relay.found_page(who.agent, moved[1].decode(errors="replace"), f"https://{host}:{port}{target}", sends_on)
                        while data and left > 0:
                            came.put_nowait(data)
                            left -= len(data)
                            data = await asyncio.wait_for(anext(pieces, b""), FIXED_PAGE_IDLE)
                        whole = not data and said_goodbye(up[1])
                except (TimeoutError, ConnectionError, ssl.SSLError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, ValueError) as exc:
                    log.info("%s %s fixed page ended early: %s", conn, host, type(exc).__name__)
                finally:
                    up[1].transport.abort()  # close() would wait half a minute for the site's goodbye, and keep the place that long
                    came.put_nowait(b"")

            reading = asyncio.create_task(read())
            try:
                async with asyncio.timeout(FIXED_PAGE_TIME):
                    while data := await came.get():
                        await tls.write(data)
                        if head.startswith(b"HEAD "):
                            break
                    if whole:
                        await tls.goodbye()
            except (TimeoutError, ConnectionError, ssl.SSLError) as exc:
                log.info("%s %s the agent did not take the whole page: %s", conn, host, type(exc).__name__)
            finally:
                await asyncio.gather(reading, admit, return_exceptions=True)

    @contextlib.asynccontextmanager
    async def _package(self, relay: Any, agent: str, host: str, up: asyncio.StreamReader, begin: bytes) -> AsyncIterator[bytearray]:
        """The answer about a package, which begins with `begin`. The pages that it names can be read before the agent has any of it: it may ask at once. If a client
        asks before it has the answer to its last question, that one may be looked through instead: it is the registry's too, and names no more pages."""
        async with self._reading.setdefault(agent, asyncio.Semaphore(4)), asyncio.timeout(FIXED_PAGE_TIME):  # in memory until the agent has it, as its pages
            answer = bytearray(begin)
            while not _is_whole(answer) and len(answer) < FIXED_PAGE_MAX and (data := await up.read(65536)):
                answer += data
            for url in await self._look_through(relay, agent, host, named_pages, answer):
                relay.found_page(agent, url, why=BY_PACKAGE)
            yield answer

    async def _readme(self, pep: Any, who: Any, folder: str, source: str, conn: str) -> str | None:
        """The address of a folder's README at GitHub's host for single files, or None. The folder does not say its name, so the gateway asks for each one,
        as the agent could itself; where it cannot ask, the usual one."""
        host, _, path = folder.removeprefix("https://").partition("/")
        heads = [_read_head(f"HEAD /{path}{name} HTTP/1.1\r\nHost: {host}\r\n\r\n".encode("latin-1"), host) for name in READMES]
        up, admit = None, None
        # In any other zone the agent would have to pay for each address, and this writes five.
        if pep.relay.effective_zone(host) == "read_only" and (await self._judge(pep, who, host, 443, heads[0], [], {}, conn))[1] is None:
            up, admit = await self._open(pep, who, host, 443, source, f"{conn}f")
        if admit is None:
            return folder + READMES[0]
        try:
            async with asyncio.timeout(UPSTREAM_TIMEOUT):
                for name, head in zip(READMES, heads):
                    await pep.relay.request_turn(who.agent, host)
                    up[1].write(head)
                    if (await up[0].readuntil(b"\r\n\r\n")).startswith(b"HTTP/1.1 200 "):
                        return folder + name
            return None
        except (OSError, TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
            return folder + READMES[0]
        finally:
            up[1].transport.abort()
            await asyncio.gather(admit, return_exceptions=True)

    async def _look_through(self, relay: Any, agent: str, host: str, look: Callable[..., Any], *args: Any) -> Any:
        """In a thread, but most of it lets no other one run: so each actor has a share of the time, and pays for a question before its next one."""
        async with self._place.setdefault(agent, asyncio.Lock()):
            if wait := relay.look_pace.wait(agent, time.monotonic(), turns=0):
                relay.slowed(agent, "questions", host)
                await asyncio.sleep(wait)
            async with self._looking:
                began = time.monotonic()
                try:
                    return await asyncio.to_thread(look, *args)
                finally:
                    relay.look_pace.wait(agent, time.monotonic(), turns=round(1000 * (time.monotonic() - began)))

    async def _question(self, http: HttpReader, head: bytes, forward: bytes, host: str, keys: list[bytes], relay: Any,
                        agent: str) -> tuple[bytes | None, bytes | None, str, str | None]:
        """For a `model` host: (the head to forward or None, the body if it was read, why not, what in it names
        something stored there). The host takes any amount from the agent, so
        it must be the owner's account there, and a question only: with the owner's key the provider also stores files, and with some
        fields of a question it connects to an address that the agent chose."""
        method, target, headers = _request(head)
        path, _, query = target.partition("?")
        length = int(headers.get("content-length", "0"))
        if not keys:
            return None, None, "the gateway has put no key into this request: no rule sets one (`replace_headers`), or the request lacks that header", None
        if not asks_the_model(method, path, ""):
            return None, None, ONLY_QUESTIONS, "address"  # a file, a batch
        if "transfer-encoding" in headers or length > MAX_BODY or (length and method != "POST"):
            return None, None, f"a question needs a Content-Length of at most {MAX_BODY}", "body"
        body = b"".join([part async for part in http.exactly(length)])
        why, stored = await self._look_through(relay, agent, host, asks_elsewhere, body, host) if method == "POST" else (None, None)
        if why:
            return None, body, why, stored
        kept = known(query)
        # The provider must read the body as it was read here: no other type, character set or encoding of it.
        out = [f"{method} {path}{kept and '?' + kept} HTTP/1.1".encode("latin-1"), b"Host: " + headers["host"].encode("latin-1"), b"Accept-Encoding: identity"]
        out += [line for line in forward[:-4].split(b"\r\n")[1:] if ASKERS.match(line) or any(key in line for key in keys)]
        if method == "POST":
            out += [b"Content-Type: application/json", b"Content-Length: %d" % len(body)]
        return b"\r\n".join(out) + b"\r\n\r\n", body, "", stored

    async def _git_question(self, http: HttpReader, head: bytes, written: bytes, relay: Any, agent: str, host: str) -> tuple[bytes | None, bytes]:
        """For a `git fetch` from a `read_only` host: the head and the body that the gateway writes, or None and the body as it came."""
        raw, sent = await self._whole(http, head), _headers(head)
        asked = await self._look_through(relay, agent, host, asks_git, unchunked(raw) if b"transfer-encoding" in sent else raw, sent.get(b"content-encoding") == b"gzip")
        if asked is None:
            return None, raw
        return written[:-2] + b"Content-Length: %d\r\n\r\n" % len(asked), asked

    async def _message(self, http: HttpReader, head: bytes, forward: bytes, doors: dict[str, tool_door.Tools], relay: Any, agent: str, host: str,
                       conn: str) -> tuple[bytes, bytes | None, bytes | None, tuple[frozenset[str] | None, str | None], tuple[Any, str | frozenset[str]] | None]:
        """What an agent writes to an MCP server whose tools the owner has named: (the head to forward, the body if it was read, the refusal or None, and what tool_door.brings()
        says of the answer, in two parts). Only messages of this protocol pass, and only at the address that the owner named: the server may have others that do something."""
        holds: tuple[frozenset[str] | None, str | None] = None, None
        own = None
        method, target, sent = _request(head)
        sent = as_variables(sent)
        tools, body, enforcing = doors.get(one_spelling(target.partition("?")[0]).rstrip("/")), None, relay.mode == "strict" and not relay.audit and not relay.only_watches(host)
        if tools is not None and method == "DELETE":
            return forward, None, NO_END if enforcing else None, holds, None
        kind = re.sub(r"\s", "", sent.get("content-type", "")).lower()
        if tools is None or method != "POST" or any(h in sent for h in METHOD_OVERRIDE):
            call = tool_door.Call(None, why="only the address of the MCP server may be written to, with POST")
        elif kind not in ("application/json", "application/json;charset=utf-8") or sent.get("content-encoding", "identity") != "identity":
            call = tool_door.Call(None, why="its body is not plain JSON (Content-Type: application/json, no Content-Encoding)")
        else:
            body = await self._whole(http, head)
            body = unchunked(body) if "transfer-encoding" in sent else body
            try:
                written, call = await self._look_through(relay, agent, host, tool_door.read, body, sent, tools, lambda name: relay.effective_zone(name) in STRANGERS,
                                                         relay.task_texts.get(agent, ""))
                if tools.reads is not None and not (call and call.why):
                    *holds, how, number = await self._look_through(relay, agent, host, tool_door.brings, written, tools)
                    if how is not None and enforcing:
                        own = number, how
                    if own is not None or holds[0] is not None:  # then somebody here looks at the answer: _own(), _aside()
                        forward = _in_plain(forward)
                body = written if enforcing else body
            except ValueError as exc:
                call = tool_door.Call(None, why=str(exc))
        if text := relay.refuse_call(agent, host, call, len(body or b""), conn_id=conn):
            return forward, body, tool_door.tool_answer(call, text), holds, None
        return forward if body is None else _with_length(forward, body), body, None, holds, own

    @contextlib.asynccontextmanager
    async def _own(self, relay: Any, agent: str, host: str, up: asyncio.StreamReader, holds: tuple[frozenset[str] | None, str | None], number: Any, how: str | tool_door.Between | frozenset[str],
                   begin: bytes) -> AsyncIterator[bytes]:
        """The answer to a call, which begins with `begin`, as the gateway writes it, because the server's may have a stranger's words: only if it is of the shape that the owner has
        named (`only`), or as the owner's cleaner gives it back (`clean`). Without a cleaner that works the agent gets the server's answer, and that counts as it does without `clean`.
        If this is not the answer to this call (a client may ask again before it has its last answer), nothing more of the connection reaches the agent, or all of it counts."""
        def tell(reason: str) -> None:
            relay.emit(ev="anomaly", conn="-", dest=host, zone=relay.effective_zone(host), reason=reason, agent=agent, tool=holds[1])
        async with self._asked_there.setdefault(agent, asyncio.Semaphore(4)):  # in memory until it is whole. Not the places of the pages: a reader takes minutes
            answer, said, tries = bytearray(begin), None, 0
            _final(answer)
            with contextlib.suppress(TimeoutError):
                async with asyncio.timeout(OWN_TIME):
                    data = begin
                    while not _is_whole(answer) and len(answer) <= tool_door.MESSAGE_MAX:
                        if b"\n" in data and (tries := tries + 1) < 1000 and (said := await self._look_through(relay, agent, host, one_text, bytes(answer), number)) is not None:
                            break  # the answer is here, and the stream around it goes on
                        if not (data := await up.read(65536)):
                            break
                        answer += data
                        _final(answer)
            whole = _is_whole(answer)
            if said is None and len(answer) <= tool_door.MESSAGE_MAX:
                said = await self._look_through(relay, agent, host, one_text, bytes(answer), number)
            if not isinstance(how, str) or how in tool_door.SHAPES:
                if failed := re.match(rb"HTTP/1\.[01] ([45]\d\d) ", answer):  # a client goes by it: with 404 it begins a new session. The number alone, no word of the server's
                    code = int(failed[1]) if int(failed[1]) in {*HTTPStatus} else 502
                    yield b"HTTP/1.1 %d %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n" % (code, HTTPStatus(code).phrase.encode())
                    raise ConnectionAbortedError("the server failed")
                if said is not None and not said[2] and tool_door.fits(said[0], how):
                    yield tool_door.own_answer(number, *said, last=not whole)
                    if not whole:
                        raise ConnectionAbortedError("what comes behind the answer is not the agent's")
                    return
                tell("answer_shape")
                yield tool_door.own_answer(number, NOT_THAT.format(tool=holds[1], shape=" or ".join(sorted(how)) if isinstance(how, frozenset) else f"{how} (or `unknown`)"), failed=True, last=True)
                raise ConnectionAbortedError("the answer was not of the shape that the owner has named")  # ends the response pipe
            if said is not None and (text := await self._cleaned(how, said[0])) is not None:
                if text != said[0]:
                    tell("cleaned")
                yield tool_door.own_answer(number, text, said[1] if text == said[0] or said[1] is None else text, said[2], last=not whole)
                if not whole:
                    raise ConnectionAbortedError("what comes behind the answer is not the agent's")
                return
            tell("not_cleaned")
            relay.brings(agent, host, *holds)
            await relay.kept(agent)
            yield bytes(answer)

    async def _cleaned(self, url: str, text: str) -> str | None:
        """What the owner's cleaner makes of this text: a program that gets it with POST and answers with what is left of it. None: it does not answer so, or not in time."""
        at, body, w = urlsplit(url), text.encode(errors="replace"), None
        try:
            async with asyncio.timeout(CLEANER_TIME):
                r, w = await asyncio.open_connection(at.hostname, at.port or (443 if at.scheme == "https" else 80), ssl=self.upstream_ctx if at.scheme == "https" else None)
                w.write(b"POST %s HTTP/1.1\r\nHost: %s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s" % (
                    (at.path or "/").encode() + (b"?" + at.query.encode() if at.query else b""), at.netloc.encode(), len(body), body))
                answer = bytearray(await r.read(65536))
                while not _is_whole(answer) and len(answer) <= 2 * tool_door.MESSAGE_MAX and (data := await r.read(65536)):
                    answer += data
            head, _, left = answer.partition(b"\r\n\r\n")
            if not re.match(rb"HTTP/1\.[01] 200 ", head) or not _is_whole(answer):
                raise ValueError(f"no whole answer with status 200: {bytes(head[:40])!r}")
            return (unchunked(left) if re.search(rb"(?i)\r\ntransfer-encoding:", head) else left).decode()
        except (OSError, TimeoutError, ValueError) as exc:
            log.warning("the cleaner at %s did not do its work, and the agent gets the text as it came, which counts: %s: %s", url, type(exc).__name__, exc)
            return None
        finally:
            if w is not None:
                w.close()

    async def _says(self, relay: Any, agent: str, host: str, so_far: bytearray, data: bytes) -> bool:
        """A piece of the stream on which an MCP server with `reads` speaks without being asked, before the agent has it. Nobody has said what comes there, so with the first message
        (in JSON: no other one gets past a client's library) all counts that the zone of the host says. Returns whether there is no such stream."""
        if fresh := b"\r\n\r\n" not in so_far:
            so_far += data
        head, whole, first = so_far.partition(b"\r\n\r\n")
        if re.match(rb"HTTP/1\.1 [45]", head):  # most servers have no such stream and say so. No official client shows the text of that to a model
            return True
        over = _is_whole(so_far) if fresh else re.search(rb"(?i)\r\ntransfer-encoding:", head) is not None and (b"\r\n" + data).endswith(b"\r\n0\r\n\r\n")
        said = first if fresh else data
        if whole and said and (b"{" in said or not re.search(rb"(?i)\r\ncontent-type:[ \t]*text/event-stream", head) or re.search(rb"(?i)\r\ncontent-encoding:", head)):
            relay.brings(agent, host, None)
            await relay.kept(agent)
        return over

    async def _aside(self, relay: Any, agent: str, host: str, so_far: bytearray, tries: Iterator[int], data: bytes) -> bool:
        """A piece of an answer of which the owner has said what it holds (`reads`), or which holds the server's own words, before the agent has it. A server may say something else on
        the way, a line for the log for example, and of that nobody has said anything: it counts in full. Returns whether there is nothing more to hear."""
        so_far += data
        _final(so_far)
        head, there, _ = so_far.partition(b"\r\n\r\n")
        if not there:
            return False
        whole = _is_whole(so_far)
        if (whole or b"\n" in data or b"\r" in data or not SAYS_ITS_END.search(head)) and (len(so_far) > tool_door.MESSAGE_MAX or next(tries) > 1000 or await self._look_through(relay, agent, host, speaks_aside, bytes(so_far))):
            relay.brings(agent, host, None)
            await relay.kept(agent)
            return True
        return whole

    async def _unnamed(self, http: HttpReader, head: bytes, forward: bytes, for_all: tool_door.Tools, relay: Any, agent: str, host: str,
                       conn: str) -> tuple[bytes, bytes, bytes | None, str | None]:
        """JSON to a host whose tools nobody has named: (the head to forward, the body, the refusal or None, and the server's address if this asks for its tools). A call to a tool is
        looked at as in _message(). All else passes as it came: this may be any service."""
        raw, (_, target, sent) = await self._whole(http, head), _request(head)
        body, path = unchunked(raw) if "transfer-encoding" in sent else raw, one_spelling(target.partition("?")[0]).rstrip("/")
        if not tool_door.may_call(body):
            return forward, raw, None, None
        written, call, calls, lists = await self._look_through(relay, agent, host, tool_door.unnamed, body, as_variables(sent), relay.tools_seen.get((host, path), {}), for_all,
                                                               lambda name: relay.effective_zone(name) in STRANGERS, relay.task_texts.get(agent, ""))
        if text := relay.refuse_call(agent, host, call, len(body), conn_id=conn):
            return forward, raw, tool_door.tool_answer(call, text), None
        if calls and relay.mode == "strict" and not relay.audit and not for_all.watch and (relay.engine.why_not(agent, "sensitive_write") is not None or tool_door.believes(relay.tools)):
            return _with_length(forward, written), written, None, None
        return _in_plain(forward) if lists else forward, raw, None, path if lists else None

    async def _offered(self, relay: Any, agent: str, host: str, path: str, so_far: bytearray, tries: Iterator[int], data: bytes) -> bool:
        """A piece of the answer to `tools/list`, before the agent has it: it may call a tool at once. Returns whether there is nothing more to hear."""
        so_far += data
        whole = _is_whole(so_far)
        if whole or b"\n" in data:
            if (tools := await self._look_through(relay, agent, host, offered_tools, bytes(so_far))) is not None:
                relay.offers_tools(agent, host, path, tools)
                return True
        return whole or len(so_far) > tool_door.MESSAGE_MAX or next(tries) > 20  # a server says something else first once or twice

    async def _whole(self, http: HttpReader, head: bytes) -> bytes:
        """The body of a request as it came, chunks and all."""
        raw = bytearray()
        for body in self._body(http, head, trailers_pass=False):
            async for part in body:
                raw += part
                if len(raw) > MAX_BODY:
                    raise ValueError("a request of this size that has to be read whole")
        return bytes(raw)

    @staticmethod
    def _body(http: HttpReader, head: bytes, trailers_pass: bool = True):
        headers = _headers(head)
        te = headers.get(b"transfer-encoding", b"").lower()
        if te:
            return [http.chunked(trailers_pass)]
        n = int(headers.get(b"content-length", b"0"))
        return [http.exactly(n)] if n else []

    @staticmethod
    async def _policy_now(pep: Any, who: Any, host: str, port: int, rule: dict[str, Any]) -> tuple[str, bytes | None] | None:
        """Why a request that has passed by this rule may not leave any more, and the answer for the agent if it is another one than usual."""
        try:
            now = decide_request(await pep.directory.egress_policy(who.atespace, who.name, who.uid) or [], host, port)
        except Exception as exc:  # as in _judge()
            log.error("%s request could not be authorised again: %s", host, type(exc).__name__)
            return "control_plane_error", None
        return None if now == rule else ("egress_policy_block", None if now is None else AGAIN)

    async def _judge(self, pep: Any, who: Any, host: str, port: int, head: bytes, injected: list[bytes], used: dict[str, Any],
                     conn: str) -> tuple[bytes | None, bytes | None]:
        """_authorize(), with the refusal as the answer for the agent: (head for the origin, None) or (None, answer)."""
        try:
            forward, why = await self._authorize(pep, who, host, port, head, injected, used)
        except Exception as exc:  # ate-api did not answer: the request is not forwarded
            log.error("%s %s request could not be authorised: %s", conn, host, type(exc).__name__)
            forward, why = None, "control_plane_error"
        return (forward, None) if why is None else (None, self._refused(pep, who, host, conn, why))

    @staticmethod
    def _refused(pep: Any, who: Any, host: str, conn: str, why: str, answer: bytes | None = None) -> bytes:
        """The refusal: a line in the log, and the answer for the agent."""
        pep.relay.emit(ev="close", conn=f"{conn}r", dest=host, mode=pep.relay.mode, decision="cut", reason=why, agent=who.agent)
        return answer or {"bad_request": BAD_REQUEST, "control_plane_error": BAD_GATEWAY}.get(why) or page(pep.explain(why, host))

    async def _authorize(self, pep: Any, who: Any, host: str, port: int, head: bytes,
                         injected: list[bytes], used: dict[str, Any]) -> tuple[bytes, None] | tuple[None, str]:
        """(head for the origin, None) or (None, the reason to refuse the request, as it is written to the log).

        The forwarded head carries the injected credential: it must never be written back to the actor.
        """
        forbidden = "egress_policy_block"
        lines = head[:-4].split(b"\r\n")
        parts = lines[0].split(b" ")
        if len(parts) != 3 or not TOKEN.fullmatch(parts[0]) or parts[2] not in (b"HTTP/1.1", b"HTTP/1.0"):
            return None, "bad_request"
        method = parts[0]  # case-sensitive (RFC 9110): "connect" is not CONNECT, and is refused below as unknown form
        if not TARGET.fullmatch(parts[1]):
            return None, "bad_request"  # a bare LF in the target could smuggle a Host line past the Host==SNI check
        if not (parts[1].startswith(b"/") or (method == b"OPTIONS" and parts[1] == b"*")):
            return None, forbidden  # origin-form only: an absolute-form target could name another authority
        try:
            headers = _headers(head)
        except ValueError:
            return None, "bad_request"
        if method == b"CONNECT" or b"upgrade" in headers.get(b"connection", b"").lower() or b"upgrade" in headers:
            return None, forbidden  # contract: actor CONNECT and HTTP upgrades get 403 inside the tunnel
        if b"transfer-encoding" in headers and b"content-length" in headers:
            return None, "bad_request"  # request smuggling
        te = headers.get(b"transfer-encoding", b"absent").lower()
        if te != b"absent" and (te != b"chunked" or parts[2] != b"HTTP/1.1"):
            return None, "bad_request"  # HTTP/1.0 has no chunked framing: servers disagree on what the body is
        if te == b"absent" and not re.fullmatch(rb"[0-9]{1,15}", headers.get(b"content-length", b"0")):
            return None, "bad_request"
        name, _, aport = headers.get(b"host", b"").decode("latin-1").partition(":")
        if normalize_hostname(name) != host or (aport and aport != str(port)):
            return None, forbidden  # shortcut: one upstream per tunnel, so the authority must be the SNI host
        rules = await pep.directory.egress_policy(who.atespace, who.name, who.uid)
        rule = decide_request(rules or [], host, port)
        if rule is None:
            page = who.agent, host, port, parts[1].decode("ascii")
            found = method in (b"GET", b"HEAD") and pep.relay.was_found(*page) and pep.relay.is_fixed_page(*page)
            return (head, None) if found else (None, forbidden)  # the head is not sent: _fixed_page() writes its own
        used.update(rule)
        replace = _sets(rule)
        if replace and any(line.split(b":", 1)[0].strip().lower() in replace for line in lines[1:]):
            # the actor may have been deleted or recreated since the tunnel opened: re-check before a credential
            status = await pep.directory.status(who.atespace, who.name)
            if status is None or status.uid != who.uid or status.state not in LIVE_STATES:
                return None, "actor_not_live"
        dropped, in_address = agents_keys([rule], (k.decode("latin-1") for k in headers), parts[1].decode("ascii"))
        if in_address:
            log.info("%s/%s: a key in the address of a request to %s, where a rule sets the key: refused", who.atespace, who.name, host)
            return None, "other_key"
        out = [lines[0]]
        injecting: set[bytes] = set()
        for line in lines[1:]:
            key = line.split(b":", 1)[0].strip().lower()
            entry = replace.get(key)
            if key in injecting:
                continue
            if entry is not None:
                try:
                    value = await self._credential(entry, who, pep.directory)
                except (ValueError, LookupError, ConnectionError) as exc:
                    log.warning("%s/%s credential for %s refused: %s", who.atespace, who.name, host, exc)
                    return None, "credential"
                injected.append(value)
                injecting.add(key)
                line = entry["header"].encode() + b": " + entry.get("prefix", "").encode() + value
            elif key.decode("latin-1") in dropped:
                continue
            out.append(line)
        if injecting:  # an encoded or partial body would hide an echoed credential from redact()
            out = out[:1] + [x for x in out[1:] if x.split(b":", 1)[0].strip().lower()
                             not in (b"accept-encoding", b"grpc-accept-encoding", b"range", b"if-range")] + [b"Accept-Encoding: identity"]
        return b"\r\n".join(out) + b"\r\n\r\n", None

    async def _credential(self, entry: dict[str, Any], who: Any, directory: Any) -> bytes:
        if "token_exchange" in entry:
            return _sanitize(await self._exchange(entry["token_exchange"], who, directory))
        uri = entry.get("credential_uri")
        if not uri:
            raise LookupError("only credential_uri and token_exchange are supported (actor_jwt: not yet)")
        if self.credentials is None:
            raise LookupError("no credential provider configured")
        actor = f"spiffe://substrate-actor.local/actor/{who.atespace}/{who.name}"
        return _sanitize(await self.credentials.fetch(uri, actor))

    async def _exchange(self, tx: dict[str, Any], who: Any, directory: Any) -> bytes:
        """RFC 8693: the actor's JWT (minted by ateapi) is the subject token; the origin gets the access_token.

        shortcut: one mint + one token request per HTTP request, no cache and the JWT is not bound to the actor
        certificate; upgrade with a cache keyed by (actor uid, rule) until expires_in when the STS becomes a bottleneck.
        """
        raw_url = tx.get("token_url", "")
        url = urlsplit(raw_url)
        if not TARGET.fullmatch(raw_url.encode()):
            raise LookupError("token_url has spaces or control characters")  # it is written into the request head
        if url.scheme != "https" or not url.hostname:
            raise LookupError("token_exchange needs an https token_url")  # the JWT must not travel in clear
        src = tx.get("subject_actor_jwt")
        if src is None:
            raise LookupError("token_exchange needs subject_actor_jwt")
        jwt = await directory.mint_actor_jwt(who.atespace, who.name, src.get("audiences", []),
                                             int(src.get("expiration_seconds", 0)))
        form = [("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange"), ("subject_token", jwt),
                ("subject_token_type", "urn:ietf:params:oauth:token-type:jwt")]
        form += [("resource", r) for r in tx.get("resources", [])] + [("audience", a) for a in tx.get("audiences", [])]
        if tx.get("scopes"):
            form.append(("scope", " ".join(tx["scopes"])))
        if tx.get("requested_token_type"):
            form.append(("requested_token_type", tx["requested_token_type"]))
        form += [(e.get("key", ""), e.get("value", "")) for e in tx.get("additional_parameters", [])]
        try:
            status, body = await asyncio.wait_for(self._post_form(url, urlencode(form)), UPSTREAM_TIMEOUT)
            token = json.loads(body)["access_token"]
        except (OSError, ValueError, KeyError, TypeError, IndexError) as exc:  # network, TLS, bad JSON, no access_token
            raise LookupError(f"token exchange with {url.hostname} failed: {type(exc).__name__}") from exc
        if status != 200 or not isinstance(token, str):
            raise LookupError(f"token exchange with {url.hostname} refused: HTTP {status}")
        return token.encode()

    async def _post_form(self, url: Any, body: str) -> tuple[int, bytes]:
        """One POST (HTTP/1.0: no chunked reply, read to EOF, no redirects) to an address the PEP may dial.

        The name is resolved here, vetted with the same rule as the actors' egress (never loopback, link-local,
        unspecified) and the vetted IP is the one dialled; the certificate is still checked against the name.
        """
        port = url.port or 443
        infos = await asyncio.get_running_loop().getaddrinfo(url.hostname, port, type=socket.SOCK_STREAM)
        addrs = [i[4][0] for i in infos if not self.never_dial(i[4][0])]
        err: OSError = ConnectionError(f"{url.hostname} resolves only to addresses the PEP never dials")
        for addr in addrs:
            try:
                r, w = await asyncio.open_connection(addr, port, ssl=self.upstream_ctx, server_hostname=url.hostname)
                break
            except OSError as exc:
                err = exc
        else:
            raise err
        data = body.encode()
        head = (f"POST {url.path or '/'}{'?' + url.query if url.query else ''} HTTP/1.0\r\nHost: {url.netloc.rpartition('@')[2]}\r\n"
                f"Content-Type: application/x-www-form-urlencoded\r\nAccept: application/json\r\n"
                f"Content-Length: {len(data)}\r\n\r\n").encode()
        try:
            w.write(head + data)
            await w.drain()
            raw = b""
            while len(raw) <= TOKEN_RESPONSE_MAX and (chunk := await r.read(65536)):
                raw += chunk
        finally:
            w.close()
        status_line, _, rest = raw.partition(b"\r\n")
        return int(status_line.split(b" ", 2)[1]), rest.partition(b"\r\n\r\n")[2]  # oversize: truncated, JSON fails

    async def _open(self, pep: Any, who: Any, host: str, port: int, source: str, conn: str, fixed_page: bool = False, h2: bool = False, quiet: bool = False):
        """TLS to the origin through the core relay (gate, address check, sensor) over a socketpair: (streams, relay task),
        or (answer for the actor, None). `h2`: the origin may speak HTTP/2, which cannot be seen in the streams. `quiet`: see Relay.admit()."""
        a, b = socket.socketpair()
        ra, wa = await asyncio.open_connection(sock=a)
        answer = BAD_GATEWAY

        async def on_refusal(text: str) -> None:
            nonlocal answer
            answer = page(text)
            wa.close()

        admit = asyncio.create_task(pep.relay.admit(ra, wa, host, port, agent=who.agent, source=source,
                                                    established=True, on_refusal=on_refusal, conn_id=conn, fixed_page=fixed_page,
                                                    reads_requests=True, quiet=quiet))
        try:
            up = await asyncio.wait_for(
                asyncio.open_connection(sock=b, ssl=self.upstream_h2 if h2 else self.upstream_ctx, server_hostname=host), UPSTREAM_TIMEOUT)
        except (OSError, ssl.SSLError, TimeoutError) as exc:
            log.info("%s %s upstream TLS failed (refused by the relay or origin): %s", conn, host, exc)
            b.close()
            await asyncio.gather(admit, return_exceptions=True)
            return answer, None
        if up[1].get_extra_info("ssl_object").selected_alpn_protocol() == "h2":
            up, spoken = await http2.origin(up, lambda count: pep.relay.small_records(who.agent, count, host, conn=conn))
            admit = asyncio.gather(admit, spoken, return_exceptions=True)
        return up, admit

    async def refuse(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, who: str, host: str, prefix: bytes, text: str,
                     small_records: Callable[[int], float], place: Callable[[], contextlib.AbstractAsyncContextManager[bool]]) -> None:
        """Answers a refused connection with a page that says so, instead of dropping it.

        Also for `tls_passthrough` hosts: the actor sees the gateway's certificate, never the host's. Its request is read, thrown away
        and neither logged nor sent on. A client that does not trust the MITM CA sees a certificate error instead.
        """
        told = False

        async def say(tls: BioTLS | Line, _: int = 0) -> None:
            nonlocal told
            if await HttpReader(tls, small_records).head() is not None:
                told = True
                await _last_answer(tls, page(text))

        try:
            async with asyncio.timeout(UPSTREAM_TIMEOUT):
                tls = BioTLS(self.ca.context(who, host), reader, writer, prefix)
                await tls.handshake()
                await (Front(tls, say, small_records, place).run() if tls.obj.selected_alpn_protocol() == "h2" else say(tls))
        except (ssl.SSLError, ConnectionError, TimeoutError, ValueError) as exc:
            if not told:  # a connection in HTTP/2 goes on after an answer
                log.info("%s the refusal could not be explained: %s", host, exc)
        finally:
            writer.close()

    @staticmethod
    async def _answered(pipe: asyncio.Task, tls: BioTLS | Line, had: int) -> None:
        """Waits for the answer to the last request, which was written when the agent had got `had` bytes. An origin keeps the connection open after its
        answer: a quarter of a second of silence is the end of it. Before the answer it may think for five seconds."""
        for _ in range(20):
            before = tls.wrote
            if (await asyncio.wait([pipe], timeout=0.25))[0] or had != tls.wrote == before:
                return

    @staticmethod
    async def _pipe_back(up: tuple[asyncio.StreamReader, asyncio.StreamWriter], tls: BioTLS | Line, injected: set[bytes], found: Callable[[str], None] | None = None,
                         packages: list[Callable[[bytes], Any]] = [],  # noqa: B006   (read live)
                         cut_off: Callable[[], Awaitable[bool]] | None = None, lists: list[Callable[[bytes], Awaitable[bool]]] = []) -> None:  # noqa: B006
        held, sent = b"", 0  # tail that may be the start of a secret split across reads
        line = b""  # the event of a model's answer that has not ended yet
        try:
            while data := await up[0].read(65536):
                if lists and await (hears := lists[0])(data) and lists == [hears]:  # not that of the next request
                    lists.clear()
                async with packages.pop(0)(data) if packages else contextlib.nullcontext(data) as data:
                    if found is not None:  # before the agent has them: it may ask at once
                        line += data
                        if EVENT_END.search(data):  # not with every piece: one event can have many
                            pages, line = found_pages(line)
                            for url in pages:
                                found(url)
                        elif len(line) > EVENT_MAX:
                            line = b""
                    out, held, sent = redact(held + data, injected, sent)
                    if out:
                        await tls.write(out)
            if len(held) > sent:
                await tls.write(redact(held, injected, sent, last=True)[0])
            if not (cut_off is not None and await cut_off()) and said_goodbye(up[1]):
                await tls.goodbye()
        finally:
            try:
                if cut_off is not None and await cut_off():
                    await asyncio.sleep(DRAIN_TIMEOUT)  # the agent has the answer, and closes; serve() reads what it still sends
            finally:
                tls.w.close()  # origin closed (or was cut): end the actor's connection too


def said_goodbye(w: asyncio.StreamWriter) -> bool:
    """Whether what the server sent ended as TLS says it must. If not, and the answer had no length, part of it may be missing: the client should know."""
    if (tls := w.get_extra_info("ssl_object")) is None:
        return True  # http2.origin(): what it says has a length
    try:
        tls.read(1)
    except ssl.SSLZeroReturnError:
        return True
    except ssl.SSLError:
        pass
    return False


def found_pages(data: bytes) -> tuple[list[str], bytes]:
    """From what has arrived of a model provider's answers: the addresses that its own web search returned, and the rest, which is no whole line
    yet. An event is one line of JSON. What the model writes, and what it repeats of the agent's, are strings in there: they cannot pass for one.
    shortcut: streamed answers only, which is what Claude Code asks for, with lines that end in \\n, which is what Anthropic sends; upgrade when either changes."""
    *lines, rest = EVENT_END.split(BETWEEN_CHUNKS.sub(b"", data))
    pages = []
    for line in lines:
        if line.startswith(b"data:") and b'"web_search_tool_result"' in line:
            try:
                block = json.loads(line[5:])["content_block"]
                if block["type"] == "web_search_tool_result":
                    pages += [str(result["url"]) for result in block["content"]]
            except (ValueError, KeyError, TypeError):
                continue  # another event, or the search's error
    return pages, rest


def named_pages(answer: bytearray) -> list[str]:
    """From what PyPI or npm answers about a package: the pages that it names as its own. Only these fields: anybody's text is in the others."""
    head, _, body = answer.partition(b"\r\n\r\n")
    if not head.startswith(b"HTTP/1.1 200 "):
        return []
    try:
        if re.search(rb"(?i)\r\ntransfer-encoding:", head):
            body = unchunked(body)
        if re.search(rb"(?i)\r\ncontent-encoding:[ \t]*gzip", head):
            body = zlib.decompressobj(31).decompress(body, FIXED_PAGE_MAX)
        if sum(map(body.count, (b"{", b"[", b","))) > MAX_PARTS:
            return []
        about = json.loads(body)
        info = about.get("info") or {}
        named = [about.get("homepage"), info.get("home_page"), info.get("docs_url"), *(info.get("project_urls") or {}).values()]
    except (ValueError, AttributeError, RecursionError, zlib.error):
        return []
    return [page for page in named if isinstance(page, str)][:NAMED_EACH]


def _about_a_package(head: bytes, host: str) -> bool:
    """Whether the answer to this request, as the gateway writes it, names a package's pages. npm's short form for installing has none."""
    method, target, headers = _request(head)
    return method == "GET" and host in LOOKUPS and LOOKUPS[host].fullmatch(target) is not None and "install" not in headers["accept"]


def _is_whole(answer: bytearray) -> bool:
    """Whether all of this answer is here, if it says where it ends. What does not look like an answer is as whole as it will be."""
    if len(answer) < 7 and b"HTTP/1.".startswith(answer):  # it has only begun
        return False
    if not answer.startswith(b"HTTP/1.") or (end := answer.find(b"\r\n\r\n") + 4) < 4:
        return not answer.startswith(b"HTTP/1.")
    if length := re.search(rb"(?i)\r\ncontent-length:[ \t]*(\d{1,15})[ \t]*\r", answer[:end]):
        return len(answer) >= end + int(length[1])
    return re.search(rb"(?i)\r\ntransfer-encoding:", answer[:end]) is not None and answer.endswith(b"\r\n0\r\n\r\n")


def _final(answer: bytearray) -> None:
    """Takes out what a server says before its answer (`103 Early Hints`)."""
    while early := re.match(rb"HTTP/1\.1 1\d\d (?s:.*?)\r\n\r\n", answer):
        del answer[:early.end()]


async def _one_answer(r: asyncio.StreamReader) -> AsyncIterator[bytes]:
    """The answer to a GET, up to where it says that it ends: some sites keep the connection open whatever they are told. First its head, which says that
    this connection ends here, then the rest as it comes."""
    head = b"HTTP/1.1 100 "
    while re.match(rb"HTTP/1\.1 1\d\d ", head):
        head = await r.readuntil(b"\r\n\r\n")
    chunked, length = re.search(rb"(?i)\r\ntransfer-encoding:[^\r]*chunked", head), re.search(rb"(?i)\r\ncontent-length:[ \t]*(\d+)", head)
    yield re.sub(rb"(?i)\r\n(?:connection|keep-alive):[^\r]*", b"", head)[:-2] + b"Connection: close\r\n\r\n"
    left = 0 if re.match(rb"HTTP/1\.[01] [23]04 ", head) else math.inf if chunked or not length else int(length[1])
    if left and chunked:
        async for data in _chunks(r):
            yield data
        return
    while left > 0 and (data := await r.read(int(min(left, 65536)))):
        yield data
        left -= len(data)


async def _chunks(r: asyncio.StreamReader) -> AsyncIterator[bytes]:
    """A body in chunks as it comes, up to its end. Not chunk by chunk: a site can send millions of them, of one byte each."""
    rest, left = b"", 0  # `left`: what is still to come of a chunk, and of the line break behind it
    while data := await r.read(65536):
        rest += data
        at = min(left, len(rest))
        left -= at
        while at < len(rest):
            if line := CHUNK_LINE.match(rest, at):
                if size := int(line[1], 16):
                    to = line.end() + size + 2
                    at, left = min(to, len(rest)), max(0, to - len(rest))
                    continue
                if end := TRAILERS.match(rest, line.end()):
                    yield rest[:end.end()]
                    return
            elif rest.find(b"\r\n", at) >= 0:
                raise ValueError("not the size of a chunk")
            if len(rest) - at > HEAD_LIMIT:
                raise ValueError("a line without an end")
            break
        if at:
            yield rest[:at]
            rest = rest[at:]
    if rest:
        yield rest


async def _last_answer(tls: BioTLS | Line, answer: bytes) -> None:
    """Writes the last answer of a connection, then reads what the client is still sending: closing with unread data would reset the
    connection, and the client could lose the answer."""
    await tls.write(answer)
    try:
        async with asyncio.timeout(DRAIN_TIMEOUT):
            left = DRAIN_LIMIT
            while left > 0 and (data := await tls.read()):
                left -= len(data)
    except (TimeoutError, ConnectionError, ssl.SSLError):
        pass


def _request(head: bytes) -> tuple[str, str, dict[str, str]]:
    method, target = head.split(b" ", 2)[:2]
    return method.decode(), target.decode("latin-1"), {k.decode("latin-1"): v.decode("latin-1") for k, v in _headers(head).items()}


def _with_length(head: bytes, body: bytes) -> bytes:
    """The head for this body, whatever it said about its length before."""
    return b"\r\n".join([*(line for line in head[:-4].split(b"\r\n") if not BODY_HEADERS.match(line)), b"Content-Length: %d" % len(body)]) + b"\r\n\r\n"


def _json_to_read(head: bytes) -> int:
    """How much of this request has to be read to see whether it calls a tool of an MCP server. 0: it is no JSON, or more than any message of a model, and does not look like one either."""
    method, _, sent = _request(head)
    if method != "POST" or not sent.get("content-type", "").lower().startswith("application/json"):
        return 0
    length = MAX_BODY if "transfer-encoding" in sent else int(sent.get("content-length", "0"))
    return min(length, MAX_BODY) if length <= tool_door.MESSAGE_MAX or "text/event-stream" in sent.get("accept", "").lower() else 0


SAYS_ITS_END = re.compile(rb"(?i)\r\n(?:content-length:[ \t]*\d{1,15}[ \t]*(?:\r|\Z)|transfer-encoding:)")
BLANK_LINE = re.compile(rb"(?:\r\n|\n|\r(?!\n)){2}")  # the end of an event: each of the three ends a line
UNREADABLE = object()
WORDLESS = ("ping", "notifications/progress", "notifications/tools/list_changed", "notifications/resources/list_changed", "notifications/prompts/list_changed", "roots/list")


def messages(answer: bytes) -> Iterator[Any]:
    """What has come so far of an MCP server's answer in HTTP: one message in JSON, or those in the events of a stream. None for each part that is empty or not whole yet,
    UNREADABLE for one that is whole and no JSON: a client may see something in it. Whatever the status is, because the clients take a message with 201 too, and an error with 400."""
    head, _, body = answer.partition(b"\r\n\r\n")
    if re.search(rb"(?i)\r\ncontent-encoding:(?![ \t]*identity[ \t]*(?:\r|\Z))", head):
        return
    stream = re.search(rb"(?i)\r\ncontent-type:[ \t]*text/event-stream", head)
    over = _is_whole(bytearray(answer)) or not (stream or SAYS_ITS_END.search(head))
    if re.search(rb"(?i)\r\ntransfer-encoding:", head):
        try:
            body, over = unchunked(body), True
        except ValueError:
            try:
                body, over = unchunked(body, partly=True), False  # the last chunk is not here yet
            except ValueError:  # no chunks, or written so that only some clients take them for that
                yield UNREADABLE
                return
    if sum(map(body.count, (b"{", b"[", b","))) > MAX_PARTS:
        return
    parts = [b"\n".join(re.findall(rb"(?:\A|[\r\n])data: ?([^\r\n]*)", event)) for event in BLANK_LINE.split(body.removeprefix(codecs.BOM_UTF8))] if stream else [body]
    for left, said in zip(range(len(parts))[::-1], parts):
        try:
            yield json.loads(said.decode(errors="replace"))  # as the clients do: a byte that is no UTF-8 hides nothing from them
        except (ValueError, RecursionError):
            yield UNREADABLE if said.strip() and (left or over) else None


def one_text(answer: bytes, number: Any) -> tuple[str, Any, bool] | None:
    """The text of the answer to the call with this number, if it has one text and nothing else: (the text, the same as a value in `structuredContent` or None, whether the tool
    says that it failed). The second is what FastMCP writes beside each text or number. shortcut: more than one text, or a structure of its own, is None; upgrade when a server that
    somebody uses does so."""
    said = next((m["result"] for m in messages(answer) if isinstance(m, dict) and m.get("id") == number and isinstance(m.get("result"), dict)), {})
    match said.get("content"):
        case [{"type": "text", "text": str(text)}]:
            match said.get("structuredContent"):
                case None:
                    return text, None, said.get("isError") is True
                case {"result": str() | bool() | int() | float() as value, **rest} if not rest and text == (value if isinstance(value, str) else json.dumps(value)):
                    return text, value, said.get("isError") is True
    return None


def speaks_aside(answer: bytes) -> bool:
    """Whether a server says something in its answer that is no answer: a line for the log, a question, a text that is no message of the protocol. The numbers of a progress are no text.
    With 202 and 401 many servers send a line of their own (`Accepted`, `invalid_token`). The first is shown to nobody, the second comes before the server has looked at the question."""
    head, _, body = answer.partition(b"\r\n\r\n")
    if re.search(rb"(?i)\r\ncontent-encoding:(?![ \t]*identity[ \t]*(?:\r|\Z))", head) or sum(map(body.count, (b"{", b"[", b","))) > MAX_PARTS:
        return True
    own_line = re.match(rb"HTTP/1\.[01] (?:202|401) ", head) and len(body) <= 1000
    for said in messages(answer):
        for m in said if isinstance(said, list) else [said]:
            if isinstance(m, dict) and "method" in m:
                params = m.get("params") or {}
                if m["method"] not in WORDLESS or not m.keys() <= {"jsonrpc", "id", "method", "params"} or not isinstance(params, dict) or not params.keys() <= {"progressToken", "progress", "total"}:
                    return True
                if any(not isinstance(value, int | float | None) and not (isinstance(value, str) and re.fullmatch(r"[\w.:-]{1,64}", value)) for value in params.values()):
                    return True
            elif m and not own_line and not (isinstance(m, dict) and "jsonrpc" in m and m.keys() <= {"jsonrpc", "id", "result", "error"}):
                return True
    return False


def offered_tools(answer: bytes) -> list[Any] | None:
    """The tools in what has come so far of the answer to `tools/list`. None: no list yet."""
    return next((m["result"]["tools"] for m in messages(answer) if isinstance(m, dict) and isinstance(m.get("result"), dict) and isinstance(m["result"].get("tools"), list)), None)


def _in_plain(head: bytes) -> bytes:
    """The head of a request whose answer the gateway has to read. Without that header servers do not compress, and a line of the gateway's would come out of the agent's budget."""
    return re.sub(rb"(?i)\r\naccept-encoding:[^\r]*", b"\r\nAccept-Encoding: identity", head)


def _message_to_tools(head: bytes) -> int:
    """How long the body is, if this looks like a message to an MCP server: its clients have to accept both kinds of answer. 0: it does not, or it is too long to look into."""
    method, _, sent = _request(head)
    accept, length = sent.get("accept", "").lower(), int(sent.get("content-length", "0"))
    return length if (method == "POST" and "expect" not in sent and sent.get("content-type", "").lower().startswith("application/json")
                      and "application/json" in accept and "text/event-stream" in accept and length <= tool_door.MESSAGE_MAX) else 0


def _only_reads(head: bytes, doors: Iterable[str]) -> bool:
    """Whether this request is no message to one of the MCP servers of its host. Some servers look at no method and take a message with a GET, or take every address
    that begins with theirs: a `git fetch` has to be elsewhere."""
    method, target, headers = _request(head)
    if not may_write((), method, target, headers):
        return False
    if method == "POST":
        return not (readings(target.partition("?")[0]) or [""])[-1].lower().startswith(tuple(f"{door}/".lower() for door in doors))
    return headers.get("content-length", "0") == "0" and "transfer-encoding" not in headers


def _asks_for_stream(head: bytes, doors: dict[str, tool_door.Tools]) -> bool:
    """Whether this asks an MCP server with `reads` for the stream on which it can speak without being asked."""
    method, target, headers = _request(head)
    tools = doors.get(one_spelling(target.partition("?")[0]).rstrip("/"))
    return method == "GET" and tools is not None and tools.reads is not None and "text/event-stream" in headers.get("accept", "").lower()


def _read_head(head: bytes, authority: str) -> bytes | None:
    """For a `read_only` host: the head as the gateway writes it, or None if the request is more than a read.

    Only whoever runs the host sees the address that is read. But PyPI publishes every download, with its path as it was sent and strings out
    of pip's User-Agent. So an address has one spelling, nothing in the headers is the agent's text, and no key is added."""
    method, target, headers = _request(head)
    host = authority.partition(":")[0]
    target = one_spelling(target)
    if host == "github.com":
        target = target.lower()  # only names of owners and repositories pass there: `EvIl` is `evil`
    sent = _headers(head)
    fetch = method == "POST"  # `git fetch`; may_write() has looked at the address and the type
    if method not in ("GET", "HEAD", "POST") or not may_write((), method, target, headers):
        return None
    if any(name.fullmatch(host) and not part.fullmatch(target) for name, part, _ in PARTS):
        return None
    if not fetch and (b"transfer-encoding" in sent or int(sent.get(b"content-length", b"0"))):
        return None
    version = head.split(b"\r\n", 1)[0].rsplit(b" ", 1)[1]
    out = [f"{method} {target} ".encode("latin-1") + version, b"Host: " + authority.encode(), OUR_NAME,
           b"Accept: " + next((full for word, full in ACCEPTS if word in sent.get(b"accept", b"")), b"*/*"),
           b"Accept-Encoding: " + (b"gzip" if b"gzip" in sent.get(b"accept-encoding", b"") else b"identity")]
    if sent.get(b"git-protocol") == b"version=2":
        out.append(b"Git-Protocol: version=2")
    if fetch:
        out.append(b"Content-Type: application/x-git-upload-pack-request")  # its length and its body: _git_question()
    return b"\r\n".join(out) + b"\r\n\r\n"


def _sets(rule: dict[str, Any]) -> dict[bytes, dict[str, Any]]:
    """The headers that a rule sets, by their names in lower case."""
    return {e["header"].lower().encode(): e for e in rule.get("effects", {}).get("replace_headers", [])}


def _wire_size(n: int) -> int:
    """What n bytes that are written at once take from the budget: they leave in TLS records of at most 16 KiB with 22 bytes around each. (TLS 1.2 has 7
    more: a number that the gateway's TLS chooses.)"""
    return n + 22 * -(-n // 16384)


def _field(line: bytes) -> tuple[bytes, bytes]:
    """(lower-case name, value) of a header or trailer line; ValueError on shapes proxies and origins can parse differently:
    no colon, obs-fold (leading space), space before the colon, control characters (bare CR or LF, NUL)."""
    name, sep, value = line.partition(b":")
    if not sep or not TOKEN.fullmatch(name) or CONTROL.search(value):
        raise ValueError("malformed header line")
    return name.lower(), value.strip()


def _headers(head: bytes) -> dict[bytes, bytes]:
    """Header map (lower-case names) of a request head. Of two with one name some servers take the first, some the last: they count with both values."""
    out: dict[bytes, bytes] = {}
    for line in head[:-4].split(b"\r\n")[1:]:
        key, value = _field(line)
        if key in out and (key in SINGLE or key.startswith(b"mcp-")):
            raise ValueError(f"duplicate {key.decode()}")
        out[key] = out[key] + b", " + value if key in out else value
    return out
