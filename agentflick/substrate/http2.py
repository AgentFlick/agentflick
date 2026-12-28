"""HTTP/2 for agents that speak nothing else, as every gRPC library.

    agent ─HTTP/2─▶ Front ─for each request: a line, in HTTP/1.1─▶ Mitm._requests() ─HTTP/1.1─▶ Origin ─HTTP/2─▶ server

What judges requests knows HTTP/1.1, where one follows the other on a connection, and it stays the only thing that does: each stream of the agent's becomes a
request on a connection inside the gateway, and what leaves is written anew from what was judged. So no frame of the agent's reaches a server. A client that
speaks both gets HTTP/1.1 (MitmCA.context), and a server that speaks no HTTP/2 is asked in HTTP/1.1.
"""

from __future__ import annotations

import asyncio
import contextlib
import itertools
import logging
import math
import re
import socket
import struct
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import AbstractAsyncContextManager
from functools import partial
from typing import Any
from urllib.parse import quote

from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.errors import ErrorCodes
from h2.events import (DataReceived, InformationalResponseReceived, RemoteSettingsChanged, RequestReceived, ResponseReceived, StreamEnded, StreamReset,
                       TrailersReceived, WindowUpdated)
from h2.exceptions import H2Error, ProtocolError
from h2.settings import SettingCodes, Settings
from hpack import HPACKDecodingError

log = logging.getLogger("agentflick.substrate.http2")

Fields = list[tuple[bytes, bytes]]
Streams = tuple[asyncio.StreamReader, asyncio.StreamWriter]

HEAD_LIMIT, HEAD_LINES = 64 * 1024, 256  # Envoy and Apache take 100 lines unless told otherwise
CHUNK_LINE, TRAILERS = re.compile(rb"([0-9A-Fa-f]{1,16})[ \t]*(?:;[^\r\n]*)?\r\n"), re.compile(rb"(?:[^\r\n]+\r\n)*\r\n")  # of a site's answer
TOKEN = re.compile(rb"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")  # RFC 9110 field-name / method
CONTROL = re.compile(rb"[\x00-\x08\x0a-\x1f\x7f]")  # never in a field value (RFC 9110); a tab is
STATUS = re.compile(rb"HTTP/1\.([01]) ([1-5]\d\d)(?: .*)?")
GRPC = re.compile(rb"(?i)application/grpc(?:[+;].*)?")
HOP = {b"connection", b"keep-alive", b"proxy-connection", b"transfer-encoding", b"upgrade", b"te"}  # about one connection, not about the message
STREAMS, FRAME_MAX = 100, 16 * 1024  # what the other side may do: requests at the same time on a connection, bytes in a frame
WINDOW, SERVERS_WINDOW = 64 * 1024 - 1, 256 * 1024  # bytes that may wait in memory for their reader: of one request, and of one answer, as the server may be far away
# What the library's work costs, in small records of 7 us (Relay.small_records), besides one for each small frame and for every two fields of a head: a request from its begin to its end, or an
# answer before the answer, as there is no other end to these two; and a connection that breaks the rules.
REQUEST_COST, BROKEN_COST = 15, 500
HEAD_BYTES, SETTINGS_BYTES, CHUNKS = 40, 256, 5  # and what costs as much as one: so many bytes of a head, which may be in Huffman's code, or of settings; so many chunks of an answer
UNREAD_MAX = 2000                # such costs of a side that takes none of the answers to what it says
INTERIM_MAX = 10                 # answers like `100 Continue` that may wait for their reader; ten times as many may come to one request
TABLE = 4096                     # bytes of the heads before this one that a head may refer to. More is offered by most, and would be memory
TABLE_SIZES = re.compile(rb"(?:[\x20-\x3e]|\x3f[\x80-\xff]*[\x00-\x7f]){3}")  # a head that begins by changing that: twice is enough (RFC 7541, 4.2)
SETTINGS = frozenset(map(int, SettingCodes))
IDLE = 30.0                      # seconds that a line, and with it a connection to the server, waits for the next request
SAID_MAX = 2000                  # bytes of a refusal: gRPC's clients take 8 KB of head
# What gRPC's clients make of an answer that is none of gRPC's (doc/http-grpc-status-mapping.md). They leave out what it says: here it is `grpc-message`.
GRPC_STATUS = {400: 13, 401: 16, 403: 7, 404: 12, 429: 14, 502: 14, 503: 14, 504: 14}
BUSY = "This agent has too many connections and requests open at the same time. This is no refusal of the request: make it again when others are over."
NO_ANSWER = "The server of this host closed the connection without an answer. This is a network fault, not a refusal."
BROKE_OFF = "The connection to this host broke off in the middle of the answer. This is a network fault, not a refusal."


class Line:
    """The inner end of a line, in place of the agent's own connection (mitm.BioTLS)."""

    h2 = True

    def __init__(self, r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        self.r, self.w = r, w
        self.wrote, self.whole, self.why = 0, False, ""

    async def read(self) -> bytes:
        return await self.r.read(65536)

    async def write(self, data: bytes) -> None:
        if self.why or self.w.is_closing():
            raise ConnectionResetError("nobody waits for this answer any more")
        self.wrote += len(data)
        self.w.write(data)
        await self.w.drain()

    async def goodbye(self) -> None:
        self.whole = True

    def cut(self, why: str) -> None:
        """Ends an answer in its middle. HTTP/1.1 has no word for that, but gRPC has."""
        self.why = why
        with contextlib.suppress(OSError):
            self.w.write_eof()


class Text:
    """Reads what the other end of a line writes: heads, and bodies in pieces as they come."""

    def __init__(self, r: asyncio.StreamReader, charge: Callable[[int], float] = lambda count: 0.0) -> None:
        self.r, self.charge, self.buf, self.got, self._left = r, charge, bytearray(), 0, 0
        self.whole, self.trailers = False, Fields()  # of the last body

    async def _more(self) -> bool:
        data = await self.r.read(65536)
        self.buf += data
        self.got += len(data)
        return bool(data)

    async def end(self) -> None:
        """Until the other end hangs up. What comes before that is kept."""
        while await self._more():
            pass

    async def head(self) -> tuple[bytes, Fields] | None:
        """Its first line, and those of its fields that HTTP/2 can say too. None: nothing more comes."""
        while (end := self.buf.find(b"\r\n\r\n")) < 0:
            if len(self.buf) > HEAD_LIMIT:
                raise ValueError("a head of so many bytes")
            if not await self._more():
                return None
        first, *lines = bytes(self.buf[:end]).split(b"\r\n")
        if len(lines) > HEAD_LINES:
            raise ValueError("a head of so many lines")
        del self.buf[:end + 4]
        return first, _fields(lines)

    async def body(self, left: float | None) -> AsyncIterator[bytes]:
        """`left`: its length. None: it is in chunks. Infinite: it ends with the connection. Afterwards `whole` says whether all of it has come."""
        self.whole, self.trailers, self._left = False, [], 0
        while left is None:
            data, chunks = self._unchunked()
            if data:
                yield data
            if chunks > CHUNKS:
                await asyncio.sleep(self.charge(chunks // CHUNKS))
            if self.whole:
                return
            if len(self.buf) > HEAD_LIMIT:
                raise ValueError("a line without an end")
            if not await self._more():
                return
        while left > 0:
            if not self.buf and not await self._more():
                self.whole = left == math.inf
                return
            data = bytes(self.buf[:int(min(left, len(self.buf)))])
            del self.buf[:len(data)]
            left -= len(data)
            yield data
        self.whole = True

    def _unchunked(self) -> tuple[bytes, int]:
        """What is here of a body in chunks, all of them together, and how many these were: a server can send millions, of one byte each."""
        out, at, chunks = bytearray(), 0, 0
        while at < len(self.buf) and not self.whole:
            if self._left:  # of a chunk, and of the line break behind it
                step = min(self._left, len(self.buf) - at)
                out += self.buf[at:at + min(step, max(0, self._left - 2))]
                at, self._left = at + step, self._left - step
            elif line := CHUNK_LINE.match(self.buf, at):
                if size := int(line[1], 16):
                    at, self._left, chunks = line.end(), size + 2, chunks + 1
                elif last := TRAILERS.match(self.buf, line.end()):
                    at, self.whole, self.trailers = last.end(), True, _passes(_fields(last[0].split(b"\r\n")))
                else:
                    break
            elif self.buf.find(b"\r\n", at) >= 0:
                raise ValueError("not the size of a chunk")
            else:
                break
        del self.buf[:at]
        return bytes(out), chunks


class Stream:
    """What has come on one stream."""

    def __init__(self) -> None:
        self.data, self.owed = bytearray(), 0  # and how much of the window it has used up
        self.heads: list[tuple[int, Fields]] = []  # a server's
        self.trailers, self.over, self.broken = Fields(), False, False
        self.news = asyncio.Event()

    async def until(self, there: Callable[[], Any]) -> None:
        """Until it is there, or nothing more comes."""
        while not (there() or self.over or self.broken):
            self.news.clear()
            await self.news.wait()

    async def pieces(self, took: Callable[[int], None]) -> AsyncIterator[bytes]:
        """The data as it comes. When a piece has gone on, the sender may send as much again: `took`."""
        while True:
            await self.until(lambda: self.owed)
            if not (owed := self.owed):
                return
            data, self.data = bytes(self.data), bytearray()
            yield data
            self.owed -= owed
            took(owed)


class Side:
    """What both ends of HTTP/2 have in common. The library knows the protocol; this moves the bytes, and lets nobody cause work without end."""

    def __init__(self, client: bool, read: Callable[[], Awaitable[bytes]], write: Callable[[bytes], Awaitable[None]], charge: Callable[[int], float],
                 window: int, streams: int) -> None:
        # The library does not check what is sent: an exception in the middle of a head would leave both sides with different tables, and every head after it would say something else.
        self.h2 = H2Connection(H2Configuration(client_side=client, header_encoding=None, validate_outbound_headers=False))
        self.h2.local_settings = Settings(client=client, initial_values={
            SettingCodes.ENABLE_PUSH: 0, SettingCodes.MAX_CONCURRENT_STREAMS: streams, SettingCodes.INITIAL_WINDOW_SIZE: window, SettingCodes.MAX_HEADER_LIST_SIZE: HEAD_LIMIT})
        self.h2.encoder.encode = partial(self.h2.encoder.encode, huffman=False)  # Huffman's code: the time for it grows with the square of a field's length
        self.h2.decoder.decode = partial(_decoded, self.h2.decoder.decode)
        self.read, self.write, self.charge = read, write, charge
        self.streams: dict[int, Stream] = {}
        self._in, self._preface, self._head = bytearray(), 0 if client else 24, 0  # a client's first bytes are no frame
        self._out, self._over = bytearray(), False
        self._flusher: asyncio.Task[None] | None = None
        self._room = asyncio.Event()
        self.h2.initiate_connection()
        self.h2.increment_flow_control_window(window * streams - 65535)  # so that a stream whose data waits holds up no other one

    async def run(self) -> None:
        """Until the other side ends the connection. ConnectionError: it broke the rules, and has been told so."""
        unread = 0
        self.flush_soon()
        try:
            while data := await self.read():
                while wait := self.charge(0):  # what the agent's other connections have just cost too: each of them can bring a hundred requests at the same moment
                    await asyncio.sleep(wait)
                cost = 0
                try:
                    frames, cost = self._frames(data)
                    for event in self.h2.receive_data(frames):
                        cost += self._event(event)
                except H2Error as exc:
                    self.charge(BROKEN_COST)
                    with contextlib.suppress(OSError):  # also a TimeoutError
                        await asyncio.wait_for(self.flush(), 1)
                    raise ConnectionError(f"not HTTP/2 as it should be: {type(exc).__name__}") from exc  # its text can have a header in it
                unread = unread + cost if self._flusher is not None and not self._flusher.done() else 0
                self.flush_soon()  # not awaited: each side could wait for the other one to read
                if unread > UNREAD_MAX or len(self.streams) > STREAMS:  # more than may be open: some have ended for the library, but the answers to them are still here
                    await self.flush()
                await asyncio.sleep(self.charge(cost))  # also 0: then the others have a turn
        finally:
            self._over = True
            self._room.set()
            if self._flusher is not None:
                self._flusher.cancel()

    def _frames(self, data: bytes) -> tuple[bytes, int]:
        """The frames that are whole now, and what they cost. The library does not get all of them. After GOAWAY it would neither take nor send anything, but what has begun may still
        end. A kind that neither knows is to be left out (RFC 9113, 4.1). And of SETTINGS it would keep all that was ever said."""
        self._in += data
        out, cost, at = bytearray(), 0, 0
        if self._preface and len(self._in) >= self._preface:
            out += self._in[:self._preface]
            at, self._preface = self._preface, 0
        while not self._preface and len(self._in) >= at + 9:
            size, kind, flags = int.from_bytes(self._in[at:at + 3]), self._in[at + 3], self._in[at + 4]
            head = self._head + size + 1 if kind in (1, 9) else 0  # HEADERS, and as many CONTINUATIONs as the sender likes
            if size > FRAME_MAX or head > HEAD_LIMIT or self._head and kind != 9:
                self.h2.close_connection(ErrorCodes.FRAME_SIZE_ERROR if size > FRAME_MAX else ErrorCodes.ENHANCE_YOUR_CALM if head > HEAD_LIMIT else ErrorCodes.PROTOCOL_ERROR)
                raise ProtocolError("a frame or a head of so many bytes, or something else in the middle of a head")
            if len(self._in) < (end := at + 9 + size):
                break
            cost += (size < 1024) + (size // HEAD_BYTES if head else size // SETTINGS_BYTES if kind == 4 else 0)
            if kind == 7:
                self.leaves(int.from_bytes(self._in[at + 9:at + 13]) & 0x7FFFFFFF)
            elif kind == 4 and size % 6 == 0:
                said = {code: value for code, value in struct.iter_unpack(">HL", self._in[at + 9:end]) if code in SETTINGS}
                if said.get(SettingCodes.HEADER_TABLE_SIZE, 0) > TABLE:  # this side need not use all of it
                    said[SettingCodes.HEADER_TABLE_SIZE] = TABLE
                out += (6 * len(said)).to_bytes(3) + self._in[at + 3:at + 9] + b"".join(struct.pack(">HL", *item) for item in said.items())
            elif kind < 10:
                out += self._in[at:end]
            at, self._head = end, 0 if flags & 4 else head  # END_HEADERS
        del self._in[:at]
        return bytes(out), cost

    def leaves(self, last: int) -> None:
        """The other side takes no new stream, and has seen none after `last`."""

    def _event(self, event: Any) -> int:
        """Returns what it costs besides its frame."""
        if isinstance(event, (WindowUpdated, RemoteSettingsChanged, StreamReset, StreamEnded)):
            self._room.set()
        stream, fields = self.streams.get(getattr(event, "stream_id", 0)), getattr(event, "headers", None)
        if stream is not None:
            if isinstance(event, DataReceived):
                stream.data += event.data
                stream.owed += event.flow_controlled_length
            elif isinstance(event, (ResponseReceived, InformationalResponseReceived)):
                if len(stream.heads) > INTERIM_MAX:
                    raise ProtocolError("so many answers to one request")
                stream.heads.append((int(fields[0][1]), fields[1:]))  # the library has seen to it that the status comes first, and alone
            elif isinstance(event, TrailersReceived):
                stream.trailers = fields
            elif isinstance(event, StreamEnded):
                stream.over = True
            elif isinstance(event, StreamReset):
                stream.broken = True
            stream.news.set()
        elif isinstance(event, DataReceived):  # nobody waits for it any more
            self.took(event.stream_id, event.flow_controlled_length)
        return (REQUEST_COST if isinstance(event, (RequestReceived, InformationalResponseReceived)) else 0) + len(fields or ()) // 2

    def took(self, sid: int, owed: int) -> None:
        """So much of a stream's data is out of the way."""
        self.h2.acknowledge_received_data(owed, sid)
        self.flush_soon()

    async def send(self, sid: int, data: bytes, end: bool = False) -> None:
        """Data, as much at a time as the other side has room for. ConnectionResetError: nobody takes it any more."""
        stream = self.streams[sid]
        while data or end:
            if self._over or stream.broken or stream.over and self.h2.config.client_side:  # a server that has answered wants no more of the request
                raise ConnectionResetError("nobody takes the rest")
            room = min(self.h2.local_flow_control_window(sid), self.h2.max_outbound_frame_size, FRAME_MAX)
            if data and room <= 0:
                self._room.clear()
                await self._room.wait()
                continue
            piece, data = data[:room], data[room:]
            self.h2.send_data(sid, piece, end_stream=end and not data)
            end = end and bool(data)
            await self.flush()

    async def flush(self) -> None:
        """Until all that was said is on its way. Who waits here may be given up; what writes goes on, or a frame would end in its middle."""
        self.flush_soon()
        if self._flusher is not None:
            await asyncio.wait([self._flusher])
        if self._over:
            raise ConnectionResetError("the other side has hung up")

    def flush_soon(self) -> None:
        self._out += self.h2.data_to_send()
        if self._out and not self._over and (self._flusher is None or self._flusher.done()):
            self._flusher = asyncio.create_task(self._flush())

    async def _flush(self) -> None:
        try:
            while self._out:
                data, self._out = bytes(self._out), bytearray()
                await self.write(data)
                self._out += self.h2.data_to_send()
        except OSError:
            self._over = True


class Front(Side):
    """The agent's end. `serve` answers the requests on one line; it gets the line's number too. `place`: one of those that the agent may have open at the same time (Relay.place), and each
    line takes one, as a connection does."""

    def __init__(self, tls: Any, serve: Callable[[Line, int], Awaitable[None]], charge: Callable[[int], float], place: Callable[[], AbstractAsyncContextManager[bool]]) -> None:
        super().__init__(False, tls.read, tls.write, charge, WINDOW, STREAMS)
        self.tls, self.serve, self.place, self.numbers = tls, serve, place, itertools.count(1)
        self.tasks: dict[int, asyncio.Task[None]] = {}
        self.idle: list[Outer] = []
        self.lines: set[asyncio.Task[None]] = set()

    async def run(self) -> None:
        try:
            await super().run()
        finally:
            for task in (ending := list(self.tasks.values())):
                task.cancel()
            await asyncio.gather(*ending, return_exceptions=True)
            for line in self.idle:
                line.timer.cancel()
                line.hang_up()
            with contextlib.suppress(OSError):  # also a TimeoutError. Without this word the agent hears of the end only with that of the connection around this one, half a minute later
                await asyncio.wait_for(self.tls.goodbye(), 1)
            await asyncio.gather(*self.lines, return_exceptions=True)

    def _event(self, event: Any) -> int:
        if isinstance(event, RequestReceived):
            stream = self.streams[event.stream_id] = Stream()
            task = self.tasks[event.stream_id] = asyncio.create_task(self._stream(event.stream_id, stream, event.headers))
            task.add_done_callback(partial(self._forget, event.stream_id, stream))
        elif isinstance(event, StreamReset) and event.stream_id in self.tasks:
            self.tasks[event.stream_id].cancel()
        return super()._event(event)

    def _forget(self, sid: int, stream: Stream, task: asyncio.Task[None]) -> None:
        del self.streams[sid], self.tasks[sid]
        self.took(sid, stream.owed)
        if not task.cancelled() and (exc := task.exception()):
            log.error("a request ended with an error of the gateway's: %r", exc)

    async def _stream(self, sid: int, stream: Stream, fields: Fields) -> None:
        line, asking, code = None, None, ErrorCodes.INTERNAL_ERROR
        try:
            method, head, grpc = _request(fields)
            length = dict(fields).get(b"content-length")
            if (line := await self._line()) is None:
                code = await (self._say(sid, 14, BUSY) if grpc else self._head_only(sid, [(b":status", b"503"), (b"retry-after", b"1")]))
                return
            asking = asyncio.create_task(self._ask(sid, stream, line, method, head, length))
            code = await self._answer(sid, line, method, grpc)
            if line.again and stream.over and asking.done() and not line.text.buf:
                line.timer = asyncio.get_running_loop().call_later(IDLE, self._drop, line)
                self.idle.append(line)
                line = None
        except ValueError as exc:
            log.info("a request that HTTP/1.1 cannot say, or an answer that is none: %s", exc)
            code = ErrorCodes.PROTOCOL_ERROR
        except (H2Error, OSError) as exc:
            log.info("a request ended early: %s", type(exc).__name__)
        finally:
            if line is not None:
                line.hang_up()
            if asking is not None:
                asking.cancel()
            if code is None and not stream.over:  # the answer is complete, and did not need the rest of the request
                code = ErrorCodes.NO_ERROR
            if code is not None and not stream.broken:
                with contextlib.suppress(H2Error):
                    self.h2.reset_stream(sid, code)
            self.flush_soon()

    async def _line(self) -> Outer | None:
        """One that waits for its next request, or a new one. None: the agent has too many open."""
        while self.idle:
            line = self.idle.pop()
            line.timer.cancel()
            if line.inner.wrote == line.text.got and not line.inner.w.is_closing():
                line.used, line.again = True, False
                return line
            line.hang_up()  # the server has hung up in the meantime, or has said something that nobody had asked for
        made: asyncio.Future[Outer | None] = asyncio.get_running_loop().create_future()
        task = asyncio.create_task(self._serve(made))
        self.lines.add(task)
        task.add_done_callback(self.lines.discard)
        try:
            return await made
        except asyncio.CancelledError:
            if not made.cancelled() and (new := made.result()) is not None:  # it came at the same moment, and nobody else knows it
                new.hang_up()
            raise

    async def _serve(self, made: asyncio.Future[Outer | None]) -> None:
        """One line, from the time when the agent has a place for it until all that was written on it is taken."""
        try:
            async with self.place() as mine:
                if mine and not made.done():
                    a, b = socket.socketpair()
                    outer, inner = await asyncio.open_connection(sock=a), Line(*await asyncio.open_connection(sock=b))
                    line = Outer(Text(outer[0], self.charge), outer[1], inner)
                    try:
                        if made.done():  # the agent has given the request up in the meantime
                            line.hang_up()
                        else:
                            made.set_result(line)
                            await self.serve(inner, next(self.numbers))
                    finally:
                        inner.w.close()
                        with contextlib.suppress(OSError):
                            await inner.w.wait_closed()
        except Exception:
            log.exception("a line ended with an error of the gateway's")
        finally:
            if not made.done():
                made.set_result(None)

    def _drop(self, line: Outer) -> None:
        self.idle.remove(line)
        line.hang_up()

    async def _ask(self, sid: int, stream: Stream, line: Outer, method: bytes, head: bytes, length: bytes | None) -> None:
        """Writes the request: with its length if that is known, else in chunks. `length`: what it says itself."""
        with contextlib.suppress(OSError):  # the answer came first
            if method in (b"GET", b"HEAD"):  # some clients say with an empty frame that nothing follows
                await stream.until(lambda: stream.data)
            chunked, sent = False, 0
            if b"\r\ncontent-length:" not in head:
                if chunked := not stream.over or bool(stream.trailers):
                    head += b"Transfer-Encoding: chunked\r\n"
                elif stream.data or method in (b"POST", b"PUT", b"PATCH"):
                    head += b"Content-Length: %d\r\n" % len(stream.data)
            line.w.write(head + b"\r\n")
            async for data in stream.pieces(partial(self.took, sid)):
                if data:
                    sent += len(data)
                    line.w.write(b"%X\r\n%s\r\n" % (len(data), data) if chunked else data)
                    await line.w.drain()
            if not stream.over or length is not None and int(length) != sent:  # broken off, or not as long as it says, which the library sees only where the last data ends it
                line.hang_up()  # its end never comes
            elif chunked:
                try:
                    line.w.write(b"0\r\n%s\r\n" % _lines(stream.trailers))
                except ValueError:
                    line.hang_up()
            await line.w.drain()

    async def _answer(self, sid: int, line: Outer, method: bytes, grpc: bool) -> ErrorCodes | None:
        """Passes the answer on. None: all of it, or what a client of gRPC needs instead."""
        only_reads = method in (b"GET", b"HEAD")
        for _ in range(10 * INTERIM_MAX):
            head = await line.text.head()
            if head is not None and (first := STATUS.fullmatch(head[0])) is None:
                raise ValueError("no answer in HTTP/1.1")
            # A server that closes a connection which has waited for its next request may say so, with 408. That is no answer to this request.
            if head is None or first[2] == b"408" and line.used and (only_reads or grpc):
                if grpc:
                    return await self._say(sid, 14, NO_ANSWER)
                # The first one tells the client that it may simply ask again. Where the request does more than read, that is for the client to know.
                return ErrorCodes.REFUSED_STREAM if line.used and only_reads else ErrorCodes.INTERNAL_ERROR
            status, said = int(first[2]), dict(head[1])
            chunked = b"chunked" in said.get(b"transfer-encoding", b"").lower()
            fields = [(b":status", first[2]), *(field for field in _passes(head[1]) if field[0] != b"content-length" or not grpc and not chunked)]
            if status >= 200:
                break
            self.h2.send_headers(sid, fields)
            await self.flush()
        else:
            raise ValueError("so many interim answers")
        left: float | None = math.inf
        if method == b"HEAD" or status in (204, 304):
            left = 0
        elif chunked:
            left = None
        elif b"content-length" in said:
            left = int(said[b"content-length"])
        goes_on = first[1] == b"1" and b"close" not in said.get(b"connection", b"").lower() and left != math.inf
        body = line.text.body(left)
        if grpc and status != 200:
            text = bytearray()
            async for data in body:
                text += data
                if len(text) > SAID_MAX:
                    break
            line.again = goes_on and line.text.whole
            return await self._say(sid, GRPC_STATUS.get(status, 2), text[:SAID_MAX].decode(errors="replace") or f"HTTP status {status}")
        self.h2.send_headers(sid, fields, end_stream=left == 0)
        await self.flush()
        async for data in body:
            await self.send(sid, data)
        if not line.text.whole or left == math.inf and not line.inner.whole:
            if not grpc:
                return ErrorCodes.INTERNAL_ERROR
            return await self._say(sid, 7 if line.inner.why else 14, line.inner.why or BROKE_OFF, begun=True)
        if line.text.trailers:
            self.h2.send_headers(sid, line.text.trailers, end_stream=True)
        elif left != 0:
            await self.send(sid, b"", end=True)
        line.again = goes_on
        return None

    async def _head_only(self, sid: int, fields: Fields) -> None:
        self.h2.send_headers(sid, fields, end_stream=True)
        await self.flush()  # it counts as open until the agent has taken it

    async def _say(self, sid: int, status: int, text: str, begun: bool = False) -> None:
        """Ends a call of gRPC with a status, and with a text that its client shows."""
        fields = [(b"grpc-status", b"%d" % status), (b"grpc-message", quote(text.strip(), safe=" !\"#$&'()*+,-./:;<=>?@[\\]^_`{|}~").encode())]
        await self._head_only(sid, fields if begun else [(b":status", b"200"), (b"content-type", b"application/grpc"), *fields])


class Outer:
    """The outer end of a line."""

    def __init__(self, text: Text, w: asyncio.StreamWriter, inner: Line) -> None:
        self.text, self.w, self.inner = text, w, inner
        self.used, self.again = False, False  # whether it has had a request before this one, and whether it can have one after it
        self.timer: Any = None

    def hang_up(self) -> None:
        self.w.transport.abort()


class Origin(Side):
    """The server's end of one line: takes requests in HTTP/1.1, asks in HTTP/2, one after the other, and gives the answers back in HTTP/1.1."""

    def __init__(self, server: Streams, line: Streams, charge: Callable[[int], float]) -> None:
        super().__init__(True, partial(server[0].read, FRAME_MAX), self._write, charge, SERVERS_WINDOW, 1)
        self.server, self.text, self.w = server[1], Text(line[0]), line[1]
        self.leaving = False
        self._waits: asyncio.Task[Any] | None = None  # for the next request

    async def _write(self, data: bytes) -> None:
        self.server.write(data)
        await self.server.drain()

    async def serve(self) -> None:
        reading = asyncio.create_task(self.run())
        reading.add_done_callback(lambda _: self.leaves(0))
        try:
            while not self.leaving:
                self._waits = asyncio.create_task(self.text.head())
                head = (await asyncio.gather(self._waits, return_exceptions=True))[0]
                self._waits = None
                if not isinstance(head, tuple) or self.leaving or not await self._exchange(*head):
                    break
        except (H2Error, OSError, ValueError) as exc:
            log.info("the connection to a server ended: %s", type(exc).__name__)
        except Exception:
            log.exception("the connection to a server ended with an error of the gateway's")
        finally:
            self.w.close()
            with contextlib.suppress(OSError):  # also a TimeoutError, in all three places: a server that does not listen is left without a word
                await asyncio.wait_for(self.flush(), 1)
            reading.cancel()
            await asyncio.gather(reading, return_exceptions=True)
            self.server.close()
            with contextlib.suppress(OSError):
                await asyncio.wait_for(self.server.wait_closed(), 1)
            self.server.transport.abort()  # it would wait half a minute for the server's goodbye, and what was asked would go on that long

    def leaves(self, last: int) -> None:
        self.leaving = True
        if self._waits is not None:  # the next request needs another connection
            self._waits.cancel()
        self._room.set()
        for sid, stream in self.streams.items():
            if sid > last:
                stream.broken = True
                stream.news.set()

    async def _exchange(self, first: bytes, fields: Fields) -> bool:
        """One request and its answer. Whether another one may follow."""
        method, target, _ = first.split(b" ", 2)
        said, sid = dict(fields), self.h2.get_next_available_stream_id()
        left = None if b"transfer-encoding" in said else int(said.get(b"content-length", b"0"))
        pseudo = [(b":method", method), (b":scheme", b"https"), (b":authority", said.get(b"host", b"")), (b":path", target)]
        self.h2.send_headers(sid, pseudo + [field for field in _passes(fields) if field[0] != b"host"], end_stream=left == 0)
        self.flush_soon()
        stream = self.streams[sid] = Stream()
        answer, body = asyncio.create_task(self._answer(sid, stream, method)), asyncio.create_task(self._body(sid, left))
        tasks: list[asyncio.Task[Any]] = [answer, body]
        try:
            await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            if answer.done() and not body.done():  # it does not need the rest of the request, or there is no more of it
                answer.result()
                return False
            tasks.append(asyncio.create_task(self.text.end()))
            await asyncio.wait([answer, tasks[2]], return_when=asyncio.FIRST_COMPLETED)
            # Where the body failed the server did not want the rest, and its answer may have said why; or the agent has given up.
            return answer.done() and answer.result() and body.exception() is None
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            with contextlib.suppress(H2Error):  # it is over already
                self.h2.reset_stream(sid, ErrorCodes.CANCEL)
            del self.streams[sid]
            self.took(sid, stream.owed)

    async def _body(self, sid: int, left: float | None) -> None:
        if left == 0:
            return
        async for data in self.text.body(left):
            await self.send(sid, data)
        if not self.text.whole:  # the stream will be reset, so the server cannot take the request for complete
            raise ConnectionError("the request broke off")
        if self.text.trailers:
            self.h2.send_headers(sid, self.text.trailers, end_stream=True)
            await self.flush()
        else:
            await self.send(sid, b"", end=True)

    async def _answer(self, sid: int, stream: Stream, method: bytes) -> bool:
        """Writes the answer. False: not all of it came."""
        status = 100
        while status < 200:
            await stream.until(lambda: stream.heads)
            if not stream.heads:
                return False
            status, fields = stream.heads.pop(0)
            fields = _passes(fields)
            if status < 200:
                self.w.write(b"HTTP/1.1 %d \r\n%s\r\n" % (status, _lines(fields)))
                await self.w.drain()
        said, chunked, sent = dict(fields), False, 0
        none = method == b"HEAD" or status in (204, 304)
        length = None if none else said.get(b"content-length")
        if not none:
            none = stream.over and not stream.owed and not stream.trailers  # it was its head only, as an error of gRPC's
            chunked = not none and (length is None or GRPC.fullmatch(said.get(b"content-type", b"")) is not None)
            if none or chunked:
                fields = [*(field for field in fields if field[0] != b"content-length"), (b"transfer-encoding", b"chunked") if chunked else (b"content-length", length or b"0")]
        self.w.write(b"HTTP/1.1 %d \r\n%s\r\n" % (status, _lines(fields)))
        await self.w.drain()
        async for data in stream.pieces(partial(self.took, sid)):
            if data and not none:
                sent += len(data)
                self.w.write(b"%X\r\n%s\r\n" % (len(data), data) if chunked else data)
                await self.w.drain()
        if not stream.over or length is not None and int(length) != sent:  # the library sees a wrong length only where the last data ends the stream
            return False
        if chunked:
            self.w.write(b"0\r\n%s\r\n" % _lines(_passes(stream.trailers)))
            await self.w.drain()
        return True


async def origin(server: Streams, charge: Callable[[int], float]) -> tuple[Streams, asyncio.Task[None]]:
    """A connection to a server that has chosen HTTP/2, as one in HTTP/1.1, and what keeps it going."""
    a, b = socket.socketpair()
    mine, its = await asyncio.open_connection(sock=a), await asyncio.open_connection(sock=b)
    return mine, asyncio.create_task(Origin(server, its, charge).serve())


def _decoded(decode: Callable[..., Fields], block: bytes, raw: bool = True) -> Fields:
    """The library's decode() of a head. gRPC's clients and servers send values with a space at an end: the library would break the connection off for it, and in HTTP/1.1 it means nothing."""
    if TABLE_SIZES.match(block):  # it would take any number of them
        raise HPACKDecodingError("so many sizes of the table")
    return [type(field)(field[0], field[1].strip(b" \t")) for field in decode(block, raw=raw)]


def _fields(lines: list[bytes]) -> Fields:
    out = Fields()
    for line in lines:
        name, sep, value = line.partition(b":")
        if sep and TOKEN.fullmatch(name) and not CONTROL.search(value := value.strip()):
            out.append((name.lower(), value))
    return out


def _passes(fields: Fields) -> Fields:
    return [(name, value) for name, value in fields if name not in HOP or (name, value) == (b"te", b"trailers")]


def _lines(fields: Fields) -> bytes:
    """As HTTP/1.1 has them. ValueError where one would be more than one line: what is judged as one request must also be one."""
    if any(not TOKEN.fullmatch(name) or CONTROL.search(value) for name, value in fields):
        raise ValueError("a field that is not one line")
    return b"".join(b"%s: %s\r\n" % (name, value) for name, value in fields)


def _request(fields: Fields) -> tuple[bytes, bytes, bool]:
    """Its method, its head in HTTP/1.1 but for the end, and whether it is a call of gRPC."""
    said, plain = dict(fields), [field for field in _passes(fields) if not field[0].startswith(b":") and field[0] != b"host"]
    method, host = said[b":method"], said.get(b":authority", said.get(b"host", b""))
    target = said.get(b":path", host)  # CONNECT has none
    if not TOKEN.fullmatch(method) or not target or re.search(rb"[\x00-\x20\x7f]", target):
        raise ValueError("no request line")
    return method, b"%s %s HTTP/1.1\r\n%s" % (method, target, _lines([(b"Host", host), *plain])), GRPC.fullmatch(said.get(b"content-type", b"")) is not None
