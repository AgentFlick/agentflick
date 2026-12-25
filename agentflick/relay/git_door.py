"""What `git fetch` and `git clone` ask a server for (gitprotocol-v2, gitprotocol-pack), written anew. Only ids of commits and names of branches in it
are the agent's: a server that keeps or shows what it is sent gets no text out of the sandbox in here."""

from __future__ import annotations

import re
import zlib

from agentflick.relay.model_door import MAX_BODY

MAX_LINES = 100_000  # that name no commit: git servers take 65,536 `ref-prefix`
_ID = rb"[0-9a-f]{40}(?:[0-9a-f]{24})?"
_LINE = re.compile(rb"command=(?:ls-refs|fetch|object-info|bundle-uri)|object-format=sha(?:1|256)|(?:want|have|shallow|oid) " + _ID +
                   rb"|(?:ref-prefix|want-ref|deepen-not) [^\x00-\x20\x7f~^:?*\[\\]+"  # git check-ref-format
                   rb"|deepen(?:-since)? [0-9]{1,10}|filter [\w:=./+%-]+|packfile-uris [a-z,]+|done|thin-pack|no-progress|include-tag|ofs-delta"
                   rb"|peel|symrefs|unborn|deepen-relative|sideband-all|wait-for-done|size")
_ABOUT_THE_CLIENT = re.compile(rb"[a-z-]+=.*")  # `agent=`, `session-id=`: left out, a server does without
_FIRST_WANT = re.compile(rb"(want " + _ID + rb") (.*)")  # before version 2: with what the client can do
_CAN = frozenset(b"multi_ack multi_ack_detailed no-done side-band side-band-64k thin-pack no-progress include-tag ofs-delta shallow deepen-since deepen-not "
                 b"deepen-relative filter allow-tip-sha1-in-want allow-reachable-sha1-in-want object-format=sha1 object-format=sha256".split())


def asks_git(body: bytes, zipped: bool = False) -> bytes | None:
    """The body of a POST to `git-upload-pack` as the gateway sends it, or None: something in it is not what git asks for."""
    if zipped:
        unzip = zlib.decompressobj(31)
        try:
            body = unzip.decompress(body, MAX_BODY)
        except zlib.error:
            return None
        if not unzip.eof or unzip.unused_data:
            return None
    out, at, others = bytearray(), 0, 0
    while at < len(body):
        size = body[at:at + 4]
        others += not body.startswith((b"want ", b"have "), at + 4)
        if others > MAX_LINES:
            return None
        if size in (b"0000", b"0001", b"0002"):
            out += size
            at += 4
            continue
        if not re.fullmatch(rb"[0-9a-fA-F]{4}", size) or not 4 < int(size, 16) <= len(body) - at:
            return None
        text = body[at + 4:(at := at + int(size, 16))]
        line = text.removesuffix(b"\n")
        if first := _FIRST_WANT.fullmatch(line):
            line = b" ".join([first[1], *(word for word in first[2].split() if word in _CAN)])
        elif not _LINE.fullmatch(line):
            if not _ABOUT_THE_CLIENT.fullmatch(line) or line.startswith((b"command=", b"object-format=")):
                return None
            continue
        line += b"\n" * text.endswith(b"\n")
        out += b"%04x%s" % (len(line) + 4, line)
    return bytes(out)
