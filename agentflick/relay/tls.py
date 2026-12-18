"""TLS record layer header parser.

Looks only at the 5-byte cleartext header of each record (RFC 8446 §5.1, RFC 5246 §6.2):

    type (1 byte) | version (2 bytes) | length (2 bytes) | encrypted body (length bytes)

It does not decrypt or interpret the body. It joins records split across TCP segments by buffering,
and separates several records arriving in one segment. Raises `TLSParseError` on an invalid header.
"""

from __future__ import annotations

from dataclasses import dataclass

HEADER_LEN = 5
CHANGE_CIPHER_SPEC = 0x14
ALERT = 0x15
HANDSHAKE = 0x16
APPLICATION_DATA = 0x17
VALID_TYPES = frozenset({CHANGE_CIPHER_SPEC, ALERT, HANDSHAKE, APPLICATION_DATA})
MAX_RECORD_LEN = 2**14 + 2048  # TLS 1.2 encrypted record upper limit (smaller for TLS 1.3)


class TLSParseError(ValueError):
    """The stream is not a valid sequence of TLS records."""


@dataclass(frozen=True, slots=True)
class TLSRecord:
    type: int
    version: int
    length: int
    raw: bytes  # header + body, unchanged (for forwarding)

    @property
    def is_app_data(self) -> bool:
        return self.type == APPLICATION_DATA


class TLSRecordParser:
    """Splits a one-way byte stream into TLS records."""

    def __init__(self) -> None:
        self._buf = bytearray()
        self._failed = False

    @property
    def pending(self) -> int:
        """Number of buffered bytes belonging to a record not yet complete."""
        return len(self._buf)

    def feed(self, data: bytes) -> list[TLSRecord]:
        if self._failed:
            raise TLSParseError("the parser already failed")
        self._buf += data
        out: list[TLSRecord] = []
        buf = self._buf
        while True:
            self._check_partial_header(buf)
            if len(buf) < HEADER_LEN:
                break
            length = (buf[3] << 8) | buf[4]
            if length > MAX_RECORD_LEN:
                self._fail(f"record length exceeds the limit: {length}")
            total = HEADER_LEN + length
            if len(buf) < total:
                break
            out.append(TLSRecord(type=buf[0], version=(buf[1] << 8) | buf[2], length=length, raw=bytes(buf[:total])))
            del buf[:total]
        return out

    def _check_partial_header(self, buf: bytearray) -> None:
        """Validates the available part of the header early (a plaintext stream is caught on its first byte)."""
        if len(buf) >= 1 and buf[0] not in VALID_TYPES:
            self._fail(f"invalid record type: 0x{buf[0]:02x}")
        if len(buf) >= 2 and buf[1] != 0x03:
            self._fail(f"invalid major version: 0x{buf[1]:02x}")
        if len(buf) >= 3 and buf[2] > 0x04:
            self._fail(f"invalid minor version: 0x{buf[2]:02x}")

    def _fail(self, msg: str) -> None:
        self._failed = True
        self._buf.clear()
        raise TLSParseError(msg)
