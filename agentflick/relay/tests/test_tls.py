import pytest

from agentflick.relay.tls import MAX_RECORD_LEN, TLSParseError, TLSRecordParser


def rec(rtype: int, payload_len: int, version: int = 0x0303) -> bytes:
    return bytes([rtype, version >> 8, version & 0xFF, payload_len >> 8, payload_len & 0xFF]) + b"\xaa" * payload_len


def test_single_record():
    p = TLSRecordParser()
    out = p.feed(rec(0x17, 100))
    assert len(out) == 1
    r = out[0]
    assert (r.type, r.version, r.length) == (0x17, 0x0303, 100)
    assert len(r.raw) == 105
    assert r.is_app_data
    assert p.pending == 0


def test_multiple_records_in_one_chunk():
    p = TLSRecordParser()
    data = rec(0x16, 50, 0x0301) + rec(0x14, 1) + rec(0x17, 300)
    out = p.feed(data)
    assert [(r.type, r.length) for r in out] == [(0x16, 50), (0x14, 1), (0x17, 300)]
    assert b"".join(r.raw for r in out) == data


def test_record_fragmented_across_chunks():
    p = TLSRecordParser()
    data = rec(0x17, 1000)
    assert p.feed(data[:3]) == []      # not even the header completed
    assert p.feed(data[3:500]) == []   # body missing
    assert p.pending == 500
    out = p.feed(data[500:])
    assert len(out) == 1 and out[0].raw == data
    assert p.pending == 0


def test_byte_by_byte():
    p = TLSRecordParser()
    data = rec(0x16, 10) + rec(0x17, 20)
    out = []
    for b in data:
        out += p.feed(bytes([b]))
    assert [(r.type, r.length) for r in out] == [(0x16, 10), (0x17, 20)]


def test_record_plus_partial_next():
    p = TLSRecordParser()
    first, second = rec(0x17, 10), rec(0x17, 40)
    out = p.feed(first + second[:7])
    assert len(out) == 1 and out[0].raw == first
    out = p.feed(second[7:])
    assert len(out) == 1 and out[0].raw == second


def test_zero_length_record_allowed():
    out = TLSRecordParser().feed(rec(0x17, 0))
    assert out[0].length == 0


def test_max_length_record_allowed():
    out = TLSRecordParser().feed(rec(0x17, MAX_RECORD_LEN))
    assert out[0].length == MAX_RECORD_LEN


@pytest.mark.parametrize(
    "data",
    [
        b"GET / HTTP/1.1\r\n\r\n",                 # plaintext HTTP
        bytes([0x18, 3, 3, 0, 1, 0]),              # invalid type
        bytes([0x17, 2, 0, 0, 1, 0]),              # invalid major version
        bytes([0x17, 3, 9, 0, 1, 0]),              # invalid minor version
        bytes([0x17, 3, 3]) + (MAX_RECORD_LEN + 1).to_bytes(2, "big"),  # too long
    ],
)
def test_malformed_header_rejected(data):
    with pytest.raises(TLSParseError):
        TLSRecordParser().feed(data)


def test_bad_type_detected_from_first_byte():
    """A plaintext stream is refused on its first byte; it does not wait for the whole header."""
    with pytest.raises(TLSParseError):
        TLSRecordParser().feed(b"G")


def test_bad_header_after_valid_record():
    p = TLSRecordParser()
    with pytest.raises(TLSParseError):
        p.feed(rec(0x17, 5) + b"\x00\x00\x00\x00\x00")


def test_parser_unusable_after_error():
    p = TLSRecordParser()
    with pytest.raises(TLSParseError):
        p.feed(b"\xff")
    with pytest.raises(TLSParseError):
        p.feed(rec(0x17, 1))
