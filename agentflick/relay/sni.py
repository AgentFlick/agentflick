"""Reader for the SNI (server_name, RFC 6066 §3) in a ClientHello.

For front ends that know the target only as IP:port (transparent redirection, the Agent Substrate egress
tunnel). Nothing is decrypted; the ClientHello is plaintext. The name is the client's claim: the caller uses it for the
authorization decision and as the name to connect to, not the IP the client dialled.
"""

from __future__ import annotations

from agentflick.relay.tls import HANDSHAKE, HEADER_LEN

CLIENT_HELLO = 0x01
SERVER_NAME = 0x0000
HOST_NAME = 0x00


ECH = 0xFE0D  # encrypted_client_hello (RFC 9849)
EARLY_DATA = 0x002A  # the client may send application data with its ClientHello (0-RTT, RFC 8446 section 4.2.10)


def client_hello_extensions(record: bytes) -> dict[int, bytes] | None:
    """Takes a complete TLS record (header included); if it is a ClientHello, returns its extensions as {type: body}.

    None if it is not exactly one ClientHello, or the structure is malformed: no client sends anything else, and what is behind the part that is read
    here a server may read. shortcut: assumes the ClientHello fits in the first record (16 KiB; today's clients fit, even with an ML-KEM key share),
    None if it is split across several records.
    """
    try:
        if record[0] != HANDSHAKE or record[HEADER_LEN] != CLIENT_HELLO:
            return None
        body_len = int.from_bytes(record[HEADER_LEN + 1:HEADER_LEN + 4])
        end = HEADER_LEN + 4 + body_len
        if end > len(record) or end != HEADER_LEN + int.from_bytes(record[3:5]):
            return None
        i = HEADER_LEN + 4 + 2 + 32                      # version + random
        i += 1 + record[i]                               # session_id
        i += 2 + int.from_bytes(record[i:i + 2])         # cipher_suites
        i += 1 + record[i]                               # compression_methods
        ext_end = i + 2 + int.from_bytes(record[i:i + 2])
        i += 2
        if ext_end != end:
            return None
        out: dict[int, bytes] = {}
        while i + 4 <= ext_end:
            ext_type = int.from_bytes(record[i:i + 2])
            ext_len = int.from_bytes(record[i + 2:i + 4])
            i += 4
            if i + ext_len > ext_end or ext_type in out:  # twice is forbidden, and a server may read the other one
                return None
            out[ext_type] = record[i:i + ext_len]
            i += ext_len
        return out if i == ext_end else None
    except IndexError:
        return None


def client_hello_sni(record: bytes) -> str | None:
    """Returns the ClientHello's host_name in lowercase. None if it is not a ClientHello, has no SNI or is malformed."""
    ext = (client_hello_extensions(record) or {}).get(SERVER_NAME)
    if ext is None:
        return None
    try:
        j, list_end = 2, 2 + int.from_bytes(ext[0:2])
        while j + 3 <= list_end == len(ext):
            name_type, name_len = ext[j], int.from_bytes(ext[j + 1:j + 3])
            j += 3
            if name_type == HOST_NAME:
                name = ext[j:j + name_len]
                if len(name) != name_len or not name or j + name_len != list_end:  # a second name is forbidden too
                    return None
                return name.decode("ascii").lower()
            j += name_len
    except (IndexError, UnicodeDecodeError):
        return None
    return None
