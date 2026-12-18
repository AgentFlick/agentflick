"""Agent identity: turns the `Proxy-Authorization: Basic` header of the CONNECT request into an agent name.

The credential has the form `name:key`. The relay does not store the key itself; it compares its SHA-256 digest
in constant time. The client is not told which part was wrong (name or key).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac

from agentflick.relay.config import AuthConfig

CHALLENGE = b'Proxy-Authenticate: Basic realm="agentflick"\r\n'
_NO_MATCH = hashlib.sha256(b"agentflick/no-match").digest()  # so that an unknown name does the same work


class AuthError(Exception):
    """Identity presented but not accepted. The message is for the relay log only; it is not sent to the client."""


def proxy_authorization(head: bytes) -> bytes | None:
    """Returns the Proxy-Authorization value from the request header; None if the header is absent."""
    found: bytes | None = None
    for line in head.split(b"\r\n")[1:]:
        name, sep, value = line.partition(b":")
        if sep and name.strip().lower() == b"proxy-authorization":
            if found is not None:
                raise AuthError("more than one Proxy-Authorization header")
            found = value.strip()
    return found


def authenticate(head: bytes, auth: AuthConfig) -> str | None:
    """Returns the authenticated agent's name. None if no identity was presented; AuthError if it was presented but is invalid."""
    value = proxy_authorization(head)
    if value is None:
        return None
    scheme, _, blob = value.partition(b" ")
    if scheme.lower() != b"basic":
        raise AuthError("scheme is not Basic")
    try:
        user, sep, token = base64.b64decode(blob.strip(), validate=True).partition(b":")
        name = user.decode("ascii")
    except (binascii.Error, ValueError) as exc:
        raise AuthError("header could not be decoded") from exc
    if not sep:
        raise AuthError("not in name:key form")
    agent = auth.agents.get(name)
    expected = agent.token_sha256 if agent is not None else None
    same = hmac.compare_digest(hashlib.sha256(token).digest(), expected or _NO_MATCH)
    if expected is None:
        raise AuthError("unknown agent, or agent with no key set")
    if not same:
        raise AuthError(f"{name}: wrong key")
    return name
