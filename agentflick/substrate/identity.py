"""Actor identity from atunnel's mTLS client certificate.

Mirrors verifyActorCertificate in substrate cmd/atenet/internal/router/egress/egress.go and
internal/substratex509: chain + lifetime against the Actor Identity CA (the ssl context does that), not a CA,
client-auth EKU, exactly one URI SAN spiffe://substrate-actor.local/worker-for-actor/<atespace>/<name>, and
exactly one WorkerForActorIdentity extension whose JSON {"Atespace","ActorName","ActorUid"} names the same actor.
Stricter than atenet-egress: the extension is required (ateapi always adds it), so the UID is always known.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass

from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID

WORKER_FOR_ACTOR_OID = x509.ObjectIdentifier("1.3.6.1.4.1.11129.2.12.2")  # docs: will change after CNCF donation
TRUST_DOMAIN = "substrate-actor.local"
SAN_PREFIX = f"spiffe://{TRUST_DOMAIN}/worker-for-actor/"
# resources.IsValidResourceName: a k8s short name (DNS-1123 label)
_NAME_RE = re.compile(r"[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?")


class IdentityError(Exception):
    """The client certificate does not identify exactly one actor."""


@dataclass(frozen=True, slots=True)
class ActorIdentity:
    atespace: str
    name: str
    uid: str

    @property
    def agent(self) -> str:
        """Session key inside the relay. '/' never occurs in an IP, so it cannot collide with IP sessions."""
        return f"{self.atespace}/{self.name}"


def decode_worker_for_actor(value: bytes) -> tuple[str, str, str]:
    """Extension value: JSON {"Atespace","ActorName","ActorUid"}, all non-empty (substratex509)."""
    try:
        data = json.loads(value)
        fields = (data["Atespace"], data["ActorName"], data["ActorUid"])
    except (ValueError, TypeError, KeyError) as exc:
        raise IdentityError("malformed WorkerForActorIdentity extension") from exc
    if not all(isinstance(f, str) and f for f in fields):
        raise IdentityError("WorkerForActorIdentity has empty fields")
    return fields


def _actor_from_san(uri: str) -> tuple[str, str]:
    if not uri.startswith(SAN_PREFIX) or "?" in uri or "#" in uri:
        raise IdentityError(f"{uri!r} is not a worker-for-actor SPIFFE ID")
    parts = uri[len(SAN_PREFIX):].split("/")
    if len(parts) != 2 or not all(_NAME_RE.fullmatch(p) for p in parts):
        raise IdentityError(f"{uri!r} is not a worker-for-actor SPIFFE ID")
    return parts[0], parts[1]


def actor_identity(der: bytes | None) -> ActorIdentity:
    """Checks the (already chain-verified) peer certificate. Raises IdentityError on any failure."""
    if not der:
        raise IdentityError("no client certificate")
    try:
        cert = x509.load_der_x509_certificate(der)
        exts = cert.extensions  # raises on duplicate extensions
    except (ValueError, x509.DuplicateExtension) as exc:
        raise IdentityError(f"unparseable certificate: {exc}") from exc
    try:
        if exts.get_extension_for_class(x509.BasicConstraints).value.ca:
            raise IdentityError("actor certificate is a CA certificate")
    except x509.ExtensionNotFound:
        pass
    try:
        eku = exts.get_extension_for_class(x509.ExtendedKeyUsage).value
        uris = exts.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(
            x509.UniformResourceIdentifier)
    except x509.ExtensionNotFound as exc:
        raise IdentityError(f"missing extension: {exc}") from exc
    if ExtendedKeyUsageOID.CLIENT_AUTH not in eku:
        raise IdentityError("certificate is not for client auth")
    if len(uris) != 1:
        raise IdentityError(f"want exactly one URI SAN, got {len(uris)}")
    atespace, name = _actor_from_san(uris[0])
    matches = [e for e in exts if e.oid == WORKER_FOR_ACTOR_OID]
    if len(matches) != 1:
        raise IdentityError(f"want exactly one WorkerForActorIdentity extension, got {len(matches)}")
    raw = matches[0].value
    ext_ns, ext_name, uid = decode_worker_for_actor(raw.value if isinstance(raw, x509.UnrecognizedExtension) else b"")
    if (ext_ns, ext_name) != (atespace, name):
        raise IdentityError("WorkerForActorIdentity does not match the SPIFFE ID")
    return ActorIdentity(atespace, name, uid)
