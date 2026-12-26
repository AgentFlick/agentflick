"""Faithful-enough atunnel simulator: Actor Identity CA, atunnel client certs, mTLS CONNECT IP:port + TLS.

What atunnel does per the docs: mTLS (TLS1.2+) to the PEP, CONNECT <original IP:port> with Host the same,
no identity headers; then the actor's own TLS bytes. Cert carries WorkerForActorIdentity + actor URI SAN.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import json
import os
import ssl
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from agentflick.substrate.identity import SAN_PREFIX, WORKER_FOR_ACTOR_OID

PEP_HOST = "agentflick-egress.ate-system.svc"


def worker_for_actor(atespace: str, name: str, uid: str) -> bytes:
    """As substratex509.AddWorkerForActorIdentityToCertificate writes it."""
    return json.dumps({"Atespace": atespace, "ActorName": name, "ActorUid": uid}).encode()


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _pem(path: Path, obj) -> str:
    if isinstance(obj, x509.Certificate):
        path.write_bytes(obj.public_bytes(serialization.Encoding.PEM))
    else:
        path.write_bytes(obj.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    return str(path)


class CA:
    """Like a CA made by Go (Substrate's are): its key identifier is not the SHA-1 of the key, and OpenSSL checks that the
    certificates it issued name exactly this identifier."""
    LIFE = dt.timedelta(minutes=30)  # of what it issues; it lives twice as long itself

    def __init__(self, cn: str) -> None:
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.ski = x509.SubjectKeyIdentifier(os.urandom(20))
        now = dt.datetime.now(dt.UTC)
        self.cert = (x509.CertificateBuilder().subject_name(_name(cn)).issuer_name(_name(cn))
                     .public_key(self.key.public_key()).serial_number(x509.random_serial_number())
                     .not_valid_before(now - dt.timedelta(minutes=1)).not_valid_after(now + 2 * self.LIFE)
                     .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                     .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False),
                                    critical=True)
                     .add_extension(self.ski, critical=False)
                     .sign(self.key, hashes.SHA256()))

    def issue(self, cn: str, *, server_name: str | None = None, eku=ExtendedKeyUsageOID.CLIENT_AUTH,
              uris: list[str] = (), extensions: list[bytes] = ()) -> tuple[x509.Certificate, ec.EllipticCurvePrivateKey]:
        key = ec.generate_private_key(ec.SECP256R1())
        now = dt.datetime.now(dt.UTC)
        sans: list[x509.GeneralName] = [x509.UniformResourceIdentifier(u) for u in uris]
        if server_name:
            sans.append(x509.DNSName(server_name))
        b = (x509.CertificateBuilder().subject_name(_name(cn)).issuer_name(self.cert.subject)
             .public_key(key.public_key()).serial_number(x509.random_serial_number())
             .not_valid_before(now - dt.timedelta(minutes=1)).not_valid_after(now + self.LIFE)
             .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
             .add_extension(x509.ExtendedKeyUsage(eku if isinstance(eku, list) else [eku]), critical=False)
             .add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(self.ski), critical=False))
        if sans:
            b = b.add_extension(x509.SubjectAlternativeName(sans), critical=False)
        for ext in extensions:
            b = b.add_extension(x509.UnrecognizedExtension(WORKER_FOR_ACTOR_OID, ext), critical=False)
        return b.sign(self.key, hashes.SHA256()), key


class Pki:
    """Actor Identity CA + a separate CA for the PEP's serving cert, written to `root`."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.actor_ca = CA("actor-identity-ca")
        self.serving_ca = CA("pep-serving-ca")
        cert, key = self.serving_ca.issue("pep", server_name=PEP_HOST, eku=ExtendedKeyUsageOID.SERVER_AUTH)
        self.server_cert = _pem(root / "server.pem", cert)
        self.server_key = _pem(root / "server.key", key)
        self.actor_ca_file = _pem(root / "actor-ca.pem", self.actor_ca.cert)
        self.serving_ca_file = _pem(root / "serving-ca.pem", self.serving_ca.cert)
        self._n = 0

    def atunnel_cert(self, atespace: str, name: str, uid: str, *, ca: CA | None = None, ext: bytes | None = None,
                     san: str | None = None, extensions: int = 1,
                     eku=(ExtendedKeyUsageOID.CLIENT_AUTH, ExtendedKeyUsageOID.SERVER_AUTH)) -> tuple[str, str]:
        ext = ext if ext is not None else worker_for_actor(atespace, name, uid)
        cert, key = (ca or self.actor_ca).issue(
            f"{atespace}/{name}", eku=list(eku) if isinstance(eku, tuple) else eku, uris=[san or f"{SAN_PREFIX}{atespace}/{name}"],
            extensions=[ext] * extensions)
        self._n += 1
        return _pem(self.root / f"a{self._n}.pem", cert), _pem(self.root / f"a{self._n}.key", key)


def client_hello(server_name: str) -> bytes:
    ctx = ssl.create_default_context()
    out = ssl.MemoryBIO()
    obj = ctx.wrap_bio(ssl.MemoryBIO(), out, server_hostname=server_name)
    try:
        obj.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return out.read()


async def atunnel(pki: Pki, port: int, cert: tuple[str, str], dialed: str = "203.0.113.7:443"):
    """Opens the outer mTLS CONNECT like atunnel. Returns (reader, writer, status line)."""
    ctx = ssl.create_default_context(cafile=pki.serving_ca_file)
    ctx.load_cert_chain(*cert)
    ctx.set_alpn_protocols(["h2", "http/1.1"])
    reader, writer = await asyncio.open_connection("127.0.0.1", port, ssl=ctx, server_hostname=PEP_HOST)
    writer.write(f"CONNECT {dialed} HTTP/1.1\r\nHost: {dialed}\r\n\r\n".encode())
    await writer.drain()
    try:
        status = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
    except asyncio.IncompleteReadError as exc:
        status = exc.partial
    return reader, writer, status
