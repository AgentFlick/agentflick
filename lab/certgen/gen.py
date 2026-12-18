"""Generates a local CA and server certificates for the lab.

- /ca/ca.pem                  : the CA certificate only. Agents use it as a trusted root, servers in their
                                health check.
- /certs/ca.key               : the CA key. The `certs` volume is mounted only into this service.
- /certs/<name>/<name>.pem, .key : server certificate and key. Each <name> folder is a volume of its own for that
                                service (docker-compose.yml: certs-<name>); a service sees only its own
                                key.

The relay has access to no certificate or key: it cannot decrypt TLS, it sees only the record headers.

It runs again on every `docker compose up` and generates only what is needed:
- Because the CA key is kept, the root of trust is stable: the CA does not change when the server list changes, and running
  services' certificates stay valid. The CA is valid only for `.test` names (name constraint).
- A server certificate is renewed if it is missing, if the host list changed, if it is not from this CA or if fewer
  than LEAF_RENEW_DAYS days are left before it expires.
- If fewer than CA_RENEW_DAYS days are left before the CA expires, the CA and all server certificates are renewed. Every
  time the CA changes, all running servers' certificates become invalid at once; that is why its lifetime is long.

Services load the certificate into memory at startup; a renewed certificate takes effect when the service restarts.
Health checks verify the certificate with /ca/ca.pem: an expired certificate or one left from an old CA
shows as "unhealthy" in `docker compose ps`.
"""

from __future__ import annotations

import datetime as dt
import os
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

CA_DIR = Path("/ca")
CERTS_DIR = Path("/certs")
SERVERS: dict[str, list[str]] = {
    # Every zone is a separate server (see docker-compose.yml): a server's certificate carries a single name.
    "tools": ["tools.test"],
    "tools-write": ["write.tools.test"],
    "tools-ticket": ["ticket.tools.test"],
    "ext-web": ["web.test"],
    "ext-webhook": ["webhook.test"],
    "ext-saas": ["saas.test"],
    "shop": ["shop.test"],
    "payment": ["payment.shop.test"],
    "rival": ["supplier-agent.test"],
    "agent-b": ["agent-b.test"],
}
CA_NAME = "AgentFlick Lab CA"
CA_DOMAIN = "test"       # the CA can sign certificates only for names under this domain
CA_DAYS = 3650
LEAF_DAYS = 90
LEAF_RENEW_DAYS = 30     # a server certificate with less than this left before expiry is renewed
CA_RENEW_DAYS = LEAF_DAYS + LEAF_RENEW_DAYS  # the CA must outlive every certificate it signs
SKEW = dt.timedelta(minutes=5)


def _name(cn: str) -> x509.Name:
    return x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "AgentFlick Lab"),
        x509.NameAttribute(NameOID.COMMON_NAME, cn),
    ])


def _write(path: Path, data: bytes, mode: int) -> None:
    """Writes the file atomically: a reader (e.g. an agent running at that moment) never sees half a file, and the key is never left open."""
    tmp = path.with_name(f".{path.name}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.chmod(tmp, mode)  # whatever the umask is
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def _write_key(path: Path, key: ec.EllipticCurvePrivateKey) -> None:
    _write(path, key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ), 0o600)


def _write_cert(path: Path, cert: x509.Certificate) -> None:
    _write(path, cert.public_bytes(serialization.Encoding.PEM), 0o644)


def _load_pair(cert_path: Path, key_path: Path) -> tuple[x509.Certificate, ec.EllipticCurvePrivateKey] | None:
    """Reads the certificate and the key; returns None if either is missing, broken, or they do not belong together."""
    try:
        cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
        key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
        same = serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        if not isinstance(key, ec.EllipticCurvePrivateKey):
            return None
        if key.public_key().public_bytes(*same) != cert.public_key().public_bytes(*same):
            return None
    except Exception:  # a missing, broken or unrecognised file: regenerated
        return None
    return cert, key


def _expiring(cert: x509.Certificate, now: dt.datetime, renew_days: int) -> bool:
    return now < cert.not_valid_before_utc or cert.not_valid_after_utc - now < dt.timedelta(days=renew_days)


def load_ca(now: dt.datetime) -> tuple[x509.Certificate, ec.EllipticCurvePrivateKey] | None:
    """Returns the stored CA; None if it is missing, broken or close to expiry."""
    pair = _load_pair(CA_DIR / "ca.pem", CERTS_DIR / "ca.key")
    if pair is None or _expiring(pair[0], now, CA_RENEW_DAYS):
        return None
    return pair


def new_ca(now: dt.datetime) -> tuple[x509.Certificate, ec.EllipticCurvePrivateKey]:
    key = ec.generate_private_key(ec.SECP256R1())
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name(CA_NAME))
        .issuer_name(_name(CA_NAME))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - SKEW)
        .not_valid_after(now + dt.timedelta(days=CA_DAYS))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=True, key_cert_sign=True, crl_sign=True,
            content_commitment=False, key_encipherment=False, data_encipherment=False,
            key_agreement=False, encipher_only=False, decipher_only=False,
        ), critical=True)
        # Because the key now stays on disk: even if it is captured, it is useful only for *.test names.
        # The agent trusts this CA together with the general roots; without the constraint any site could be impersonated.
        .add_extension(x509.NameConstraints(permitted_subtrees=[x509.DNSName(CA_DOMAIN)], excluded_subtrees=None),
                       critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    _write_key(CERTS_DIR / "ca.key", key)  # the key first: if it stops halfway, the mismatch is noticed on the next run
    _write_cert(CA_DIR / "ca.pem", cert)
    return cert, key


def leaf_problem(name: str, hosts: list[str], ca_cert: x509.Certificate, now: dt.datetime) -> str | None:
    """Should the server certificate be renewed? The reason if so, otherwise None."""
    folder = CERTS_DIR / name
    pair = _load_pair(folder / f"{name}.pem", folder / f"{name}.key")
    if pair is None:
        return "missing or unreadable"
    cert = pair[0]
    try:
        sans = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        names = sans.get_values_for_type(x509.DNSName)
    except Exception:  # extension missing or cannot be decoded
        names = None
    if names != hosts:
        return "host list changed"
    try:
        cert.verify_directly_issued_by(ca_cert)
    except (ValueError, TypeError, InvalidSignature):
        return "not from this CA"
    if _expiring(cert, now, LEAF_RENEW_DAYS):
        return f"fewer than {LEAF_RENEW_DAYS} days left before expiry"
    return None


def issue(name: str, hosts: list[str], ca_cert: x509.Certificate, ca_key: ec.EllipticCurvePrivateKey,
          now: dt.datetime) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name(hosts[0]))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - SKEW)
        .not_valid_after(now + dt.timedelta(days=LEAF_DAYS))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(h) for h in hosts]), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    folder = CERTS_DIR / name
    folder.mkdir(parents=True, exist_ok=True)
    _write_key(folder / f"{name}.key", key)
    _write_cert(folder / f"{name}.pem", cert)


def remove_legacy() -> None:
    """Deletes the files of the old layout: every key sat in a single folder and was mounted into every service."""
    for path in CERTS_DIR.iterdir():
        if path.is_file() and path.name != "ca.key" and (path.suffix in (".pem", ".key") or path.name == "hosts.json"):
            path.unlink()


def main(now: dt.datetime | None = None) -> None:
    now = now or dt.datetime.now(dt.timezone.utc)
    CA_DIR.mkdir(parents=True, exist_ok=True)
    CERTS_DIR.mkdir(parents=True, exist_ok=True)

    ca = load_ca(now)
    kept_ca = ca is not None
    if ca is None:
        replaced = (CA_DIR / "ca.pem").exists()
        ca = new_ca(now)
        print(f"CA {'renewed' if replaced else 'generated'}: {CA_NAME} (only *.{CA_DOMAIN}, {CA_DAYS} days)")
    ca_cert, ca_key = ca

    issued, renewed = 0, []
    for name, hosts in SERVERS.items():
        why = leaf_problem(name, hosts, ca_cert, now)
        if why is None:
            continue
        if (CERTS_DIR / name / f"{name}.pem").exists():
            renewed.append(name)
        issue(name, hosts, ca_cert, ca_key, now)
        issued += 1
        print(f"certificate generated: {name} -> {', '.join(hosts)} ({why})")
    remove_legacy()

    if kept_ca and not issued:
        print("certificates valid, not regenerated")
    if renewed:
        print("Running services keep the old certificate in memory. To load the new one: "
              f"docker compose restart {' '.join(renewed)}")


if __name__ == "__main__":
    main()
