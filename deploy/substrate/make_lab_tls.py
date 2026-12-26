"""Writes lab-ca.pem, tls.crt, tls.key into the given directory: for the lab's names, or for the names given after it."""
import datetime as dt
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

out = Path(sys.argv[1])
now = dt.datetime.now(dt.UTC)
name = lambda cn: x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])  # noqa: E731
ca_key = ec.generate_private_key(ec.SECP256R1())
issuer = f"agentflick-lab-ca {x509.random_serial_number():x}"[:60]  # two labs in one trust file must not share a name
ca = (x509.CertificateBuilder().subject_name(name(issuer)).issuer_name(name(issuer))
      .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
      .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=7))
      .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
      .sign(ca_key, hashes.SHA256()))
key = ec.generate_private_key(ec.SECP256R1())
names = sys.argv[2:] or [f"{n}.agentflick-lab.svc" for n in ("web", "tools", "webhook", "other", "api", "model")]
cert = (x509.CertificateBuilder().subject_name(name(names[0])).issuer_name(ca.subject)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=7))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), critical=False)
        .sign(ca_key, hashes.SHA256()))
pem = serialization.Encoding.PEM
(out / "lab-ca.pem").write_bytes(ca.public_bytes(pem))
(out / "tls.crt").write_bytes(cert.public_bytes(pem))
(out / "tls.key").write_bytes(key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
