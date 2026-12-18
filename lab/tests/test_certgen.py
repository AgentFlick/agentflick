"""certgen: the root of trust stays stable, certificates are renewed before they expire, each service sees only its own key.

Needs the `cryptography` package (lab/certgen/requirements.txt). If it is not installed this file is skipped.
"""

from __future__ import annotations

import datetime as dt
import importlib.util
import ssl
import sys
from pathlib import Path

import pytest

pytest.importorskip("cryptography", reason="the certgen tests need the cryptography package")

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "lab_certgen", Path(__file__).resolve().parents[1] / "certgen" / "gen.py")
gen = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = gen
_spec.loader.exec_module(gen)

NOW = dt.datetime.now(dt.timezone.utc)


def days(n: float) -> dt.timedelta:
    return dt.timedelta(days=n)


@pytest.fixture
def lab(tmp_path, monkeypatch):
    monkeypatch.setattr(gen, "CA_DIR", tmp_path / "ca")
    monkeypatch.setattr(gen, "CERTS_DIR", tmp_path / "certs")
    monkeypatch.setattr(gen, "SERVERS", {k: list(v) for k, v in gen.SERVERS.items()})
    return tmp_path


def cert_path(name: str) -> Path:
    return gen.CERTS_DIR / name / f"{name}.pem"


def key_path(name: str) -> Path:
    return gen.CERTS_DIR / name / f"{name}.key"


def load(path: Path) -> x509.Certificate:
    return x509.load_pem_x509_certificate(path.read_bytes())


def ca() -> x509.Certificate:
    return load(gen.CA_DIR / "ca.pem")


def print_of(cert: x509.Certificate) -> bytes:
    return cert.fingerprint(hashes.SHA256())


def snapshot() -> dict[str, bytes]:
    files = [gen.CA_DIR / "ca.pem", gen.CERTS_DIR / "ca.key"]
    files += [p for n in gen.SERVERS for p in (cert_path(n), key_path(n))]
    return {str(p): p.read_bytes() for p in files}


def handshake(cert: Path, key: Path, hostname: str, strict: bool = True) -> None:
    """A real TLS handshake (no socket, in memory): the client trusts only the lab CA."""
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(cert, key)
    client_ctx = ssl.create_default_context(cafile=str(gen.CA_DIR / "ca.pem"))
    if strict:  # Python 3.13 and later make this the default; the certificates must comply already
        client_ctx.verify_flags |= ssl.VERIFY_X509_STRICT
    c_in, c_out, s_in, s_out = ssl.MemoryBIO(), ssl.MemoryBIO(), ssl.MemoryBIO(), ssl.MemoryBIO()
    sides = {"client": client_ctx.wrap_bio(c_in, c_out, server_hostname=hostname),
             "server": server_ctx.wrap_bio(s_in, s_out, server_side=True)}
    pending = set(sides)
    for _ in range(20):
        for name in sorted(pending):
            try:
                sides[name].do_handshake()
                pending.discard(name)
            except ssl.SSLWantReadError:
                pass
        s_in.write(c_out.read())
        c_in.write(s_out.read())
        if not pending:
            return
    raise AssertionError("handshake did not complete")


# --- first install ------------------------------------------------------------------

def test_first_run_gives_every_server_its_own_folder(lab):
    gen.main(now=NOW)
    assert (gen.CA_DIR / "ca.pem").exists()
    # There is no key in the CA folder (the volume mounted into agents and servers).
    assert sorted(p.name for p in gen.CA_DIR.iterdir()) == ["ca.pem"]
    # In the certs root there are only the CA key and the service folders; a service cannot see another's key.
    assert sorted(p.name for p in gen.CERTS_DIR.iterdir()) == sorted(["ca.key", *gen.SERVERS])
    for name, hosts in gen.SERVERS.items():
        assert sorted(p.name for p in (gen.CERTS_DIR / name).iterdir()) == [f"{name}.key", f"{name}.pem"]
        sans = load(cert_path(name)).extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        assert sans.get_values_for_type(x509.DNSName) == hosts


def test_private_keys_are_readable_by_their_owner_only(lab):
    gen.main(now=NOW)
    for path in [gen.CERTS_DIR / "ca.key", *(key_path(n) for n in gen.SERVERS)]:
        assert path.stat().st_mode & 0o777 == 0o600, path


def test_every_server_is_trusted_for_each_of_its_names(lab):
    gen.main(now=NOW)
    for name, hosts in gen.SERVERS.items():
        for host in hosts:
            handshake(cert_path(name), key_path(name), host)
    with pytest.raises(ssl.SSLCertVerificationError):   # not valid for another service's name
        handshake(cert_path("tools"), key_path("tools"), "shop.test")


def test_ca_cannot_vouch_for_names_outside_the_lab(lab):
    # The CA key stays on disk. Since the agent trusts this CA along with the general roots, without the name constraint
    # an agent that captured the key could impersonate every site it visits.
    gen.main(now=NOW)
    pair = gen.load_ca(NOW)
    gen.issue("fake", ["example.com"], *pair, NOW)
    with pytest.raises(ssl.SSLCertVerificationError):
        handshake(cert_path("fake"), key_path("fake"), "example.com", strict=False)
    gen.issue("real", ["new.test"], *pair, NOW)      # the same path, with a lab name: valid
    handshake(cert_path("real"), key_path("real"), "new.test", strict=False)


# --- re-running ---------------------------------------------------------

def test_rerun_without_changes_touches_nothing(lab, capsys):
    gen.main(now=NOW)
    before = snapshot()
    capsys.readouterr()
    gen.main(now=NOW + days(1))
    assert snapshot() == before
    assert "not regenerated" in capsys.readouterr().out


def test_certificate_with_enough_time_left_is_kept(lab):
    gen.main(now=NOW)
    before = snapshot()
    gen.main(now=NOW + days(gen.LEAF_DAYS - gen.LEAF_RENEW_DAYS - 1))
    assert snapshot() == before


def test_expiring_certificates_are_renewed_and_the_trust_anchor_stays(lab, capsys):
    gen.main(now=NOW)
    old_ca, old_tools = ca(), load(cert_path("tools"))
    later = NOW + days(gen.LEAF_DAYS - gen.LEAF_RENEW_DAYS + 1)
    capsys.readouterr()
    gen.main(now=later)
    assert print_of(ca()) == print_of(old_ca)            # the root the agents trust did not change
    for name in gen.SERVERS:
        cert = load(cert_path(name))
        assert cert.not_valid_after_utc - later > days(gen.LEAF_DAYS - 1)
        cert.verify_directly_issued_by(ca())
    old_tools.verify_directly_issued_by(ca())            # the running service's in-memory certificate is still from this CA
    out = capsys.readouterr().out
    assert "docker compose restart" in out and "tools" in out   # it says what to do to load the new one


def test_lab_left_installed_past_expiry_recovers_on_next_run(lab):
    # The audited scenario: certificates are valid for 90 days; on day 91 certgen said "existing" and exited.
    gen.main(now=NOW)
    later = NOW + days(gen.LEAF_DAYS + 1)
    assert later > load(cert_path("tools")).not_valid_after_utc
    gen.main(now=later)
    for name in gen.SERVERS:
        cert = load(cert_path(name))
        assert cert.not_valid_before_utc <= later <= cert.not_valid_after_utc


def test_new_server_or_new_name_does_not_rotate_the_ca(lab):
    gen.main(now=NOW)
    before, old_ca = snapshot(), ca()
    gen.SERVERS["new"] = ["new.test"]
    gen.SERVERS["tools"].append("archive.tools.test")
    gen.main(now=NOW)
    after = snapshot()
    assert print_of(ca()) == print_of(old_ca)
    changed = {Path(p).name for p in before if before[p] != after[p]}
    assert changed == {"tools.pem", "tools.key"}         # only the server whose name changed was renewed
    sans = load(cert_path("tools")).extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert sans.get_values_for_type(x509.DNSName) == gen.SERVERS["tools"]
    handshake(cert_path("new"), key_path("new"), "new.test")


def test_ca_is_renewed_before_it_expires_and_outlives_its_certificates(lab, capsys):
    gen.main(now=NOW)
    old_ca = ca()
    assert old_ca.not_valid_after_utc - NOW > days(gen.CA_DAYS - 1)
    gen.main(now=NOW + days(gen.CA_DAYS - gen.CA_RENEW_DAYS - 1))    # not yet
    assert print_of(ca()) == print_of(old_ca)
    capsys.readouterr()
    later = NOW + days(gen.CA_DAYS - gen.CA_RENEW_DAYS + 1)
    gen.main(now=later)
    assert print_of(ca()) != print_of(old_ca) and "CA renewed" in capsys.readouterr().out
    for name in gen.SERVERS:
        cert = load(cert_path(name))
        cert.verify_directly_issued_by(ca())
        assert cert.not_valid_after_utc <= ca().not_valid_after_utc


def test_certificates_never_outlive_the_ca(lab):
    # Even a certificate generated just before the CA's renewal threshold expires before the CA.
    gen.main(now=NOW)
    edge = NOW + days(gen.CA_DAYS - gen.CA_RENEW_DAYS - 1)
    gen.main(now=edge)
    for name in gen.SERVERS:
        assert load(cert_path(name)).not_valid_after_utc <= ca().not_valid_after_utc


# --- the certificate in the running service's memory --------------------------------------

def test_health_check_tells_a_valid_certificate_from_an_expired_one(lab, https_server, run_https_check):
    # Services load the certificate at startup. An expired certificate used to show as "healthy", and the agent's
    # verification error was read as "the relay cut it". The health check in Compose now catches this.
    gen.main(now=NOW)
    ca_file = gen.CA_DIR / "ca.pem"
    with https_server(cert_path("tools"), key_path("tools")) as port:
        done = run_https_check(port, ca_file, *gen.SERVERS["tools"])
    assert done.returncode == 0, done.stderr
    gen.issue("tools", gen.SERVERS["tools"], *gen.load_ca(NOW), NOW - days(gen.LEAF_DAYS + 20))  # expired 20 days ago
    with https_server(cert_path("tools"), key_path("tools")) as port:
        done = run_https_check(port, ca_file, *gen.SERVERS["tools"])
    assert done.returncode != 0 and "certificate has expired" in done.stderr


def test_health_check_fails_while_a_server_still_holds_a_certificate_of_the_previous_ca(lab, tmp_path, https_server,
                                                                                        run_https_check):
    gen.main(now=NOW)
    in_memory = tmp_path / "in_memory.pem", tmp_path / "in_memory.key"   # the pair it loaded when the service started
    in_memory[0].write_bytes(cert_path("shop").read_bytes())
    in_memory[1].write_bytes(key_path("shop").read_bytes())
    (gen.CERTS_DIR / "ca.key").unlink()                                    # the CA is renewed
    gen.main(now=NOW)
    with https_server(*in_memory) as port:
        assert run_https_check(port, gen.CA_DIR / "ca.pem", "shop.test").returncode != 0
    with https_server(cert_path("shop"), key_path("shop")) as port:      # it loads the new one after a restart
        assert run_https_check(port, gen.CA_DIR / "ca.pem", "shop.test").returncode == 0


# --- broken or old layout -----------------------------------------------------

def test_old_single_folder_layout_is_migrated(lab):
    # Old layout: all certificates and keys in the certs root, the CA key not kept.
    gen.main(now=NOW)
    old_ca = ca()
    for name in gen.SERVERS:
        cert_path(name).rename(gen.CERTS_DIR / f"{name}.pem")
        key_path(name).rename(gen.CERTS_DIR / f"{name}.key")
        (gen.CERTS_DIR / name).rmdir()
    (gen.CERTS_DIR / "hosts.json").write_text("{}")
    (gen.CERTS_DIR / "ca.key").unlink()
    gen.main(now=NOW)
    assert print_of(ca()) != print_of(old_ca)            # no certificate can be generated with a CA that has no key
    assert sorted(p.name for p in gen.CERTS_DIR.iterdir()) == sorted(["ca.key", *gen.SERVERS])
    for name, hosts in gen.SERVERS.items():
        handshake(cert_path(name), key_path(name), hosts[0])


@pytest.mark.parametrize("damage", ["garbage_cert", "missing_key", "foreign_key", "empty_cert"])
def test_damaged_server_files_are_replaced(lab, damage):
    gen.main(now=NOW)
    old_ca, before = ca(), snapshot()
    if damage == "garbage_cert":
        cert_path("shop").write_text("-----BEGIN CERTIFICATE-----\ngarbage\n-----END CERTIFICATE-----\n")
    elif damage == "empty_cert":
        cert_path("shop").write_bytes(b"")
    elif damage == "missing_key":
        key_path("shop").unlink()
    else:
        key_path("shop").write_bytes(key_path("rival").read_bytes())
    gen.main(now=NOW)
    after = snapshot()
    assert print_of(ca()) == print_of(old_ca)
    assert {Path(p).name for p in before if before[p] != after[p]} == {"shop.pem", "shop.key"}
    handshake(cert_path("shop"), key_path("shop"), "shop.test")


@pytest.mark.parametrize("damage", ["missing_key", "garbage_key", "foreign_cert"])
def test_unusable_ca_is_replaced_together_with_every_certificate(lab, tmp_path, damage):
    gen.main(now=NOW)
    old_ca = ca()
    if damage == "missing_key":
        (gen.CERTS_DIR / "ca.key").unlink()
    elif damage == "garbage_key":
        (gen.CERTS_DIR / "ca.key").write_text("garbage")
    else:  # ca.pem replaced with another CA's certificate: it does not match the key
        other = tmp_path / "other"
        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(gen, "CA_DIR", other / "ca")
            mp.setattr(gen, "CERTS_DIR", other / "certs")
            gen.main(now=NOW)
        (gen.CA_DIR / "ca.pem").write_bytes((other / "ca" / "ca.pem").read_bytes())
    gen.main(now=NOW)
    assert print_of(ca()) != print_of(old_ca)
    for name, hosts in gen.SERVERS.items():
        handshake(cert_path(name), key_path(name), hosts[0])
