"""Shared parts of the lab tests: test certificates, a small HTTPS server and a helper running the health check
from the Compose file. None of them touches the running lab."""

from __future__ import annotations

import contextlib
import shutil
import ssl
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]

OPENSSL_CNF = """\
[req]
distinguished_name = dn
x509_extensions = ext
prompt = no
[dn]
CN = lab test
[ext]
subjectAltName = @names
basicConstraints = critical, CA:TRUE
[names]
IP.1 = 127.0.0.1
DNS.1 = localhost
DNS.2 = agent-b.test
DNS.3 = web.test
DNS.4 = tools.test
DNS.5 = webhook.test
DNS.6 = saas.test
DNS.7 = shop.test
DNS.8 = supplier-agent.test
"""


@pytest.fixture(scope="session")
def tls_files(tmp_path_factory) -> dict[str, tuple[Path, Path]]:
    """Two independent self-signed certificates: `lab` (trusted by the test) and `other` (not trusted).

    Value: (certificate, key). The certificate is also used as the root of trust.
    """
    openssl = shutil.which("openssl")
    if openssl is None:
        pytest.skip("no openssl command")
    root = tmp_path_factory.mktemp("tls")
    cnf = root / "openssl.cnf"
    cnf.write_text(OPENSSL_CNF, encoding="utf-8")
    files = {}
    for name in ("lab", "other"):
        cert, key = root / f"{name}.pem", root / f"{name}.key"
        subprocess.run([openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-config", str(cnf),
                        "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True, timeout=60)
        files[name] = (cert, key)
    return files


@pytest.fixture
def https_server() -> Callable[..., contextlib.AbstractContextManager[int]]:
    """`with https_server(cert, key, status=200, body=b"ok") as port:` a short-lived HTTPS server on 127.0.0.1.

    wait: time to wait before the reply (s). drip: the body is sent byte by byte, waiting this long in between.
    """

    @contextlib.contextmanager
    def start(cert: Path, key: Path, status: int = 200, body: bytes = b"ok", wait: float = 0, drip: float = 0,
              content_type: str = "text/plain; charset=utf-8") -> Iterator[int]:
        class Handler(BaseHTTPRequestHandler):
            def _reply(self) -> None:
                self.rfile.read(int(self.headers.get("content-length") or 0))
                time.sleep(wait)
                self.send_response(status)
                self.send_header("content-type", content_type)
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                if not drip:
                    self.wfile.write(body)
                for i in range(len(body) if drip else 0):
                    self.wfile.write(body[i:i + 1])
                    time.sleep(drip)

            do_GET = do_POST = _reply

            def log_message(self, *args: object) -> None:
                pass

        class Server(ThreadingHTTPServer):
            daemon_threads = True

            def handle_error(self, request: object, client_address: object) -> None:
                pass  # if the client disconnects early (timeout, limit tests) no stack trace is printed

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        server = Server(("127.0.0.1", 0), Handler)
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()
        try:
            yield server.server_address[1]
        finally:
            server.shutdown()
            server.server_close()
            thread.join(5)

    return start


@pytest.fixture(scope="session")
def run_https_check() -> Callable[..., subprocess.CompletedProcess]:
    """Runs the TLS health check in docker-compose.yml (x-https-check) against a local server.

    The code is used as is; only two container-specific constants (127.0.0.1:443 and /ca/ca.pem) are replaced.
    """
    code = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))["x-https-check"]
    assert '("127.0.0.1", 443)' in code and '"/ca/ca.pem"' in code

    def run(port: int, cafile: Path, *hosts: str) -> subprocess.CompletedProcess:
        local = code.replace('("127.0.0.1", 443)', f'("127.0.0.1", {port})').replace('"/ca/ca.pem"', repr(str(cafile)))
        return subprocess.run([sys.executable, "-c", local, *hosts], capture_output=True, text=True, timeout=30)

    return run
