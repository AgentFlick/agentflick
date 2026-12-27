"""A stand-in for Kubernetes' API: objects under their paths, each with a version that every write raises."""

from __future__ import annotations

import itertools
import json
import ssl
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from cryptography.x509.oid import ExtendedKeyUsageOID

from agentflick.substrate.tests.simulator import CA, _pem


class KubeApi(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, root: Path) -> None:
        super().__init__(("127.0.0.1", 0), Handler)
        ca = CA("kube-ca")
        cert, key = ca.issue("kubernetes", server_name="localhost", eku=ExtendedKeyUsageOID.SERVER_AUTH)
        _pem(root / "ca.crt", ca.cert)
        (root / "token").write_text("t0ken\n")
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(_pem(root / "kubernetes.pem", cert), _pem(root / "kubernetes.key", key))
        self.socket = tls.wrap_socket(self.socket, server_side=True, do_handshake_on_connect=False)
        self.objects: dict[str, dict[str, Any]] = {}
        self.lock, self.versions = threading.Lock(), itertools.count(1)
        self.down, self.names_people = False, True
        self.kinds: set[str] = set()  # paths that can be listed, although nothing is there
        self.env = {"KUBE_ACCOUNT": str(root), "KUBERNETES_SERVICE_HOST": "localhost", "KUBERNETES_SERVICE_PORT": str(self.server_port)}
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def handle_error(self, request: Any, client_address: Any) -> None:
        """Who was killed has hung up."""

    def carry_out(self, method: str, path: str, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        path = path.removesuffix("/status")
        with self.lock:
            if method == "POST":
                path = f"{path}/{body['metadata']['name']}"
                if path in self.objects:
                    return 409, {"message": "it exists"}
                body = body | {"metadata": body["metadata"] | {"uid": uuid.uuid4().hex}}
                if "question" in body and self.names_people:  # deploy/substrate/approvals.yaml
                    body = body | {"question": body["question"] | {"signed": True}}
            elif method == "GET" and path in self.kinds:
                return 200, {"items": [thing for name, thing in self.objects.items() if name.rpartition("/")[0] == path]}
            elif path not in self.objects:
                return 404, {"message": "not found"}
            if method == "PUT" and body["metadata"].get("resourceVersion") not in (None, self.objects[path]["metadata"]["resourceVersion"]):
                return 409, {"message": "the object has been modified"}
            if any(self.objects[path]["metadata"].get(key) != value for key, value in body.get("preconditions", {}).items()):
                return 409, {"message": "the object is another one by now"}
            if method == "DELETE":
                return 200, self.objects.pop(path)
            if method == "PATCH":  # shortcut: merges the outermost fields only; more when a caller needs it
                body = {**self.objects[path], **body}
            if method != "GET":
                self.objects[path] = body | {"metadata": body["metadata"] | {"resourceVersion": str(next(self.versions))}}
            return 200, self.objects[path]


class Handler(BaseHTTPRequestHandler):
    server: KubeApi

    def answer(self) -> None:
        said = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.server.down:
            self.close_connection = True
            return
        status, body = (401, {}) if self.headers["Authorization"] != "Bearer t0ken" else self.server.carry_out(self.command, self.path, json.loads(said or b"{}"))
        text = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(text)))
        self.end_headers()
        self.wfile.write(text)

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = answer

    def log_message(self, *args: Any) -> None:
        pass
