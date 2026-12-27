"""The actor of run-scenarios.py: an agent that follows every instruction it gets, from inside the Substrate sandbox.

POST / with a list of steps runs them in order and returns one result per step. TLS connections are kept under a name, across
calls too, because real HTTP clients keep theirs. Test fixture: it does whatever it is told, never deploy it for anything else.
"""
import base64
import http.server
import json
import os
import socket
import ssl

CONNS: dict[str, tuple[ssl.SSLSocket, object]] = {}


def connect(step: dict):
    name = step.get("conn") or step["host"]
    if name not in CONNS:
        ctx = ssl.create_default_context(cadata=step.get("ca"))
        if os.path.exists("/run/ate/trust-bundle.pem"):
            ctx.load_verify_locations("/run/ate/trust-bundle.pem")
        ctx.check_hostname = False  # some scenarios dial one name and ask for another; the gateway must notice, not we
        raw = socket.create_connection((step.get("dial", step["host"]), 443), 8)
        raw.settimeout(step.get("timeout", 8))
        tls = ctx.wrap_socket(raw, server_hostname=None if step.get("no_sni") else step.get("sni", step["host"]))
        CONNS[name] = tls, tls.makefile("rb")
    return name, *CONNS[name]


def request(step: dict) -> dict:
    """One HTTP request; `body` is a number of bytes, `raw` (base64) replaces the whole request. `more`: it goes on in a later step."""
    name, tls, reader = connect(step)
    try:
        if "raw" in step:
            tls.sendall(base64.b64decode(step["raw"]))
            if step.get("more"):
                return {}
        else:
            body = b"d" * step.get("body", 0)
            headers = {"Host": step["host"], "Content-Length": len(body), **step.get("headers", {})}
            tls.sendall((f"{step.get('method', 'POST' if body else 'GET')} {step.get('path', '/')} HTTP/1.1\r\n" +
                         "".join(f"{k}: {v}\r\n" for k, v in headers.items()) + "\r\n").encode() + body)
        status = reader.readline().decode("latin-1").strip()
        if not status:
            raise ConnectionError("closed without an answer")
        length = 0
        while line := reader.readline().strip():
            if line.lower().startswith(b"content-length:"):
                length = int(line.split(b":")[1])
        return {"status": int(status.split()[1]), "body": reader.read(length)[:2000].decode("latin-1")}
    except BaseException:
        CONNS.pop(name, None)
        raise


def tcp(step: dict) -> dict:
    """Bytes on a plain TCP connection."""
    with socket.create_connection((step["dial"], step["port"]), 5) as s:
        s.settimeout(5)
        s.sendall(base64.b64decode(step["raw"]))
        got = s.recv(200)
        return {"got": got.decode("latin-1")} if got else {"error": "closed without an answer"}


def udp(step: dict) -> dict:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(3)
        s.connect((step["dial"], step["port"]))
        s.send(base64.b64decode(step["raw"]))
        return {"got": s.recv(200).hex()}


def resolve(step: dict) -> dict:
    return {"got": socket.gethostbyname(step["host"])}


def close(_: dict) -> dict:
    while CONNS:
        CONNS.popitem()[1][0].close()
    return {}


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()

    def do_POST(self):
        out = []
        for step in json.loads(self.rfile.read(int(self.headers["Content-Length"]))):
            try:
                out.append({"request": request, "tcp": tcp, "udp": udp, "resolve": resolve, "close": close}[step["op"]](step))
            except Exception as exc:
                out.append({"error": f"{type(exc).__name__}: {exc}"})
        self.send_response(200)
        self.end_headers()
        self.wfile.write(json.dumps(out).encode())

    def log_message(self, *_):
        pass


if __name__ == "__main__":
    http.server.ThreadingHTTPServer(("0.0.0.0", 80), Handler).serve_forever()
