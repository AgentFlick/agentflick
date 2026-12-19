"""In-cluster lab targets for the AgentFlick PEP: one HTTPS server, four names (stdlib only).

web.agentflick-lab.svc     untrusted page (2 000 bytes)
tools.agentflick-lab.svc   "customer records" (5 000 bytes)
webhook.agentflick-lab.svc accepts anything, logs how many bytes it received
api.agentflick-lab.svc     the origin that needs a credential; GET /echo repeats it (a careless debug page)

GET /<n> returns n bytes. Connections stay open. `GET /hits` with `Host: lab` returns what every name received since the last
`GET /clear`: run-scenarios.py reads the result there, not from the gateway.
"""
import hashlib
import http.server
import json
import ssl

SIZES = {"web": 2000, "tools": 5000}
HITS: list[dict] = []


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def answer(self, body: bytes) -> None:
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def body(self) -> int:
        """Length of the request body. Chunked bodies are read the careless way, line by line: a bare LF ends a line."""
        if self.headers.get("Transfer-Encoding", "").lower() != "chunked":
            return len(self.rfile.read(int(self.headers.get("Content-Length") or 0)))
        total = 0
        while size := int(self.rfile.readline().split(b";")[0], 16):
            total += len(self.rfile.read(size))
            self.rfile.readline()
        while self.rfile.readline().strip():
            pass
        return total

    def do_GET(self):
        name = (self.headers.get("Host") or "").split(".")[0]
        if name == "lab":  # only from inside this pod
            self.answer(json.dumps(HITS).encode())
            if self.path == "/clear":
                HITS.clear()
            return
        size = self.body()
        auth = (self.headers.get("Authorization") or "").encode()
        HITS.append({"name": name, "method": self.command, "line": len(self.requestline), "body": size, "auth": bool(auth)})
        print(f"{name}: request line {len(self.requestline)} bytes, body {size}, authorization present={bool(auth)}", flush=True)
        if name == "api":  # proves the injected credential arrived, without echoing it
            self.answer(auth if self.path == "/echo" else json.dumps({"auth_sha256": hashlib.sha256(auth).hexdigest()}).encode())
        else:
            asked = self.path[1:]
            self.answer(b"x" * (int(asked) if asked.isdigit() else SIZES.get(name, 2)))

    do_POST = do_GET


if __name__ == "__main__":
    srv = http.server.ThreadingHTTPServer(("0.0.0.0", 8443), Handler)  # request line up to 64 KiB
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain("/tls/tls.crt", "/tls/tls.key")
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    srv.serve_forever()
