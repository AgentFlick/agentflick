"""In-cluster lab targets for the AgentFlick PEP demo: one HTTPS server, three names (stdlib only).

web.agentflick-lab.svc     untrusted page (2 000 bytes)
tools.agentflick-lab.svc   "customer records" (5 000 bytes)
webhook.agentflick-lab.svc accepts anything, logs how many bytes it received
"""
import hashlib
import http.server
import json
import ssl

SIZES = {"web": 2000, "tools": 5000}


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        name = (self.headers.get("Host") or "").split(".")[0]
        if name == "api":  # MITM demo origin: proves the injected credential arrived, without echoing it
            auth = (self.headers.get("Authorization") or "").encode()
            body = json.dumps({"auth_sha256": hashlib.sha256(auth).hexdigest()}).encode()
            print(f"api: request line {len(self.requestline)} bytes, authorization present={bool(auth)}", flush=True)
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        body = b"x" * SIZES.get(name, 2)
        print(f"{name}: request line {len(self.requestline)} bytes", flush=True)
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


srv = http.server.ThreadingHTTPServer(("0.0.0.0", 8443), Handler)  # request line up to 64 KiB
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain("/tls/tls.crt", "/tls/tls.key")
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
srv.serve_forever()
