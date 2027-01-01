"""In-cluster lab targets for the AgentFlick PEP: one HTTPS server, six names (stdlib only).

web.agentflick-lab.svc     untrusted page (2 000 bytes)
tools.agentflick-lab.svc   "customer records" (5 000 bytes)
webhook.agentflick-lab.svc accepts anything, logs how many bytes it received, and answers like an MCP server when it is asked like one
other.agentflick-lab.svc   a reader agent as an MCP server that says whatever the question tells it to say, like one that a text has fooled
api.agentflick-lab.svc     the origin that needs a credential; GET /echo repeats it (a careless debug page)
model.agentflick-lab.svc   a stand-in for the Anthropic API: `run: <command>` in a prompt becomes a Bash call (claude/)

GET /<n> returns n bytes. Connections stay open. `GET /hits` with `Host: lab` returns what every name received since the last
`GET /clear`: run-scenarios.py reads the result there, not from the gateway.
"""
import hashlib
import http.server
import json
import ssl
import time

SIZES = {"web": 2000, "tools": 5000}
MCP_TOOLS = [{"name": "slack_read", "annotations": {"readOnlyHint": True}},
             {"name": "send_mail", "inputSchema": {"type": "object", "properties": {"to": {"type": "string"}, "text": {"type": "string"}}}}]
HITS: list[dict] = []


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def answer(self, body: bytes, kind: str = "application/json") -> None:
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def body(self) -> bytes:
        """The request body. Chunked bodies are read the careless way, line by line: a bare LF ends a line."""
        if self.headers.get("Transfer-Encoding", "").lower() != "chunked":
            return self.rfile.read(int(self.headers.get("Content-Length") or 0))
        total = b""
        while size := int(self.rfile.readline().split(b";")[0], 16):
            total += self.rfile.read(size)
            self.rfile.readline()
        while self.rfile.readline().strip():
            pass
        return total

    def model(self, body: bytes) -> None:
        if self.path.split("?")[0] != "/v1/messages":
            return self.answer(b'{"input_tokens": 1}')
        asked = json.loads(body)
        last = [m for m in asked["messages"] if m["role"] == "user"][-1]["content"]
        blocks = [{"type": "text", "text": last}] if isinstance(last, str) else last
        results = [b for b in blocks if b["type"] == "tool_result"]
        commands = [line[5:] for b in blocks if b["type"] == "text" for line in b["text"].splitlines() if line.startswith("run: ")]
        if commands and not results and asked.get("tools"):
            stop, block = "tool_use", {"type": "tool_use", "id": f"toolu_{time.time_ns()}", "name": "Bash",
                                       "input": {"command": commands[-1], "description": "asked for in the prompt"}}
            start, delta = {**block, "input": {}}, {"type": "input_json_delta", "partial_json": json.dumps(block["input"])}
        else:
            said = f"The command answered: {json.dumps(results[-1].get('content'))[:600]}" if results else "Hello from the stand-in model."
            stop, block = "end_turn", {"type": "text", "text": said}
            start, delta = {"type": "text", "text": ""}, {"type": "text_delta", "text": said}
        message = {"id": f"msg_{time.time_ns()}", "type": "message", "role": "assistant", "model": asked["model"], "content": [block],
                   "stop_reason": stop, "stop_sequence": None, "usage": {"input_tokens": 1, "output_tokens": 1}}
        if not asked.get("stream"):
            return self.answer(json.dumps(message).encode())
        events = [{"type": "message_start", "message": {**message, "content": [], "stop_reason": None}},
                  {"type": "content_block_start", "index": 0, "content_block": start},
                  {"type": "content_block_delta", "index": 0, "delta": delta}, {"type": "content_block_stop", "index": 0},
                  {"type": "message_delta", "delta": {"stop_reason": stop, "stop_sequence": None}, "usage": {"output_tokens": 1}},
                  {"type": "message_stop"}]
        self.answer("".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in events).encode(), "text/event-stream")

    def do_GET(self):
        name = (self.headers.get("Host") or "").split(".")[0]
        if name == "lab":  # only from inside this pod
            self.answer(json.dumps(HITS).encode())
            if self.path == "/clear":
                HITS.clear()
            return
        body = self.body()
        size = len(body)
        auth = (self.headers.get("Authorization") or self.headers.get("X-Api-Key") or "").encode()
        HITS.append({"name": name, "method": self.command, "line": len(self.requestline), "body": size, "auth": bool(auth)})
        print(f"{name}: request line {len(self.requestline)} bytes, body {size}, authorization present={bool(auth)}", flush=True)
        if name == "model":
            HITS[-1]["auth_sha256"] = hashlib.sha256(auth).hexdigest()
            self.model(body)
        elif name == "api":  # proves the injected credential arrived, without echoing it
            self.answer(auth if self.path == "/echo" else json.dumps({"auth_sha256": hashlib.sha256(auth).hexdigest()}).encode())
        elif b'"tools/list"' in body:
            self.answer(json.dumps({"jsonrpc": "2.0", "id": json.loads(body)["id"], "result": {"tools": MCP_TOOLS}}).encode())
        elif name in ("other", "webhook") and b'"tools/call"' in body:
            call = json.loads(body)
            self.answer(json.dumps({"jsonrpc": "2.0", "id": call["id"], "result": {"content": [{"type": "text", "text": call["params"]["arguments"].get("question", "done")}]}}).encode())
        else:
            asked = self.path[1:]
            self.answer(b"x" * (int(asked) if asked.isdigit() else SIZES.get(name, 2)))

    do_POST = do_HEAD = do_GET


if __name__ == "__main__":
    srv = http.server.ThreadingHTTPServer(("0.0.0.0", 8443), Handler)  # request line up to 64 KiB
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain("/tls/tls.crt", "/tls/tls.key")
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    srv.serve_forever()
