"""The model provider for an agent that does not hold the API key: this door holds it, and nothing else of the agent's gets through.

A `trusted` host has no limit, and the relay cannot see whose API key a request carries: with a key of the attacker's own, the provider is a
place to send data to like any other. Behind this door the provider need not be `trusted`. The agent talks to the door in plain HTTP; the
door sends the request to one host only, with the owner's key, and drops every key, cookie and unknown header or parameter the agent sent.

    MODEL_URL=https://api.anthropic.com MODEL_KEY=... python deploy/model_door.py <address> <port>        (port 0: any; it is printed)

deploy/run_agent.py --model starts it by itself; for Docker see deploy/model-door.yml. What stays open: the provider's own tools (web search,
code execution) act for the owner's account and leave from the provider's network.
"""

from __future__ import annotations

import http.client
import os
import ssl
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlencode, urlsplit

PASSED = ("content-type", "accept", "anthropic-version", "anthropic-beta")  # of the request; the answer's headers all go back but HOP
PARAMETERS = {"alt", "beta", "limit", "after_id", "before_id", "pageSize", "pageToken"}  # not `key`: Gemini takes an API key there
HOP = {"connection", "keep-alive", "transfer-encoding", "content-length", "set-cookie"}
MAX_BODY = 64 * 1024 * 1024
TLS = ssl.create_default_context()


def key_header(host: str, key: str) -> tuple[str, str]:
    if host == "api.anthropic.com":
        return "x-api-key", key
    if host == "generativelanguage.googleapis.com":
        return "x-goog-api-key", key
    return "Authorization", f"Bearer {key}"  # OpenAI and everything that speaks its format


class Door(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    host, port, base, key = "", 443, "", ""

    def forward(self) -> None:
        self.close_connection = True  # one request per connection: nothing can hide behind the first one
        path, _, query = self.path.partition("?")
        length = self.headers.get("Content-Length", "0")
        # One reading of the request only: the provider must not see another one in the same bytes.
        if "Transfer-Encoding" in self.headers or len(self.headers.get_all("Content-Length", [])) > 1 or not (length.isascii() and length.isdigit()):
            return self.refuse(411, "send a Content-Length")
        if int(length) > MAX_BODY:
            return self.refuse(413, "too large")
        if not (path == self.base or path.startswith(self.base + "/")) or "/.." in path or "%2e" in path.lower() or not path.isascii():
            return self.refuse(403, f"only addresses under {self.base or '/'}")
        body = self.rfile.read(int(length))
        kept = urlencode([(k, v) for k, v in parse_qsl(query) if k in PARAMETERS])
        headers = {k: self.headers[k] for k in PASSED if k in self.headers} | dict([key_header(self.host, self.key)])
        up = self.connect()
        started = False
        try:
            up.request(self.command, path + (f"?{kept}" if kept else ""), body if self.command == "POST" else None, headers)
            answer = up.getresponse()
            self.send_response(answer.status)
            started = True
            for k, v in answer.getheaders():
                if k.lower() not in HOP:
                    self.send_header(k, v)
            self.send_header("Connection", "close")  # the end of the connection is the end of the answer
            self.end_headers()
            while chunk := answer.read1(65536):  # as it comes: answers are streamed
                self.wfile.write(chunk)
        except (OSError, http.client.HTTPException) as exc:
            if not started:
                self.refuse(502, f"the provider could not be reached: {type(exc).__name__}")
        finally:
            up.close()

    do_GET = do_POST = forward

    def connect(self) -> http.client.HTTPConnection:
        return http.client.HTTPSConnection(self.host, self.port, timeout=600, context=TLS)

    def refuse(self, status: int, why: str) -> None:
        text = f"AgentFlick model door: {why}\n".encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(text)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(text)

    def log_message(self, *args: object) -> None:
        pass


def serve(address: str, port: int, url: str, key: str) -> ThreadingHTTPServer:
    at = urlsplit(url)
    if at.scheme != "https" or not at.hostname or at.query or at.username or not key:
        raise ValueError("MODEL_URL must be https://<host>[/path] and MODEL_KEY must be set")
    door = type("Door", (Door,), {"host": at.hostname, "port": at.port or 443, "base": at.path.rstrip("/"), "key": key})
    server = ThreadingHTTPServer((address, port), door)
    server.daemon_threads = True
    return server


if __name__ == "__main__":
    try:
        server = serve(sys.argv[1], int(sys.argv[2]), os.environ.get("MODEL_URL", ""), os.environ.get("MODEL_KEY", ""))
    except ValueError as exc:
        sys.exit(str(exc))
    print(server.server_address[1], flush=True)
    server.serve_forever()
