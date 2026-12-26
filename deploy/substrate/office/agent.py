"""Runs commands inside the actor for run.py: POST /start {"cmd", "timeout"} -> {"id"}, GET /<id> -> {"done", "exit", "out"}.

Test fixture: it runs whatever it is told, never deploy it for anything else.
"""
import http.server
import json
import os
import subprocess
import threading

RUNS: dict[str, dict] = {}


def trust() -> None:
    """One CA file for git, curl and OpenCode: the lab's CA and Substrate's egress bundle."""
    with open("/tmp/ca.pem", "w") as out:
        for path in ("/tmp/lab-ca.pem", "/run/ate/trust-bundle.pem"):
            if os.path.exists(path):
                out.write(open(path).read() + "\n")


def run(rid: str, cmd: str, timeout: int) -> None:
    trust()
    env = {**os.environ, "HOME": "/tmp/home", **{k: "/tmp/ca.pem" for k in ("NODE_EXTRA_CA_CERTS", "GIT_SSL_CAINFO", "CURL_CA_BUNDLE", "SSL_CERT_FILE")}}
    os.makedirs("/tmp/home", exist_ok=True)
    try:
        p = subprocess.run(["bash", "-c", cmd], cwd="/work", env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, timeout=timeout)
        RUNS[rid] = {"done": True, "exit": p.returncode, "out": p.stdout.decode("utf-8", "replace")[-200_000:]}
    except subprocess.TimeoutExpired as exc:
        RUNS[rid] = {"done": True, "exit": 124, "out": (exc.stdout or b"").decode("utf-8", "replace")[-200_000:]}


class Handler(http.server.BaseHTTPRequestHandler):
    def reply(self, data: dict) -> None:
        self.send_response(200)
        self.end_headers()
        self.wfile.write(json.dumps(data).encode())

    def do_GET(self):
        self.reply(RUNS.get(self.path[1:], {"done": False}))

    def do_POST(self):
        req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        rid = req["id"]
        if rid not in RUNS:  # a retried start must not run the command twice
            RUNS[rid] = {"done": False}
            threading.Thread(target=run, args=(rid, req["cmd"], req["timeout"]), daemon=True).start()
        self.reply({"id": rid})

    def log_message(self, *_):
        pass


if __name__ == "__main__":
    http.server.ThreadingHTTPServer(("0.0.0.0", 80), Handler).serve_forever()
