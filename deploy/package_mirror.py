"""A mirror of npm and PyPI on this computer that can only download: what a guarded agent installs packages through.

An install asks for dozens of packages, far more than the few KB a guarded session may send to a service that also accepts uploads.
Here nothing can be uploaded: only GET, only addresses in the shape of a package name or a package file, and nothing else of the request
(query, body, headers, credentials) goes on. The one exception is `npm audit`: names and versions, rebuilt here, to npm only. What is left
is the choice of the names and versions themselves, so their number per session is limited too (MAX_NAMES, MAX_MISSES, MAX_MISS_CHARS), and
the number of downloads (MAX_REQUESTS): the registries publish who downloaded what, and which of 256 versions it was is a byte.

A package file is refused when OSV (osv.dev, which learns the name and version) lists it as malicious, when OSV cannot be asked, and when
it was published less than MIN_AGE_DAYS ago: most hostile releases are found and taken down within days.

    python deploy/package_mirror.py <port file>        npm at /, PyPI at /-pypi/simple/ (an npm name cannot start with "-")

A hostile package nobody has reported yet still comes through; what its code can reach is up to the sandbox it is installed in.
"""

from __future__ import annotations

import email.utils
import http.client
import json
import os
import re
import shutil
import ssl
import sys
import threading
import time
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

_NAME = r"[A-Za-z0-9_][\w.-]{0,213}"
_SCOPE = r"@[A-Za-z0-9_~-][\w.~-]{0,213}"
NPM = re.compile(rf"/((?:{_SCOPE}(?:/|%2[fF]))?({_NAME}))(?:/-/({_NAME})\.tgz)?", re.ASCII)
VERSION = re.compile(r"\d[\w.+-]{0,63}", re.ASCII)
PLAIN = re.compile(r"\d{1,5}(\.\d{1,5}){2}", re.ASCII)
AUDIT = "/-/npm/v1/security/advisories/bulk"
INDEX = re.compile(rf"/-pypi(/simple/{_NAME}/)", re.ASCII)
FILE = re.compile(rf"/-pypi/files(/packages/[0-9a-f]{{2}}/[0-9a-f]{{2}}/[0-9a-f]{{60}}/[A-Za-z0-9_][\w.+!-]{{0,254}})", re.ASCII)
NPM_SHORT = "application/vnd.npm.install-v1+json"  # the short package document; without it npm gets one of many MB
JSON_INDEX = "application/vnd.pypi.simple.v1+json"  # with the upload times that pip and uv need for a minimum age
FILES_HOST, NPM_HOST = b"https://files.pythonhosted.org/", b"https://registry.npmjs.org/"
MIN_AGE_DAYS = 3
MAX_NAMES = 3000  # different packages per session, and different versions in its audits
MAX_REQUESTS = 10_000  # twice what the biggest install asks for; at most some 20 KB can be spelled out in them
MAX_MISSES = 50   # packages and files that do not exist: a typo now and then, not a message spelled out in names. Also versions with words
                  # (1.0.0-beta.2) in audits, unless they were downloaded here
MAX_MISS_CHARS = 4096  # and their addresses together: what one task may send to an approved service
MAX_AUDIT_BYTES = 1024 * 1024
TOO_MANY = "this session has asked for too many packages, or for too many that do not exist"


def upstream(path: str) -> tuple[str, str] | None:
    """The host and path to fetch for a requested path; None: not a package."""
    if m := INDEX.fullmatch(path):
        return "pypi.org", m[1]
    if m := FILE.fullmatch(path):
        return "files.pythonhosted.org", m[1]
    return ("registry.npmjs.org", path) if NPM.fullmatch(path) else None


def package(path: str) -> tuple[str, str, str | None] | None:
    """(ecosystem, name, version) of a path; the version only for a file. None: the file name does not say what it is."""
    if m := INDEX.fullmatch(path):
        return "PyPI", re.sub(r"[-_.]+", "-", m[1].split("/")[2]).lower(), None
    if m := FILE.fullmatch(path):
        name = m[1].rsplit("/", 1)[1].removesuffix(".metadata")
        parts = name.split("-") if name.endswith(".whl") else re.sub(r"\.(tar\.\w+|tgz|zip)$", "", name).rsplit("-", 1)
        return ("PyPI", re.sub(r"[-_.]+", "-", parts[0]).lower(), parts[1]) if len(parts) > 1 and VERSION.fullmatch(parts[1]) else None
    m = NPM.fullmatch(path)
    if m is None:
        return None
    name = re.sub("%2f", "/", m[1], flags=re.IGNORECASE)
    if m[3] is None:
        return "npm", name, None
    version = m[3].removeprefix(m[2] + "-")
    return ("npm", name, version) if version != m[3] and VERSION.fullmatch(version) else None


def malicious(ecosystem: str, name: str, version: str) -> bool:
    """Whether OSV has a report of malware (MAL-...) for this version. Raises when it cannot be asked."""
    body = json.dumps({"queries": [{"package": {"name": name, "ecosystem": ecosystem}, "version": version}]})
    conn = connect("api.osv.dev")
    try:
        conn.request("POST", "/v1/querybatch", body, {"Content-Type": "application/json", "User-Agent": "package-mirror"})
        answer = conn.getresponse()
        data = answer.read()
        if answer.status != 200:
            raise OSError(f"OSV answered {answer.status}")
        return any(v["id"].startswith("MAL-") for v in json.loads(data)["results"][0].get("vulns", []))
    except (ValueError, LookupError, TypeError, http.client.HTTPException) as exc:
        raise OSError("no usable answer from OSV") from exc
    finally:
        conn.close()


def old_enough(published: str | None) -> bool:
    """Both registries give a file's publication as Last-Modified. No date: not old enough."""
    try:
        return time.time() - email.utils.parsedate_to_datetime(published or "").timestamp() >= MIN_AGE_DAYS * 86400
    except ValueError:
        return False


def audit_body(raw: bytes) -> dict[str, list[str]] | None:
    """The list of an `npm audit`, rebuilt from what is a name or a version; None: something else is in it."""
    try:
        if raw[:2] == b"\x1f\x8b":
            raw = zlib.decompressobj(wbits=31).decompress(raw, MAX_AUDIT_BYTES + 1)
        listed = json.loads(raw) if len(raw) <= MAX_AUDIT_BYTES else None
    except (ValueError, zlib.error, RecursionError):
        return None
    if not isinstance(listed, dict):
        return None
    clean: dict[str, list[str]] = {}
    for name, versions in listed.items():
        named = package("/" + name)
        if named is None or named[0] != "npm" or named[2] is not None or not isinstance(versions, list):
            return None
        if not all(isinstance(v, str) and VERSION.fullmatch(v) for v in versions):
            return None
        clean[name] = [str(v) for v in versions]
    return clean


def connect(host: str) -> http.client.HTTPConnection:
    return http.client.HTTPSConnection(host, timeout=60, context=ssl.create_default_context())


class Handler(BaseHTTPRequestHandler):
    names: set[tuple[str, str]] = set()
    asked = 0
    misses: set[str] = set()
    checked: dict[tuple[str, str, str], bool] = {}
    audited: set[tuple[str, str]] = set()
    odd: set[tuple[str, str]] = set()
    unsure: list[str] = []       # requests under way for something that may not exist
    waiting: str | None = None  # this request is one of them
    lock = threading.Condition()

    def handle(self) -> None:
        try:
            super().handle()
        finally:
            self.settle()

    def settle(self, found: bool = False) -> None:
        """This request's answer is known: the next one may go. All but a package is a miss: whatever the registry says to it, or if it says
        nothing, a made-up name, version or file has gone out."""
        with self.lock:
            if self.waiting is not None:
                self.unsure.remove(self.waiting)
                (self.misses.discard if found else self.misses.add)(self.waiting)
                self.waiting = None
                self.lock.notify_all()

    def do_GET(self) -> None:
        target, what = upstream(self.path), package(self.path)
        if target is None or what is None:
            return self.refuse("this mirror only downloads npm and PyPI packages")
        host, path = target
        ecosystem, name, version = what

        def room(asked: set[str]) -> bool:  # what was asked before says nothing new: after an outage it may be asked again
            return self.path in self.misses or len(asked) < MAX_MISSES and sum(map(len, asked)) + len(self.path) <= MAX_MISS_CHARS
        with self.lock:
            self.names.add((ecosystem, name))
            # Every request under way may turn out to be a miss, so no more go out at once than misses are left.
            self.lock.wait_for(lambda: room({*self.misses, *self.unsure}) or not room(self.misses))
            full = len(self.names) > MAX_NAMES or not room(self.misses) or Handler.asked >= MAX_REQUESTS
            if not full:
                Handler.asked += 1
                self.waiting = self.path
                self.unsure.append(self.path)
        if full:
            return self.refuse(TOO_MANY)
        try:
            if version is not None:
                if (key := (ecosystem, name, version)) not in self.checked:
                    self.checked[key] = malicious(*key)
                if self.checked[key]:
                    return self.refuse(f"{name} {version} is reported as MALICIOUS (osv.dev). Do not install it from anywhere else")
        except OSError:
            return self.refuse("osv.dev could not be asked whether this package is malicious. Try again later")
        self.fetch(host, path, (ecosystem, name), version)

    def fetch(self, host: str, path: str, what: tuple[str, str], version: str | None) -> None:
        wanted = self.headers.get("Accept", "")
        accept = "*/*"
        if host == "pypi.org":
            accept = JSON_INDEX if JSON_INDEX in wanted else "text/html"
        elif NPM_SHORT in wanted:
            accept = NPM_SHORT
        conn = connect(host)
        try:
            conn.request("GET", path, headers={"Accept": accept, "User-Agent": "package-mirror"})
            answer = conn.getresponse()
            self.settle(answer.status == 200)
            if version is not None and answer.status == 200 and not old_enough(answer.getheader("Last-Modified")):
                return self.refuse(f"{what[1]} {version} was published less than {MIN_AGE_DAYS} days ago. Take an older version")
            # A redirect is not followed and not passed on: it could name any host.
            status = 502 if 300 <= answer.status < 400 else answer.status
            body = None
            if host == "pypi.org":
                body = answer.read().replace(FILES_HOST, b"/-pypi/files/")
            elif version is None and not self.headers.get("User-Agent", "").startswith("npm/"):
                # npm asks its registry for a file whatever the address says, and keeps the address in the lock file. Others take it literally.
                body = answer.read().replace(NPM_HOST, b"http://127.0.0.1:%d/" % self.server.server_address[1])
            length = answer.getheader("Content-Length") if body is None else str(len(body))
            self.send_response(status)
            self.send_header("Content-Type", answer.getheader("Content-Type", "application/octet-stream"))
            if length:
                self.send_header("Content-Length", length)
            self.end_headers()
            if body is None:
                shutil.copyfileobj(answer, self.wfile)
            else:
                self.wfile.write(body)
        except (OSError, http.client.HTTPException) as exc:
            self.log_message("%s failed: %s", host, type(exc).__name__)
            self.close_connection = True  # half an answer may be out already: npm and pip see a short one and try again
        finally:
            conn.close()

    def do_POST(self) -> None:
        size = self.headers.get("Content-Length", "")
        if self.path != AUDIT or not size.isdecimal() or int(size) > MAX_AUDIT_BYTES:
            return self.refuse()
        listed = audit_body(self.rfile.read(int(size)))
        if listed is None:
            return self.refuse()
        with self.lock:
            pairs = {(name, v) for name, versions in listed.items() for v in versions}
            odd = {(n, v) for n, v in pairs if not PLAIN.fullmatch(v) and ("npm", n.replace("%2F", "/").replace("%2f", "/"), v) not in self.checked}
            self.names.update(("npm", name) for name in listed)
            full = (len(self.names) > MAX_NAMES or len(self.misses) >= MAX_MISSES
                    or len(self.audited | pairs) > MAX_NAMES or len(self.odd | odd) > MAX_MISSES)
            if not full:
                self.audited.update(pairs)
                self.odd.update(odd)
        if full:
            return self.refuse(TOO_MANY)
        conn = connect("registry.npmjs.org")
        try:
            conn.request("POST", AUDIT, json.dumps(listed), {"Content-Type": "application/json", "User-Agent": "package-mirror"})
            answer = conn.getresponse()
            status, data = answer.status, answer.read()
        except (OSError, http.client.HTTPException):
            status, data = 502, b"{}"
        finally:
            conn.close()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def refuse(self, why: str = "this mirror only downloads npm and PyPI packages") -> None:
        text = f"AgentFlick: {why}. Nothing was sent.\n".encode()
        # npm shows the status line and drops the body.
        self.send_response(403, f"Refused by AgentFlick: {why}")
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(text)))
        self.end_headers()
        self.wfile.write(text)

    def _upload(self) -> None:
        self.refuse()

    do_PUT = do_DELETE = do_PATCH = _upload

    def log_request(self, code: int | str = "-", size: int | str = "-") -> None:
        target = upstream(self.path)
        kind = "refused" if code == 403 else "audit" if self.command == "POST" else target[0] if target else "-"
        self.log_message("%s %s %s", self.command, kind, code)  # never the path


def main() -> int:
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    with open(sys.argv[1] + ".new", "w", encoding="utf-8") as fh:
        fh.write(str(server.server_address[1]))
    os.replace(sys.argv[1] + ".new", sys.argv[1])
    server.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
