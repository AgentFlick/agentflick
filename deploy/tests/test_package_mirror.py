"""deploy/package_mirror.py: packages come down, nothing else of a request goes up."""

from __future__ import annotations

import email.utils
import gzip
import http.client
import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from deploy import package_mirror as mirror

HASH = "aa/bb/" + "c" * 60


@pytest.mark.parametrize("path, host", [
    ("/express", "registry.npmjs.org"),
    ("/@types/node", "registry.npmjs.org"),
    ("/@types%2fnode", "registry.npmjs.org"),
    ("/express/-/express-5.3.0.tgz", "registry.npmjs.org"),
    ("/@types/node/-/node-22.0.0.tgz", "registry.npmjs.org"),
    ("/-pypi/simple/requests/", "pypi.org"),
    (f"/-pypi/files/packages/{HASH}/torch-2.9.0+cpu-py3-none-any.whl.metadata", "files.pythonhosted.org"),
])
def test_packages_are_fetched(path: str, host: str) -> None:
    target = mirror.upstream(path)
    assert target is not None and target[0] == host


@pytest.mark.parametrize("path", [
    "/", "/express?note=secret", "/express#x", "/../etc", "/a/../b", "/%2e%2e/x", "/-/npm/v1/security/advisories/bulk", "/-/user/org.couchdb.user:x",
    "/-/v1/search", "/express/-/../../x.tgz", "/-pypi/simple/", "/-pypi/simple/a/b/", "/-pypi/legacy/", "/-pypi/files/packages/secret/x.whl",
    "/" + "a" * 215, "http://evil.example/x", "//evil.example/x", "/expréss", "/express\n",
])
def test_anything_else_is_not(path: str) -> None:
    assert mirror.upstream(path) is None


registry_is_well: list[bool] = []


@pytest.fixture
def ask(monkeypatch: pytest.MonkeyPatch):
    seen: list[tuple[str, str, dict[str, str]]] = []
    registry_is_well.clear()
    monkeypatch.setattr(mirror.Handler, "names", set())
    monkeypatch.setattr(mirror.Handler, "asked", 0, raising=False)
    monkeypatch.setattr(mirror.Handler, "misses", set())
    monkeypatch.setattr(mirror.Handler, "checked", {})
    monkeypatch.setattr(mirror.Handler, "audited", set())
    monkeypatch.setattr(mirror.Handler, "odd", set())

    class Registry(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            seen.append((self.command, self.path, dict(self.headers)))
            moved = self.path == "/moved"
            if self.path.startswith("/no-such-slow"):
                time.sleep(0.05)
            if self.path.startswith("/no-such"):
                return self.send_error(404)
            if self.path.startswith("/busy") and not registry_is_well:
                return self.send_error(503)
            body = b'<a href="https://files.pythonhosted.org/packages/x.whl">x</a>'
            self.send_response(302 if moved else 200)
            if moved:
                self.send_header("Location", "https://evil.example/")
            age = 1 if "fresh" in self.path else 30
            self.send_header("Last-Modified", email.utils.formatdate(time.time() - age * 86400, usegmt=True))
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:
            raw = self.rfile.read(int(self.headers["Content-Length"]))
            seen.append((self.command, self.path, raw.decode()))
            body = b"{}"
            if self.path == "/v1/querybatch":
                name = json.loads(raw)["queries"][0]["package"]["name"]
                if name == "osv-down":
                    return self.send_error(500)
                found = {"evil": [{"id": "GHSA-1"}, {"id": "MAL-2025-1"}], "old-bug": [{"id": "GHSA-2"}]}.get(name)
                body = json.dumps({"results": [{"vulns": found} if found else {}]}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args: object) -> None:
            pass

    monkeypatch.setattr(ThreadingHTTPServer, "request_queue_size", 128)
    servers = [ThreadingHTTPServer(("127.0.0.1", 0), h) for h in (Registry, mirror.Handler)]
    for s in servers:
        threading.Thread(target=s.serve_forever, args=(0.02,), daemon=True).start()
    monkeypatch.setattr(mirror, "connect", lambda host: http.client.HTTPConnection(*servers[0].server_address, timeout=5))

    def go(method: str, path: str, body: bytes | None = None, headers: dict[str, str] | None = None):
        conn = http.client.HTTPConnection(*servers[1].server_address, timeout=5)
        conn.request(method, path, body, headers or {})
        answer = conn.getresponse()
        return answer.status, dict(answer.getheaders()), answer.read()
    yield go, seen
    for s in servers:
        s.shutdown()
        s.server_close()


def test_only_the_name_goes_up(ask) -> None:
    go, seen = ask
    assert go("GET", "/express", headers={"Authorization": "Bearer secret", "X-Note": "secret", "User-Agent": "secret", "Accept": "secret"})[0] == 200
    assert "secret" not in str(seen)


@pytest.mark.parametrize("method", ["PUT", "POST", "DELETE", "PATCH"])
def test_nothing_can_be_uploaded(ask, method: str) -> None:
    go, seen = ask
    assert go(method, "/express", b"secret")[0] == 403 and seen == []


def test_a_redirect_leads_nowhere(ask) -> None:
    status, headers, _ = ask[0]("GET", "/moved")
    assert status == 502 and "Location" not in headers


def test_pypi_files_come_through_the_mirror_too(ask) -> None:
    assert b'href="/-pypi/files/packages/x.whl"' in ask[0]("GET", "/-pypi/simple/requests/")[2]


@pytest.mark.parametrize("path, status, words", [
    ("/left/-/left-1.0.0.tgz", 200, b""),
    ("/old-bug/-/old-bug-1.0.0.tgz", 200, b""),            # a vulnerability is not malware: that is what an audit is for
    ("/evil/-/evil-1.0.0.tgz", 403, b"MALICIOUS"),
    ("/fresh/-/fresh-1.0.0.tgz", 403, b"less than 3 days"),
    ("/osv-down/-/osv-down-1.0.0.tgz", 403, b"could not be asked"),
    ("/left/-/right-1.0.0.tgz", 403, b"only downloads"),   # a file that hides which package it is
    (f"/-pypi/files/packages/{HASH}/evil-1.0-py3-none-any.whl", 403, b"MALICIOUS"),
    (f"/-pypi/files/packages/{HASH}/Evil-1.0.tar.gz", 403, b"MALICIOUS"),
])
def test_a_file_is_checked_before_it_is_given_out(ask, path: str, status: int, words: bytes) -> None:
    got, _, body = ask[0]("GET", path)
    assert got == status and words in body


@pytest.mark.parametrize("path, what", [
    ("/@types%2Fnode/-/node-22.0.0-beta.1.tgz", ("npm", "@types/node", "22.0.0-beta.1")),
    (f"/-pypi/files/packages/{HASH}/ruamel.yaml-0.18.6.tar.gz", ("PyPI", "ruamel-yaml", "0.18.6")),
    (f"/-pypi/files/packages/{HASH}/typing_extensions-4.1-py3-none-any.whl.metadata", ("PyPI", "typing-extensions", "4.1")),
])
def test_what_osv_is_asked_about(path: str, what: tuple[str, str, str]) -> None:
    assert mirror.package(path) == what


def test_names_cannot_spell_out_a_message(ask) -> None:
    go = ask[0]
    assert [go("GET", f"/no-such-{i}")[0] for i in range(mirror.MAX_MISSES)] == [404] * mirror.MAX_MISSES
    assert go("GET", "/left")[0] == 403


def test_versions_cannot_spell_out_a_message_either(ask) -> None:
    go, _ = ask
    assert [go("GET", f"/no-such/-/no-such-1.0.{i}.tgz")[0] for i in range(mirror.MAX_MISSES)] == [404] * mirror.MAX_MISSES
    assert go("GET", "/no-such/-/no-such-2.0.0.tgz")[0] == 403


@pytest.mark.parametrize("path", ["/left/-/left-1.0.{}.tgz", "/left{}"])
def test_packages_that_exist_cannot_spell_out_a_message_without_end(ask, monkeypatch, path: str) -> None:
    """Which of 256 versions is downloaded is a byte, and one package counted once: 6,000 bytes went out as one name of 3,000."""
    go, seen = ask
    monkeypatch.setattr(mirror, "MAX_REQUESTS", 40, raising=False)
    got = [go("GET", path.format(i % 5))[0] for i in range(60)]
    assert got == [200] * 40 + [403] * 20 and sum(method == "GET" for method, *_ in seen) == 40


@pytest.mark.parametrize("path", ["/busy-{}", "/osv-down/-/osv-down-1.0.{}.tgz"])
def test_a_registry_that_answers_something_else_is_no_way_around_the_limit(ask, path: str) -> None:
    go, seen = ask
    got = [go("GET", path.format(i))[0] for i in range(3 * mirror.MAX_MISSES)]
    assert len(seen) == mirror.MAX_MISSES and got[-1] == 403


def test_an_outage_does_not_end_the_installs_for_good(ask) -> None:
    go = ask[0]
    for i in range(mirror.MAX_MISSES):
        assert go("GET", f"/busy-{i}")[0] == 503
    assert go("GET", "/left")[0] == 403
    registry_is_well.append(True)                                            # what was asked before says nothing new: it may be asked again
    assert [go("GET", f"/busy-{i}")[0] for i in range(mirror.MAX_MISSES)] == [200] * mirror.MAX_MISSES
    assert go("GET", "/left")[0] == 200


def test_a_few_long_names_are_a_message_too(ask) -> None:
    go, seen = ask
    for i in range(mirror.MAX_MISSES):
        go("GET", f"/no-such-{'x' * 180}{i}")
    assert 0 < sum(len(path) for _, path, _ in seen) <= mirror.MAX_MISS_CHARS and go("GET", "/left")[0] == 200


def test_long_names_all_at_once_do_not_get_past_the_limit(ask) -> None:
    go, seen = ask
    with ThreadPoolExecutor(40) as pool:
        list(pool.map(lambda i: go("GET", f"/no-such-slow-{'x' * 180}{i}"), range(mirror.MAX_MISSES)))
    assert sum(len(path) for _, path, _ in seen) <= mirror.MAX_MISS_CHARS


def test_an_audit_carries_names_and_versions_only(ask) -> None:
    go, seen = ask
    assert go("POST", mirror.AUDIT, gzip.compress(b'{"express": ["5.1.0"]}'), {"Authorization": "secret"})[0] == 200
    assert seen == [("POST", mirror.AUDIT, '{"express": ["5.1.0"]}')]
    for body in (b'{"express": ["my secret"]}', b'{"a secret": ["1.0"]}', b'{"express": [{"x": 1}]}', b'["secret"]', b"secret", b"\x1f\x8bsecret",
                 b'{"express": {"1.0": "my secret"}}', b'{"express": "123"}', b'{"express": [["1.0"]]}', b'{"-pypi/simple/x/": ["1.0"]}',
                 gzip.compress(b" " * (mirror.MAX_AUDIT_BYTES + 1) + b"{}")):
        assert go("POST", mirror.AUDIT, body)[0] == 403
    assert len(seen) == 1
    many = json.dumps({f"p{i}": ["1.0"] for i in range(mirror.MAX_NAMES + 1)}).encode()
    assert go("POST", mirror.AUDIT, many)[0] == 403 and len(seen) == 1


@pytest.mark.parametrize("path", ["/no-such-slow-{}", "/no-such-slow/-/no-such-slow-1.0.{}.tgz"])
def test_many_at_once_do_not_get_past_the_limit(ask, path: str) -> None:
    go, seen = ask
    with ThreadPoolExecutor(60) as pool:
        got = list(pool.map(lambda i: go("GET", path.format(i))[0], range(3 * mirror.MAX_MISSES)))
    assert sorted(set(got)) == [403, 404] and got.count(404) == mirror.MAX_MISSES
    assert sum(method == "GET" for method, *_ in seen) == mirror.MAX_MISSES
    assert sum(method == "POST" for method, *_ in seen) <= mirror.MAX_MISSES            # OSV gets the version too


def test_a_big_install_is_not_held_up(ask) -> None:
    with ThreadPoolExecutor(60) as pool:
        assert set(pool.map(lambda i: ask[0]("GET", f"/left{i}")[0], range(3 * mirror.MAX_MISSES))) == {200}


def test_the_versions_of_an_audit_cannot_spell_out_a_message(ask) -> None:
    go, seen = ask

    def audit(versions: list[str], name: str = "left") -> int:
        return go("POST", mirror.AUDIT, json.dumps({name: versions}).encode())[0]
    spelled = [f"1.0.0-my.secret.{i}" for i in range(mirror.MAX_MISSES + 1)]
    assert audit(spelled) == 403 and audit(["1.0.123456789"] + spelled[1:]) == 403 and seen == []
    assert audit(spelled[:-1]) == 200 and audit(spelled[:-1]) == 200                      # a few are normal, and an audit is run again and again
    assert audit(["2.0.0-another"]) == 403 and audit(["2.0.0"]) == 200
    assert go("GET", "/left/-/left-3.0.0-beta.1.tgz")[0] == 200 and audit(["3.0.0-beta.1"]) == 200   # it exists: the mirror gave it out
    assert audit([f"1.{i}.0" for i in range(mirror.MAX_NAMES + 1)], "right") == 403


def test_no_audit_once_the_misses_are_used_up(ask) -> None:
    go = ask[0]
    for i in range(mirror.MAX_MISSES):
        go("GET", f"/no-such-{i}")
    assert go("POST", mirror.AUDIT, b'{"left": ["1.0.0"]}')[0] == 403
