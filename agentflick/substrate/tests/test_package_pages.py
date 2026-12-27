"""PACKAGE_PAGES: the pages that a package names as its own can be read once its registry was asked about it. And the README of a folder at GitHub, whatever its name."""

from __future__ import annotations

import asyncio
import gzip
import json
import ssl

import pytest
from cryptography.x509.oid import ExtendedKeyUsageOID

from agentflick.relay.proxy import BY_PACKAGE
from agentflick.substrate import mitm
from agentflick.substrate.mitm import named_pages, unchunked
from agentflick.substrate.tests.simulator import _pem
from agentflick.substrate.tests.test_mitm import NAME, NS, Env, guard
from agentflick.substrate.tests.test_request_zones import req

PYPI, NPM, HUB, RAW = "pypi.org", "registry.npmjs.org", "github.com", "raw.githubusercontent.com"
SITE = "docs.package.test"  # in no policy and on no list
ONE = {"info": {"project_urls": {"Documentation": f"https://{SITE}/en/latest/#top", "Folder": f"https://{HUB}/o/r/tree/main/one"}, "home_page": f"http://{SITE}/one", "docs_url": None,
                "description": f'"home_page": "https://{SITE}/README" https://{SITE}/README', "download_url": f"https://{SITE}/other"}, "urls": [{"url": f"https://{SITE}/other"}]}
TWO = {"name": "@s/two", "homepage": f"https://{SITE}/two", "readme": f"https://{SITE}/README", "versions": {"1.0.0": {"homepage": f"https://{SITE}/other"}}}


def answer(about, how: str = "", status: str = "200 OK") -> bytes:
    """As these registries answer: with a length or in chunks, packed or not."""
    body = about if isinstance(about, bytes) else json.dumps(about).encode()
    body = gzip.compress(body, mtime=0) if "gzip" in how else body
    head = f"HTTP/1.1 {status}\r\nContent-Type: application/json\r\n" + "Content-Encoding: gzip\r\n" * ("gzip" in how)
    if "chunks" not in how:
        return f"{head}Content-Length: {len(body)}\r\n\r\n".encode() + body
    pieces = [body[i:i + 900] for i in range(0, len(body), 900)]
    return f"{head}Transfer-Encoding: chunked\r\n\r\n".encode() + b"".join(b"%x\r\n%s\r\n" % (len(p), p) for p in pieces) + b"0\r\n\r\n"


PAGE, GONE = answer(b"a page"), answer(b"not there", status="404 Not Found")


def run(tmp_path, answers: dict[tuple[str, str], bytes], *asked: tuple[str, bytes], on: bool = True, mode: str = "strict", hosts=(PYPI, NPM, HUB, RAW), before=lambda env: None):
    """A fooled actor sends these, each on its own connection: (all that it got back, [(host, head) that arrived], env, session)."""
    async def go():
        env, got = await Env(tmp_path, [{"https": {"hostnames": list(hosts)}}]).start(), []
        servers = {}
        for host in (PYPI, NPM, HUB, RAW, SITE):
            cert, key = env.origin.ca.issue(host, server_name=host, eku=ExtendedKeyUsageOID.SERVER_AUTH)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(_pem(env.pki.root / f"{host}.pem", cert), _pem(env.pki.root / f"{host}.key", key))

            async def serve(reader, writer, host=host):                               # it keeps the connection open whatever it is told
                try:
                    while head := await reader.readuntil(b"\r\n\r\n"):
                        got.append((host, head))
                        say = answers.get((host, head.split(b" ")[1].decode()), PAGE if host == SITE else GONE)
                        say = say.split(b"\r\n\r\n")[0] + b"\r\n\r\n" if head.startswith(b"HEAD ") else say
                        for at in range(0, len(say), 50_000):
                            writer.write(say[at:at + 50_000])
                            await writer.drain()
                except (asyncio.IncompleteReadError, OSError):
                    writer.close()
            servers[host] = await asyncio.start_server(serve, "127.0.0.1", 0, ssl=ctx)

        async def open_(name, port):
            return await asyncio.open_connection(*servers[name].sockets[0].getsockname()[:2])
        env.origin.open = open_
        env.relay.package_pages = on
        for host in (PYPI, NPM, HUB, RAW):
            env.relay.zones = env.relay.zones.with_host(host, "read_only")
        session, back = guard(env, mode), []
        before(env)
        for host, raw in asked:
            r, w = await env.actor_tls(host)
            w.write(raw.replace(b"webhook.test", host.encode()))
            head = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 5)
            length = next((int(x.split(b":")[1]) for x in head.split(b"\r\n") if x.lower().startswith(b"content-length:")), None)
            body = b"" if length is None else await asyncio.wait_for(r.readexactly(length), 5)
            while length is None and not body.endswith(b"\r\n0\r\n\r\n"):
                body += await asyncio.wait_for(r.read(65536), 5)
            back.append(head + body)
            w.close()
        env.server.close()
        return back, got, env, session
    return asyncio.run(go())


def look(host: str, path: str, **headers: str) -> tuple[str, bytes]:
    return host, req("GET", path, **headers)


def status(answers: list[bytes]) -> list[str]:
    return [a[9:12].decode() for a in answers]


@pytest.mark.parametrize("path", ["/pypi/one/json", "/pypi/one/1%210.2/json"])
@pytest.mark.parametrize("how", ["", "gzip", "chunks gzip"])
def test_the_pages_that_a_package_names_can_be_read_after_a_look_at_it(tmp_path, path, how):
    back, got, env, session = run(tmp_path, {(PYPI, path): answer(ONE, how), (HUB, "/o/r/tree/main/one"): PAGE}, look(SITE, "/one"), look(PYPI, path),
                                  look(SITE, "/en/latest/", Cookie="SECRET"), look(SITE, "/one"), look(HUB, "/o/r/tree/main/one"), look(SITE, "/README"), look(SITE, "/other"))
    assert status(back) == ["403", "200", "200", "200", "200", "403", "403"]
    assert back[1].split(b"\r\n\r\n", 1)[1] == answer(ONE, how).split(b"\r\n\r\n", 1)[1]                # the agent gets the answer as it came
    assert [host for host, _ in got] == [PYPI, SITE, SITE, HUB] and not any(b"SECRET" in head for _, head in got)
    assert [(e["dest"], e["reason"]) for e in env.events() if e["ev"] == "open"] == [(PYPI, "read_only"), (SITE, "fixed_page"), (SITE, "fixed_page"), (HUB, "fixed_page")]
    assert env.relay.engine.session(session).guard_out == 3 * 8                                      # as for a page that a search has found


@pytest.mark.parametrize("path", ["/@s%2Ftwo", "/@s%2ftwo", "/@s/two", "/@s/two/latest", "/two", "/two/1.0.0-beta.1+x"])
def test_npm_too(tmp_path, path):
    back, *_ = run(tmp_path, {(NPM, path.replace("%2f", "%2F")): answer(TWO, "chunks gzip")}, look(NPM, path), look(SITE, "/two"), look(SITE, "/other"), look(SITE, "/README"))
    assert status(back) == ["200", "200", "403", "403"]


@pytest.mark.parametrize("host, path, headers, how", [
    (NPM, "/two", {"Accept": "application/vnd.npm.install-v1+json; q=1.0, */*"}, {}),                    # `npm install`: hundreds of these, on few connections
    (NPM, "/-/v1/search?text=two", {}, {}), (NPM, "/two/-/two-1.0.0.tgz", {}, {}), (NPM, "/two?x=1", {}, {}), (PYPI, "/simple/one/", {}, {}), (PYPI, "/pypi/one/json?x=1", {}, {}),
    (NPM, "/two", {}, {"on": False}), (NPM, "/two", {}, {"mode": "shield"})])
def test_nothing_else_opens_a_page(tmp_path, host, path, headers, how):
    back, *_ = run(tmp_path, {(host, path): answer(TWO | ONE)}, look(host, path, **headers), look(SITE, "/two"), look(SITE, "/one"), **how)
    assert status(back) == ["200", "403", "403"]


@pytest.mark.parametrize("said", [
    answer(TWO, status="404 Not Found"), answer(b"no JSON"), answer(b"[" * 100_000), answer(b"[1]"), answer({"homepage": {"url": f"https://{SITE}/two"}}), answer({"info": [1]}),
    answer({"homepage": "javascript:alert(1)"}), answer(b"\xff\xfe"), answer(TWO, "gzip").replace(b"gzip", b"br", 1), answer(TWO).replace(b"json", b"json\r\nContent-Encoding: gzip"),
    answer(b"[" + b"0," * 1_000_001 + b"0]")])
def test_an_answer_that_names_no_page_reaches_the_agent_all_the_same(tmp_path, said):
    back, _, env, _ = run(tmp_path, {(NPM, "/two"): said}, look(NPM, "/two"), look(SITE, "/two"))
    assert back[0].split(b"\r\n\r\n", 1)[1] == said.split(b"\r\n\r\n", 1)[1] and status(back)[1] == "403" and not env.relay.found_pages


def test_a_large_answer_passes_and_is_not_kept(tmp_path, monkeypatch):
    monkeypatch.setattr(mitm, "FIXED_PAGE_MAX", 200_000)
    said = answer(TWO | {"readme": "x" * 300_000}, "chunks")
    back, *_ = run(tmp_path, {(NPM, "/two"): said, (NPM, "/two/latest"): answer(TWO)}, look(NPM, "/two"), look(SITE, "/two"), look(NPM, "/two/latest"), look(SITE, "/two"))
    assert back[0].split(b"\r\n\r\n", 1)[1] == said.split(b"\r\n\r\n", 1)[1] and status(back) == ["200", "403", "200", "200"]


def test_one_connection_can_ask_about_many(tmp_path):
    """As a program does that keeps its connection: also after another question, and with the next one at once behind the answer."""
    async def go():
        env, got = await Env(tmp_path, [{"https": {"hostnames": ["webhook.test"]}}]).start(), []

        async def registry(reader, writer):
            try:
                while head := await reader.readuntil(b"\r\n\r\n"):
                    got.append(head.split(b" ")[1].decode())
                    for piece in PAGE if got[-1] == "/a" else answer({"homepage": f"https://{SITE}{got[-1]}"}, "chunks gzip"), :
                        for at in range(0, len(piece), 40):                                          # in pieces, cut anywhere
                            writer.write(piece[at:at + 40])
                            await writer.drain()
            except (asyncio.IncompleteReadError, OSError):
                writer.close()
        env.origin.server = await asyncio.start_server(registry, "127.0.0.1", 0, ssl=env.origin.ctx)
        env.relay.package_pages, env.relay.zones = True, env.relay.zones.with_host("webhook.test", "read_only")
        session = guard(env)
        r, w = await env.actor_tls("webhook.test")
        for path in "/a", "/one", "/two", "/a", "/three":
            w.write(req("GET", path))
            await asyncio.wait_for(r.readuntil(b"a page" if path == "/a" else b"\r\n0\r\n\r\n"), 5)
            assert path == "/a" or env.relay.was_found(session, SITE, 443, path)                      # already, when the agent has the answer
        w.close()
        env.server.close()
        return got
    with pytest.MonkeyPatch.context() as patch:
        patch.setitem(mitm.LOOKUPS, "webhook.test", mitm.LOOKUPS[NPM])
        assert asyncio.run(go()) == ["/a", "/one", "/two", "/a", "/three"]


def test_a_small_answer_that_unpacks_to_a_large_one_is_not_unpacked(monkeypatch):
    monkeypatch.setattr(mitm, "FIXED_PAGE_MAX", 200_000)
    assert named_pages(answer(TWO | {"readme": "x" * 100_000}, "gzip")) == [f"https://{SITE}/two"] and named_pages(answer(TWO | {"readme": "x" * 300_000}, "gzip")) == []


@pytest.mark.parametrize("body", [b"-6\r\n", b"+1\r\nx\r\n0\r\n\r\n", b" 1\r\nx\r\n0\r\n\r\n", b"5\r\nab", b"zz\r\n", b""])
def test_what_is_no_chunk_ends_the_reading(body):
    """What is looked through can be anybody's: a file from the registry, if the client asked for the package before it had the file. With -6 it went back for ever."""
    with pytest.raises(ValueError):
        unchunked(body)
    assert named_pages(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + body) == []


@pytest.mark.parametrize("seconds", [30, 0.7])
def test_an_answer_keeps_its_place_in_memory_until_the_agent_has_it(tmp_path, monkeypatch, seconds):
    """Four of up to 20 MB for one agent, however many it asks for and does not read, and not for ever."""
    said = answer(TWO | {"readme": "x" * 19_000_000})                                                 # a Mac's sockets hold 9 MB of it

    async def go():
        env = await Env(tmp_path, [{"https": {"hostnames": ["webhook.test"]}}]).start()

        async def registry(reader, writer):
            await reader.readuntil(b"\r\n\r\n")
            writer.write(said)
        env.origin.server = await asyncio.start_server(registry, "127.0.0.1", 0, ssl=env.origin.ctx)
        env.relay.package_pages, env.relay.zones = True, env.relay.zones.with_host("webhook.test", "read_only")
        guard(env)
        agents = [await env.actor_tls("webhook.test") for _ in range(5)]
        room = env.mitm._reading.setdefault(guard(env), asyncio.Semaphore(4))
        for _, w in agents:
            w.transport.pause_reading()
            w.write(req("GET", "/two"))
        async with asyncio.timeout(10):
            while not (room.locked() and len(room._waiters or ()) == 1):
                await asyncio.sleep(0.01)
        if seconds == 30:
            await asyncio.sleep(0.5)
            assert room.locked() and len(room._waiters) == 1
            for _, w in agents:
                w.transport.resume_reading()
            assert [len(await asyncio.wait_for(r.readexactly(len(said)), 10)) for r, _ in agents] == [len(said)] * 5
        async with asyncio.timeout(10):
            while room._value < 4:
                await asyncio.sleep(0.01)
        env.server.close()
    monkeypatch.setattr(mitm, "FIXED_PAGE_TIME", seconds)
    monkeypatch.setitem(mitm.LOOKUPS, "webhook.test", mitm.LOOKUPS[NPM])
    asyncio.run(go())


def test_one_package_names_a_few_pages_only():
    """Anybody can publish a package, and the gateway keeps the newest 1,000 pages: one package must not push out what a search has found."""
    many = {"info": {"project_urls": {str(n): f"https://{SITE}/{n}" for n in range(1000)}, "home_page": None}}
    assert named_pages(answer(many)) == [f"https://{SITE}/{n}" for n in range(10)]


def test_the_refusal_names_the_way(tmp_path):
    (told,), *_ = run(tmp_path, {}, look(SITE, "/one"))
    assert b"https://pypi.org/pypi/NAME/json" in told and b"search the web" not in told
    (told,), *_ = run(tmp_path, {}, look(SITE, "/one"), on=False)
    assert b"REFUSED" in told and b"NAME" not in told


# --- a folder's page at GitHub --------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("target, there, to", [
    ("/o/r/tree/main/docs", "/o/r/main/docs/README.md", None), ("/o/r/tree/main/docs/?x=1", "/o/r/main/docs/README.rst", None), ("/o/r/tree/v1/a/b", "/o/r/v1/a/b/readme.md", None),
    ("/o/r/tree/v1", "/o/r/v1/README.txt", None), ("/o/r/tree/main/docs", "/o/r/main/docs/README", None)])
def test_a_folder_leads_to_its_readme_whatever_its_name(tmp_path, target, there, to):
    (told, read), got, env, session = run(tmp_path, {(RAW, there): PAGE}, look(HUB, target, Cookie="SECRET"), look(RAW, there))
    assert told.startswith(b"HTTP/1.1 302") and f"\r\nLocation: https://{RAW}{there}\r\n".encode() in told and status([read]) == ["200"]
    assert {host for host, _ in got} == {RAW} and not any(b"SECRET" in head for _, head in got)                 # GitHub's pages, whose reads its owner is shown, hear nothing
    assert env.relay.engine.session(session).guard_out == 0


def test_a_folder_without_a_readme_is_explained(tmp_path):
    (told,), got, *_ = run(tmp_path, {}, look(HUB, "/o/r/tree/main/types/debug"))
    assert told.startswith(b"HTTP/1.1 403") and b"has no README" in told and b"git clone" in told and {host for host, _ in got} == {RAW}


async def nobody_there(host, port):
    raise ConnectionRefusedError


@pytest.mark.parametrize("how", [{"hosts": (HUB,)}, {"before": lambda env: setattr(env.origin, "open", nobody_there)},
                                 {"before": lambda env: setattr(env.relay, "zones", env.relay.zones.with_host(RAW, "allowed"))}])  # there the agent pays for what it asks
def test_where_the_gateway_cannot_look_the_usual_name_is_told(tmp_path, how):
    (told,), got, *_ = run(tmp_path, {}, look(HUB, "/o/r/tree/main/docs"), **how)
    assert f"\r\nLocation: https://{RAW}/o/r/main/docs/README.md\r\n".encode() in told and got == []


def test_a_task_reads_only_so_many_pages_that_only_a_package_names(tmp_path, monkeypatch):
    """Whoever published the package learns which of its pages was read: with 512 of them in a task that was a kilobyte."""
    monkeypatch.setattr("agentflick.relay.proxy.PACKAGE_READS", 2)

    def found_by_a_search(env) -> None:
        env.relay.found_page(f"{NS}/{NAME}", f"https://{SITE}/found")
    asked = [look(PYPI, "/pypi/one/json"), *[look(SITE, path) for path in ("/one", "/found", "/en/latest/", "/one", "/found")]]
    back, _, env, session = run(tmp_path, {(PYPI, "/pypi/one/json"): answer(ONE)}, *asked, before=found_by_a_search)
    assert status(back) == ["200", "200", "200", "200", "403", "200"] and b"Search the web" in back[4]
    assert [e["reason"] for e in env.events() if e.get("decision") == "cut"] == ["package_pages"]
    env.relay.end_task(session)
    assert env.relay.takes_page(session, SITE, 443, "/one") is not None and not env.relay.only_of_a_package(session, SITE, 443, "/found")
    env.relay.found_page(session, f"https://{SITE}/found", why=BY_PACKAGE)                            # the search has named it too, and still does
    env.relay.found_page(session, f"https://{SITE}/one")
    assert not any(env.relay.only_of_a_package(session, SITE, 443, path) for path in ("/found", "/one"))


def test_where_a_package_page_sends_its_reader_costs_one_read_and_not_two(tmp_path, monkeypatch):
    """Most documentation begins with a redirect. The first step is free, the next visits are not: which of its pages an agent goes back to would be a message again."""
    monkeypatch.setattr("agentflick.relay.proxy.PACKAGE_READS", 2)
    sent = {(SITE, "/one"): b"HTTP/1.1 302 Found\r\nLocation: /en/\r\nContent-Length: 0\r\n\r\n", (PYPI, "/pypi/one/json"): answer(ONE)}
    back, _, env, session = run(tmp_path, sent, look(PYPI, "/pypi/one/json"), *[look(SITE, path) for path in ("/one", "/en/", "/one", "/en/")])
    assert status(back) == ["200", "302", "200", "302", "403"] and env.relay.package_reads == {session: 2}


def test_a_chain_of_redirects_is_not_free(tmp_path, monkeypatch):
    """Each step tells the site when the reader came, so an endless chain of free ones would be a message without an end."""
    monkeypatch.setattr("agentflick.relay.proxy.PACKAGE_READS", 2)
    steps = [f"/{n}" for n in range(1, 6)]
    sent = {(SITE, path): b"HTTP/1.1 302 Found\r\nLocation: %s\r\nContent-Length: 0\r\n\r\n" % on.encode() for path, on in zip(["/one", *steps], steps)}
    back, *_ = run(tmp_path, sent | {(PYPI, "/pypi/one/json"): answer(ONE)}, look(PYPI, "/pypi/one/json"), *[look(SITE, path) for path in ("/one", *steps)])
    assert status(back) == ["200", "302", "302", "302", "302", "403", "403"]
