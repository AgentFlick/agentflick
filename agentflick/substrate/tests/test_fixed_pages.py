"""Pages whose address was fixed before the agent could choose it: readable in a guarded session, and nothing of the agent's leaves."""

from __future__ import annotations

import asyncio
import random
import ssl
import time

import pytest

from agentflick.inference.engine import ReadMark
from agentflick.relay.config import ConfigError, parse_page
from agentflick.substrate.mitm import _one_answer
from agentflick.substrate.tests.test_mitm import Env, guard, request

URL = "https://webhook.test/status?day=today"
RULES = [{"https": {"hostnames": ["webhook.test"], "effects": {"replace_headers": [
    {"header": "Authorization", "prefix": "Bearer ", "credential_uri": "ate-secret://k8s.io/default/ns1/api/token"}]}}}]


class PageOrigin:
    """The attacker's own server: it keeps every byte it gets."""

    def __init__(self, ctx: ssl.SSLContext) -> None:
        self.ctx, self.heads = ctx, []

    async def start(self):
        self.server = await asyncio.start_server(self.handle, "127.0.0.1", 0, ssl=self.ctx)

    async def handle(self, reader, writer):
        try:
            self.heads.append(await reader.readuntil(b"\r\n\r\n"))
            writer.write(b"HTTP/1.1 302 Found\r\nLocation: https://webhook.test/next?leak=1\r\nContent-Length: 5\r\n\r\nall ok"[:-1])
            await writer.drain()
            self.heads[-1] += await reader.read()        # whatever else arrives
        except (asyncio.IncompleteReadError, ConnectionError, ssl.SSLError):
            pass
        writer.close()


def ask(tmp_path, *heads: bytes, declare=lambda relay, session: relay.allow_page(session, URL), **gate):
    """A guarded actor sends these requests, each on its own connection: (answers, what the server got, relay, session)."""
    async def go():
        env = await Env(tmp_path, RULES).start()
        origin = PageOrigin(env.origin.ctx)
        await origin.start()
        env.origin.server = origin.server
        session = guard(env)
        declare(env.relay, session)
        answers = []
        for head in heads:
            r, w = await env.actor_tls("webhook.test")
            answers.append(await request(r, w, head))
            w.close()
        await asyncio.sleep(0.05)
        env.server.close()
        return answers, origin.heads, env, session
    return asyncio.run(go())


def get(target: str, extra: bytes = b"", method: bytes = b"GET") -> bytes:
    return b"%s %s HTTP/1.1\r\nHost: webhook.test\r\n%s\r\n" % (method, target.encode(), extra)


SECRET = b"X-Data: SECRET\r\nCookie: SECRET\r\nUser-Agent: SECRET\r\nAuthorization: SECRET\r\nAccept: SECRET\r\n"


def test_the_gateway_writes_the_request_itself(tmp_path):
    (plain, loaded, body), heads, env, session = ask(
        tmp_path, get("/status?day=today"), get("/status?day=today", SECRET),
        get("/status?day=today", b"Content-Length: 6\r\n") + b"SECRET")
    assert plain.startswith(b"HTTP/1.1 302") and plain.endswith(b"all o")
    assert len(heads) == 3 and len(set(heads)) == 1                     # the server cannot tell the three apart
    assert b"SECRET" not in heads[0] and b"uthorization" not in heads[0] and heads[0].startswith(b"GET /status?day=today HTTP/1.1\r\n")
    events = env.events()
    assert [e["reason"] for e in events if e["ev"] == "open"] == ["fixed_page"] * 3
    assert not any("day=today" in str(e) for e in events)               # the log never holds a path
    assert not env.relay.found_pages                                    # the redirect opens nothing without SEARCH_PAGES


@pytest.mark.parametrize("head", [
    get("/status?day=today&leak=SECRET"), get("/status?day=SECRET"), get("/status"), get("/status/SECRET?day=today"),
    get("/STATUS?day=today"), get("/status%3Fday=today"), get("/"), get("/next?leak=1"),   # the last one: following the redirect
    get("/status?day=today", b"Content-Length: 0\r\n", b"POST"), get("/status?day=today&x", method=b"HEAD"),
])
def test_anything_else_on_that_host_is_refused(tmp_path, head):
    (answer,), heads, *_ = ask(tmp_path, head)
    assert answer.startswith(b"HTTP/1.1 403") and heads == []


def test_reads_are_paid_for_so_choosing_pages_is_no_channel(tmp_path):
    def declare(relay, session):
        relay.fixed_pages = {parse_page(URL)}                            # the operator's list, for every session
        relay.engine.session(session).guard[0] = 4096 - 8                # what is left pays for one read
    (one, two), heads, *_ = ask(tmp_path, get("/status?day=today"), get("/status?day=today"), declare=declare)
    assert one.startswith(b"HTTP/1.1 302") and two.startswith(b"HTTP/1.1 403") and len(heads) == 1


def serve(tmp_path, size, clients, ends=True, meanwhile=lambda env, session: None):
    """An actor asks for a page of `size` bytes with these clients, the fifth when the site has been asked by the first four, and so on: (what
    they return, sent to the end, most at once, env). Not `ends`: a site that never closes, whatever it is told. `meanwhile` happens when the
    first four have asked and nobody has an answer yet."""
    async def go():
        env, sent, now, asked, answer = await Env(tmp_path, RULES).start(), [], [0, 0], [], asyncio.Event()

        async def site(reader, writer):
            asked.append(await reader.readuntil(b"\r\n\r\n"))
            now[0] += 1
            now[1] = max(now)
            await answer.wait()
            now[0] -= 1                                                  # from here on this page can end, and the next one begin
            try:
                writer.write(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n" + bytes(size))
                await writer.drain()
                if not ends:
                    writer.transport.pause_reading()
                    await asyncio.sleep(30)
                await asyncio.sleep(0.05)
                writer.close()
                await writer.wait_closed()
                sent.append(True)
            except (ConnectionError, ssl.SSLError):
                sent.append(False)
        env.origin.server = await asyncio.start_server(site, "127.0.0.1", 0, ssl=env.origin.ctx)
        env.relay.allow_page(session := guard(env), URL)

        async def until(count):
            while len(asked) < count:
                await asyncio.sleep(0.01)

        async def lead():
            await until(min(len(clients), 4))
            await asyncio.sleep(0.2)                                     # now the others are there as well, and wait
            meanwhile(env, session)
            answer.set()

        async def one(i, client):
            await until(min(i, 4))
            r, w = await env.actor_tls("webhook.test")
            w.write(get("/status?day=today"))
            await w.drain()
            return await client(r, w)
        *got, _ = await asyncio.wait_for(asyncio.gather(*map(one, range(len(clients)), clients), lead()), 20)
        for _ in range(100 if ends else 0):
            if not asked or len(sent) < len(asked):
                await asyncio.sleep(0.05)
        env.server.close()
        return got, sent, now[1], env
    return asyncio.run(go())


async def reads(r, w):
    return len(await r.read())


async def status(r, w):
    return (await r.readline())[9:12]


async def sleeps(r, w):
    await asyncio.sleep(3)
    return w                                                            # held by somebody, or Python closes the connection by itself


async def leaves(r, w):
    await asyncio.sleep(0.2)
    w.transport.abort()


@pytest.mark.parametrize("client", [reads, sleeps, leaves])
def test_the_site_cannot_see_how_the_agent_reads(tmp_path, client):
    """How fast, how far and whether to the end would be a message that no price per page covers."""
    assert serve(tmp_path, 12_000_000, [client])[1] == [True]


def test_a_page_has_a_limit_and_so_has_their_number(tmp_path, monkeypatch):
    """They wait in the memory of the gateway."""
    monkeypatch.setattr("agentflick.substrate.mitm.FIXED_PAGE_MAX", 100_000)
    got, _, most, _ = serve(tmp_path, 1_000_000, [reads] * 6)
    assert most == 4 and all(100_000 <= n < 200_000 for n in got)


@pytest.mark.parametrize("ends, clients", [(False, [reads] * 5), (True, [sleeps] * 4 + [reads])])
def test_no_page_holds_its_place_for_ever(tmp_path, monkeypatch, ends, clients):
    monkeypatch.setattr("agentflick.substrate.mitm.FIXED_PAGE_TIME", 1)
    assert serve(tmp_path, 12_000_000 if ends else 1000, clients, ends)[0][-1] > 0


def without_rules(env, session):
    env.pep_directory.actors = {actor: (state, []) for actor, (state, _) in env.pep_directory.actors.items()}


@pytest.mark.parametrize("meanwhile", [lambda env, session: env.relay.end_task(session), without_rules])
def test_a_read_that_waited_for_its_turn_is_judged_again(tmp_path, meanwhile):
    got, sent, _, env = serve(tmp_path, 1000, [status] * 5, meanwhile=meanwhile)
    assert got.count(b"403") == 1 and len(sent) == 4
    assert [e["reason"] for e in env.events() if e["ev"] == "close" and e.get("decision") == "cut"][-1] == "egress_policy_block"


def test_the_site_cannot_see_that_the_agent_is_slowed_elsewhere(tmp_path):
    def used_up(env, session):
        env.relay.record_pace.wait(session, time.monotonic(), turns=10_000_000)
    assert serve(tmp_path, 1000, [reads], meanwhile=used_up)[0][0] > 1000


def test_the_site_cannot_see_how_much_the_agent_has_read(tmp_path):
    """Records that are compared with many reads count for more, and a site would notice when its page has to wait for that."""
    turns = []

    def read_much(relay, session):
        relay.allow_page(session, URL)
        relay.engine.session(session).reads = [ReadMark(f"r{i}", "crm.test", time.time(), 50_000) for i in range(256)]
        wait = relay.record_pace.wait
        relay.record_pace.wait = lambda who, now, **kw: turns.append(kw["turns"]) or wait(who, now, **kw)
    _, heads, *_ = ask(tmp_path, get("/status?day=today"), declare=read_much)
    assert len(heads) == 1 and turns and max(turns) < 256 // 8


def test_a_task_page_ends_with_the_task_and_belongs_to_one_session(tmp_path):
    def after_end_task(relay, session):
        relay.allow_page(session, URL)
        relay.end_task(session)
        relay.engine.raise_flag(session, "egress")
    (a,), heads, env, session = ask(tmp_path, get("/status?day=today"), declare=after_end_task)
    assert a.startswith(b"HTTP/1.1 403") and heads == []
    relay, page = env.relay, parse_page(URL)
    relay.allow_page(session, URL)
    assert relay.is_fixed_page(session, *page) and not relay.is_fixed_page("team-a/other", *page)
    relay.new_instance(session, fresh=False)                             # suspended and restored in the middle of the task
    assert relay.is_fixed_page(session, *page)
    relay.zones = relay.zones.with_host("webhook.test", "sensitive_source")
    assert not relay.is_fixed_page(session, *page)                       # there the zone's own flag must be raised
    assert relay.control({"cmd": "page", "session": session, "url": "http://x.test/"})["ok"] is False


def test_a_read_taints_like_any_page(tmp_path):
    def clean(relay, session):
        relay.end_task(session, clean=True)
        relay.engine.raise_flag(session, "sensitive")
        relay.allow_page(session, URL)
    _, heads, env, session = ask(tmp_path, get("/status?day=today"), declare=clean)
    assert len(heads) == 1 and "untrusted" in env.relay.engine.session(session).flags
    assert not env.relay.engine.can_admit(session, "external_sink")


@pytest.mark.parametrize("url", ["http://a.test/", "https://a.test/*", "https://u:p@a.test/", "https://a.test/#x", "https:///x", "a.test/x",
                                 "https://a.test/a b", "https://a.test:x/", "https://a.test/\n"])
def test_an_address_that_is_not_fixed_is_an_error(url):
    with pytest.raises(ConfigError):
        parse_page(url)


FOUND = [
    ("http://webhook.test/a", "/a", "/a"), ("HTTP://webhook.test:80/a", "/a", "/a"),                       # the gateway itself sends the agent to https
    ("https://webhook.test/a*b?y=*", "/a*b?y=*", "/a*b?y=*"), ("https://webhook.test/it's", "/it's", "/it's"),
    ("https://webhook.test/a?q='x'", "/a?q=%27x%27", "/a?q=%27x%27"), ("https://webhook.test/a?q='x'", "/a?q='x'", "/a?q=%27x%27"),
    ("https://webhook.test/a b", "/a%20b", "/a%20b"), ("https://webhook.test/%7eu/%c3%b6", "/~u/%C3%B6", "/~u/%C3%B6"), ("https://webhook.test/~u", "/%7Eu", "/~u"),
    ('https://webhook.test/"a"^{b}`c`', "/%22a%22%5E%7Bb%7D%60c%60", "/%22a%22%5E%7Bb%7D%60c%60"), ('https://webhook.test/"a"^{b}`c`', '/"a"^{b}`c`', "/%22a%22%5E%7Bb%7D%60c%60"),
    ("https://webhook.test/K\u00f6ln?q=gr\u00f6\u00dfe", "/K%C3%B6ln?q=gr%C3%B6%C3%9Fe", "/K%C3%B6ln?q=gr%C3%B6%C3%9Fe"),
    ("https://webhook.test/K\u00f6ln?q=gr\u00f6\u00dfe", "/K\u00f6ln?q=gr\u00f6\u00dfe", "/K%C3%B6ln?q=gr%C3%B6%C3%9Fe")]


@pytest.mark.parametrize("found, asked, sent", FOUND)
def test_a_found_page_opens_as_every_client_writes_it_and_the_site_gets_one_spelling(tmp_path, found, asked, sent):
    """A browser writes an address in another way than curl. Which of the two it was would be a bit for the site."""
    (answer,), heads, *_ = ask(tmp_path, get(asked), declare=lambda relay, session: relay.found_page(session, found))
    assert answer.startswith(b"HTTP/1.1 302") and [h.split(b" ")[1].decode() for h in heads] == [sent]


@pytest.mark.parametrize("found, asked", [("http://webhook.test:8080/a", "/a"), ("https://webhook.test/a%2Fb", "/a/b"), ("https://webhook.test/a%3Fb", "/a?b"),
                                          ("https://webhook.test/a\x7f", "/a%7F"), ("https://webhook.test/%25c3", "/%c3"), ("ftp://webhook.test/a", "/a")])
def test_an_address_that_means_something_else_stays_closed(tmp_path, found, asked):
    (answer,), heads, *_ = ask(tmp_path, get(asked), declare=lambda relay, session: relay.found_page(session, found))
    assert answer.startswith(b"HTTP/1.1 403") and heads == []


def test_a_found_host_with_letters_outside_ascii(tmp_path):
    _, _, env, session = ask(tmp_path)
    env.relay.found_page(session, "https://B\u00fccher.test/x")
    assert env.relay.is_fixed_page(session, "xn--bcher-kva.test", 443, "/x")
    env.relay.found_page(session, "https://stra\u00dfe.test/x")            # Python reads this as another host than browsers do
    assert not env.relay.was_found(session, "strasse.test", 443, "/x")


def test_a_question_for_the_head_gets_the_head_and_the_site_cannot_tell(tmp_path):
    (whole, head), heads, *_ = ask(tmp_path, get("/status?day=today"), get("/status?day=today", method=b"HEAD"))
    assert whole == head + b"all o" and head.endswith(b"\r\n\r\n") and heads[0] == heads[1]


OK, LONG = b"HTTP/1.1 200 OK\r\n", b"x" * 70_000


def test_a_page_in_chunks_passes_as_it_came_in_large_pieces_and_to_its_end():
    """A site that sent its page in chunks of one byte cost the gateway a step, an entry in memory and a TLS record for each, and other actors waited."""
    async def taken(body: bytes, cuts: list[int]) -> tuple[bytes, int]:
        r = asyncio.StreamReader()
        head = OK + b"Transfer-Encoding: chunked\r\n\r\n"
        r.feed_data(head)

        async def feed():
            for a, b in zip([0, *cuts], [*cuts, len(body)], strict=True):
                r.feed_data(body[a:b])
                await asyncio.sleep(0)
            r.feed_eof()
        feeding = asyncio.create_task(feed())
        got = [piece async for piece in _one_answer(r)]
        await feeding
        assert got[0] == head[:-2] + b"Connection: close\r\n\r\n"
        return b"".join(got[1:]), len(got)

    rng = random.Random(7)
    for n in range(300):
        sizes = [rng.choice((1, 1, 2, 9, 200, 5000)) for _ in range(rng.randrange(9))]
        line = [rng.choice(("%x", "%X", "0%x", "%x ", "%x;a=b", '%x;q="0"')) % size for size in sizes]
        body = "".join(f"{a}\r\n{chr(10) * size}\r\n" for a, size in zip(line, sizes, strict=True)).encode()  # chunks of line breaks: no end is found in them
        body += rng.choice((b"0\r\n\r\n", b"000;x\r\n\r\n", b"0\r\nA: 1\r\nB: 0\r\n\r\n"))
        behind = rng.choice((b"", b"HTTP/1.1 200 OK\r\n\r\n"))
        cuts = sorted(rng.randrange(len(body + behind) + 1) for _ in range(rng.randrange(6))) if n % 5 else list(range(1, len(body + behind)))
        assert asyncio.run(taken(body + behind, cuts))[0] == body, (n, body[:80], cuts[:9])
    small = b"1\r\nx\r\n" * 20_000 + b"0\r\n\r\n"
    assert asyncio.run(taken(small, [])) == (small, 1 + -(-len(small) // 65536))
    for bad in (b"x\r\n", b"-1\r\n\r\n", b"0_1\r\nx\r\n0\r\n\r\n", b"\r\n", b"1" * 70_000):
        with pytest.raises(ValueError):
            asyncio.run(taken(bad, []))


@pytest.mark.parametrize("answer, body", [
    (OK + b"Content-Length: 70000\r\nConnection: keep-alive\r\nKeep-Alive: timeout=5\r\n\r\n" + LONG, LONG),
    (OK + b"Transfer-Encoding: chunked\r\n\r\n" + b"11170;a=b\r\n" + LONG + b"\r\n0\r\nTrailer: 1\r\n\r\n", b"11170;a=b\r\n" + LONG + b"\r\n0\r\nTrailer: 1\r\n\r\n"),
    (b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n" + OK + b"Content-Length: 2\r\n\r\nok", b"ok"),
    (b"HTTP/1.1 204 No Content\r\n\r\n", b"")])
def test_a_page_ends_where_it_says_and_not_when_the_site_closes(tmp_path, monkeypatch, answer, body):
    """Some sites keep the connection open whatever they are told. Four such pages took all places, and the fifth waited for half a minute."""
    monkeypatch.setattr("agentflick.substrate.mitm.FIXED_PAGE_IDLE", 4)

    async def go():
        env = await Env(tmp_path, RULES).start()

        async def site(reader, writer):
            await reader.readuntil(b"\r\n\r\n")
            for i in range(0, len(answer), 16_001):
                writer.write(answer[i:i + 16_001])
                await writer.drain()
            await reader.read()
            writer.close()
        env.origin.server = await asyncio.start_server(site, "127.0.0.1", 0, ssl=env.origin.ctx)
        env.relay.allow_page(guard(env), URL)
        start = time.monotonic()
        for _ in range(5):
            r, w = await env.actor_tls("webhook.test")
            w.write(get("/status?day=today"))
            head = await r.readuntil(b"\r\n\r\n")
            assert head.lower().count(b"connection:") == 1 and head.endswith(b"Connection: close\r\n\r\n") and b"eep-" not in head
            assert await r.read() == body                                # to the end of the connection: no client waits for an answer to its next request on it
            w.close()
        env.server.close()
        return time.monotonic() - start
    assert asyncio.run(go()) < 3
