"""One client cannot take the log, the disk or the relay itself from the others."""

from __future__ import annotations

import asyncio
import dataclasses
import json
import socket
import threading
import time

import pytest

from agentflick.inference.engine import ReadMark
from agentflick.relay import proxy
from agentflick.relay.addr import AddressBook, system_resolve
from agentflick.relay.anomaly import Pace
from agentflick.relay.config import load_config, load_zones
from agentflick.relay.events import EventLog
from agentflick.relay.proxy import Relay
from agentflick.relay.replay import replay
from agentflick.relay.tests.test_proxy import PeerWriter, ReplyAfter, Upstream, connect, read_events, rec, settle, start_relay


def test_pace_gives_a_burst_and_then_so_many_a_second():
    p = Pace(burst=3, rate=2)
    assert [p.wait("a", 100.0) for _ in range(5)] == [0, 0, 0, 0.5, 1.0]
    assert p.wait("b", 100.0) == 0                                          # the others have a pace of their own
    assert p.wait("a", 100.0, longest=1.0) is None and p.wait("a", 100.5, longest=1.0) == 1.0   # a turn that is not taken costs nothing
    assert [p.wait("a", 1000.0) for _ in range(4)] == [0, 0, 0, 0.5]


def test_a_rounded_clock_takes_no_turn_away():
    """In the last minute before the machine has been up for 65,536 seconds, `now + 60 - now` is a little more than 60: the one line a minute was
    refused, and an alarm was lost."""
    assert [p for n in range(1000) if (p := Pace(1, 1 / 60).wait("a", 65_500 + n / 97, 0)) != 0] == []


def test_pace_forgets_who_has_been_quiet():
    p = Pace(burst=1, rate=1)
    for i in range(20_000):
        p.wait(str(i), i / 100)
    assert len(p._whole) < 11_000


def _sent(tmp_path, records: bytes, pace: Pace):
    async def scenario():
        up = Upstream()
        await up.start()
        relay, server, port = await start_relay(tmp_path, up)
        relay.log_pace = pace
        _, writer, _ = await connect(port, "saas.test:443")
        writer.write(records)
        async with asyncio.timeout(10):  # the flood takes 0.05 s, and 0.1 on a busy machine
            while len(up.received) < len(records):
                await asyncio.sleep(0.01)
        writer.close()
        await settle()
        server.close()
        return bytes(up.received)

    assert asyncio.run(scenario()) == records
    return read_events(tmp_path)


def test_a_flood_of_tiny_records_shares_lines_and_every_byte_is_still_on_record(tmp_path):
    flood = rec(0x16, 200) + rec(0x17, 1) * 5000 + rec(0x15, 2) * 500
    events = _sent(tmp_path, flood, Pace(100, 20))
    lines = [e for e in events if e["ev"] == "record"]
    assert len(lines) < 120
    assert sum(e["rec_len"] + 5 for e in lines) == len(flood)               # the last ones are written when the connection closes
    assert sum(e.get("count", 1) for e in lines) == 5501
    assert {e["rec_type"]: sum(x.get("count", 1) for x in lines if x["rec_type"] == e["rec_type"]) for e in lines} == {0x16: 1, 0x17: 5000, 0x15: 500}
    assert events[-1]["ev"] == "close" and events[-1]["fwd_out"] == len(flood)


def test_replay_counts_shared_lines_in_full(tmp_path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("RELAY_GATE_EGRESS_BUDGET", "4096")
    events = _sent(tmp_path, rec(0x16, 200) + rec(0x17, 60) + rec(0x17, 700) * 30, Pace(5, 0.01))
    assert any(e.get("count", 1) > 20 for e in events)
    for e in events:
        e.setdefault("agent", "a") if e["ev"] != "record" else None
    before = [{"ev": "open", "conn": f"r{i}", "dest": h, "zone": z, "mode": "shield", "agent": "a", "t": events[0]["t"] - 1} for i, (h, z) in
              enumerate((("web.test", "untrusted_content"), ("tools.test", "sensitive_source")))]
    report = replay([json.dumps(e) for e in before + events], load_config(), load_zones("lab/zones.yaml"))
    assert [(k[1], k[3]) for k in report.strict] == [("saas.test", "egress_budget")]   # 21 KB, and the budget is 4 KB


def test_a_stream_of_tiny_records_has_to_wait_and_ordinary_ones_do_not(tmp_path, monkeypatch: pytest.MonkeyPatch):
    """Judging a record costs the same whatever its size: 64 KB of one-byte records kept every other agent waiting for a tenth of a second."""
    async def send(records: bytes) -> tuple[float, int]:
        up = Upstream()
        await up.start()
        relay, server, port = await start_relay(tmp_path, up)
        relay.record_pace = Pace(100, 1000)
        _, writer, status = await connect(port, "saas.test:443")
        assert b" 200 " in status
        t = asyncio.get_running_loop().time()
        writer.write(records)
        while len(up.received) < len(records) and asyncio.get_running_loop().time() - t < 5:
            await asyncio.sleep(0.01)
        took = asyncio.get_running_loop().time() - t
        writer.close()
        server.close()
        return took, len(up.received)

    for records, slow in ((rec(0x17, 1) * 600, True), (rec(0x17, 1400) * 600, False), (rec(0x17, 16384) * 200, False)):
        took, arrived = asyncio.run(send(records))
        assert arrived == len(records) and (0.45 < took < 2) == slow, (len(records), took)
    assert [(e["reason"], e["dest"]) for e in read_events(tmp_path) if e["ev"] == "anomaly"] == [("pace", "saas.test")]


@pytest.mark.parametrize("size", [1, 1030])
def test_who_has_read_much_does_not_keep_the_others_waiting(tmp_path, size):
    """Each record that leaves is compared with every private read of the last minute. With 256 of them, a stream of tiny ones on one connection kept every
    other agent waiting for more than 25 seconds, and records too long to count as small, on 20 connections, for 13."""
    async def scenario():
        up = Upstream()
        await up.start()
        relay, server, port = await start_relay(tmp_path, up)
        relay.engine.session("127.0.0.1").reads = [ReadMark(f"r{i}", "tools.test", time.time(), 50_000 + i) for i in range(256)]
        others = await asyncio.start_server(lambda r, w: relay.handle_client(r, PeerWriter(w, "10.0.0.9")), "127.0.0.1", 0)
        busy = [(await connect(port, "saas.test:443"))[1] for _ in range(8)]

        async def flood(w):
            while True:
                w.write(rec(0x17, size) * 1000)
                await w.drain()
        flooding, waited, end = [asyncio.create_task(flood(w)) for w in busy], [], time.monotonic() + 1.5
        while time.monotonic() < end:
            t = time.monotonic()
            await asyncio.sleep(0.05)
            _, w, status = await connect(others.sockets[0].getsockname()[1], "saas.test:443")
            waited.append(time.monotonic() - t - 0.05)
            assert b" 200 " in status
            w.close()
        judged = sum(c.out_app for c in relay.engine.conns.values()) / size
        for x in *flooding, *busy, server, others:
            x.cancel() if isinstance(x, asyncio.Task) else x.close()
        return waited, judged

    waited, judged = asyncio.run(scenario())
    assert max(waited) < 2.5 and judged > 500, (max(waited), judged)  # without the pace 84 and 4.5; on a machine that runs two whole test runs at once 1.4


def test_what_has_arrived_already_is_not_judged_in_one_go(tmp_path):
    """Reading what is in the buffer gives nobody else a turn: 16 agents that sent tiny records at the same time held the relay for seven seconds."""
    async def scenario():
        up = Upstream()
        await up.start()
        relay, server, port = await start_relay(tmp_path, up)
        _, writer, _ = await connect(port, "saas.test:443")
        await settle()
        conn, judged, most = next(iter(relay.engine.conns.values())), 0, 0
        writer.write(rec(0x17, 1) * 15_000)
        while judged < 15_000:
            await asyncio.sleep(0)
            most, judged = max(most, conn.out_app - judged), conn.out_app
        writer.close()
        server.close()
        return most

    assert asyncio.run(asyncio.wait_for(scenario(), 20)) < 1000


def test_a_cut_does_not_wait_for_the_turn_of_the_records(tmp_path):
    async def scenario():
        up = Upstream()
        await up.start()
        relay, server, port = await start_relay(tmp_path, up)
        relay.record_pace = Pace(1, 0.001)
        _, writer, _ = await connect(port, "saas.test:443")
        writer.write(rec(0x17, 1) * 100)
        await settle()
        relay.set_mode("strict")
        for _ in range(30):
            await asyncio.sleep(0.05)
            if not relay.open_now:
                break
        server.close()
        return bytes(up.received), dict(relay.open_now)

    assert asyncio.run(scenario()) == (b"", {})


def test_what_was_decided_is_never_held_back(tmp_path, monkeypatch: pytest.MonkeyPatch):
    """The line of a record that is cut, or that shows a new action, does not wait for a turn."""
    monkeypatch.setenv("RELAY_GATE_EGRESS_BUDGET", "4096")

    async def scenario():
        up, web = Upstream(), Upstream()
        await up.start()
        await web.start()
        web.reply = rec(0x16, 2000)
        relay, server, port = await start_relay(tmp_path, up, mode="strict")
        relay.open_upstream = lambda host, p: (web if host == "web.test" else up).open(host, p)
        relay.log_pace = Pace(1, 0.001)
        for host in ("web.test:443", "tools.test:443"):
            _, w, _ = await connect(port, host)
            await settle()
            w.close()
        _, writer, status = await connect(port, "saas.test:443")
        assert b" 200 " in status
        writer.write(rec(0x16, 200) + rec(0x17, 60) + rec(0x17, 1000) * 9)
        await writer.drain()
        await settle()
        server.close()

    asyncio.run(scenario())
    events = read_events(tmp_path)
    assert any(e["ev"] == "record" and e.get("decision") == "cut" for e in events)
    assert any(e["ev"] == "decision" and e["reason"] == "egress_budget" for e in events)


def test_the_connections_of_one_client_are_slowed_not_refused_and_it_is_on_record_once(tmp_path):
    async def scenario():
        up = Upstream()
        await up.start()
        relay, server, port = await start_relay(tmp_path, up)
        relay.connection_pace = Pace(3, 20)
        t = asyncio.get_running_loop().time()
        opened = await asyncio.gather(*(connect(port, "saas.test:443") for _ in range(9)))
        took = asyncio.get_running_loop().time() - t
        for _, w, _ in opened:
            w.close()
        await settle()
        server.close()
        return [status for *_, status in opened], took, dict(relay.open_now)

    statuses, took, left = asyncio.run(scenario())
    assert all(b" 200 " in s for s in statuses) and 0.28 <= took < 2 and not left
    slowed = [e for e in read_events(tmp_path) if e["ev"] == "anomaly"]
    assert [e["reason"] for e in slowed] == ["pace"] and "127.0.0.1" not in json.dumps(slowed)


def test_one_client_cannot_have_all_the_connections(tmp_path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(proxy, "MAX_OPEN", 2)

    async def scenario():
        up = Upstream()
        await up.start()
        relay, server, port = await start_relay(tmp_path, up)
        first, second = await connect(port, "saas.test:443"), await connect(port, "saas.test:443")
        _, _, third = await connect(port, "saas.test:443")

        async def until(count):                                                          # a busy machine needs longer than settle()
            async with asyncio.timeout(5):
                while sum(relay.open_now.values()) != count:
                    await asyncio.sleep(0.01)

        first[1].close()
        await until(1)
        again = await connect(port, "saas.test:443")
        silent = [await asyncio.open_connection("127.0.0.1", port) for _ in range(3)]    # these never say who they are
        answer = await silent[2][0].read()
        for w in (second[1], again[1], *(w for _, w in silent)):
            w.close()
        await until(0)
        server.close()
        return third, again[2], answer

    third, again, silent = asyncio.run(scenario())
    assert third.startswith(b"HTTP/1.1 503") and silent.startswith(b"HTTP/1.1 503") and b" 200 " in again
    assert [e["reason"] for e in read_events(tmp_path) if e["ev"] == "anomaly"] == ["pace", "pace"]


@pytest.mark.parametrize("mode", ["strict", "shield", "off"])
def test_with_a_full_disk_nothing_new_goes_out(tmp_path, monkeypatch: pytest.MonkeyPatch, mode: str, caplog):
    """What a session has read must be on the disk before the connection opens: a restart would forget it."""
    full = [True]

    def write(path, body):
        if full[0]:
            raise OSError(28, "No space left on device")

    monkeypatch.setattr(proxy, "write_atomically", write)

    async def scenario():
        up = Upstream()
        await up.start()
        relay, server, port = await start_relay(tmp_path, up, mode=mode, sessions_state=str(tmp_path / "s.json"))
        relay.set_zone("model.test", "trusted")

        async def ask(host):
            reader, writer, answer = await connect(port, f"{host}:443")
            if b" 200 " not in answer:
                answer += await reader.read()
            writer.close()
            return answer

        answers = [await ask(h) for h in ("tools.test", "tools.test", "model.test")]
        full[0] = False
        answers.append(await ask("tools.test"))
        server.close()
        return answers

    first, second, model, later = asyncio.run(scenario())
    refused = mode != "off"
    assert (b" 403 " in first) == (b" 403 " in second) == refused and (b"disk" in first) == refused
    assert b" 200 " in model and b" 200 " in later                           # nothing it read depends on its model's connection
    assert [e.get("reason") for e in read_events(tmp_path) if e.get("decision") == "cut"] == ["state_unsaved"] * 2 * refused
    assert len([r for r in caplog.records if "save the sessions" in r.getMessage()]) == 1   # said once, not every second


def test_a_peer_that_vanished_is_noticed(tmp_path):
    """A connection that lives on without anybody behind it would count as open for hours."""
    async def scenario():
        up = Upstream()
        await up.start()
        relay, server, port = await start_relay(tmp_path, up)
        _, writer, _ = await connect(port, "saas.test:443")
        (tunnel,) = relay.tunnels
        socks = [w.get_extra_info("socket") for w in (tunnel.client_writer, tunnel.up_writer)]
        on = [s.getsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE) for s in socks]
        writer.close()
        server.close()
        return on

    assert all(asyncio.run(scenario()))


def test_names_that_nobody_answers_for_keep_no_other_agent_waiting(tmp_path, monkeypatch: pytest.MonkeyPatch):
    """Each of them keeps a thread until the C library gives up. One agent with twenty such names stopped every other agent, and what else needs a thread."""
    real = socket.getaddrinfo

    def look_up(host, *args, **kw):
        if host.endswith("silent.test"):
            time.sleep(2)
            raise socket.gaierror(8, "no answer")
        return real("127.0.0.1", *args, **kw)
    monkeypatch.setattr(socket, "getaddrinfo", look_up)

    async def scenario():
        up = ReplyAfter(rec(0x17, 5), after=1)
        await up.start()
        relay = Relay(dataclasses.replace(load_config(), mode="off"), load_zones(), EventLog(tmp_path / "events.jsonl"), open_upstream=up.open, resolve=system_resolve)

        async def front(reader, writer):                                    # one that knows whose connection it is, as Substrate's does
            who, host = (await reader.readline()).decode().split()
            await relay.admit(reader, writer, host, 443, agent=who, source=who, established=True)
        server = await asyncio.start_server(front, "127.0.0.1", 0)

        async def ask(who, host):
            reader, writer = await asyncio.open_connection(*server.sockets[0].getsockname())
            writer.write(f"{who} {host}\n".encode() + rec(0x16, 100))
            answer = await reader.read(10)
            writer.close()
            return answer
        hostile = [asyncio.create_task(ask("a", f"{n}.silent.test")) for n in range(100)]
        await asyncio.sleep(0.3)
        began = time.monotonic()
        assert await asyncio.gather(ask("b", "saas.test"), asyncio.to_thread(int)) == [rec(0x17, 5), 0]
        took = time.monotonic() - began
        for task in hostile:
            task.cancel()
        server.close()
        return took

    assert asyncio.run(scenario()) < 1
    assert len([e for e in read_events(tmp_path) if e.get("reason") == "pace"]) == 1


def test_the_log_has_a_limit_unless_somebody_takes_it_away(tmp_path):
    assert load_config().events_max_bytes == 1_000_000_000
    cfg = dataclasses.replace(load_config(), sessions_state=None)
    assert Relay(cfg, load_zones(), EventLog(tmp_path / "e.jsonl", cfg.events_max_bytes)).events.max_bytes == 1_000_000_000


def test_answers_that_nobody_reads_cannot_fill_the_memory(tmp_path, monkeypatch: pytest.MonkeyPatch):
    """The system keeps megabytes for each connection on its way in and on its way out. That is right for a few, and 250 of them were more than the relay may have."""
    monkeypatch.setattr(proxy, "ROOMY", 1)
    monkeypatch.setattr(proxy, "SMALL_BUFFER", 4096)
    taken = []

    async def answer(reader, writer):
        writer.get_extra_info("socket").setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
        await reader.read(1)
        sent = 0
        try:
            while True:
                writer.write(rec(0x17, 9995))
                await asyncio.wait_for(writer.drain(), 0.5)
                sent += 10_000
        except TimeoutError:
            taken.append(sent)

    async def scenario():
        up = Upstream()
        up._handle = answer
        await up.start()
        _, server, port = await start_relay(tmp_path, up)
        loop, clients = asyncio.get_running_loop(), []
        for count in 1, 2:
            clients.append(client := socket.socket())
            client.setblocking(False)
            client.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
            await loop.sock_connect(client, ("127.0.0.1", port))
            await loop.sock_sendall(client, b"CONNECT saas.test:443 HTTP/1.1\r\nHost: saas.test:443\r\n\r\n")
            assert b" 200 " in await loop.sock_recv(client, 1000)
            await loop.sock_sendall(client, rec(0x16, 100))
            async with asyncio.timeout(20):
                while len(taken) < count:
                    await asyncio.sleep(0.05)
        for client in clients:
            client.close()
        server.close()

    asyncio.run(scenario())
    first, second = taken
    assert second < 0.9 * first, "80 KB instead of 6.4 MB in Linux; macOS gives less to the first one and more to the second"


def test_a_connection_counts_as_open_until_its_client_has_everything(tmp_path, monkeypatch: pytest.MonkeyPatch):
    """The server has hung up, and the client does not take what is still here for it: the connection stays, so it counts. Nothing is thrown away."""
    monkeypatch.setattr(proxy, "MAX_OPEN", 1)

    async def scenario():
        sent = 0
        done = asyncio.Event()

        async def answer(reader, writer):
            nonlocal sent
            await reader.read(1)
            (tunnel,) = relay.tunnels
            while tunnel.client_writer.transport.get_write_buffer_size() < 20_000:
                writer.write(rec(0x17, 9995))
                sent += 10_000
                await writer.drain()
                await asyncio.sleep(0.001)
            writer.close()
            done.set()

        up = Upstream()
        up._handle = answer
        await up.start()
        relay, server, port = await start_relay(tmp_path, up)
        loop, client = asyncio.get_running_loop(), socket.socket()
        client.setblocking(False)
        client.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        await loop.sock_connect(client, ("127.0.0.1", port))
        await loop.sock_sendall(client, b"CONNECT saas.test:443 HTTP/1.1\r\nHost: saas.test:443\r\n\r\n")
        assert b" 200 " in await loop.sock_recv(client, 1000)
        await loop.sock_sendall(client, rec(0x16, 100))
        client.shutdown(socket.SHUT_WR)
        await done.wait()
        await asyncio.sleep(0.2)
        still, (_, _, second) = not relay.tunnels, await connect(port, "saas.test:443")
        got = 0
        while data := await loop.sock_recv(client, 65536):
            got += len(data)
        await asyncio.sleep(0.1)
        left = dict(relay.open_now)
        client.close()
        server.close()
        return still, second, got - sent, left

    still, second, lost, left = asyncio.run(scenario())
    assert still and second.startswith(b"HTTP/1.1 503") and not lost and not left


def test_the_names_of_the_list_do_not_take_the_places_of_the_agents(monkeypatch):
    """At its start the relay asks for every name in the zone list. With a long list or a slow name server the first requests got a 502 for that."""
    done = threading.Event()

    def look_up(host, port, **_):
        if host.endswith(".listed.test"):
            done.wait(10)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.9.0.1", port))]

    monkeypatch.setattr(socket, "getaddrinfo", look_up)

    async def scenario():
        book = asyncio.create_task(AddressBook(system_resolve, refresh_seconds=60, timeout=2).refresh(f"n{i}.listed.test" for i in range(200)))
        await asyncio.sleep(0.05)
        try:
            return await asyncio.wait_for(system_resolve("web.test", 443), 1)
        finally:
            done.set()
            await book

    assert asyncio.run(scenario()) == ["10.9.0.1"]
