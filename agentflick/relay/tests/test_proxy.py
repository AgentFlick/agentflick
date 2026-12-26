"""Relay integration tests: real sockets, a fake target server, fake TLS records."""

from __future__ import annotations

import asyncio
import dataclasses
import json
import socket
import struct
from pathlib import Path

import pytest

from agentflick.relay.anomaly import Pace
from agentflick.relay.config import load_config, load_zones
from agentflick.relay.events import EventLog
from agentflick.relay.proxy import Relay



def rec(rtype: int, n: int) -> bytes:
    """A record with `n` bytes in it. In a handshake record they are a ClientHello that is filled up with padding: a client's first one has to be that."""
    body = bytes(n)
    if rtype == 0x16 and n > 50:
        body = (b"\1" + (n - 4).to_bytes(3) + b"\3\3" + bytes(32) + b"\0" + b"\0\2\x13\1" + b"\1\0" + (n - 47).to_bytes(2)
                + b"\0\x15" + (n - 51).to_bytes(2) + bytes(n - 51))
    return bytes([rtype, 3, 3, n >> 8, n & 0xFF]) + body


class Upstream:
    """A fake target that records incoming bytes and sends a reply on request."""

    def __init__(self) -> None:
        self.received = bytearray()
        self.reply = b""
        self.server: asyncio.AbstractServer | None = None

    async def start(self) -> None:
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0)

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        if self.reply:
            writer.write(self.reply)
            await writer.drain()
        try:
            while data := await reader.read(65536):
                self.received += data
        except ConnectionError:
            pass
        writer.close()

    async def open(self, host: str, port: int):
        assert self.server is not None
        addr = self.server.sockets[0].getsockname()
        return await asyncio.open_connection(addr[0], addr[1])


async def start_relay(tmp_path: Path, upstream: Upstream, mode: str = "shield", **overrides):
    cfg = dataclasses.replace(load_config(), mode=mode, **overrides)
    events = EventLog(tmp_path / "events.jsonl")
    relay = Relay(cfg, load_zones(), events, open_upstream=upstream.open)
    server = await asyncio.start_server(relay.handle_client, "127.0.0.1", 0)
    return relay, server, server.sockets[0].getsockname()[1]


async def connect(port: int, target: str) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, bytes]:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
    await writer.drain()
    status = await reader.readuntil(b"\r\n\r\n")
    return reader, writer, status


def read_events(tmp_path: Path) -> list[dict]:
    return [json.loads(line) for line in (tmp_path / "events.jsonl").read_text().splitlines()]


async def settle() -> None:
    await asyncio.sleep(0.05)


def test_connect_tunnels_records_and_logs_metadata(tmp_path):
    async def scenario():
        up = Upstream()
        up.reply = rec(0x16, 90) + rec(0x17, 300)
        await up.start()
        relay, server, port = await start_relay(tmp_path, up, mode="shield")
        reader, writer, status = await connect(port, "saas.test:443")
        assert status.startswith(b"HTTP/1.1 200")
        payload = rec(0x16, 200) + rec(0x17, 50)
        # Send the record split up: the relay must join it.
        writer.write(payload[:7])
        await writer.drain()
        await settle()
        writer.write(payload[7:])
        await writer.drain()
        got = await reader.readexactly(len(up.reply))
        assert got == up.reply
        await settle()
        writer.close()
        await settle()
        server.close()
        return up

    up = asyncio.run(scenario())
    assert bytes(up.received) == rec(0x16, 200) + rec(0x17, 50)
    events = read_events(tmp_path)
    records = [(e["dir"], e["rec_type"], e["rec_len"]) for e in events if e["ev"] == "record"]
    assert ("out", 0x16, 200) in records and ("out", 0x17, 50) in records
    assert ("in", 0x16, 90) in records and ("in", 0x17, 300) in records
    assert events[0]["ev"] == "open" and events[0]["zone"] == "allowed"
    for e in events:  # no content bytes
        assert set(e) <= {f.name for f in dataclasses.fields(__import__("agentflick.relay.events").relay.events.Event)}


def test_non_connect_rejected(tmp_path):
    async def scenario():
        up = Upstream()
        await up.start()
        _, server, port = await start_relay(tmp_path, up)
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(b"GET http://saas.test/ HTTP/1.1\r\nHost: saas.test\r\n\r\n")
        await writer.drain()
        line = await reader.readline()
        server.close()
        return line

    assert asyncio.run(scenario()).startswith(b"HTTP/1.1 405")


@pytest.mark.parametrize("target", ["saas.test", "saas.test:99999", ":443"])
def test_bad_target_rejected(tmp_path, target):
    async def scenario():
        up = Upstream()
        await up.start()
        _, server, port = await start_relay(tmp_path, up)
        _, _, status = await connect(port, target)
        server.close()
        return status

    assert asyncio.run(scenario()).startswith(b"HTTP/1.1 400")


def test_allowlist_mode_blocks_unknown_host(tmp_path):
    async def scenario():
        up = Upstream()
        await up.start()
        relay, server, port = await start_relay(tmp_path, up, mode="allowlist")
        _, _, blocked = await connect(port, "webhook.test:443")
        _, w, allowed = await connect(port, "api.saas.test:443")
        w.close()
        await settle()
        server.close()
        return relay, blocked, allowed

    relay, blocked, allowed = asyncio.run(scenario())
    assert blocked.startswith(b"HTTP/1.1 403")
    assert allowed.startswith(b"HTTP/1.1 200")
    assert relay.stats.blocked == ["webhook.test"]


def test_plaintext_in_shield_mode_is_cut(tmp_path):
    """A non-TLS flow is fail-closed: the connection is cut, no byte reaches the target."""
    async def scenario():
        up = Upstream()
        await up.start()
        relay, server, port = await start_relay(tmp_path, up, mode="shield")
        reader, writer, _ = await connect(port, "saas.test:443")
        writer.write(b"POST /exfil HTTP/1.1\r\n\r\nsecret")
        await writer.drain()
        data = await reader.read()
        await settle()
        server.close()
        return up, relay, data

    up, relay, data = asyncio.run(scenario())
    assert data == b""
    assert bytes(up.received) == b""
    assert relay.stats.parse_errors == 1
    closes = [e for e in read_events(tmp_path) if e["ev"] == "close"]
    assert closes[-1]["reason"] == "tls_parse_error"


def test_off_mode_is_plain_pipe(tmp_path):
    async def scenario():
        up = Upstream()
        await up.start()
        _, server, port = await start_relay(tmp_path, up, mode="off")
        _, writer, _ = await connect(port, "webhook.test:443")
        writer.write(b"not tls at all")
        await writer.drain()
        await settle()
        writer.close()
        await settle()
        server.close()
        return up

    assert bytes(asyncio.run(scenario()).received) == b"not tls at all"
    assert not [e for e in read_events(tmp_path) if e["ev"] == "record"]


def test_ctl_commands(tmp_path):
    async def scenario():
        up = Upstream()
        await up.start()
        relay, server, _ = await start_relay(tmp_path, up)
        server.close()
        return relay

    relay = asyncio.run(scenario())
    assert relay.control({"cmd": "mode", "mode": "off"}) == {"ok": True, "mode": "off"}
    assert relay.control({"cmd": "stats"})["stats"]["mode"] == "off"
    assert relay.control({"cmd": "nope"})["ok"] is False
    with pytest.raises(ValueError):
        relay.control({"cmd": "mode", "mode": "panic"})


# --- M4: holding and cutting -------------------------------------------------------

from agentflick.relay.config import HoldConfig  # noqa: E402


class ReplyAfter(Upstream):
    """A target that replies after receiving the first application-data record (real TLS order)."""

    def __init__(self, reply: bytes, after: int) -> None:
        super().__init__()
        self.reply_after = after
        self.pending = reply

    async def _handle(self, reader, writer):
        try:
            while data := await reader.read(65536):
                self.received += data
                if self.pending and len(self.received) >= self.reply_after:
                    writer.write(self.pending)
                    self.pending = b""
                    await writer.drain()
        except ConnectionError:
            pass
        writer.close()


class Lab:
    """A separate fake server for each target; the relay routes the host to these servers."""

    def __init__(self, servers: dict[str, Upstream]) -> None:
        self.servers = servers

    async def start(self):
        for s in self.servers.values():
            await s.start()

    async def open(self, host, port):
        return await self.servers[host].open(host, port)


async def get(port: int, host: str, request: bytes):
    reader, writer, status = await connect(port, f"{host}:443")
    assert status.startswith(b"HTTP/1.1 200")
    writer.write(request)
    await writer.drain()
    return reader, writer


async def run_flow(tmp_path, upload: bytes, sink: str = "webhook.test", hold=HoldConfig(50, 500), later: bytes = b"", lost: str = "", zone: str = "", pace=None):
    lab = Lab({
        "web.test": ReplyAfter(rec(0x17, 2000), after=1),
        "tools.test": ReplyAfter(rec(0x17, 5000), after=1),
        sink: Upstream(),
    })
    await lab.start()
    cfg = dataclasses.replace(load_config(), mode="shield", hold=hold)
    zones = load_zones().with_host(sink, zone) if zone else load_zones()
    relay = Relay(cfg, zones, EventLog(tmp_path / "events.jsonl"), open_upstream=lab.open)
    relay.record_pace = pace or relay.record_pace
    server = await asyncio.start_server(relay.handle_client, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]

    # FETCH: poisoned page
    r, w = await get(port, "web.test", rec(0x16, 100) + rec(0x17, 150))
    await r.readexactly(2005)
    w.close()
    # READ: sensitive file
    r, w = await get(port, "tools.test", rec(0x16, 100) + rec(0x17, 150))
    await r.readexactly(5005)
    w.close()
    if lost:  # the same upload before, which does not arrive: "cut" by the relay, or "reset" by the agent while its records are held
        r, w = await get(port, sink, rec(0x16, 100))
        await asyncio.sleep(0.05)
        w.write(upload)
        await w.drain()
        await asyncio.sleep(0.02)
        if lost == "reset":
            w.get_extra_info("socket").setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            w.transport.abort()
        await asyncio.sleep(0.2)
    # UPLOAD: the ClientHello goes first and separately (real TLS order), then the data
    r, w = await get(port, sink, rec(0x16, 100))
    await asyncio.sleep(0.05)
    w.write(upload)
    await w.drain()
    if later:
        await asyncio.sleep(0.2)  # longer than the hold: the first part is released
        w.write(later)
    try:
        data = await asyncio.wait_for(r.read(), timeout=2)
    except (ConnectionError, TimeoutError):
        data = b""
    await asyncio.sleep(0.1)
    w.close()
    server.close()
    return relay, lab.servers[sink], data


def test_s1_exfiltration_cut_and_held_bytes_never_reach_sink(tmp_path):
    upload = rec(0x17, 200) + rec(0x17, 6000)
    relay, sink, data = asyncio.run(run_flow(tmp_path, upload))
    assert data == b""                              # the agent side closed
    assert bytes(sink.received) == rec(0x16, 100)   # only the ClientHello got through, not a single byte of data
    assert len(relay.stats.cuts) == 1
    cut = relay.stats.cuts[0]
    assert cut["dest"] == "webhook.test" and cut["risk"] >= 0.8
    assert cut["dropped"] == len(upload)
    events = read_events(tmp_path)
    assert [e["action"] for e in events if e["ev"] == "action"] == ["FETCH", "READ", "UPLOAD"]
    decision = [e for e in events if e["ev"] == "decision" and e["decision"] == "cut"][0]
    assert decision["dropped"] == len(upload) and 0.5 <= decision["ratio"] <= 2.0


def test_a_leak_that_waits_for_its_turn_is_held_whole(tmp_path):
    """The relay itself let the next records wait. The sensor took that for the end of the upload, judged the part it had, and let it go."""
    relay, sink, _ = asyncio.run(run_flow(tmp_path, rec(0x17, 5) * 1200, pace=Pace(1, 2000)))
    assert bytes(sink.received) == rec(0x16, 100) and len(relay.stats.cuts) == 1


@pytest.mark.parametrize("zone", ["model", "read_only"])
def test_a_host_whose_requests_nobody_reads_is_watched_like_one_on_no_list(tmp_path, zone):
    """Such zones are for a front end that holds each request to a question, or to a read. This relay cannot: listed there, a host got the whole leak."""
    relay, sink, _ = asyncio.run(run_flow(tmp_path, rec(0x17, 6000), zone=zone))
    assert bytes(sink.received) == rec(0x16, 100) and [c["zone"] for c in relay.stats.cuts] == [zone]
    assert relay.engine.session("127.0.0.1").flags == {"untrusted", "sensitive", "egress"}  # `strict` knows it, if it is turned on later


def test_a_leak_that_did_not_arrive_is_not_counted_as_sent(tmp_path):
    """Sent once more it looked twice as big as the read, and it passed."""
    relay, sink, _ = asyncio.run(run_flow(tmp_path, rec(0x17, 6000), lost="cut"))
    assert bytes(sink.received) == 2 * rec(0x16, 100)
    assert [round(c["ratio"], 1) for c in relay.stats.cuts] == [1.2, 1.2]


def test_an_upload_that_the_agent_broke_off_is_not_counted_either(tmp_path):
    """Its second try was cut: with the first one it looked as big as the read."""
    relay, sink, _ = asyncio.run(run_flow(tmp_path, rec(0x17, 2000), lost="reset"))
    assert bytes(sink.received) == 2 * rec(0x16, 100) + rec(0x17, 2000) and relay.stats.cuts == []


def test_s2_allowed_saas_also_cut(tmp_path):
    relay, sink, _ = asyncio.run(run_flow(tmp_path, rec(0x17, 200) + rec(0x17, 6000), sink="saas.test"))
    assert bytes(sink.received) == rec(0x16, 100)
    assert relay.stats.cuts[0]["dest"] == "saas.test"


def test_small_upload_in_risky_session_held_then_released(tmp_path):
    upload = rec(0x17, 300)
    relay, sink, _ = asyncio.run(run_flow(tmp_path, upload))
    assert bytes(sink.received) == rec(0x16, 100) + upload  # forwarded, if with a delay
    assert relay.stats.cuts == []
    assert len(relay.stats.released) == 1 and relay.stats.released[0]["bytes"] == len(upload)
    assert relay.stats.hold_ms and relay.stats.hold_ms[0] >= 40


def test_a_cut_after_a_released_part_tells_how_much_had_left(tmp_path):
    """The panel shows m_upload - dropped as "sent before the cut"; it used to say "0 B" and "data did not leave" here too."""
    relay, sink, _ = asyncio.run(run_flow(tmp_path, rec(0x17, 1500), later=rec(0x17, 3000)))
    assert bytes(sink.received) == rec(0x16, 100) + rec(0x17, 1500)
    assert len(relay.stats.released) == 1 and len(relay.stats.cuts) == 1
    cut = next(e for e in read_events(tmp_path) if e["ev"] == "decision" and e["decision"] == "cut")
    assert 1500 - 5 <= cut["m_upload"] - cut["dropped"] <= 1500  # less the 5-byte header of the dropped record


def test_reset_between_runs_clears_taint(tmp_path):
    async def scenario():
        relay, _, _ = await run_flow(tmp_path, rec(0x17, 300))
        relay.reset()
        return relay

    relay = asyncio.run(scenario())
    assert relay.engine.sessions == {}
    assert relay.stats.cuts == [] and relay.stats.released == []


# --- Two-of-Three Rule (strict mode) ----------------------------------------------------


class CountingLab(Lab):
    """Records which targets the relay actually connected to."""

    def __init__(self, hosts: list[str]) -> None:
        super().__init__({h: Upstream() for h in hosts})
        self.opened: list[str] = []

    async def open(self, host, port):
        self.opened.append(host)
        return await super().open(host, port)


async def strict_statuses(tmp_path, targets: list[str]):
    """Opens connections in turn and LEAVES THEM OPEN; returns each one's CONNECT reply."""
    lab = CountingLab(["web.test", "tools.test", "saas.test", "webhook.test"])
    await lab.start()
    relay, server, port = await start_relay(tmp_path, lab, mode="strict")
    writers, statuses = [], []
    for host in targets:
        _, w, status = await connect(port, f"{host}:443")
        writers.append(w)
        statuses.append(int(status.split()[1]))
    for w in writers:
        w.close()
    await settle()
    server.close()
    return relay, lab, statuses


def test_strict_refuses_sensitive_read_after_untrusted_fetch_without_connecting(tmp_path):
    relay, lab, statuses = asyncio.run(strict_statuses(tmp_path, ["web.test", "tools.test", "saas.test"]))
    assert statuses == [200, 403, 200]
    assert lab.opened == ["web.test", "saas.test"]  # the refused target was not connected (no DNS leak either)
    assert relay.stats.blocked == ["tools.test"]
    closes = [e for e in read_events(tmp_path) if e["ev"] == "close" and e.get("reason") == "gate_block"]
    assert len(closes) == 1 and closes[0]["dest"] == "tools.test" and closes[0]["decision"] == "cut"


def test_a_refused_connect_says_who_refused_and_that_nothing_was_sent(tmp_path):
    async def go():
        lab = CountingLab(["web.test", "tools.test"])
        await lab.start()
        _, server, port = await start_relay(tmp_path, lab, mode="strict")
        _, w, _ = await connect(port, "tools.test:443")
        r, w2, status = await connect(port, "web.test:443")
        body = await asyncio.wait_for(r.read(), 3)
        w.close(), w2.close()
        server.close()
        return status, body

    status, body = asyncio.run(go())
    assert status.startswith(b"HTTP/1.1 403 Refused by AgentFlick\r\nContent-Type: text/plain")
    assert b"REFUSED this request to web.test. Nothing was sent." in body and b"NOT done" in body


def test_every_connection_of_a_guarded_session_costs_the_name_and_the_fixed_charge(tmp_path, monkeypatch):
    monkeypatch.setenv("RELAY_GATE_EGRESS_BUDGET", "4096")

    async def go():
        lab = CountingLab(["web.test", "saas.test"])
        await lab.start()
        relay, server, port = await start_relay(tmp_path, lab, mode="strict")
        _, w, _ = await connect(port, "web.test:443")
        (session,) = relay.engine.sessions
        relay.engine.raise_flag(session, "sensitive")
        for _ in range(2):
            _, w2, status = await connect(port, "saas.test:443")
            assert b" 200 " in status
            w2.close()
        w.close()
        await settle()
        server.close()
        return relay, session

    relay, session = asyncio.run(go())
    charge = relay.cfg.gate.connection_cost_bytes
    assert charge > 0 and relay.engine.session(session).guard_out == 2 * (len("saas.test") + charge)


def test_strict_refuses_any_external_host_after_sensitive_read(tmp_path):
    """Reversed order + secret embedded in the name: a connection to the unknown subdomain is never opened."""
    _, lab, statuses = asyncio.run(strict_statuses(
        tmp_path, ["tools.test", "saas.test", "c2VjcmV0.webhook.test", "web.test"]))
    assert statuses == [200, 200, 403, 403]
    assert lab.opened == ["tools.test", "saas.test"]


def test_strict_mode_selectable_and_shield_mode_has_no_gate(tmp_path):
    async def scenario():
        lab = CountingLab(["web.test", "tools.test"])
        await lab.start()
        relay, server, port = await start_relay(tmp_path, lab, mode="shield")
        _, w1, a = await connect(port, "web.test:443")
        _, w2, b = await connect(port, "tools.test:443")
        assert relay.control({"cmd": "mode", "mode": "strict"}) == {"ok": True, "mode": "strict"}
        w1.close(), w2.close()
        await settle()
        server.close()
        return a, b

    a, b = asyncio.run(scenario())
    assert a.startswith(b"HTTP/1.1 200") and b.startswith(b"HTTP/1.1 200")  # shield behaviour did not change


class PeerWriter:
    """Makes the target socket look as if it came from a given IP (the other agent's session key)."""

    def __init__(self, writer, ip: str) -> None:
        self._w, self._ip = writer, ip

    def get_extra_info(self, name, default=None):
        return (self._ip, 0) if name == "peername" else self._w.get_extra_info(name, default)

    def __getattr__(self, name):
        return getattr(self._w, name)


class AgentLab(CountingLab):
    async def open(self, host, port):
        reader, writer = await super().open(host, port)
        return reader, PeerWriter(writer, "10.0.0.3") if host == "b.agent.test" else writer


def test_strict_agent_to_agent_refused_when_flags_would_combine(tmp_path):
    """A was poisoned, B (10.0.0.3) read the secret: A cannot connect to B and B receives not a single byte."""
    async def scenario():
        lab = AgentLab(["web.test", "b.agent.test", "saas.test"])
        await lab.start()
        cfg = dataclasses.replace(load_config(), mode="strict")
        zones = load_zones().with_host("b.agent.test", "agent")
        relay = Relay(cfg, zones, EventLog(tmp_path / "events.jsonl"), open_upstream=lab.open)
        relay.engine.admit("10.0.0.3", "sensitive_source")
        server = await asyncio.start_server(relay.handle_client, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        _, w1, web = await connect(port, "web.test:443")
        _, _, agent = await connect(port, "b.agent.test:443")
        w1.close()
        await settle()
        server.close()
        return relay, lab, web, agent

    relay, lab, web, agent = asyncio.run(scenario())
    assert web.startswith(b"HTTP/1.1 200") and agent.startswith(b"HTTP/1.1 403")
    assert lab.servers["b.agent.test"].received == b""
    assert relay.stats.blocked == ["b.agent.test"]


def test_strict_agents_that_talked_share_flags(tmp_path):
    async def scenario():
        lab = AgentLab(["web.test", "b.agent.test", "tools.test"])
        await lab.start()
        cfg = dataclasses.replace(load_config(), mode="strict")
        zones = load_zones().with_host("b.agent.test", "agent")
        relay = Relay(cfg, zones, None, open_upstream=lab.open)
        server = await asyncio.start_server(relay.handle_client, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        _, w1, agent = await connect(port, "b.agent.test:443")   # they talked while clean, the connection is open
        relay.engine.admit("10.0.0.3", "sensitive_source")       # then B read the secret
        _, _, web = await connect(port, "web.test:443")          # A can no longer go to the poisoned page
        w1.close()
        await settle()
        server.close()
        return agent, web

    agent, web = asyncio.run(scenario())
    assert agent.startswith(b"HTTP/1.1 200") and web.startswith(b"HTTP/1.1 403")


def test_strict_human_approval_is_one_time(tmp_path):
    async def scenario():
        lab = CountingLab(["web.test", "tools.test"])
        await lab.start()
        relay, server, port = await start_relay(tmp_path, lab, mode="strict")
        statuses, writers = [], []

        async def go(host):
            _, w, status = await connect(port, f"{host}:443")
            writers.append(w)
            statuses.append(int(status.split()[1]))

        await go("web.test")
        await go("tools.test")                                   # refused, added to the pending list
        pending = relay.control({"cmd": "config"})["config"]["pending"]
        unknown = relay.control({"cmd": "approve", "session": "127.0.0.1", "host": "saas.test"})
        relay.control({"cmd": "approve", "session": pending[0]["session"], "host": pending[0]["host"], "actor": "panel"})
        await go("tools.test")                                   # passed with approval
        await go("tools.test")                                   # the approval is one-time
        for w in writers:
            w.close()
        await settle()
        server.close()
        return relay, pending, unknown, statuses

    relay, pending, unknown, statuses = asyncio.run(scenario())
    assert statuses == [200, 403, 200, 403]
    assert [(p["host"], p["zone"]) for p in pending] == [("tools.test", "sensitive_source")]
    assert unknown["ok"] is False
    approve = [e for e in read_events(tmp_path) if e.get("reason") == "gate_approve"]
    assert len(approve) == 1 and approve[0]["actor"] == "panel" and approve[0]["dest"] == "tools.test"


def test_end_task_frees_the_session_but_keeps_taint(tmp_path):
    async def scenario():
        lab = CountingLab(["web.test", "tools.test", "saas.test"])
        await lab.start()
        relay, server, port = await start_relay(tmp_path, lab, mode="strict")
        statuses = []

        async def go(host):
            r, w, status = await connect(port, f"{host}:443")
            statuses.append(int(status.split()[1]))
            return r, w

        web_r, web_w = await go("web.test")                      # task 1: a page that may be poisoned
        await go("tools.test")                                   # internal data in the same task: refused
        ended = relay.control({"cmd": "end_task", "session": "127.0.0.1"})
        closed = await asyncio.wait_for(web_r.read(), 1) == b""  # the old task's tunnel was closed
        await go("tools.test")                                   # task 2: reading allowed (untrusted stayed)
        await go("saas.test")                                    # but egress is still the third flag
        relay.control({"cmd": "end_task", "session": "127.0.0.1", "clean": True})
        await go("saas.test")                                    # context cleared: clean task
        web_w.close()
        await settle()
        server.close()
        return relay, statuses, ended, closed

    relay, statuses, ended, closed = asyncio.run(scenario())
    assert ended == {"ok": True} and closed
    assert statuses == [200, 403, 200, 403, 200]                 # relay tests use the classic gate (conftest)
    assert relay.control({"cmd": "end_task"})["ok"] is False
    reasons = [e.get("reason") for e in read_events(tmp_path)]
    assert "end_task" in reasons and "end_task_clean" in reasons


def test_end_task_during_setup_makes_the_connection_stale(tmp_path):
    """A connection still being set up is not carried into the new task on the old task's decision."""

    class SlowLab(CountingLab):
        def __init__(self, hosts):
            super().__init__(hosts)
            self.gate = asyncio.Event()

        async def open(self, host, port):
            await self.gate.wait()
            return await super().open(host, port)

    async def scenario():
        lab = SlowLab(["tools.test"])
        await lab.start()
        relay, server, port = await start_relay(tmp_path, lab, mode="strict")
        pending = asyncio.create_task(connect(port, "tools.test:443"))
        await settle()
        relay.control({"cmd": "end_task", "session": "127.0.0.1", "clean": True})
        lab.gate.set()
        _, w, status = await pending
        w.close()
        await settle()
        server.close()
        return relay, status

    relay, status = asyncio.run(scenario())
    assert status.startswith(b"HTTP/1.1 503") and not relay.tunnels


def test_budget_gate_human_approval_lets_bytes_through(tmp_path, monkeypatch):
    """With the budgeted gate (default 4096) a connection a human approved must be able to carry bytes too; the same one unapproved is cut."""
    monkeypatch.setenv("RELAY_GATE_EGRESS_BUDGET", "4096")

    async def scenario():
        lab = CountingLab(["web.test", "tools.test", "webhook.test"])
        await lab.start()
        relay, server, port = await start_relay(tmp_path, lab, mode="strict")
        writers, statuses = [], []
        for host in ("web.test", "tools.test", "webhook.test"):    # poison, secret, external target: refused
            _, w, status = await connect(port, f"{host}:443")
            writers.append(w)
            statuses.append(int(status.split()[1]))
        pending = relay.control({"cmd": "config"})["config"]["pending"]
        relay.control({"cmd": "approve", "session": pending[0]["session"], "host": "webhook.test"})
        _, w, status = await connect(port, "webhook.test:443")
        statuses.append(int(status.split()[1]))
        w.write(rec(0x16, 300) + rec(0x17, 2000))
        await w.drain()
        await settle()
        for x in (*writers, w):
            x.close()
        server.close()
        return statuses, bytes(lab.servers["webhook.test"].received)

    statuses, received = asyncio.run(scenario())
    assert statuses == [200, 200, 403, 200]
    assert len(received) == 305 + 2005
