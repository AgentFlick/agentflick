"""A mode change, a reset and a zone change do not leave open connections under the old rule.

Previous behaviour: `set_mode` and `reset` affected only new connections. A tunnel opened while protection was off
lived on unchecked after switching to `strict` mode, and a session whose flags were reset could keep reading the
sensitive source over a connection it opened before the reset.
"""

from __future__ import annotations

import asyncio
import dataclasses

from agentflick.relay.config import HoldConfig, load_config, load_zones
from agentflick.relay.events import EventLog
from agentflick.relay.proxy import Relay
from agentflick.relay.tests.test_proxy import Lab, ReplyAfter, Upstream, connect, get, read_events, rec, settle, start_relay


async def closed(reader: asyncio.StreamReader) -> bool:
    """Did the relay close the connection (EOF or reset)."""
    try:
        return await asyncio.wait_for(reader.read(1), 1) == b""
    except ConnectionError:
        return True
    except TimeoutError:
        return False


async def alive(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, up: Upstream) -> bool:
    before = len(up.received)
    writer.write(rec(0x17, 40))
    await writer.drain()
    await settle()
    return len(up.received) == before + 45


def test_mode_change_closes_tunnels_opened_under_the_old_mode(tmp_path):
    async def scenario():
        up = Upstream()
        await up.start()
        relay, server, port = await start_relay(tmp_path, up, mode="off")
        reader, writer, status = await connect(port, "tools.test:443")
        assert status.startswith(b"HTTP/1.1 200") and await alive(reader, writer, up)
        relay.set_mode("strict")
        gone = await closed(reader)
        await settle()
        server.close()
        return relay, gone

    relay, gone = asyncio.run(scenario())
    assert gone and not relay.tunnels
    kinds = [(e["ev"], e.get("reason")) for e in read_events(tmp_path)]
    assert kinds == [("open", None), ("close", "mode_change"), ("admin", "mode")]   # the close, before the mode event


def test_setting_the_same_mode_keeps_tunnels(tmp_path):
    async def scenario():
        up = Upstream()
        await up.start()
        relay, server, port = await start_relay(tmp_path, up, mode="shield")
        reader, writer, _ = await connect(port, "saas.test:443")
        relay.set_mode("shield")
        still = await alive(reader, writer, up)
        writer.close()
        await settle()
        server.close()
        return still

    assert asyncio.run(scenario())


def test_reset_closes_tunnels_before_the_reset_event(tmp_path):
    async def scenario():
        up = Upstream()
        await up.start()
        relay, server, port = await start_relay(tmp_path, up, mode="shield")
        reader, writer, _ = await connect(port, "saas.test:443")
        assert await alive(reader, writer, up)
        relay.reset()
        gone = await closed(reader)
        await settle()
        server.close()
        return gone

    assert asyncio.run(scenario())
    kinds = [(e["ev"], e.get("reason")) for e in read_events(tmp_path) if e["ev"] != "record"]
    assert kinds == [("open", None), ("close", "reset"), ("reset", None)]


def test_reset_session_cannot_keep_reading_the_sensitive_source(tmp_path):
    """strict: if a tunnel open to the sensitive source survived the reset, the session would keep reading without flags."""
    async def scenario():
        tools = Upstream()
        lab = Lab({"tools.test": tools, "web.test": Upstream(), "webhook.test": Upstream()})
        await lab.start()
        cfg = dataclasses.replace(load_config(), mode="strict")
        relay = Relay(cfg, load_zones(), EventLog(tmp_path / "events.jsonl"), open_upstream=lab.open)
        server = await asyncio.start_server(relay.handle_client, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        reader, writer, first = await connect(port, "tools.test:443")
        relay.reset()                                    # an ordinary reset between tasks
        gone = await closed(reader)
        _, w2, web = await connect(port, "web.test:443")          # the new session is clean: untrusted content
        _, w3, hook = await connect(port, "webhook.test:443")     # and sending out can be opened
        _, _, again = await connect(port, "tools.test:443")       # but the sensitive source is now the third flag
        for w in (w2, w3):
            w.close()
        await settle()
        server.close()
        return first, gone, web, hook, again

    first, gone, web, hook, again = asyncio.run(scenario())
    assert first.startswith(b"HTTP/1.1 200") and gone
    assert web.startswith(b"HTTP/1.1 200") and hook.startswith(b"HTTP/1.1 200")
    assert again.startswith(b"HTTP/1.1 403")


def test_connection_caught_mid_setup_is_not_opened_under_the_old_mode(tmp_path):
    class Slow(Upstream):
        def __init__(self) -> None:
            super().__init__()
            self.go = asyncio.Event()
            self.connected = 0

        async def open(self, host, port):
            await self.go.wait()
            self.connected += 1
            return await super().open(host, port)

    async def scenario():
        up = Slow()
        await up.start()
        relay, server, port = await start_relay(tmp_path, up, mode="off")
        pending = asyncio.create_task(connect(port, "tools.test:443"))
        await settle()
        relay.set_mode("strict")                         # the mode changed while connecting to the target
        up.go.set()
        _, _, status = await asyncio.wait_for(pending, 2)
        await settle()
        server.close()
        return relay, up, status

    relay, up, status = asyncio.run(scenario())
    assert status.startswith(b"HTTP/1.1 503") and b"Retry-After: 0" in status
    assert not relay.tunnels and bytes(up.received) == b""
    closes = [e for e in read_events(tmp_path) if e["ev"] == "close"]
    assert [e["reason"] for e in closes] == ["mode_change"] and not [e for e in read_events(tmp_path) if e["ev"] == "open"]


def test_held_upload_is_dropped_when_the_session_is_reset(tmp_path):
    async def scenario():
        sink = Upstream()
        lab = Lab({"web.test": ReplyAfter(rec(0x17, 2000), after=1),
                   "tools.test": ReplyAfter(rec(0x17, 5000), after=1), "webhook.test": sink})
        await lab.start()
        cfg = dataclasses.replace(load_config(), mode="shield", hold=HoldConfig(3000, 6000))
        relay = Relay(cfg, load_zones(), EventLog(tmp_path / "events.jsonl"), open_upstream=lab.open)
        server = await asyncio.start_server(relay.handle_client, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        for host, size in (("web.test", 2005), ("tools.test", 5005)):
            r, w = await get(port, host, rec(0x16, 100) + rec(0x17, 150))
            await r.readexactly(size)
            w.close()
        r, w = await get(port, "webhook.test", rec(0x16, 100))
        await settle()
        w.write(rec(0x17, 300))                          # risky session: held, waiting for a decision
        await w.drain()
        await settle()
        held = bytes(sink.received)
        relay.reset()
        gone = await closed(r)
        await settle()
        server.close()
        return relay, held, bytes(sink.received), gone

    relay, held, after, gone = asyncio.run(scenario())
    assert held == rec(0x16, 100) and after == rec(0x16, 100)   # the held record never reached the target
    assert gone and not relay.tunnels


def test_zone_change_closes_only_tunnels_to_that_host(tmp_path):
    async def scenario():
        saas, web = Upstream(), Upstream()
        lab = Lab({"saas.test": saas, "web.test": web})
        await lab.start()
        cfg = dataclasses.replace(load_config(), mode="shield", zones_state=None)
        relay = Relay(cfg, load_zones(), EventLog(tmp_path / "events.jsonl"), open_upstream=lab.open)
        server = await asyncio.start_server(relay.handle_client, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        r1, w1, _ = await connect(port, "saas.test:443")
        r2, w2, _ = await connect(port, "web.test:443")
        relay.set_zone("saas.test", "sensitive_source")
        gone = await closed(r1)
        still = await alive(r2, w2, web)
        w2.close()
        await settle()
        server.close()
        return gone, still

    gone, still = asyncio.run(scenario())
    assert gone and still
    closes = {e["dest"]: e.get("reason") for e in read_events(tmp_path) if e["ev"] == "close"}
    assert closes["saas.test"] == "zone_change" and closes["web.test"] is None
