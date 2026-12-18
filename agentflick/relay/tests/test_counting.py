"""Counting limits, from inside the relay: data passed off as "handshake" is also held and cut.

The engine-level tests are in agentflick/inference/tests/test_counting.py; here the same rule is shown going through the hold and
cut path with real sockets.
"""

from __future__ import annotations

import asyncio
import dataclasses

from agentflick.relay.config import HoldConfig, load_config, load_zones
from agentflick.relay.events import EventLog
from agentflick.relay.proxy import Relay
from agentflick.relay.tests.test_proxy import Lab, ReplyAfter, Upstream, get, rec

SERVER_FLIGHT = rec(0x17, 646)  # TLS 1.3 server encrypted handshake (appears as 0x17)


async def flow(tmp_path, sink: Upstream, upload: list[bytes]):
    """Poisoned page, sensitive read, then the `upload` pieces are sent to the upload target in turn."""
    lab = Lab({
        "web.test": ReplyAfter(rec(0x17, 2000), after=1),
        "tools.test": ReplyAfter(rec(0x17, 5000), after=1),
        "webhook.test": sink,
    })
    await lab.start()
    cfg = dataclasses.replace(load_config(), mode="shield", hold=HoldConfig(50, 500))
    relay = Relay(cfg, load_zones(), EventLog(tmp_path / "events.jsonl"), open_upstream=lab.open)
    server = await asyncio.start_server(relay.handle_client, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    for host, size in (("web.test", 2005), ("tools.test", 5005)):
        r, w = await get(port, host, rec(0x16, 100) + rec(0x17, 150))
        await r.readexactly(size)
        w.close()
    r, w = await get(port, "webhook.test", rec(0x16, 100))   # the ClientHello goes first and separately
    await asyncio.sleep(0.05)
    for part in upload:
        w.write(part)
        try:
            await w.drain()
        except ConnectionError:
            break
        await asyncio.sleep(0.02)
    try:
        await asyncio.wait_for(r.read(), timeout=2)
    except (ConnectionError, TimeoutError):
        pass
    await asyncio.sleep(0.1)
    w.close()
    server.close()
    return relay


def test_data_in_the_first_record_after_a_tls13_handshake_is_cut(tmp_path):
    """The server sent its handshake as 0x17; the client's first 0x17 record is not Finished but the data itself."""
    sink = ReplyAfter(SERVER_FLIGHT, after=1)
    relay = asyncio.run(flow(tmp_path, sink, [rec(0x17, 6200)]))
    assert len(relay.stats.cuts) == 1 and relay.stats.cuts[0]["m_upload"] == 6200
    assert bytes(sink.received) == rec(0x16, 100)            # only the ClientHello got through


def test_real_finished_then_data_is_cut_and_finished_is_not_counted(tmp_path):
    sink = ReplyAfter(SERVER_FLIGHT, after=1)
    relay = asyncio.run(flow(tmp_path, sink, [rec(0x17, 69), rec(0x17, 6200)]))
    assert len(relay.stats.cuts) == 1 and relay.stats.cuts[0]["m_upload"] == 6200


def test_data_labelled_as_handshake_after_the_handshake_is_cut(tmp_path):
    sink = ReplyAfter(SERVER_FLIGHT, after=1)
    relay = asyncio.run(flow(tmp_path, sink, [rec(0x17, 69), rec(0x16, 6200)]))
    assert len(relay.stats.cuts) == 1 and relay.stats.cuts[0]["m_upload"] == 6200
    assert rec(0x16, 6200) not in bytes(sink.received)


def test_oversized_client_hello_is_counted_beyond_the_budget(tmp_path):
    """6 200 bytes sent as "ClientHello" without the server ever replying: the part over the budget counts."""
    sink = Upstream()
    relay = asyncio.run(flow(tmp_path, sink, [rec(0x16, 6200)]))
    assert len(relay.stats.cuts) == 1
    assert relay.stats.cuts[0]["m_upload"] == 100 + 6200 - load_config().flow.handshake_budget_bytes
    assert rec(0x16, 6200) not in bytes(sink.received)
