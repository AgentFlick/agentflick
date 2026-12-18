"""Gate audit mode, approval hardening, quarantine, host discovery, rate warnings and the raise-only signal."""

from __future__ import annotations

import asyncio
import dataclasses

from agentflick.relay.anomaly import Velocity
from agentflick.relay.config import AnomalyConfig, load_config
from agentflick.relay.tests.test_proxy import CountingLab, connect, read_events, settle, start_relay


def gate(**kw):
    return {"gate": dataclasses.replace(load_config().gate, **kw)}


async def run(tmp_path, targets, mode="strict", after=None, **overrides):
    """Opens connections in turn (left open); `after(relay, port)` runs before they are closed."""
    lab = CountingLab(["web.test", "tools.test", "write.tools.test", "saas.test", "unknown.example", "api.anthropic.com"])
    await lab.start()
    relay, server, port = await start_relay(tmp_path, lab, mode=mode, **overrides)
    writers, statuses = [], []
    for host in targets:
        _, w, status = await connect(port, f"{host}:443")
        writers.append(w)
        statuses.append(int(status.split()[1]))
    extra = await after(relay, port) if after else None
    for w in writers:
        w.close()
    await settle()
    server.close()
    return relay, lab, statuses, extra


# --- 1. audit -----------------------------------------------------------------------------------------------

def test_audit_logs_the_refusal_but_lets_it_through(tmp_path):
    relay, lab, statuses, _ = asyncio.run(run(tmp_path, ["web.test", "tools.test"], **gate(audit=True)))
    assert statuses == [200, 200]                         # strict would have said [200, 403]
    assert "tools.test" in lab.opened
    assert relay.stats.would_block == ["tools.test"] and relay.stats.blocked == []
    assert not relay.pending                              # nothing to approve: nothing was refused
    wb = [e for e in read_events(tmp_path) if e["ev"] == "would_block"]
    assert len(wb) == 1 and wb[0]["dest"] == "tools.test" and wb[0]["reason"] == "gate_block"


def test_audit_off_still_refuses_and_ctl_toggles_it(tmp_path):
    async def after(relay, port):
        assert relay.control({"cmd": "audit"})["audit"] is False
        assert relay.control({"cmd": "audit", "on": True})["audit"] is True
        _, w, status = await connect(port, "tools.test:443")
        w.close()
        return int(status.split()[1])

    relay, _, statuses, third = asyncio.run(run(tmp_path, ["web.test", "tools.test"], after=after))
    assert statuses == [200, 403] and third == 200       # the second refusal was enforced; after `audit on` it passed
    reasons = [e["reason"] for e in read_events(tmp_path) if e["ev"] == "admin"]
    assert "audit_on" in reasons


# --- 2. approvals ---------------------------------------------------------------------------------------------

def test_refusals_are_coalesced_capped_and_expire(tmp_path):
    async def after(relay, port):
        for host in ("tools.test", "tools.test"):          # the same refusal again: one entry, a counter
            _, w, _ = await connect(port, f"{host}:443")
            w.close()
        _, w, status = await connect(port, "write.tools.test:443")  # a second host: over the cap, refused but not queued
        w.close()
        before = [dict(p) for p in relay.snapshot()["pending"]]
        await asyncio.sleep(0.25)
        return before, int(status.split()[1]), relay.snapshot()["pending"]

    _, _, _, (before, status, later) = asyncio.run(
        run(tmp_path, ["web.test", "tools.test"], after=after, **gate(max_pending_per_session=1, approval_ttl_seconds=0.2)))
    assert status == 403
    assert len(before) == 1 and before[0]["host"] == "tools.test" and before[0]["count"] == 3
    assert before[0]["flags"] == ["egress", "untrusted"]  # what the human would be unlocking
    assert later == []                                    # nobody answered: the refusal left the queue


def test_unused_approval_expires(tmp_path):
    async def after(relay, port):
        p = relay.snapshot()["pending"][0]
        relay.control({"cmd": "approve", "session": p["session"], "host": p["host"]})
        await asyncio.sleep(0.3)
        _, w, status = await connect(port, "tools.test:443")
        w.close()
        return int(status.split()[1])

    _, _, _, status = asyncio.run(run(tmp_path, ["web.test", "tools.test"], after=after, **gate(approval_ttl_seconds=0.2)))
    assert status == 403


# --- quarantine --------------------------------------------------------------------------------------------

def test_quarantine_refuses_everything_but_trusted_until_lifted(tmp_path):
    async def after(relay, port):
        relay.control({"cmd": "quarantine", "session": "127.0.0.1"})
        out = []
        for host in ("saas.test", "api.anthropic.com"):
            _, w, status = await connect(port, f"{host}:443")
            w.close()
            out.append(int(status.split()[1]))
        relay.control({"cmd": "quarantine", "session": "127.0.0.1", "on": False})
        _, w, status = await connect(port, "saas.test:443")
        w.close()
        return out + [int(status.split()[1])]

    relay, _, _, out = asyncio.run(run(tmp_path, [], mode="shield", after=after))
    assert out == [403, 200, 200]
    closes = [e for e in read_events(tmp_path) if e["ev"] == "close" and e.get("reason") == "quarantine"]
    assert len(closes) == 1 and closes[0]["dest"] == "saas.test"


def test_repeated_cuts_quarantine_the_session(tmp_path):
    async def after(relay, port):
        relay.note_cut("10.0.0.1")
        assert not relay.quarantined
        relay.note_cut("10.0.0.1")
        return sorted(relay.quarantined)

    _, _, _, quarantined = asyncio.run(run(tmp_path, [], after=after, **gate(quarantine_after_cuts=2)))
    assert quarantined == ["10.0.0.1"]
    assert any(e.get("actor") == "auto" and e["reason"] == "quarantine" for e in read_events(tmp_path))


# --- 3. discovery ------------------------------------------------------------------------------------------------

def test_unlisted_hosts_are_discovered_until_classified(tmp_path):
    async def after(relay, port):
        found = relay.snapshot()["discovered"]
        relay.control({"cmd": "zone", "host": "unknown.example", "zone": "allowed"})
        return found, relay.snapshot()["discovered"]

    _, _, _, (found, after_zone) = asyncio.run(run(tmp_path, ["unknown.example", "saas.test"], mode="shield", after=after))
    assert [(i["host"], i["count"]) for i in found] == [("unknown.example", 1)]   # saas.test is listed: not discovered
    assert after_zone == []


# --- 6. rate warnings ---------------------------------------------------------------------------------------------

def test_velocity_warns_once_per_window():
    v = Velocity(AnomalyConfig(window_seconds=10, max_connections=3, max_new_hosts=2, max_bytes=100))
    hits = [v.connection("a", f"h{i}", float(i)) for i in range(6)]
    assert hits[0] == hits[1] == []
    assert ("new_hosts", 3, 2) in hits[2]                  # third distinct host
    assert ("connections", 4, 3) in hits[3]
    assert all(not h for h in hits[4:])                    # debounced: no flood
    assert v.connection("a", "h0", 100.0) == []            # old entries left the window
    assert v.sent("a", 60, 100.0) == [] and v.sent("a", 60, 101.0) == [("bytes", 120, 100)]
    assert Velocity(AnomalyConfig()).connection("a", "h", 0.0) == []   # all limits off by default


def test_anomaly_event_is_written(tmp_path):
    _, _, _, _ = asyncio.run(run(tmp_path, ["saas.test"] * 3, mode="shield", anomaly=AnomalyConfig(max_connections=2)))
    an = [e for e in read_events(tmp_path) if e["ev"] == "anomaly"]
    assert len(an) == 1 and an[0]["reason"] == "connections" and an[0]["count"] == 3 and an[0]["limit"] == 2


# --- 7. raise-only signal -----------------------------------------------------------------------------------------

async def post_signal(port: int, body: bytes, path: str = "/agentflick/signal") -> int:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(f"POST http://agentflick.invalid{path} HTTP/1.1\r\nHost: agentflick.invalid\r\n"
                 f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
    await writer.drain()
    status = int((await reader.readuntil(b"\r\n\r\n")).split()[1])
    writer.close()
    return status


def test_signal_raises_the_callers_own_flags_and_only_raises(tmp_path):
    async def after(relay, port):
        out = [await post_signal(port, b'{"flag": "sensitive"}'),
               await post_signal(port, b'{"flag": "nonsense"}'),
               await post_signal(port, b"not json"),
               await post_signal(port, b'{"flag": "sensitive"}', path="/other")]
        flags = sorted(relay.engine.session("127.0.0.1").flags)
        # the agent has now read something local; a connection that would be the third flag is refused:
        _, w, status = await connect(port, "web.test:443")
        w.close()
        return out, flags, int(status.split()[1])

    relay, _, _, (out, flags, web) = asyncio.run(run(tmp_path, ["saas.test"], after=after))
    assert out == [204, 400, 400, 405]
    assert flags == ["egress", "sensitive"]                # egress came from saas.test, sensitive from the signal
    assert web == 403
    admin = [e for e in read_events(tmp_path) if e["ev"] == "admin" and e["reason"] == "signal_sensitive"]
    assert len(admin) == 1 and admin[0]["actor"] == "agent"
    assert not hasattr(relay.engine, "lower_flag")         # there is no way to lower a flag from the outside
