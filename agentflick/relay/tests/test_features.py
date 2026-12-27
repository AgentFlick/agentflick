"""Gate audit mode, approval hardening, quarantine, host discovery, rate warnings and the raise-only signal."""

from __future__ import annotations

import asyncio
import contextlib
import dataclasses
import json
import time

import pytest

from agentflick.relay.anomaly import Velocity
from agentflick.relay.config import AnomalyConfig, ConfigError, HoldConfig, load_config, load_zones
from agentflick.relay.proxy import Relay
from agentflick.relay.tests.test_proxy import CountingLab, Lab, ReplyAfter, Upstream, connect, get, read_events, rec, settle, start_relay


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


def test_a_no_holds_for_some_time_and_whoever_said_it_can_still_change_their_mind(tmp_path):
    async def after(relay, port):
        ask = {"session": "127.0.0.1", "host": "tools.test", "by": "ann"}
        assert relay.control({"cmd": "deny", **ask, "host": "web.test"})["ok"] is False  # nobody asks for that
        assert relay.control({"cmd": "deny", **ask})["config"]["pending"] == []
        r, w, head = await connect(port, "tools.test:443")
        said = head + await r.read()
        w.close()
        assert relay.snapshot()["pending"] == []             # no new question
        assert relay.control({"cmd": "approve", **ask})["ok"]
        _, w, status = await connect(port, "tools.test:443")
        w.close()
        relay.control({"cmd": "end_task", "session": "127.0.0.1"})
        return said.decode(), int(status.split()[1])

    _, _, _, (said, status) = asyncio.run(run(tmp_path, ["web.test", "tools.test"], after=after, **gate()))
    assert "A person was asked about exactly this and said NO" in said and "can allow it" not in said and status == 200
    assert [(e["reason"], e.get("by")) for e in read_events(tmp_path) if e["ev"] == "admin"] == [("gate_deny", "ann"), ("gate_approve", "ann"), ("end_task", None)]


# --- a server that is not there at the moment ------------------------------------------------------------------

async def with_a_server_down(tmp_path, down: str, *acts, meanwhile=None):
    """The first dial of `down` fails; `meanwhile(relay, port)` runs before it does. Each act is a host to connect to, or a request for the control socket."""
    class Restarting(CountingLab):
        async def open(self, host, port):
            self.opened.append(host)
            if host == down and self.opened.count(host) == 1:
                if meanwhile:
                    await meanwhile(relay, proxy)
                raise ConnectionRefusedError
            return await self.servers[host].open(host, port)

    lab = Restarting(["web.test", "tools.test", "saas.test", "unknown.example"])
    await lab.start()
    relay, server, proxy = await start_relay(tmp_path, lab, mode="strict", **gate(egress_budget_bytes=4096))
    got = []
    for act in acts:
        if isinstance(act, dict):
            got.append(relay.control({"session": "127.0.0.1", **act})["ok"])
            continue
        _, w, status = await connect(proxy, f"{act}:443")
        w.close()
        got.append(int(status.split()[1]))
    server.close()
    return got, relay


def test_a_server_that_was_down_does_not_use_up_the_first_page(tmp_path):
    """Nothing was read there, but the session counted as fooled from then on: the second try waited for a person."""
    got, relay = asyncio.run(with_a_server_down(tmp_path, "web.test", "tools.test", "web.test", "web.test", "web.test"))
    assert got == [200, 502, 200, 403] and relay.engine.session("127.0.0.1").flags == {"sensitive", "untrusted", "egress"}


def test_a_server_that_was_down_does_not_use_up_an_approval(tmp_path):
    approve = {"cmd": "approve", "host": "unknown.example"}
    got, relay = asyncio.run(with_a_server_down(tmp_path, "unknown.example", "web.test", "tools.test", "unknown.example", approve, *["unknown.example"] * 3))
    assert got == [200, 200, 403, True, 502, 200, 403]


def test_an_approval_does_not_come_back_after_the_end_of_its_task(tmp_path):
    async def ends(relay, port):
        relay.control({"cmd": "end_task", "session": "127.0.0.1"})
    approve = {"cmd": "approve", "host": "unknown.example"}
    got, relay = asyncio.run(with_a_server_down(tmp_path, "unknown.example", "web.test", "tools.test", "unknown.example", approve, "unknown.example", meanwhile=ends))
    assert got[-1] == 502 and not relay.grants


@pytest.mark.parametrize("other, flags", [("unknown.example", {"sensitive", "untrusted", "egress"}), ("web.test", {"sensitive", "untrusted", "egress"}),
                                          ("saas.test", {"sensitive", "egress"}), ("tools.test", {"sensitive"})])
def test_what_another_connection_read_in_the_meantime_still_counts(tmp_path, other, flags):
    async def reads(relay, port):
        relay.engine.admit("127.0.0.1", relay.zones.zone_of(other), force=True, dest=other)
    got, relay = asyncio.run(with_a_server_down(tmp_path, "web.test", "tools.test", "web.test", meanwhile=reads))
    assert got == [200, 502] and relay.engine.session("127.0.0.1").flags == flags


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

def test_one_agent_cannot_fill_the_discovery_list_for_the_others():
    relay = Relay(load_config(), load_zones())
    for i in range(600):
        relay._note_contact("agent-a", f"h{i}.example", "agent-a")
    relay._note_contact("agent-b", "partner.example", "agent-b")
    found = [i["host"] for i in relay.snapshot()["discovered"]]
    assert "partner.example" in found and len(found) == 101
    relay.reset()
    assert relay.snapshot()["discovered"] == []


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


def test_a_repeated_signal_does_not_fill_the_audit_list(tmp_path):
    """The panel keeps the last admin events: an agent that repeats its signal must not push the entries of people out."""
    async def after(relay, port):
        for _ in range(5):
            assert await post_signal(port, b'{"flag": "sensitive"}') == 204

    asyncio.run(run(tmp_path, ["saas.test"], after=after))
    assert [e["reason"] for e in read_events(tmp_path) if e["ev"] == "admin"] == ["signal_sensitive"]


def test_host_monitor_can_raise_a_flag_through_ctl(tmp_path):
    """`ctl flag`: Falco or Tetragon saw the agent open a secret; only the operator's socket can name the session."""
    async def after(relay, port):
        assert relay.control({"cmd": "flag", "session": "127.0.0.1", "flag": "sensitive"}) == {"ok": True}
        assert not relay.control({"cmd": "flag", "flag": "sensitive"})["ok"]
        _, w, status = await connect(port, "web.test:443")
        w.close()
        return int(status.split()[1])

    _, _, _, web = asyncio.run(run(tmp_path, ["saas.test"], after=after))
    assert web == 403
    assert [e["actor"] for e in read_events(tmp_path) if e.get("reason") == "signal_sensitive"] == ["ctl"]


@pytest.mark.parametrize("clean", [False, True])
def test_the_rate_counters_go_with_the_agents_memory(tmp_path, clean):
    """They stayed for good, also those of agents that never came back. Without a clean context it is still the same agent, and they stay."""
    def held(v):
        return ["127.0.0.1" in t for t in (v._conns, v._first, v._seen, v._bytes, v._refusals)] + [any(k[0] == "127.0.0.1" for k in v._alerted)]

    async def after(relay, port):
        _, w, _ = await connect(port, "saas.test:443")
        w.write(rec(23, 200))  # bytes of a tunnel that is still open: counted when the end of the task closes it
        await settle()
        before = held(relay.velocity)
        relay.control({"cmd": "end_task", "session": "127.0.0.1", "clean": clean})
        w.close()
        await settle()
        return before, held(relay.velocity)

    limits = AnomalyConfig(max_connections=1, max_new_hosts=1, max_bytes=1, max_refusals=1)
    *_, (before, left) = asyncio.run(run(tmp_path, ["web.test", "tools.test", "tools.test"], after=after, anomaly=limits))
    assert before == [True, True, True, False, True, True] and left == [not clean] * 6


# --- canary hosts and shared SaaS ------------------------------------------------------------------------------------

def test_canary_host_is_never_connected_and_quarantines_the_session(tmp_path):
    async def after(relay, port):
        relay.control({"cmd": "zone", "host": "db-old.corp.example", "zone": "canary"})
        out = []
        for host in ("saas.test", "x.db-old.corp.example", "saas.test", "api.anthropic.com"):
            _, w, status = await connect(port, f"{host}:443")
            out.append(int(status.split()[1]))
        return out

    relay, lab, _, out = asyncio.run(run(tmp_path, [], mode="shield", after=after))
    assert out == [200, 403, 403, 200]                     # after the canary only `trusted` opens
    assert "x.db-old.corp.example" not in lab.opened and relay.quarantined == {"127.0.0.1"}
    events = read_events(tmp_path)
    assert any(e["ev"] == "close" and e.get("reason") == "canary" for e in events)
    assert any(e["ev"] == "close" and e.get("reason") == "quarantine" and e["conn"] == "c1" for e in events)  # the open one was cut


async def plain(port: int, url: str, key: str = "") -> bytes:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(f"GET {url} HTTP/1.1\r\nHost: x\r\n{key}\r\n".encode())
    answer = await reader.read()
    writer.close()
    return answer


def test_an_address_without_https_is_refused_on_record_and_a_planted_one_rings_the_alarm(tmp_path):
    """The relay answered 405 before it looked: a stolen address asked for over plain HTTP left no trace."""
    async def after(relay, port):
        relay.control({"cmd": "zone", "host": "db-old.corp.example", "zone": "canary"})
        return [await plain(port, url) for url in ("http://saas.test/a?token=s3cret", "/", "http://[/", "http://db-old.corp.example/dump")], set(relay.quarantined)

    _, lab, _, (answers, quarantined) = asyncio.run(run(tmp_path, [], mode="shield", after=after))
    assert [int(a.split()[1]) for a in answers] == [405, 405, 405, 403] and quarantined == {"127.0.0.1"} and not lab.opened
    assert b"starts with http://" in answers[0] and answers[1].endswith(b"\r\n\r\n")
    events = read_events(tmp_path)
    assert [(e["dest"], e["reason"]) for e in events if e["ev"] == "close"] == [("saas.test", "plain_http"), ("db-old.corp.example", "canary")]
    assert "s3cret" not in json.dumps(events)


def test_judge_refuses_a_canary_even_when_shield_only_observes(tmp_path):
    from agentflick.relay.config import load_zones
    from agentflick.relay.proxy import Relay

    relay = Relay(dataclasses.replace(load_config(), mode="shield"), load_zones().with_host("bait.example", "canary"))
    assert relay.judge("ns/a", "bait.example", 100, agent="ns/a", conn_id="r1") == "canary"
    assert relay.judge("ns/a", "saas.test", 100, agent="ns/a", conn_id="r2") == "quarantine"


def test_end_task_event_names_the_agent_but_never_an_address(tmp_path):
    async def after(relay, port):
        relay.control({"cmd": "end_task", "session": "agent-a"})
        relay.control({"cmd": "end_task", "session": "127.0.0.1"})

    asyncio.run(run(tmp_path, [], after=after))
    assert [e.get("agent") for e in read_events(tmp_path) if e.get("reason") == "end_task"] == ["agent-a", None]


# --- audit and the budget, scoped approvals -----------------------------------------------------------------------------

async def send(port, host, *sizes):
    """Sends application data on one connection; True if it is still open afterwards."""
    r, w, status = await connect(port, f"{host}:443")
    assert b" 200 " in status, status
    for n in sizes:
        w.write(rec(0x17, n))
        await w.drain()
        await settle()
    try:
        return await asyncio.wait_for(r.read(1), 0.05) != b""   # closed by the relay: b"" or a reset
    except TimeoutError:
        return True
    except ConnectionError:
        return False


def test_audit_also_only_logs_a_budget_cut_in_the_middle_of_a_connection(tmp_path):
    """Audit promises to refuse nothing; it used to cut a guarded session's upload once the budget was spent."""
    async def after(relay, port):
        return await send(port, "saas.test", 500, 900, 900)

    relay, lab, _, alive = asyncio.run(run(tmp_path, ["web.test", "tools.test"], after=after,
                                           **gate(audit=True, egress_budget_bytes=1000)))
    assert alive and not relay.stats.cuts
    assert [(e["dest"], e["reason"]) for e in read_events(tmp_path) if e["ev"] == "would_block"] == [("saas.test", "egress_budget")]


def approve_and_send(tmp_path, limits, *uploads, wait=0.0):
    async def after(relay, port):
        _, w, status = await connect(port, "unknown.example:443")
        assert b" 403 " in status
        w.close()
        assert relay.control({"cmd": "approve", "session": "127.0.0.1", "host": "unknown.example", **limits})["ok"]
        await asyncio.sleep(wait)
        return [await send(port, "unknown.example", *u) for u in uploads]

    relay, _, _, alive = asyncio.run(run(tmp_path, ["web.test", "tools.test"], after=after, **gate(egress_budget_bytes=1000)))
    return relay, alive


def test_approval_with_a_byte_limit_covers_several_connections_and_ends_at_the_limit(tmp_path):
    relay, alive = approve_and_send(tmp_path, {"bytes": 2000}, (900,), (900,), (900,))
    assert alive == [True, True, False]
    assert any(e.get("reason") == "approval_limit" for e in read_events(tmp_path) if e["ev"] == "decision")
    assert not relay._has_grant("127.0.0.1", "unknown.example")      # used up: the next connection asks again


async def after_a_yes(tmp_path, acts):
    """A page and a private file were read, and unknown.example was refused. `acts(relay, yes, upload)`: `yes(**limits)` approves it, and `upload(records)`
    sends so many records of 15,000 bytes there on one connection and returns how many bytes arrived."""
    async def after(relay, port):
        got = lab.servers["unknown.example"].received

        def yes(**limits):
            return relay.control({"cmd": "approve", "session": "127.0.0.1", "host": "unknown.example", **limits})

        async def upload(records):
            before, all_of_it = len(got), records * 15_005
            _, w, status = await connect(port, "unknown.example:443")
            assert b" 200 " in status, status
            with contextlib.suppress(ConnectionError):
                w.write(rec(0x17, 15_000) * records)
                await w.drain()
            for _ in range(200):
                if len(got) - before == all_of_it or relay.pending:  # all has arrived, or it was cut and waits for a person
                    break
                await asyncio.sleep(0.02)
            await settle()
            w.close()
            return len(got) - before
        return await acts(relay, yes, upload)

    lab = CountingLab(["web.test", "tools.test", "unknown.example"])
    await lab.start()
    relay, server, port = await start_relay(tmp_path, lab, mode="strict", **gate(egress_budget_bytes=1000))
    for host in "web.test", "tools.test", "unknown.example":
        _, w, _ = await connect(port, f"{host}:443")
        w.close()
    out = await after(relay, port)
    server.close()
    return out


@pytest.mark.parametrize("limits", [{}, {"minutes": 5}])
def test_a_yes_without_a_number_lets_out_a_megabyte(tmp_path, limits):
    """Who approved a connection that was refused for its first 79 bytes had let out all that came: 6 MB in the trial."""
    async def acts(relay, yes, upload):
        assert yes(**limits)["ok"]
        honest = await upload(60)
        relay.grants.clear()
        relay._remember_refusal("127.0.0.1", "unknown.example", "external_sink", None, 79)
        assert yes(**limits)["ok"]
        return honest, await upload(400)
    honest, leak = asyncio.run(after_a_yes(tmp_path, acts))
    assert honest == 60 * 15_005 and 900_000 < leak <= 1 << 20


def test_the_panels_button_names_its_number_and_can_let_more_than_a_megabyte_go(tmp_path):
    """A yes that always ended at the same byte would never let a longer upload through. Without a number, who asks for that much is told to name one."""
    async def acts(relay, yes, upload):
        got = []
        while relay.pending and len(got) < 5:
            shown = relay.snapshot()["pending"][0]
            bare = yes() if shown["bytes"] > 1 << 20 else None
            assert bare is None or not bare["ok"] and "--bytes" in bare["error"] and relay.pending
            assert yes(once=True, bytes=shown["once_bytes"], seen=shown["flags"])["ok"]
            got.append((shown["once_bytes"] >> 20, await upload(200)))
        return got, relay.grants
    got, left = asyncio.run(after_a_yes(tmp_path, acts))
    assert [n for n, _ in got] == [1, 2, 4] and [n == 200 * 15_005 for _, n in got] == [False, False, True] and not left      # each was for one connection


def approve_then(tmp_path, *steps, limits=None):
    """A page is read and a write to an internal tool refused; a person approves it, as the queue shows it. Then the steps: a host is asked for, or `send`
    goes on with the first connection that was approved."""
    async def after(relay, port):
        ask = {"cmd": "approve", "session": "127.0.0.1", "host": "write.tools.test", **(limits or {})}
        assert relay.control({**ask, "seen": relay.snapshot()["pending"][0]["flags"]})["ok"]
        got, kept = [], None
        for step in steps:
            if step == "send":
                kept[1].write(rec(0x17, 9000))
                await kept[1].drain()
                try:
                    got.append(await asyncio.wait_for(kept[0].read(1), 0.05) != b"")
                except TimeoutError:
                    got.append(True)
                except ConnectionError:
                    got.append(False)
                continue
            r, w, status = await connect(port, f"{step}:443")
            kept = kept or (r, w) if step == ask["host"] else kept
            got.append(int(status.split()[1]))
        return got, relay.snapshot()["pending"]

    _, _, statuses, out = asyncio.run(run(tmp_path, ["web.test", "write.tools.test"], after=after, **gate(egress_budget_bytes=4096)))
    assert statuses == [200, 403]
    return out


def test_the_queue_shows_what_the_session_has_read_since_the_refusal(tmp_path):
    """It showed the flags from the moment of the refusal: whoever approved let out private data that the session had read in the meantime."""
    async def after(relay, port):
        first = relay.snapshot()["pending"][0]
        _, w, _ = await connect(port, "tools.test:443")
        w.close()
        ask = {"cmd": "approve", "session": "127.0.0.1", "host": "write.tools.test"}
        late = relay.control({**ask, "seen": first["flags"]})                               # the page was older than what was read
        return first, relay.snapshot()["pending"][0], late, relay.control(ask)["ok"]

    _, _, _, (first, now, late, ok) = asyncio.run(run(tmp_path, ["web.test", "write.tools.test"], after=after, **gate(egress_budget_bytes=4096)))
    assert first["flags"] == ["egress", "untrusted"] and "egress_left" in first
    assert now["flags"] == ["egress", "sensitive", "untrusted"] and now["sources"]["sensitive"] == "tools.test"
    assert not late["ok"] and "sensitive" in late["error"] and ok


def test_an_approval_covers_only_what_its_approver_knew(tmp_path):
    """The agent could wait for the approval, read private data and send that, with no budget and nobody asked again."""
    got, pending = approve_then(tmp_path, "tools.test", "write.tools.test")
    assert got == [200, 403] and [(p["host"], p["sources"]["sensitive"]) for p in pending] == [("write.tools.test", "tools.test")]


def test_an_approved_connection_ends_when_the_session_has_read_more(tmp_path):
    got, pending = approve_then(tmp_path, "write.tools.test", "send", "tools.test", "send")
    assert got == [200, True, 200, False] and [p["host"] for p in pending] == ["write.tools.test"]


@pytest.mark.parametrize("how", ["it reads itself", "it reports a file", "an agent it talked to reads", "the same after a restart"])
def test_an_approval_ends_however_the_session_gets_more_private_data(tmp_path, how):
    """Substrate's own gateway asks for every request (agentflick/substrate/extproc.py). The approved host raises `sensitive` itself, first: what came
    later by another agent, or by a report, passed for this host's own."""
    from agentflick.relay.config import load_zones
    from agentflick.relay.proxy import Relay

    zones = load_zones().with_host("web.example", "untrusted_content").with_host("db.example", "sensitive_source").with_host("crm.example", "sensitive_write")
    cfg = dataclasses.replace(load_config(), mode="strict", sessions_state=str(tmp_path / "s.json"), **gate(egress_budget_bytes=4096))
    relay = Relay(cfg, zones)

    def judge(host, size, who="ns/a"):
        return relay.judge(who, host, size, agent=who, conn_id="c")
    if "agent" in how or "restart" in how:
        assert relay.engine.admit_peer("ns/a", "ns/b")
    if "restart" in how:
        relay.save_sessions()
        relay = Relay(cfg, zones)
    assert judge("web.example", 100) is None and judge("crm.example", 9000) == "gate_block"
    assert relay.control({"cmd": "approve", "session": "ns/a", "host": "crm.example", "minutes": 5})["ok"]
    assert judge("crm.example", 9000) is None and judge("crm.example", 9000) is None        # five minutes, and nothing new was read
    if "file" in how:
        assert relay.control({"cmd": "flag", "session": "ns/a", "flag": "sensitive"})["ok"]
    else:
        assert judge("db.example", 100, "ns/a" if "itself" in how else "ns/b") is None
    assert judge("crm.example", 9000) == "gate_block"


def test_an_approval_lasts_as_long_as_nothing_new_is_read(tmp_path):
    """Another page is nothing new to who knew that the session had read one, and the approved host's own zone raises `sensitive`."""
    got, pending = approve_then(tmp_path, "web.test", "write.tools.test", "send", "write.tools.test", limits={"minutes": 5})
    assert got == [200, 200, True, 200] and pending == []


def test_approval_with_a_time_limit_ends_an_open_connection_too(tmp_path):
    _, alive = approve_and_send(tmp_path, {"minutes": 0.1 / 60}, (50, 50, 50, 50))   # 0.1 s; the four records take 0.2 s
    assert alive == [False]


def test_approval_limits_are_validated(tmp_path):
    async def after(relay, port):
        ask = {"cmd": "approve", "session": "127.0.0.1", "host": "tools.test"}
        return [relay.control({**ask, **bad})["ok"] for bad in ({"bytes": 0}, {"minutes": -1}, {"minutes": "x"}, {"bytes": True})]

    relay, _, _, oks = asyncio.run(run(tmp_path, ["web.test", "tools.test"], after=after, **gate(egress_budget_bytes=0)))
    assert oks == [False] * 4 and relay.pending                       # a wrong limit does not use up the request


# --- sessions across a restart ---------------------------------------------------------------------------------------------

def test_sessions_survive_a_restart(tmp_path):
    """Without the file, crashing the relay gave an agent that had read secrets a clean session."""
    from agentflick.relay.config import load_zones
    from agentflick.relay.proxy import Relay

    state = str(tmp_path / "state" / "sessions.json")

    async def after(relay, port):
        relay.engine.admit("agent-a", "allowed")
        relay.engine.admit_peer("agent-a", "agent-b")
        relay.quarantine("agent-c")
        relay.ip_authed["10.0.0.7"] = True
        assert await send(port, "saas.test", 500)

    relay, *_ = asyncio.run(run(tmp_path, ["web.test", "tools.test"], after=after, sessions_state=state, **gate(egress_budget_bytes=4000)))
    relay.save_sessions()
    cfg = dataclasses.replace(load_config(), mode="strict", sessions_state=state, **gate(egress_budget_bytes=4000))
    again = Relay(cfg, load_zones())
    old, new = relay.engine.session("127.0.0.1"), again.engine.session("127.0.0.1")
    assert new.flags == old.flags == {"untrusted", "sensitive", "egress"}
    assert new.guard_out == old.guard_out > 500 and new.life_out == old.life_out and new.tainted_until == old.tainted_until
    assert not again.engine.can_admit("127.0.0.1", "external_sink") and again.quarantined == {"agent-c"}
    a, b = again.engine.session("agent-a"), again.engine.session("agent-b")
    assert a.flags is b.flags and a.guard is b.guard and a.life is b.life and a.flags is not new.flags  # still linked
    assert again.ip_authed == {"10.0.0.7": True}                      # forgotten, an agent dropped its key and was somebody new
    again.reset()
    assert not Relay(cfg, load_zones()).engine.sessions               # a reset is saved too


def test_unreadable_session_file_stops_the_relay(tmp_path):
    from agentflick.relay.config import load_zones
    from agentflick.relay.proxy import Relay

    path = tmp_path / "sessions.json"
    path.write_text('{"sessions": {"a": {}}, "quarantined": []}')
    with pytest.raises(ConfigError, match="cannot read the saved sessions"):
        Relay(dataclasses.replace(load_config(), sessions_state=str(path)), load_zones())


# --- the budget per destination, and what the approver sees -------------------------------------------------------

def test_full_destination_is_reported_or_refused_into_the_queue(tmp_path):
    """Two agents, one host: the second finds the allowance used up. Warn-only by default; enforced, it waits for a human."""
    for enforce in (False, True):
        path = tmp_path / str(enforce)
        path.mkdir()

        async def after(relay, port, enforce=enforce):
            relay.engine.assume_the_worst("127.0.0.1", 0)
            relay.engine._spend_dest("api.saas.test", 1000, time.time())            # another session's traffic, to a subdomain
            _, w, status = await connect(port, "saas.test:443")
            w.close()
            return int(status.split()[1]), relay.snapshot()["pending"]

        relay, lab, _, (status, pending) = asyncio.run(run(path, [], after=after, **gate(
            egress_budget_bytes=1000, dest_budget_bytes=1050, dest_budget_enforce=enforce)))
        events = [e for e in read_events(path) if e["ev"] == "anomaly"]
        assert status == (403 if enforce else 200) and lab.opened == ([] if enforce else ["saas.test"])
        assert [(p["host"], p["bytes"]) for p in pending] == ([("saas.test", 73)] if enforce else [])
        if not enforce:
            assert [(e["dest"], e["reason"], e["limit"]) for e in events] == [("saas.test", "dest_budget", 1050)]
        else:
            assert "together sent this service" in relay.explain("127.0.0.1", "saas.test", "allowed", "gate_block")


def test_an_upload_cut_in_the_middle_can_be_approved(tmp_path):
    """The budget ran out while the connection was open: a human may allow more, as for a connection refused at the start."""
    async def after(relay, port):
        relay.engine.assume_the_worst("127.0.0.1", 0)
        cut = await send(port, "saas.test", 3000)
        pending = relay.snapshot()["pending"]
        relay.approve("127.0.0.1", "saas.test", max_bytes=8000)
        return cut, pending, await send(port, "saas.test", 3000), relay.snapshot()["pending"]
    *_, (before, pending, after_it, left) = asyncio.run(run(tmp_path, [], after=after, **gate(egress_budget_bytes=1000)))
    assert (before, after_it) == (False, True) and left == []
    assert [(p["host"], p["zone"]) for p in pending] == [("saas.test", "allowed")] and pending[0]["bytes"] > 3000


async def read_then(tmp_path, mode: str, sink: str, *acts: str | dict):
    """A page and a private file are read. Then each act: "send" means 6,000 bytes for `sink` on a new connection, a dictionary goes to the control socket."""
    lab = Lab({"web.test": ReplyAfter(rec(0x17, 2000), after=1), "tools.test": ReplyAfter(rec(0x17, 5000), after=1), sink: Upstream()})
    await lab.start()
    relay, server, port = await start_relay(tmp_path, lab, mode=mode, hold=HoldConfig(50, 500), **gate(egress_budget_bytes=100_000))
    for host, size in (("web.test", 2005), ("tools.test", 5005)):
        r, w = await get(port, host, rec(0x16, 100) + rec(0x17, 150))
        await r.readexactly(size)
        w.close()
    got = []
    for act in acts:
        if act != "send":
            got.append(relay.control({"session": "127.0.0.1", "host": sink, **act})["ok"])
            continue
        before = len(lab.servers[sink].received)
        _, w, status = await connect(port, f"{sink}:443")
        for part in (rec(0x16, 100), rec(0x17, 6000)):
            w.write(part)
            await asyncio.sleep(0.05)
        await asyncio.sleep(0.2)
        got.append(len(lab.servers[sink].received) - before > 6000)
        w.close()
    server.close()
    return got, relay


@pytest.mark.parametrize("mode, sink", [("shield", "webhook.test"), ("shield", "saas.test"), ("strict", "saas.test")])
def test_a_person_can_let_go_an_upload_that_the_sensor_cuts(tmp_path, mode, sink):
    """Nobody was asked about it."""
    yes = {"cmd": "approve", "seen": ["untrusted", "sensitive", "egress", "sensor_cut"]}
    got, relay = asyncio.run(read_then(tmp_path, mode, sink, "send", yes, "send", "send", yes, "send"))
    assert got == [False, True, True, False, True, True] and not relay.pending
    said = [(e["decision"], e["reason"]) for e in read_events(tmp_path) if e["ev"] == "decision" and e["dest"] == sink and e["reason"] != "released"]
    assert said.count(("warn", "flow_rule")) == said.count(("cut", "flow_rule")) == 2  # it still says what it thinks


def test_a_yes_to_a_refused_connection_does_not_hold_against_the_sensor(tmp_path):
    """Who gave it had not seen how much goes out, so one click was enough to carry a customer list away (eval/proof.py found it). The cut asks for itself,
    and it still does after the agent has tried again and the gate has refused that. A yes to it counts from who has seen the cut, and so does one with a
    limit. From anybody else it is refused in words: the entry could have become a cut since that person looked."""
    yes, page = {"cmd": "approve"}, ["untrusted", "sensitive", "egress"]
    to_the_cut = yes | {"seen": [*page, "sensor_cut"]}
    for acts, expected in (
        (["send", yes, "send", "send", yes, to_the_cut, "send", "send"], [False, True, False, False, False, True, True, False]),
        (["send", yes, "send", yes | {"seen": page}, "send", to_the_cut, "send"], [False, True, False, True, False, True, True]),
        (["send", yes | {"bytes": 7000}, "send", "send"], [False, True, True, False]),
        (["send", yes | {"minutes": 5}, "send", "send"], [False, True, True, True]),
    ):
        got, relay = asyncio.run(read_then(tmp_path, "strict", "webhook.test", *acts))
        assert got == expected, acts


def test_who_approves_what_the_sensor_cut_sees_how_much_it_was(tmp_path):
    _, relay = asyncio.run(read_then(tmp_path, "strict", "webhook.test", "send", {"cmd": "approve"}, "send", "send"))
    assert [(p["sensor_cut"], p["bytes"] > 6000, p["count"]) for p in relay.snapshot()["pending"]] == [(True, True, 2)]


def test_what_an_approval_does_not_cover_the_sensor_still_cuts(tmp_path):
    got, relay = asyncio.run(read_then(tmp_path, "shield", "webhook.test", "send", {"cmd": "approve", "bytes": 3000}, "send",
                                       {"cmd": "approve", "bytes": 7000}, "send", "send"))
    assert got == [False, True, False, True, True, False]


def test_an_upload_to_an_account_at_a_private_host_has_a_limit(tmp_path):
    """5 MB went to the attacker's own account at a listed CRM, in `strict` and without an event."""
    async def after(relay, port):
        await send(port, "web.test", 10), await send(port, "tools.test", 10)
        cut = await send(port, "tools.test", 9000)
        _, w, status = await connect(port, "tools.test:443")
        w.close()
        pending = relay.snapshot()["pending"]
        relay.approve("127.0.0.1", "tools.test")
        return cut, status, pending, await send(port, "tools.test", 9000)
    relay, _, _, (cut, status, pending, approved) = asyncio.run(run(tmp_path, [], after=after, **gate(egress_budget_bytes=1000, source_budget_bytes=5000)))
    assert (cut, approved) == (False, True) and b" 403 " in status
    assert [(p["host"], p["zone"]) for p in pending] == [("tools.test", "sensitive_source")]
    assert [(e["ev"], e["dest"]) for e in read_events(tmp_path) if e.get("reason") == "source_budget"] == [("decision", "tools.test"), ("close", "tools.test")]
    assert "an account of somebody else" in relay.explain("127.0.0.1", "tools.test", "sensitive_source", "source_budget")


def test_audit_only_logs_the_upload_to_a_private_host(tmp_path):
    async def after(relay, port):
        await send(port, "web.test", 10), await send(port, "tools.test", 10)
        return await send(port, "tools.test", 9000), await send(port, "tools.test", 9000)
    *_, passed = asyncio.run(run(tmp_path, [], after=after, **gate(egress_budget_bytes=1000, source_budget_bytes=5000, audit=True)))
    assert passed == (True, True)
    assert {e["reason"] for e in read_events(tmp_path) if e["ev"] == "would_block" and e["dest"] == "tools.test"} == {"source_budget"}


def test_destination_budget_survives_a_restart(tmp_path):
    lab = CountingLab(["saas.test"])
    cfg = dataclasses.replace(load_config(), sessions_state=str(tmp_path / "sessions.json"),
                              gate=dataclasses.replace(load_config().gate, egress_budget_bytes=1000, dest_budget_bytes=1000, dest_budget_enforce=True))

    def relay():
        return Relay(cfg, load_zones(), open_upstream=lab.open)
    one, now = relay(), time.time()
    one.engine._spend_dest("saas.test", 900, now)
    one.save_sessions()
    assert relay().engine.dest_left("saas.test", now) == 100
    data = json.loads((tmp_path / "sessions.json").read_text())
    del data["dests"]                                                   # a file from before the key existed
    (tmp_path / "sessions.json").write_text(json.dumps(data))
    assert relay().engine.dest_left("saas.test", now) == 1000


def test_the_approver_sees_what_the_session_read_and_how_much_would_leave(tmp_path):
    async def after(relay, port):
        return relay.snapshot()["pending"]
    _, _, statuses, pending = asyncio.run(run(tmp_path, ["web.test", "tools.test", "unknown.example"], after=after, **gate(egress_budget_bytes=4096)))
    assert statuses == [200, 200, 403]
    assert pending[0]["sources"] == {"sensitive": "tools.test", "untrusted": "web.test"} and pending[0]["bytes"] > 64


def test_repeated_refusals_are_reported(tmp_path):
    targets = ["web.test", "tools.test"] + ["unknown.example"] * 4
    asyncio.run(run(tmp_path, targets, anomaly=AnomalyConfig(max_refusals=2), **gate(egress_budget_bytes=4096)))
    hits = [e for e in read_events(tmp_path) if e["ev"] == "anomaly"]
    assert [(e["reason"], e["count"], e["limit"]) for e in hits] == [("refusals", 3, 2)]
