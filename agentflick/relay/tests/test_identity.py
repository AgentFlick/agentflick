"""Agent identity: identity via Proxy-Authorization, name-bound session, 407, transition mode, agent zone."""

from __future__ import annotations

import asyncio
import base64
import copy
import dataclasses
import hashlib
import json

import pytest
import yaml

from agentflick.relay.config import DEFAULT_CONFIG_PATH, ConfigError, load_zones, parse_config
from agentflick.relay.events import EventLog
from agentflick.relay.proxy import Relay
from agentflick.relay.tests.test_proxy import CountingLab, PeerWriter, connect, read_events, settle


TOK_A, TOK_B = "a" * 32, "b" * 32


def sha(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def basic(name: str, token: str) -> bytes:
    return b"Proxy-Authorization: Basic " + base64.b64encode(f"{name}:{token}".encode()) + b"\r\n"


A, B = basic("agent-a", TOK_A), basic("agent-b", TOK_B)


def make_cfg(policy: str, mode: str = "strict", agents: dict | None = None):
    raw = yaml.safe_load(DEFAULT_CONFIG_PATH.read_text(encoding="utf-8"))
    raw["auth"] = {"unauthenticated": policy, "agents": agents if agents is not None else {
        "agent-a": {"token_sha256": sha(TOK_A)},
        "agent-b": {"token_sha256": sha(TOK_B), "hosts": ["b.agent.test"]},
    }}
    return dataclasses.replace(parse_config(raw), mode=mode)


class Net:
    """Relay + fake targets. If `ip` is given, the client appears to come from that source IP."""

    def __init__(self, tmp_path, policy="reject", mode="strict", agents=None,
                 hosts=("web.test", "tools.test", "saas.test", "webhook.test", "b.agent.test", "c.agent.test")):
        self.tmp_path, self.cfg = tmp_path, make_cfg(policy, mode, agents)
        self.lab = CountingLab(list(hosts))
        self.ports: dict[str, int] = {}
        self.servers = []
        self.writers = []

    async def __aenter__(self):
        await self.lab.start()
        zones = load_zones().with_host("b.agent.test", "agent").with_host("c.agent.test", "agent")
        self.relay = Relay(self.cfg, zones, EventLog(self.tmp_path / "events.jsonl"), open_upstream=self.lab.open)
        return self

    async def __aexit__(self, *exc):
        for w in self.writers:
            w.close()
        await settle()
        for s in self.servers:
            s.close()

    async def go(self, host: str, cred: bytes = b"", ip: str = "10.0.0.2") -> int:
        if ip not in self.ports:
            s = await asyncio.start_server(
                lambda r, w, ip=ip: self.relay.handle_client(r, PeerWriter(w, ip)), "127.0.0.1", 0)
            self.servers.append(s)
            self.ports[ip] = s.sockets[0].getsockname()[1]
        reader, writer = await asyncio.open_connection("127.0.0.1", self.ports[ip])
        writer.write(f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n".encode() + cred + b"\r\n")
        self.last_head = await reader.readuntil(b"\r\n\r\n")
        self.writers.append(writer)
        return int(self.last_head.split()[1])


def run(coro):
    return asyncio.run(coro)


def test_reject_policy_answers_407_with_challenge_and_never_connects(tmp_path):
    async def scenario():
        async with Net(tmp_path, "reject") as n:
            status = await n.go("saas.test")
            return n, status, n.last_head

    n, status, head = run(scenario())
    assert status == 407
    assert b'Proxy-Authenticate: Basic realm="agentflick"' in head and b"Connection: close" in head
    assert n.lab.opened == [] and n.relay.engine.sessions == {}
    (ev,) = read_events(tmp_path)
    assert ev["ev"] == "close" and ev["reason"] == "auth_required" and "agent" not in ev and "decision" not in ev
    assert n.relay.stats.auth_rejects == 1 and n.relay.stats.blocked == []


@pytest.mark.parametrize("policy", ["reject", "session_by_ip"])
@pytest.mark.parametrize("cred", [
    basic("agent-a", TOK_B),                                   # another agent's key
    basic("agent-a", ""),                                      # empty key
    basic("missing", TOK_A),                                   # unknown name
    basic("<script>", "x" * 32),                               # a name that must not be carried into the log
    b"Proxy-Authorization: Basic !!!\r\n",                     # not base64
    b"Proxy-Authorization: Basic " + base64.b64encode(b"nocolonhere") + b"\r\n",
    b"Proxy-Authorization: Bearer " + TOK_A.encode() + b"\r\n",  # another scheme
    A + A,                                                     # double header
])
def test_presented_but_invalid_credentials_always_407(tmp_path, policy, cred):
    async def scenario():
        async with Net(tmp_path, policy) as n:
            return n, await n.go("saas.test", cred)

    n, status = run(scenario())
    assert status == 407 and n.lab.opened == []
    (ev,) = read_events(tmp_path)
    assert ev["reason"] == "auth_failed" and "agent" not in ev
    assert "script" not in json.dumps(ev)


def test_valid_credentials_open_tunnel_and_events_carry_agent_name(tmp_path):
    async def scenario():
        async with Net(tmp_path, "reject", mode="shield") as n:
            status = await n.go("saas.test", b"proxy-AUTHORIZATION:basic " + base64.b64encode(f"agent-a:{TOK_A}".encode()) + b"\r\n")
            w = n.writers[-1]
            w.write(bytes([0x16, 3, 3, 0, 5]) + b"\x00" * 5)
            await w.drain()
            await settle()
            return n, status

    n, status = run(scenario())
    assert status == 200
    events = read_events(tmp_path)
    assert [e["ev"] for e in events] == ["open", "record", "close"]
    assert events[0]["agent"] == "agent-a" and events[2]["agent"] == "agent-a" and "agent" not in events[1]
    text = (tmp_path / "events.jsonl").read_text() + json.dumps(n.relay.snapshot())
    assert TOK_A not in text and sha(TOK_A) not in text  # neither the key nor its digest gets out
    assert n.relay.snapshot()["auth"] == {"unauthenticated": "reject", "active": True, "agents": [
        {"name": "agent-a", "active": True, "hosts": []}, {"name": "agent-b", "active": True, "hosts": ["b.agent.test"]}],
        "unbound_hosts": ["agent-b.test", "c.agent.test"]}


def test_two_agents_behind_one_ip_have_independent_sessions(tmp_path):
    """Today (session = IP) the second agent gets 403; with identity each agent has its own session."""
    async def scenario():
        async with Net(tmp_path, "reject") as n:
            return n, [await n.go("web.test", A), await n.go("tools.test", B), await n.go("tools.test", A)]

    n, statuses = run(scenario())
    assert statuses == [200, 200, 403]
    assert {k: sorted(v.flags) for k, v in n.relay.engine.sessions.items()} == {
        "agent-a": ["egress", "untrusted"], "agent-b": ["sensitive"]}


def test_session_follows_agent_across_source_addresses(tmp_path):
    """Today an agent that changes IP gets a clean session (the Two-of-Three Rule is bypassed); with identity the session is bound to the name."""
    async def scenario():
        async with Net(tmp_path, "reject") as n:
            return [await n.go("web.test", A, ip="10.0.0.2"), await n.go("tools.test", A, ip="10.0.0.9")]

    assert run(scenario()) == [200, 403]


def test_pending_and_approval_are_keyed_by_agent_name(tmp_path):
    async def scenario():
        async with Net(tmp_path, "reject") as n:
            st = [await n.go("web.test", A), await n.go("tools.test", A)]
            pending = n.relay.control({"cmd": "config"})["config"]["pending"]
            ok = n.relay.control({"cmd": "approve", "session": "agent-a", "host": "tools.test", "actor": "panel"})
            st.append(await n.go("web.test", B))
            st.append(await n.go("tools.test", B))      # B cannot use the approval: its own session is already tainted
            st.append(await n.go("tools.test", A))      # the approval is A's
            st.append(await n.go("tools.test", A))      # and it is one-time
            return pending, ok, st

    pending, ok, st = run(scenario())
    assert [(p["session"], p["agent"], p["host"]) for p in pending] == [("agent-a", "agent-a", "tools.test")]
    assert ok["ok"] and st == [200, 403, 200, 403, 200, 403]
    approve = [e for e in read_events(tmp_path) if e.get("reason") == "gate_approve"]
    assert len(approve) == 1 and approve[0]["agent"] == "agent-a" and approve[0]["actor"] == "panel"
    blocks = [e for e in read_events(tmp_path) if e.get("reason") == "gate_block"]
    assert [e["agent"] for e in blocks] == ["agent-a", "agent-b", "agent-a"]


# --- transition mode: session_by_ip -----------------------------------------------------------

def test_fallback_keeps_ip_sessions_for_clients_without_credentials(tmp_path):
    async def scenario():
        async with Net(tmp_path, "session_by_ip") as n:
            st = [await n.go("web.test", ip="10.0.0.7"), await n.go("tools.test", ip="10.0.0.7"),
                  await n.go("tools.test", ip="10.0.0.8")]
            return n, st

    n, st = run(scenario())
    assert st == [200, 403, 200]
    assert set(n.relay.engine.sessions) == {"10.0.0.7", "10.0.0.8"}
    assert all("agent" not in e for e in read_events(tmp_path))  # the IP is not written to the event log
    assert n.relay.snapshot()["pending"][0]["agent"] is None


def test_every_loopback_address_is_the_same_client(tmp_path):
    """On Linux a process may connect from any address of 127.0.0.0/8: that must not give it a second, clean session."""
    async def scenario():
        async with Net(tmp_path, "session_by_ip", agents={}) as n:
            st = [await n.go("web.test", ip="127.0.0.1")]
            for ip in ("127.0.0.1", "127.0.0.2", "127.200.0.9", "::1", "::ffff:127.0.0.3"):
                st.append(await n.go("tools.test", ip=ip))
            return n, st

    n, st = run(scenario())
    assert st == [200, 403, 403, 403, 403, 403]
    assert set(n.relay.engine.sessions) == {"127.0.0.1"}


def test_fallback_agent_cannot_shed_identity_from_another_loopback_address(tmp_path):
    async def scenario():
        async with Net(tmp_path, "session_by_ip") as n:
            return [await n.go("web.test", A, ip="127.0.0.1"), await n.go("tools.test", ip="127.0.0.2")]

    assert run(scenario()) == [200, 407]


def test_fallback_agent_cannot_shed_identity_to_get_a_clean_session(tmp_path):
    """If the poisoned agent drops the header and connects from the same address without identity, it CANNOT get a clean session."""
    async def scenario():
        async with Net(tmp_path, "session_by_ip") as n:
            st = [await n.go("web.test", A), await n.go("tools.test"), await n.go("tools.test", A)]
            return n, st

    n, st = run(scenario())
    assert st == [200, 407, 403]
    assert n.lab.opened == ["web.test"]
    conflict = [e for e in read_events(tmp_path) if e.get("reason") == "auth_conflict"]
    assert len(conflict) == 1 and "agent" not in conflict[0]


def test_fallback_anonymous_address_cannot_start_authenticating_until_reset(tmp_path):
    async def scenario():
        async with Net(tmp_path, "session_by_ip") as n:
            st = [await n.go("tools.test"), await n.go("web.test", A)]   # read without identity first, then go out with identity: splitting
            n.relay.reset()
            st += [await n.go("web.test", A), await n.go("tools.test", A)]
            return st, [e for e in read_events(tmp_path) if e.get("reason") == "auth_conflict"]

    st, conflict = run(scenario())
    assert st == [200, 407, 200, 403]
    assert conflict[0]["agent"] == "agent-a"


def test_fallback_without_any_active_agent_is_exactly_the_old_behaviour(tmp_path):
    async def scenario():
        async with Net(tmp_path, "session_by_ip", agents={"agent-a": {"token_env": "AF_UNDEFINED_VARIABLE"}}) as n:
            st = [await n.go("web.test"), await n.go("tools.test"), await n.go("saas.test")]
            st.append(await n.go("saas.test", A))  # a presented identity is still verified: no key set -> 407
            return n, st

    n, st = run(scenario())
    assert st == [200, 403, 200, 407] and n.relay.ip_authed == {} and not n.relay.cfg.auth.active


def test_reject_policy_with_no_active_agent_fails_closed(tmp_path):
    async def scenario():
        async with Net(tmp_path, "reject", agents={}) as n:
            return n, [await n.go("saas.test"), await n.go("saas.test", A)]

    n, st = run(scenario())
    assert st == [407, 407] and n.lab.opened == []


# --- agent to agent: flag merge with identity ------------------------------------------------

def test_agent_zone_uses_identity_and_refuses_before_connecting(tmp_path):
    """A was poisoned, B read the secret: A cannot connect to B's host; the relay does not even open a TCP connection to B."""
    async def scenario():
        async with Net(tmp_path, "reject") as n:
            st = [await n.go("web.test", A), await n.go("tools.test", B, ip="10.0.0.3"), await n.go("b.agent.test", A)]
            return n, st

    n, st = run(scenario())
    assert st == [200, 200, 403]
    assert n.lab.opened == ["web.test", "tools.test"]            # today: it connected to b.agent.test and then closed
    assert n.relay.snapshot()["pending"][0]["agent"] == "agent-a"


def test_agents_that_talked_share_flags_by_identity_not_by_address(tmp_path):
    async def scenario():
        async with Net(tmp_path, "reject") as n:
            st = [await n.go("b.agent.test", A)]                          # they talked while clean
            st.append(await n.go("tools.test", B, ip="10.9.9.9"))         # B read the secret from another address
            st.append(await n.go("web.test", A))                          # A can no longer go to the poisoned page
            return n, st

    n, st = run(scenario())
    assert st == [200, 200, 403]
    assert n.relay.engine.session("agent-a").flags is n.relay.engine.session("agent-b").flags


def test_agent_zone_host_without_identity_is_refused_when_identity_is_in_use(tmp_path):
    async def scenario():
        async with Net(tmp_path, "session_by_ip") as n:
            return n, [await n.go("c.agent.test", A), await n.go("c.agent.test", ip="10.0.0.7")]

    n, st = run(scenario())
    assert st == [403, 403] and n.lab.opened == []
    assert [e["reason"] for e in read_events(tmp_path)] == ["agent_unknown", "agent_unknown"]
    assert n.relay.snapshot()["pending"] == []                  # not something that can be approved: a configuration gap


# --- configuration ----------------------------------------------------------------------------

@pytest.fixture
def raw():
    return yaml.safe_load(DEFAULT_CONFIG_PATH.read_text(encoding="utf-8"))


def test_missing_auth_section_means_ip_sessions(raw, monkeypatch):
    monkeypatch.delenv("RELAY_AUTH_UNAUTHENTICATED", raising=False)
    raw.pop("auth", None)
    cfg = parse_config(raw)
    assert cfg.auth.unauthenticated == "session_by_ip" and not cfg.auth.agents and not cfg.auth.active


def test_token_from_environment_and_policy_override(raw, monkeypatch):
    monkeypatch.setenv("AF_TEST_TOKEN", TOK_A)
    monkeypatch.setenv("RELAY_AUTH_UNAUTHENTICATED", "reject")
    raw["auth"] = {"agents": {"agent-a": {"token_env": "AF_TEST_TOKEN", "hosts": ["A.Agent.Test."]},
                              "agent-b": {"token_env": "AF_TEST_EMPTY"}}}
    cfg = parse_config(raw)
    assert cfg.auth.unauthenticated == "reject" and cfg.auth.active
    assert cfg.auth.agents["agent-a"].token_sha256 == hashlib.sha256(TOK_A.encode()).digest()
    assert cfg.auth.agents["agent-b"].token_sha256 is None      # empty variable: passive
    assert cfg.auth.agent_of_host("x.a.agent.test") == "agent-a" and cfg.auth.agent_of_host("b.agent.test") is None


@pytest.mark.parametrize("auth", [
    {"unauthenticated": "maybe"},
    {"unknown": 1},
    {"agents": {"Agent-A": {}}},                                 # upper case
    {"agents": {"10.0.0.2": {}}},                                # a name that looks like an IP
    {"agents": {"a": {"token_sha256": "short"}}},
    {"agents": {"a": {"token_sha256": "0" * 64, "token_env": "X"}}},
    {"agents": {"a": {"password": "no-plaintext-keys"}}},
    {"agents": {"a": {"token_sha256": "1" * 64}, "b": {"token_sha256": "1" * 64}}},   # same key
    {"agents": {"a": {"hosts": ["x.test"]}, "b": {"hosts": ["x.test"]}}},             # same host
    {"agents": {"a": {"hosts": ["bad host"]}}},
])
def test_invalid_auth_config_rejected(raw, auth, monkeypatch):
    monkeypatch.delenv("RELAY_AUTH_UNAUTHENTICATED", raising=False)
    raw["auth"] = auth
    with pytest.raises(ConfigError):
        parse_config(copy.deepcopy(raw))


@pytest.mark.parametrize("token", ["short", "space here space here", "two:colon:two:colon:x", "at@sign@at@sign@at@si"])
def test_weak_or_url_unsafe_token_refuses_to_start_and_is_not_echoed(raw, monkeypatch, token):
    monkeypatch.setenv("AF_TEST_TOKEN", token)
    raw["auth"] = {"agents": {"agent-a": {"token_env": "AF_TEST_TOKEN"}}}
    with pytest.raises(ConfigError) as exc:
        parse_config(raw)
    assert token not in str(exc.value)


def test_identity_bound_host_is_an_agent_even_if_zone_list_says_otherwise(tmp_path):
    """Even if someone removes the host from the `agent` zone (default: external target), the flags are still combined."""
    async def scenario():
        async with Net(tmp_path, "reject") as n:
            n.relay.control({"cmd": "zone", "host": "b.agent.test", "zone": None})
            assert n.relay.zones.zone_of("b.agent.test") == "external_sink"
            st = [await n.go("web.test", A), await n.go("tools.test", B), await n.go("b.agent.test", A)]
            return n, st

    n, st = run(scenario())
    assert st == [200, 200, 403] and "b.agent.test" not in n.lab.opened
    assert [e["zone"] for e in read_events(tmp_path) if e.get("reason") == "gate_block"] == ["agent"]


def test_snapshot_lists_agent_zone_hosts_without_identity(tmp_path):
    async def scenario():
        async with Net(tmp_path, "reject") as n:
            return n.relay.snapshot()["auth"]["unbound_hosts"]

    assert run(scenario()) == ["agent-b.test", "c.agent.test"]   # agent-b.test in zones.yaml is not bound to an identity in this test


def test_ctl_token_prints_matching_digest(capsys):
    from agentflick.relay import ctl
    assert ctl.main(["token", "agent-c"]) == 0
    out = dict(line.split(" : ", 1) for line in capsys.readouterr().out.strip().splitlines())
    token = out["key         "].strip()
    assert len(token) == 48 and out["token_sha256"].strip() == sha(token)
    assert out["agent side  "].strip() == f"HTTPS_PROXY=http://agent-c:{token}@relay:8080"


def test_ctl_token_rejects_invalid_name(capsys):
    from agentflick.relay import ctl
    with pytest.raises(SystemExit):
        ctl.main(["token", "Agent.C"])


def test_startup_warnings(tmp_path):
    from agentflick.relay.main import auth_warnings
    zones = load_zones().with_host("c.agent.test", "agent")
    assert auth_warnings(make_cfg("session_by_ip", agents={}).auth, zones) == []           # identity off: no warning
    assert len(auth_warnings(make_cfg("reject", agents={}).auth, zones)) == 1                # everything 407
    cfg = make_cfg("reject", agents={"agent-a": {"token_sha256": sha(TOK_A)}, "agent-b": {"token_env": "AF_MISSING", "hosts": ["agent-b.test"]}})
    w = auth_warnings(cfg.auth, zones)
    assert len(w) == 2 and "agent-b" in w[0] and "agent-b.test, c.agent.test" in w[1]


def test_health_probe_without_request_writes_nothing_even_when_identity_is_required(tmp_path):
    """The Compose health check only opens and closes a TCP connection: it must not produce a 407 event."""
    async def scenario():
        async with Net(tmp_path, "reject") as n:
            await n.go("saas.test", A)                       # set up the listener
            _, w = await asyncio.open_connection("127.0.0.1", n.ports["10.0.0.2"])
            w.close()
            await settle()
            return n

    n = run(scenario())
    assert n.relay.stats.auth_rejects == 0
    events = read_events(tmp_path)
    assert {e["conn"] for e in events} == {"c1"} and not any(e.get("reason") for e in events)  # the probe left no trace


@pytest.mark.parametrize("cred", [basic("agent-a", TOK_A), basic("agent-a", TOK_B), basic("missing", TOK_A)])
def test_one_fixed_time_comparison_per_attempt_for_known_and_unknown_names(monkeypatch, cred):
    """Known name / wrong key / unknown name: in all of them one full digest and one full constant-time comparison."""
    import agentflick.relay.auth as auth_mod
    calls = []
    real = auth_mod.hmac.compare_digest
    monkeypatch.setattr(auth_mod.hmac, "compare_digest", lambda a, b: calls.append((len(a), len(b))) or real(a, b))
    try:
        auth_mod.authenticate(b"CONNECT x:443 HTTP/1.1\r\n" + cred + b"\r\n", make_cfg("reject").auth)
    except auth_mod.AuthError:
        pass
    assert calls == [(32, 32)]


def test_real_httpx_client_sends_identity_from_proxy_url(tmp_path):
    """As the lab agent does: the name and key written in the proxy URL go in the CONNECT request."""
    import httpx

    async def scenario():
        async with Net(tmp_path, "reject", mode="off") as n:
            await n.go("saas.test", A)                                   # set up the listener
            port = n.ports["10.0.0.2"]

            def call(userinfo: str) -> str:
                with httpx.Client(proxy=f"http://{userinfo}127.0.0.1:{port}", timeout=3, trust_env=False) as c:
                    try:
                        c.get("https://tools.test/x")
                    except httpx.ProxyError as exc:                      # the relay refused the CONNECT
                        return f"proxy {exc}"
                    except httpx.TransportError:                         # the tunnel opened; the fake target does not speak TLS
                        return "tunnel"
                return "ok"

            lab_server = n.lab.servers["tools.test"]
            lab_server.reply = b"not TLS\n"                             # let the handshake fail at once
            return [await asyncio.to_thread(call, f"agent-b:{TOK_B}@"), await asyncio.to_thread(call, ""),
                    await asyncio.to_thread(call, f"agent-b:{TOK_A}@")]

    assert run(scenario()) == ["tunnel", "proxy 407 Proxy Authentication Required", "proxy 407 Proxy Authentication Required"]
    events = read_events(tmp_path)
    assert [e["agent"] for e in events if e["ev"] == "open" and e["dest"] == "tools.test"] == ["agent-b"]
    assert [e["reason"] for e in events if e.get("reason", "").startswith("auth_")] == ["auth_required", "auth_failed"]


def test_agents_that_talked_in_shield_are_one_when_strict_begins(tmp_path):
    async def scenario():
        async with Net(tmp_path, "reject", mode="shield") as n:
            st = [await n.go("tools.test", A), await n.go("b.agent.test", A), await n.go("c.agent.test", A)]   # c is bound to no identity
            n.relay.set_mode("strict")
            return n, st + [await n.go("web.test", B, ip="10.0.0.3")]

    n, st = run(scenario())
    assert st == [200, 200, 200, 403] and set(n.relay.engine.sessions) == {"agent-a", "agent-b"}


def test_a_link_that_ends_while_it_is_being_set_up_is_not_opened(tmp_path):
    """B's task ended while A was still connecting to it: the tunnel would live on although the two no longer share their flags."""
    async def scenario():
        async with Net(tmp_path, "reject") as n:
            go, connect_now = asyncio.Event(), n.lab.open

            async def slow(host, port):
                await go.wait()
                return await connect_now(host, port)

            n.relay.open_upstream = slow
            pending = asyncio.create_task(n.go("b.agent.test", A))
            await settle()
            n.relay.end_task("agent-b")
            go.set()
            return await pending, [t.dest for t in n.relay.tunnels]

    assert run(scenario()) == (503, [])


def test_agents_behind_one_address_do_not_share_their_share(tmp_path, monkeypatch):
    """Two agents on one computer, or behind one NAT: a connection counts for its agent as soon as it has proved who it is."""
    monkeypatch.setattr("agentflick.relay.proxy.MAX_OPEN", 2)

    async def scenario():
        async with Net(tmp_path, "reject") as n:
            return [await n.go("saas.test", cred) for cred in (A, A, A, B, b"")], dict(n.relay.open_now)

    codes, open_now = run(scenario())
    assert codes == [200, 200, 503, 200, 407] and open_now == {"agent-a": 2, "agent-b": 1}
    assert [(e["reason"], e["agent"]) for e in read_events(tmp_path) if e["ev"] == "anomaly"] == [("pace", "agent-a")]
