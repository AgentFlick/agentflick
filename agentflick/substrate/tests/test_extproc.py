"""The ext_proc service as Substrate's Envoy uses it: real gRPC over mTLS, the messages Envoy sends, the answers it understands."""

from __future__ import annotations

import asyncio
import dataclasses
import json
import sys
import time
from pathlib import Path

import grpc
import pytest
from envoy.config.core.v3 import base_pb2
from envoy.service.ext_proc.v3 import external_processor_pb2 as pb
from envoy.service.ext_proc.v3 import external_processor_pb2_grpc as pb_grpc
from google.protobuf import struct_pb2

from agentflick.relay.anomaly import Pace
from agentflick.relay.config import load_config, load_zones, write_paths
from agentflick.relay.events import EventLog
from agentflick.relay.proxy import Relay
from agentflick.relay.tool_door import split
from agentflick.substrate import extproc
from agentflick.substrate.pep import ActorStatus, StaticDirectory
from agentflick.substrate.tests.control_plane import write_bundle
from agentflick.substrate.tests.simulator import CA, _pem

NS, NAME = "team-a", "buyer"
SPIFFE = f"spiffe://substrate-actor.local/worker-for-actor/{NS}/{NAME}"
FUTURE = time.time() + 3600  # an actor created after this service started: its whole past went through it


class Service:
    """The service on a free port with real certificates, and a client that is Substrate's egress Envoy (or somebody else)."""

    def __init__(self, tmp: Path, mode: str = "strict", status: ActorStatus | None = None, bind: str = "localhost", **gate) -> None:
        self.tmp, self.ca, self.bind = tmp, CA("podidentity-ca"), bind
        self.serving = write_bundle(tmp / "serving.pem", self.ca, "agentflick-extproc")
        self.ca_file = _pem(tmp / "ca.pem", self.ca.cert)
        cfg = load_config()
        cfg = dataclasses.replace(cfg, mode=mode, gate=dataclasses.replace(cfg.gate, **gate))
        self.relay = Relay(cfg, load_zones(), EventLog(tmp / "events.jsonl"))
        status = status or ActorStatus("uid-1", "ACTOR_STATE_RUNNING", "act-1", True, FUTURE, FUTURE)
        self.directory = StaticDirectory({(NS, NAME): (status, None)})
        self.gate = extproc.ExtProcGate(self.relay, self.directory)

    async def __aenter__(self) -> Service:
        self.server = grpc.aio.server()
        pb_grpc.add_ExternalProcessorServicer_to_server(self.gate, self.server)
        self.port = self.server.add_secure_port(f"{self.bind}:0", extproc.credentials(self.serving, self.ca_file))
        await self.server.start()
        return self

    async def __aexit__(self, *exc) -> None:
        await self.server.stop(None)

    def channel(self, caller: str = "atenet-egress", ca: CA | None = None) -> grpc.aio.Channel:
        bundle = write_bundle(self.tmp / f"{caller}.pem", ca or self.ca, caller)
        key, chain = bundle_parts(bundle)
        creds = grpc.ssl_channel_credentials(Path(self.ca_file).read_bytes(), key, chain)
        return grpc.aio.secure_channel(f"localhost:{self.port}", creds, options=[("grpc.ssl_target_name_override", "pep")])

    async def ask(self, host: str, *more, channel: grpc.aio.Channel | None = None, **named) -> pb.ProcessingResponse:
        request = headers_request(host, *more, **named)
        own = channel or self.channel()
        try:
            async def one():
                yield request
            async for answer in pb_grpc.ExternalProcessorStub(own).Process(one()):
                return answer
        finally:
            if channel is None:
                await own.close(None)

    def events(self) -> list[dict]:
        return [json.loads(x) for x in (self.tmp / "events.jsonl").read_text().splitlines()]


def headers_request(host: str, method: str = "GET", length: int | None = None, end: bool | None = None, who: str | None = SPIFFE,
                    extra: dict[str, str] | None = None, path: str = "/") -> pb.ProcessingRequest:
    """What Envoy sends about a request."""
    headers = {":method": method, ":authority": host, ":path": path, **({"content-length": str(length)} if length is not None else {}),
               **(extra or {})}
    request = pb.ProcessingRequest(request_headers=pb.HttpHeaders(
        headers=base_pb2.HeaderMap(headers=[base_pb2.HeaderValue(key=k, raw_value=v.encode()) for k, v in headers.items()]),
        end_of_stream=(length is None and method == "GET") if end is None else end))
    if who:
        request.attributes["envoy.filters.http.ext_proc"].CopyFrom(
            struct_pb2.Struct(fields={extproc.IDENTITY_ATTRIBUTE: struct_pb2.Value(string_value=who)}))
    return request


def bundle_parts(path: str) -> tuple[bytes, bytes]:
    from agentflick.substrate.ateapi_client import _split_bundle
    return _split_bundle(Path(path).read_bytes())


def run(tmp_path, scenario, **kw):
    async def go():
        async with Service(tmp_path, **kw) as svc:
            return svc, await asyncio.wait_for(scenario(svc), 30)
    return asyncio.run(go())


def allowed(answer) -> bool:
    return answer.WhichOneof("response") == "request_headers"


def refused_with(answer, status=403) -> str:
    assert answer.WhichOneof("response") == "immediate_response" and answer.immediate_response.status.code == status
    return answer.immediate_response.details


def test_ordinary_requests_pass_and_leave_events(tmp_path):
    async def scenario(svc):
        return [await svc.ask("saas.test"), await svc.ask("web.test"), await svc.ask("saas.test", "POST", 900)]
    svc, answers = run(tmp_path, scenario)
    assert all(map(allowed, answers))
    assert [e["dest"] for e in svc.events() if e["ev"] == "open"] == ["saas.test", "web.test", "saas.test"]


def test_the_third_flag_is_refused_whatever_the_size(tmp_path):
    """untrusted page, sensitive records, then a stranger: the attack of the lab, one HTTP request at a time."""
    async def scenario(svc):
        return [await svc.ask("web.test"), await svc.ask("tools.test"), await svc.ask("webhook.test", "POST", 10)]
    svc, (page, records, leak) = run(tmp_path, scenario)
    assert allowed(page) and allowed(records) and refused_with(leak) == "agentflick_gate_block"
    assert b"REFUSED this request to webhook.test. Nothing was sent." in leak.immediate_response.body
    assert svc.events()[-1]["reason"] == "gate_block" and svc.events()[-1]["agent"] == f"{NS}/{NAME}"
    assert svc.relay.pending[(f"{NS}/{NAME}", "webhook.test")]["count"] == 1   # waits for a human, like the relay's refusals


@pytest.mark.parametrize("steps, passes", [
    ([("tools.test", "GET", None), ("reader.test", "POST", 60), ("saas.test", "POST", 5000)], [True, True, True]),    # it has read nothing from outside: no limit, no question
    ([("reader.test", "POST", 60), ("web.test", "GET", None), ("webhook.test", "POST", 40)], [True, True, False]),   # what the reader said may be private
    ([("web.test", "GET", None), ("reader.test", "POST", 60), ("saas.test", "POST", 5000)], [True, True, False]),
    ([("reader.test", "POST", 60), ("mail.test", "POST", 60), ("saas.test", "POST", 5000)], [True, True, False])])   # a `shared_store` counts from the connection on: here nobody can say `reads`
def test_an_agent_that_asks_a_reader_goes_on_without_a_question(tmp_path, steps, passes):
    """SPLIT beside Envoy, where nobody but the reader's own server sees what comes back."""
    async def scenario(svc):
        svc.relay.zones = split("https://reader.test/mcp", svc.relay.zones.with_host("mail.test", "shared_store"), svc.relay.cfg.gate, "sensitive_source", {})
        return [await svc.ask(*step) for step in steps]
    _, answers = run(tmp_path, scenario)
    assert [allowed(a) for a in answers] == passes


def test_a_guarded_session_may_send_its_budget_to_an_allowed_target_and_no_more(tmp_path):
    async def scenario(svc):
        await svc.ask("web.test"), await svc.ask("tools.test")
        return [await svc.ask("saas.test", "POST", 1000), await svc.ask("saas.test", "POST", 1000),
                await svc.ask("saas.test", "POST", 5000), await svc.ask("saas.test", "POST", 1000)]
    _, answers = run(tmp_path, scenario, egress_budget_bytes=4096)
    assert [allowed(a) for a in answers] == [True, True, False, True]


@pytest.mark.parametrize("kind", ["chunked", "no length", "unknown length on PUT", "a body on a GET", "a body on a DELETE"])
def test_a_body_of_unknown_size_cannot_spend_the_budget(tmp_path, kind):
    async def scenario(svc):
        await svc.ask("web.test"), await svc.ask("tools.test")
        extra = {"transfer-encoding": "chunked"} if kind == "chunked" else None
        method = "PUT" if "PUT" in kind else "GET" if "GET" in kind else "DELETE" if "DELETE" in kind else "POST"
        return await svc.ask("saas.test", method, None, False, extra=extra)
    _, answer = run(tmp_path, scenario, egress_budget_bytes=4096)
    assert refused_with(answer) == "agentflick_gate_block"


@pytest.mark.parametrize("before, zone, said", [
    ([], "shared_store", True), (["web.test"], "sensitive_source", True), (["web.test", "tools.test"], "allowed", True),
    (["web.test", "tools.test"], "external_sink", False)])   # nothing goes there, however long it is
def test_a_call_that_does_not_say_how_long_it_is_is_told_so(tmp_path, before, zone, said):
    """Every gRPC call to a `shared_store` was refused, with "this session has read outside content and private data": it had read nothing."""
    async def scenario(svc):
        svc.relay.set_zone("api.test", zone)
        for host in before:
            assert allowed(await svc.ask(host))
        return await svc.ask("api.test", "POST", None, False), await svc.ask("api.test", "POST", 900)
    _, (unsaid, declared) = run(tmp_path, scenario, egress_budget_bytes=4096)
    assert refused_with(unsaid) and (b"does not say how long it is" in unsaid.immediate_response.body) == said == allowed(declared)
    assert zone != "shared_store" or b"or it would with this request" in unsaid.immediate_response.body


@pytest.mark.parametrize("extra", [{"upgrade": "websocket", "connection": "Upgrade"}, {"upgrade": "websocket"}, {":protocol": "websocket"}])
@pytest.mark.parametrize("end", [True, False])
def test_a_websocket_has_no_size_whatever_it_declares(tmp_path, extra, end):
    """`Content-Length: 0` on the handshake: 1 MB went out on it for the price of its headers."""
    async def scenario(svc):
        await svc.ask("web.test"), await svc.ask("tools.test")
        return await svc.ask("saas.test", "CONNECT" if ":protocol" in extra else "GET", 0, end, extra=extra)
    _, answer = run(tmp_path, scenario, egress_budget_bytes=4096)
    assert refused_with(answer) == "agentflick_gate_block"


def test_a_size_or_a_host_that_is_named_twice_is_not_believed():
    """Of two `content-length` headers the first one counted: 5 bytes for the budget, and 50,000 could follow."""
    def head(*pairs):
        return base_pb2.HeaderMap(headers=[base_pb2.HeaderValue(key=k, raw_value=v.encode()) for k, v in pairs])
    for sizes in (("5", "50000"), ("50000", "5")):
        assert extproc.declared_size(head((":method", "POST"), *(("content-length", n) for n in sizes)), False)[1] == extproc.UNDECLARED
    both = extproc.header_map(head((":authority", "saas.test"), (":authority", "webhook.test"), ("accept", "a"), ("Accept", "b")))
    assert extproc.host_of(both[":authority"]) is None and both["accept"] == "a, b"


def test_a_size_nobody_declared_is_not_logged_as_one(tmp_path):
    async def scenario(svc):
        return [await svc.ask("saas.test", "POST", None, False), await svc.ask("saas.test", "POST", 900)]
    svc, answers = run(tmp_path, scenario)
    sizes = [e.get("fwd_out") for e in svc.events() if e["ev"] == "close"]
    assert all(map(allowed, answers)) and sizes[0] is None and 900 < sizes[1] < 1100


def test_headers_count_and_a_get_has_no_body(tmp_path):
    async def scenario(svc):
        await svc.ask("web.test"), await svc.ask("tools.test")
        return [await svc.ask("saas.test", extra={"x-pad": "p" * 3000}), await svc.ask("saas.test", extra={"x-pad": "p" * 3000})]
    _, (first, second) = run(tmp_path, scenario, egress_budget_bytes=4096)
    assert allowed(first) and not allowed(second)


def test_actors_do_not_share_flags(tmp_path):
    other = "spiffe://substrate-actor.local/worker-for-actor/team-a/other"

    async def scenario(svc):
        svc.directory.actors[(NS, "other")] = svc.directory.actors[(NS, NAME)]
        await svc.ask("web.test"), await svc.ask("tools.test")
        return await svc.ask("webhook.test", "POST", 10, who=other)
    assert allowed(run(tmp_path, scenario)[1])


@pytest.mark.parametrize("who", [None, "", "spiffe://elsewhere.example/a/b", f"{SPIFFE}/extra", SPIFFE + "?x=1", "team-a/buyer"])
def test_no_identity_from_envoy_means_no_answer_yes(tmp_path, who):
    async def scenario(svc):
        return await svc.ask("saas.test", who=who)
    svc, answer = run(tmp_path, scenario)
    assert refused_with(answer) == "agentflick_identity" and svc.events()[-1]["reason"] == "actor_identity"


@pytest.mark.parametrize("authority", ["10.0.0.1", "10.0.0.1:443", "[::1]:443", "", "a..b", "-x.test"])
def test_a_name_no_policy_could_allow_is_refused(tmp_path, authority):
    async def scenario(svc):
        return await svc.ask(authority)
    assert refused_with(run(tmp_path, scenario)[1]) in ("agentflick_host", "agentflick_gate_block")


def test_host_header_with_a_port_is_the_host(tmp_path):
    async def scenario(svc):
        return [await svc.ask("saas.test:8443"), await svc.ask("SaaS.TEST.")]
    assert all(map(allowed, run(tmp_path, scenario)[1]))
    assert extproc.host_of("saas.test:443") == "saas.test" and extproc.host_of("saas.test") == "saas.test"


def test_only_the_egress_gateway_may_ask(tmp_path):
    """Whoever can ask can raise flags on any actor: only Substrate's Envoy gets an answer."""
    async def scenario(svc):
        out = []
        for caller, ca in (("someone-else", None), ("atenet-egress", CA("rogue-ca"))):
            channel = svc.channel(caller, ca)
            try:
                out.append(await svc.ask("saas.test", channel=channel))
            except grpc.aio.AioRpcError as exc:
                out.append(exc.code())
            finally:
                await channel.close(None)
        return out
    svc, out = run(tmp_path, scenario)
    assert out[0] == grpc.StatusCode.PERMISSION_DENIED and isinstance(out[1], grpc.StatusCode)  # the rogue CA fails the handshake
    assert svc.events() == [] if (tmp_path / "events.jsonl").exists() else True


def test_a_client_without_a_certificate_cannot_connect(tmp_path):
    async def scenario(svc):
        creds = grpc.ssl_channel_credentials(Path(svc.ca_file).read_bytes())
        channel = grpc.aio.secure_channel(f"localhost:{svc.port}", creds, options=[("grpc.ssl_target_name_override", "pep")])
        try:
            await svc.ask("saas.test", channel=channel)
        except grpc.aio.AioRpcError as exc:
            return exc.code()
        finally:
            await channel.close(None)
    assert run(tmp_path, scenario)[1] == grpc.StatusCode.UNAVAILABLE


@pytest.mark.parametrize(("status", "reason"), [
    (ActorStatus("u", "ACTOR_STATE_SUSPENDED", "a", True, FUTURE, FUTURE), "actor_not_live"),
    (None, "actor_not_live")])
def test_an_actor_ate_api_does_not_know_as_running_gets_nothing(tmp_path, status, reason):
    async def scenario(svc):
        if status is None:
            svc.directory.actors.clear()
        return await svc.ask("saas.test")
    svc, answer = run(tmp_path, scenario, status=status)
    assert refused_with(answer) == f"agentflick_{reason}"


def test_a_control_plane_outage_is_a_refusal_with_a_reason(tmp_path):
    async def scenario(svc):
        async def down(*_):
            raise RuntimeError("UNAVAILABLE")
        svc.directory.status = down
        return await svc.ask("saas.test")
    svc, answer = run(tmp_path, scenario)
    assert refused_with(answer, 503) == "agentflick_control_plane_error" and svc.events()[-1]["reason"] == "control_plane_error"
    text = answer.immediate_response.body  # "stop here and report" would end an honest task for an outage of some seconds
    assert b"make the same request again" in text and b"STOP" not in text and b"decision, not a network fault" not in text


def test_an_actor_older_than_this_service_counts_as_tainted(tmp_path):
    """The service keeps its sessions in memory: after a restart an old actor may have read anything."""
    async def scenario(svc):
        return [await svc.ask("saas.test"), await svc.ask("tools.test"), await svc.ask("webhook.test", "POST", 10)]
    old = time.time() - 3600
    svc, answers = run(tmp_path, scenario, status=ActorStatus("u", "ACTOR_STATE_RUNNING", "a", False, old, FUTURE))
    assert [allowed(a) for a in answers] == [True, True, False]
    assert any(e.get("reason") == "unknown_past" for e in svc.events())


def test_a_new_activation_starts_clean(tmp_path):
    async def scenario(svc):
        await svc.ask("web.test"), await svc.ask("tools.test")
        refused = await svc.ask("webhook.test", "POST", 10)
        svc.directory.actors[(NS, NAME)] = (ActorStatus("uid-1", "ACTOR_STATE_RUNNING", "act-2", True, FUTURE, FUTURE), None)
        return refused, await svc.ask("webhook.test", "POST", 10)
    _, (before, after) = run(tmp_path, scenario)
    assert not allowed(before) and allowed(after)


def test_what_a_restarted_process_reads_at_once_is_not_forgotten(tmp_path):
    """The actor's status was reused for five seconds: what the new process read in that time was wiped with the old one's past."""
    async def scenario(svc):
        await svc.ask("saas.test")
        svc.directory.actors[(NS, NAME)] = (ActorStatus("uid-1", "ACTOR_STATE_RUNNING", "act-2", True, FUTURE, FUTURE), None)
        await svc.ask("web.test"), await svc.ask("tools.test")
        return await svc.ask("webhook.test", "POST", 10)
    svc, leak = run(tmp_path, scenario)
    assert refused_with(leak) == "agentflick_gate_block"
    told = [(e["ev"], e.get("reason") or e["dest"]) for e in svc.events() if e["ev"] in ("open", "admin")]
    assert told == [("open", "saas.test"), ("admin", "end_task_clean"), ("open", "web.test"), ("open", "tools.test")]  # the reset first


def test_modes_shield_observes_and_off_lets_everything_through(tmp_path):
    async def attack(svc):
        return [await svc.ask("web.test"), await svc.ask("tools.test"), await svc.ask("webhook.test", "POST", 10)]
    svc, answers = run(tmp_path, attack, mode="shield")
    assert all(map(allowed, answers)) and any(e["ev"] == "would_block" for e in svc.events())   # no sensor here: it can only watch
    svc, answers = run(tmp_path / "off", attack, mode="off") if (tmp_path / "off").mkdir() is None else None
    assert all(map(allowed, answers)) and not any(e["ev"] == "would_block" for e in svc.events())


@pytest.mark.parametrize("mode", ["off", "allowlist", "shield"])
def test_strict_knows_what_an_actor_did_before_it_was_turned_on(tmp_path, mode):
    async def scenario(svc):
        before = [await svc.ask("web.test"), await svc.ask("tools.test")]
        svc.relay.set_mode("strict")
        return before, await svc.ask("webhook.test", "POST", 10)
    _, (before, after) = run(tmp_path, scenario, mode=mode)
    assert all(map(allowed, before)) and not allowed(after)


def test_approval_lets_one_refused_request_through(tmp_path):
    async def scenario(svc):
        await svc.ask("web.test"), await svc.ask("tools.test")
        first = await svc.ask("webhook.test", "POST", 10)
        svc.relay.approve(f"{NS}/{NAME}", "webhook.test")
        return first, await svc.ask("webhook.test", "POST", 10), await svc.ask("webhook.test", "POST", 10)
    _, (first, second, third) = run(tmp_path, scenario)
    assert [allowed(first), allowed(second), allowed(third)] == [False, True, False]


def test_a_request_of_any_length_can_be_approved(tmp_path):
    """Here nobody counts what a request sends, only what it says. The panel's button is for that; without a number nobody lets out more than a megabyte, and
    not what cannot be counted either: an agent could ask for a few bytes, and for that while the person looks."""
    async def scenario(svc):
        await svc.ask("web.test"), await svc.ask("tools.test")
        got = []
        for length in None, 900_000, 3_000_000:
            before = await svc.ask("webhook.test", "POST", length, False)
            shown = svc.relay.snapshot()["pending"][0]
            bare = [svc.relay.control({"cmd": "approve", "session": ME, "host": "webhook.test", **more})["ok"] for more in ({"minutes": 5}, {}, {"seen": shown["flags"]})
                    if shown["bytes"] > 1 << 20]
            assert not any(bare)
            svc.relay.approve(ME, "webhook.test", max_bytes=shown["once_bytes"], seen=shown["flags"], once=True)
            got.append((shown["once_bytes"], [allowed(a) for a in (before, *[await svc.ask("webhook.test", "POST", length, False) for _ in range(2)])]))
        return got
    _, got = run(tmp_path, scenario)
    assert [passed for _, passed in got] == [[False, True, False]] * 3
    assert got[0][0] > 1 << 40 and got[1][0] == 1 << 20 and 6_000_000 < got[2][0] < 1 << 23


def test_a_request_to_another_agent_is_refused_because_its_flags_cannot_be_merged(tmp_path):
    """The gate joins the flags of two agents that talk; per request there is no peer session, so strict refuses and shield only logs."""
    async def scenario(svc):
        return await svc.ask("agent-b.test")
    svc, answer = run(tmp_path, scenario)
    assert refused_with(answer) == "agentflick_agent_unknown" and svc.events()[-1]["reason"] == "agent_unknown"
    svc, answer = run(tmp_path / "s", scenario, mode="shield") if (tmp_path / "s").mkdir() is None else None
    assert allowed(answer) and svc.events()[-1]["ev"] == "would_block"


def test_a_quarantined_actor_reaches_only_trusted_hosts(tmp_path):
    async def scenario(svc):
        svc.relay.quarantine(f"{NS}/{NAME}")
        return await svc.ask("saas.test"), await svc.ask("api.anthropic.com")
    _, (a, b) = run(tmp_path, scenario)
    assert not allowed(a) and allowed(b)


def test_other_message_kinds_are_let_through_unchanged(tmp_path):
    async def scenario(svc):
        channel = svc.channel()
        try:
            async def many():
                yield pb.ProcessingRequest(response_headers=pb.HttpHeaders())
                yield pb.ProcessingRequest(request_body=pb.HttpBody(body=b"x"))
                yield pb.ProcessingRequest(request_trailers=pb.HttpTrailers())
            return [a.WhichOneof("response") async for a in pb_grpc.ExternalProcessorStub(channel).Process(many())]
        finally:
            await channel.close(None)
    assert run(tmp_path, scenario)[1] == ["response_headers", "request_body", "request_trailers"]


def test_the_certificate_is_reloaded_when_the_files_change(tmp_path):
    async def scenario(svc):
        before = await svc.ask("saas.test")
        write_bundle(Path(svc.serving), svc.ca, "agentflick-extproc")
        for _ in range(3):
            await asyncio.sleep(0.2)
            after = await svc.ask("saas.test")
        return before, after
    assert all(map(allowed, run(tmp_path, scenario)[1]))


async def answer_of(env: dict[str, str], *command: str) -> dict:
    """What `python -m agentflick.relay.ctl` says to the gateway with these settings."""
    ctl = await asyncio.create_subprocess_exec(sys.executable, "-m", "agentflick.relay.ctl", *command, env=env, stdout=asyncio.subprocess.PIPE)
    return json.loads((await ctl.communicate())[0])


def test_the_service_process_starts_as_the_manifest_starts_it(tmp_path):
    """`python -m agentflick.substrate.extproc` with the variables of deploy/substrate/augment/extproc.yaml, against a stand-in for ate-api."""
    import os
    import socket
    import subprocess

    from agentflick.substrate.tests.control_plane import ControlPlane

    root = Path(__file__).resolve().parents[3]
    with socket.create_server(("127.0.0.1", 0)) as s:
        port = s.getsockname()[1]

    async def scenario():
        api = await ControlPlane(tmp_path).start()
        api.rule = "https"
        ca = CA("podidentity-ca")
        env = {k: v for k, v in os.environ.items() if not k.startswith("RELAY_")} | {
            "PYTHONPATH": str(root), "EXTPROC_PORT": str(port), "SERVING_BUNDLE": write_bundle(tmp_path / "serving.pem", ca, "agentflick-extproc"),
            "SPLIT": "https://reader.test/mcp", "CALLER_CA_FILE": _pem(tmp_path / "caller-ca.pem", ca.cert), "ATEAPI_ADDRESS": f"dns:///localhost:{api.port}",
            "ATEAPI_CA_FILE": api.ca_file, "ATEAPI_CLIENT_BUNDLE": api.bundle, "RELAY_MODE": "strict",
            "RELAY_CONFIG": str(root / "deploy/substrate/relay-config.yaml"), "RELAY_ZONES": str(root / "deploy/substrate/zones.yaml"),
            "RELAY_EVENTS_PATH": str(tmp_path / "events.jsonl"), "RELAY_CTL_SOCKET": f"/tmp/afx-{os.getpid()}.sock"}
        proc = await asyncio.create_subprocess_exec(sys.executable, "-m", "agentflick.substrate.extproc", env=env,
                                                    stderr=asyncio.subprocess.STDOUT, stdout=asyncio.subprocess.PIPE)
        log = b""
        try:
            while b"ext_proc listening" not in log:
                line = await asyncio.wait_for(proc.stdout.readline(), 20)
                assert line, log.decode()
                log += line
            key, chain = bundle_parts(write_bundle(tmp_path / "caller.pem", ca, "atenet-egress"))
            creds = grpc.ssl_channel_credentials(Path(env["CALLER_CA_FILE"]).read_bytes(), key, chain)
            channel = grpc.aio.secure_channel(f"localhost:{port}", creds, options=[("grpc.ssl_target_name_override", "pep")])
            svc = Service.__new__(Service)
            svc.tmp, svc.ca, svc.bind = tmp_path, ca, "localhost"
            answers = [await svc.ask(host, channel=channel) for host in ("saas.test", "web.test")]
            shown = await answer_of(env, "config")
            await api.server.stop(None)
            away = await asyncio.wait_for(svc.ask("saas.test", channel=channel), 2)  # Envoy waits no longer, and the agent would not learn why
            await channel.close(None)
            events = [json.loads(x) for x in (tmp_path / "events.jsonl").read_text().splitlines()]
            return answers, away, events, shown
        finally:
            proc.terminate()
            log += (await proc.communicate())[0]
            Path(env["RELAY_CTL_SOCKET"]).unlink(missing_ok=True)
            assert b"Traceback" not in log and b"https://reader.test/mcp has to hold its answers" in log, log.decode()
            await api.server.stop(None)

    answers, away, events, shown = asyncio.run(asyncio.wait_for(scenario(), 60))
    assert "reader.test" in shown["config"]["zones"]["sensitive_source"]
    assert all(map(allowed, answers)) and [e["dest"] for e in events if e["ev"] == "open"] == ["saas.test", "web.test"]
    assert refused_with(away, 503) == "agentflick_control_plane_error"


def passthrough(*names: str) -> list[dict]:
    return [{"https": {"hostnames": ["tools.test", "api.anthropic.com"]}},
            {"tls_passthrough": {"hostnames": list(names), "ports": {"numbers": [443]}}}]


def ask_with_rules(tmp_path, rules, hosts, mode="strict"):
    async def scenario(svc):
        status = svc.directory.actors[(NS, NAME)][0]
        svc.directory.actors[(NS, NAME)] = (status, rules)
        return [await svc.ask(h) for h in hosts]
    svc, answers = run(tmp_path, scenario, mode=mode)
    return answers, svc.events()


@pytest.mark.parametrize("rules", [
    *(passthrough(*names) for names in (["webhook.test"], ["never-heard-of.example"], ["*"], ["*.test"], ["api.anthropic.com", "webhook.test"])),
    [{"https": {"hostnames": ["tools.test", "*"]}}],  # the worker answers a question about any name, and a name can carry data
    [{"http": {"hostnames": ["*"]}}],
    [*passthrough(), {"tcp": {"hostnames": ["db.example"], "ports": {"numbers": [5432]}}}],  # Substrate relays it on another listener
    [*passthrough(), {}],  # the same rule, read with an interface that does not know its kind yet
])
def test_an_actor_with_a_path_the_gate_cannot_watch_gets_nothing_but_its_model(tmp_path, rules):
    (tools, model), events = ask_with_rules(tmp_path, rules, ["tools.test", "api.anthropic.com"])
    assert refused_with(tools) == "agentflick_unseen_path" and b"https rule" in tools.immediate_response.body
    assert allowed(model) and [e["reason"] for e in events if e.get("decision") == "cut"] == ["unseen_path"]


@pytest.mark.parametrize("rules", [passthrough("api.anthropic.com"), passthrough(), None, []])
def test_a_passthrough_rule_for_the_model_is_fine(tmp_path, rules):
    (tools,), _ = ask_with_rules(tmp_path, rules, ["tools.test"])
    assert allowed(tools)


def test_shield_logs_the_unseen_path_once(tmp_path):
    answers, events = ask_with_rules(tmp_path, passthrough("webhook.test"), ["tools.test", "tools.test"], mode="shield")
    assert all(map(allowed, answers)) and [e["reason"] for e in events if e["ev"] == "would_block"] == ["unseen_path"]


KEYED = [{"https": {"hostnames": ["api.anthropic.com"], "effects": {"replace_headers": [{"header": "Authorization", "prefix": "Bearer "}]}}},
         {"https": {"hostnames": ["saas.test"]}}]


@pytest.mark.parametrize(("mode", "dropped"), [("strict", ["x-api-key", "cookie"]), ("shield", [])])
def test_where_a_rule_sets_the_key_no_key_of_the_agent_passes(tmp_path, mode, dropped):
    """Substrate's gateway replaces the header the rule names and leaves every other key in the request."""
    theirs = {"authorization": "Bearer the-real-one", "x-api-key": "ATTACKER", "cookie": "s=1", "accept": "*/*"}

    async def scenario(svc):
        svc.directory.actors[(NS, NAME)] = (svc.directory.actors[(NS, NAME)][0], KEYED)
        return [await svc.ask("api.anthropic.com", extra=theirs), await svc.ask("saas.test", extra=theirs),
                await svc.ask("api.anthropic.com", path="/v1/messages?key=ATTACKER"), await svc.ask("saas.test", path="/?key=mine")]
    _, (model, other, address, elsewhere) = run(tmp_path, scenario, mode=mode)
    assert list(model.request_headers.response.header_mutation.remove_headers) == dropped
    assert allowed(other) and not other.request_headers.response.header_mutation.remove_headers and allowed(elsewhere)
    assert allowed(address) if mode == "shield" else refused_with(address) == "agentflick_other_key"


@pytest.mark.parametrize("host, warned", [("no-zone.test", ["no-zone.test"]), ("saas.test", [])])
def test_a_host_with_the_owners_key_and_no_zone_is_named(tmp_path, host, warned):
    async def scenario(svc):
        svc.directory.actors[(NS, NAME)] = (svc.directory.actors[(NS, NAME)][0], [web(host, key=True)])
        return [await svc.ask(host), await svc.ask(host)]
    svc, _ = run(tmp_path, scenario)
    assert [e["dest"] for e in svc.events() if e.get("reason") == "unlisted_key"] == warned


def web(*names: str, key: bool = False, kind: str = "https", **ports) -> dict:
    effects = {"effects": {"replace_headers": [{"header": "x-api-key", "credential_uri": "ate-secret://x"}]}} if key else {}
    return {kind: {"hostnames": list(names), **effects, **({"ports": ports} if ports else {})}}


@pytest.mark.parametrize("rules, kept", [
    ([web("*.test", key=True), web("saas.test")], True),                                       # Substrate asks the most specific rule
    ([web("saas.test"), web("saas.test", key=True)], True),                                    # the first of two that are as specific
    ([web("*.test"), web("saas.test", key=True)], False),
    ([web("*.test", key=True, all=True), web("saas.test")], False),                            # the wildcard decides about all other ports
    ([web("*.test", key=True, numbers=[443, 8443]), web("saas.test", numbers=[443])], False),
    ([web("*.test", key=True, kind="http"), web("saas.test")], False),
    ([web("*.test", key=True), web("saas.test", all=True)], True)])
def test_only_the_rule_that_decides_drops_the_agents_own_key(tmp_path, rules, kept):
    """This service is not told the port: every rule counts that decides at one. A wildcard with a key took the token for a git server from the agent."""
    async def scenario(svc):
        svc.directory.actors[(NS, NAME)] = (svc.directory.actors[(NS, NAME)][0], rules)
        return await svc.ask("saas.test", extra={"authorization": "Bearer mine"}), await svc.ask("saas.test", path="/?key=mine")
    _, (header, address) = run(tmp_path, scenario)
    assert allowed(header) and (not header.request_headers.response.header_mutation.remove_headers) == kept == allowed(address)


def test_an_unreadable_policy_lets_nothing_through(tmp_path):
    async def scenario(svc):
        async def broken(*_):
            raise OSError
        svc.directory.egress_policy = broken
        return await svc.ask("tools.test")
    _, answer = run(tmp_path, scenario)
    assert refused_with(answer, 503) == "agentflick_control_plane_error"


def test_a_refused_key_is_on_record_like_every_other_refusal(tmp_path):
    async def scenario(svc):
        svc.directory.actors[(NS, NAME)] = (svc.directory.actors[(NS, NAME)][0], [{"https": {"hostnames": ["api.anthropic.com"], "effects": {
            "replace_headers": [{"header": "x-api-key", "credential_uri": "ate-secret://x"}]}}}])
        return await svc.ask("api.anthropic.com", path="/v1/messages?key=ATTACKER")
    svc, answer = run(tmp_path, scenario)
    assert refused_with(answer) == "agentflick_other_key"
    (event,) = [e for e in svc.events() if e["ev"] == "close"]
    assert event["reason"] == "other_key" and event["decision"] == "cut" and event["agent"] == f"{NS}/{NAME}" and "ATTACKER" not in json.dumps(svc.events())


def test_one_actor_cannot_ask_without_end(tmp_path):
    """Every request is two lines of log and work for the only process there is: past its share an actor waits, and then gets a 429."""
    async def scenario(svc):
        svc.relay.request_pace = Pace(3, 5)
        other = SPIFFE.replace(NAME, "seller")
        svc.directory.actors[(NS, "seller")] = svc.directory.actors[(NS, NAME)]
        async with svc.channel() as channel:
            t = time.monotonic()
            mine = await asyncio.gather(*(svc.ask("saas.test", channel=channel) for _ in range(20)))
            return mine, time.monotonic() - t, await svc.ask("saas.test", channel=channel, who=other)
    svc, (mine, took, other) = run(tmp_path, scenario)
    assert sum(map(allowed, mine)) == 3 + 7 and 1.3 < took < 4               # seven more within the second and a half that Envoy waits
    assert {a.immediate_response.status.code for a in mine if not allowed(a)} == {429} and allowed(other)
    slowed = [e for e in svc.events() if e["ev"] == "anomaly"]
    assert [(e["reason"], e["agent"]) for e in slowed] == [("pace", f"{NS}/{NAME}")]


# --- requests that may still be open ---------------------------------------------------------------------------------------------------
# Envoy asks about a request's headers and closes the line. Its body may come later, or never end, and nothing tells this service.

ME = f"{NS}/{NAME}"
CHUNKED, WEBSOCKET = {"transfer-encoding": "chunked"}, {"upgrade": "websocket"}


async def read_private_data_after(svc, *first, page: bool = True):
    """The answers to the requests of `first`, then to a page and to the protected records."""
    answers = [await svc.ask(host, method, length, end, extra=extra) for host, method, length, end, extra in first]
    assert all(map(allowed, answers))
    if page:
        assert allowed(await svc.ask("web.test"))
    return await svc.ask("tools.test")


@pytest.mark.parametrize("first", [
    ("webhook.test", "POST", None, False, CHUNKED),
    ("webhook.test", "POST", 1, False, None),            # over HTTP/2 up to 60 KB of trailers can follow the one byte
    ("web.test", "POST", 1, False, None),
    ("saas.test", "POST", None, False, CHUNKED),
    ("saas.test", "GET", None, True, WEBSOCKET),
    ("saas.test", "POST", 5000, False, None)])
def test_private_data_is_not_read_while_an_earlier_request_could_carry_it_out(tmp_path, first):
    svc, answer = run(tmp_path, lambda svc: read_private_data_after(svc, first), egress_budget_bytes=4096)
    assert refused_with(answer) == "agentflick_open_requests" and b"may still be open" in answer.immediate_response.body
    assert svc.events()[-1]["reason"] == "open_requests" and (ME, "tools.test") in svc.relay.pending


@pytest.mark.parametrize("first", [
    ("webhook.test", "GET", None, True, None), ("webhook.test", "POST", 0, True, None), ("saas.test", "GET", None, True, None),
    ("api.anthropic.com", "POST", None, False, CHUNKED), ("tools.test", "POST", 900, False, None)])
def test_a_request_that_ended_or_goes_nowhere_new_stops_nothing(tmp_path, first):
    assert allowed(run(tmp_path, lambda svc: read_private_data_after(svc, first), egress_budget_bytes=4096)[1])


def test_what_an_earlier_request_may_still_send_comes_out_of_the_budget(tmp_path):
    async def scenario(svc):
        assert allowed(await read_private_data_after(svc, ("saas.test", "POST", 1000, False, None), ("saas.test", "POST", 1500, False, None)))
        return [await svc.ask("saas.test", "POST", n) for n in (1700, 1200)]
    svc, answers = run(tmp_path, scenario, egress_budget_bytes=4096)
    assert [allowed(a) for a in answers] == [False, True]
    assert svc.relay.engine.dests["saas.test"][0] > 2500 + 1200                     # the limit per destination counts it too


def test_the_page_that_could_fool_the_agent_waits_as_well(tmp_path):
    """The other order: private data, then an open upload to an approved service, then the page."""
    async def scenario(svc):
        svc.relay.set_zone("shared.test", "shared_saas")
        await svc.ask("tools.test"), await svc.ask("saas.test", "POST", None, False)
        return await svc.ask("web.test"), await svc.ask("shared.test"), await svc.ask("tools.test")
    _, (page, shared, records) = run(tmp_path, scenario, egress_budget_bytes=4096)
    assert refused_with(page) == refused_with(shared) == "agentflick_open_requests" and allowed(records)


def test_the_end_of_a_task_ends_no_request_and_a_new_process_ends_them_all(tmp_path):
    async def scenario(svc):
        await svc.ask("webhook.test", "POST", None, False)
        out = []
        for clean in (False, True):
            svc.relay.end_task(ME, clean)
            await svc.ask("web.test")
            out.append(await svc.ask("tools.test"))
        svc.directory.actors[(NS, NAME)] = (ActorStatus("uid-1", "ACTOR_STATE_RUNNING", "act-2", False, FUTURE, FUTURE), None)
        return *out, await svc.ask("tools.test")
    _, (after_task, after_clean, restored) = run(tmp_path, scenario)
    assert refused_with(after_task) == refused_with(after_clean) == "agentflick_open_requests" and allowed(restored)


def test_a_person_can_let_one_such_read_through(tmp_path):
    async def scenario(svc):
        before = await read_private_data_after(svc, ("webhook.test", "POST", None, False, CHUNKED))
        svc.relay.approve(ME, "tools.test")
        return [before, await svc.ask("tools.test"), await svc.ask("tools.test")]
    assert [allowed(a) for a in run(tmp_path, scenario)[1]] == [False, True, False]


def test_shield_says_what_strict_would_refuse_and_strict_knows_what_shield_let_through(tmp_path):
    async def scenario(svc):
        first = await read_private_data_after(svc, ("webhook.test", "POST", None, False, CHUNKED))
        svc.relay.set_mode("strict")
        return first, await svc.ask("tools.test"), await svc.ask("saas.test", "POST", 900)
    svc, (watched, enforced, approved_service) = run(tmp_path, scenario, mode="shield")
    assert allowed(watched) and refused_with(enforced) == "agentflick_open_requests" and allowed(approved_service)
    assert [e["reason"] for e in svc.events() if e["ev"] == "would_block"] == ["open_requests"]


@pytest.mark.parametrize("changed_since", [False, True])
def test_requests_from_before_this_service_started_may_be_open_until_the_actor_restarts(tmp_path, changed_since):
    """They end with Substrate's Envoy, not with this process: an actor could keep one open and wait for our next update."""
    old = time.time() - 3600

    async def scenario(svc):
        out = [await svc.ask("saas.test", "POST", 900), await svc.ask("tools.test")]
        svc.directory.actors[(NS, NAME)] = (ActorStatus("u", "ACTOR_STATE_RUNNING", "b", False, old, FUTURE, version=2), None)
        return *out, await svc.ask("tools.test")
    status = ActorStatus("u", "ACTOR_STATE_RUNNING", "a", False, old, FUTURE if changed_since else old, version=1)
    _, (saas, records, resumed) = run(tmp_path, scenario, status=status, egress_budget_bytes=4096)
    assert allowed(saas) and allowed(records) is changed_since and allowed(resumed)


def test_the_first_page_after_private_data_may_not_have_a_body(tmp_path):
    """The clean first fetch is safe because nothing can be added to it once the page was read."""
    async def scenario(svc):
        await svc.ask("tools.test")
        return await svc.ask("web.test", "POST", 1, False), await svc.ask("web.test")
    _, (with_body, page) = run(tmp_path, scenario, egress_budget_bytes=4096)
    assert not allowed(with_body) and allowed(page)


@pytest.mark.parametrize("named", [False, True])
def test_a_private_host_takes_without_limit_only_at_a_named_address(tmp_path, named):
    async def scenario(svc):
        svc.relay.write_paths = write_paths("https://tools.test/up") if named else {}
        await svc.ask("web.test"), await svc.ask("tools.test")
        return [await svc.ask("tools.test", "POST", n, path="/up") for n in (1000, 6000, None)] + [await svc.ask("tools.test")]
    svc, answers = run(tmp_path, scenario, source_budget_bytes=5000)
    assert [allowed(a) for a in answers] == [True, named, named, True]
    if not named:
        assert refused_with(answers[1]) == refused_with(answers[2]) == "agentflick_source_budget"
