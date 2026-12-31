"""The gRPC clients against a real (local) server, and the gateway started the way its container starts it."""

from __future__ import annotations

import asyncio
import dataclasses
import json
import os
import socket
import sys
import time
from pathlib import Path

import grpc
import pytest
from google.protobuf.timestamp_pb2 import Timestamp

from agentflick.relay.config import load_config, load_zones
from agentflick.relay.events import EventLog
from agentflick.relay.proxy import Relay
from agentflick.substrate import ateapi_client
from agentflick.substrate.ateapi_client import AteApiDirectory, CredentialProviderClient
from agentflick.substrate.pep import ActivationTracker
from agentflick.substrate.tests.control_plane import UID, ControlPlane, write_bundle
from agentflick.substrate.tests.simulator import CA, Pki, atunnel, client_hello
from agentflick.substrate.tests.test_mitm import pool_json
from agentflick.substrate.tests.test_substrate_pep import closed


def run(tmp_path, scenario):
    async def go():
        api = await ControlPlane(tmp_path).start()
        try:
            return await asyncio.wait_for(scenario(api), 40)
        finally:
            await api.server.stop(None)
    return asyncio.run(go())


def directory(api: ControlPlane) -> AteApiDirectory:
    return AteApiDirectory(f"dns:///localhost:{api.port}", api.ca_file, api.bundle)


def test_directory_reads_actors_policies_and_tokens(tmp_path):
    async def scenario(api):
        d = directory(api)
        status = await d.status("team-a", "buyer")
        assert (status.uid, status.state, status.instance, status.fresh) == (UID, "ACTOR_STATE_RUNNING", "act-1", True)
        assert status.created == status.changed == api.created.seconds and status.source == ""
        api.source_tag = {"atespace": "team-a", "name": "workspace-1"}
        assert (await d.status("team-a", "buyer")).source == "team-a/workspace-1"
        assert await d.status("team-a", "nobody") is None
        rules = await d.egress_policy("team-a", "buyer")
        assert rules == [{"tls_passthrough": {"hostnames": ["saas.test", "localhost"], "ports": {"numbers": [443]}}}]
        assert await d.egress_policy("team-a", "nobody") is None
        assert (await d.mint_actor_jwt("team-a", "buyer", ["a", "b"], 300)).startswith("jwt-for-a+b.")
        with pytest.raises(LookupError, match="PERMISSION_DENIED"):
            await d.mint_actor_jwt("team-a", "nobody", [], 300)
    run(tmp_path, scenario)


@pytest.mark.parametrize("ahead", [-3600, 0, 3600])
@pytest.mark.parametrize("age, known", [(600, False), (-90, True)])
def test_a_wrong_clock_makes_no_old_actor_new_and_no_new_one_old(tmp_path, caplog, ahead, age, known):
    """After a restart the gateway knew an actor from before by its age, and measured that with its own clock: with one that was an hour slow, an agent
    that had read the CRM and a poisoned page began again with nothing remembered."""
    async def scenario(api):
        relay = Relay(dataclasses.replace(load_config(), mode="strict"), load_zones(), EventLog(tmp_path / "events.jsonl"), open_upstream=None)
        gate, api.ahead = ActivationTracker(relay), ahead
        api.created = Timestamp(seconds=int(time.time() + ahead - age))
        d = directory(api)
        gate.track("team-a/buyer", await d.status("team-a", "buyer"))
        calls = len(api.peers)
        await d.status("team-a", "buyer")
        assert len(api.peers) == calls + 1                                                 # the time is asked for once
        return relay.engine.session("team-a/buyer").flags
    assert ("sensitive" not in run(tmp_path, scenario)) is known and "jwt-for" not in caplog.text


def test_the_time_is_asked_for_by_one_and_keeps_nobody_waiting(tmp_path):
    """As long as ate-api signed nothing every new connection asked again, and each waited five seconds for no answer."""
    async def scenario(api):
        for signs in (True, False, None):
            api.signs, d, calls, began = signs, directory(api), len(api.peers), time.monotonic()
            await asyncio.gather(*(d.status("team-a", "buyer") for _ in range(20)))
            for _ in range(20):
                await d.status("team-a", "buyer")
            assert len(api.peers) - calls == 41 and time.monotonic() - began < 2, signs
    run(tmp_path, scenario)


def test_a_time_that_could_not_be_asked_for_is_asked_for_again(tmp_path, caplog, monkeypatch):
    monkeypatch.setattr("agentflick.substrate.ateapi_client.ASK_AGAIN", 0)

    async def scenario(api):
        api.ahead, api.signs = 3600, False
        d = directory(api)
        here = [(await d.status("team-a", "buyer")).since for _ in range(2)]
        api.signs = True
        there = [(await d.status("team-a", "buyer")).since for _ in range(2)]
        assert abs(here[0] - time.time()) < 60 and there[0] == there[1] and abs(there[0] - here[0] - 3600) < 5
    run(tmp_path, scenario)
    assert caplog.text.count("what time it is") == 1


def test_policy_is_cached_but_an_outage_is_not_an_answer(tmp_path):
    async def scenario(api):
        d = directory(api)
        await d.egress_policy("team-a", "buyer")
        calls = len(api.peers)
        await d.egress_policy("team-a", "buyer")
        assert len(api.peers) == calls
        api.down = True
        for call in (d.status("team-a", "buyer"), d.egress_policy("team-a", "other")):
            with pytest.raises(grpc.aio.AioRpcError):
                await call
        api.down = False
        assert await d.egress_policy("team-a", "other") is None
    run(tmp_path, scenario)


def test_the_policy_of_a_deleted_actor_is_not_the_one_of_the_next_with_that_name(tmp_path):
    async def scenario(api):
        d = directory(api)
        await d.status("team-a", "buyer")
        assert (await d.egress_policy("team-a", "buyer"))[0]["tls_passthrough"]["hostnames"] == ["saas.test", "localhost"]
        api.actors[("team-a", "buyer")], api.hostnames = "the-next-life", ["model.test"]
        await d.status("team-a", "buyer")  # what the gateway asks first, for every connection
        assert (await d.egress_policy("team-a", "buyer"))[0]["tls_passthrough"]["hostnames"] == ["model.test"]
        calls = len(api.peers)
        await d.status("team-a", "buyer")
        await d.egress_policy("team-a", "buyer")
        assert len(api.peers) == calls + 1, "and it is kept again"
    run(tmp_path, scenario)


def test_the_uid_in_the_certificate_decides_whose_policy_it_is(tmp_path):
    async def scenario(api):
        d = directory(api)
        await d.status("team-a", "buyer")
        assert (await d.egress_policy("team-a", "buyer", UID))[0]["tls_passthrough"]["hostnames"] == ["saas.test", "localhost"]
        api.actors[("team-a", "buyer")], api.hostnames = "the-next-life", ["model.test"]  # and an old answer was the last one to arrive
        assert (await d.egress_policy("team-a", "buyer", "the-next-life"))[0]["tls_passthrough"]["hostnames"] == ["model.test"]
    run(tmp_path, scenario)


def test_an_answer_that_was_on_its_way_is_not_kept_for_the_next_actor(tmp_path):
    async def scenario(api):
        d = directory(api)
        await d.status("team-a", "buyer")
        api.gate = asyncio.Event()
        late = asyncio.create_task(d.egress_policy("team-a", "buyer"))
        while not api.waiting:
            await asyncio.sleep(0.01)
        api.actors[("team-a", "buyer")] = "the-next-life"
        await d.status("team-a", "buyer")
        api.gate.set()
        await late
        api.hostnames = ["model.test"]
        assert (await d.egress_policy("team-a", "buyer"))[0]["tls_passthrough"]["hostnames"] == ["model.test"]
    run(tmp_path, scenario)


def test_a_call_outlives_an_address_that_died(tmp_path):
    """The control service's pods were replaced: the address the gateway knows takes the connection and never says a word."""
    async def go():
        dead = socket.create_server(("127.0.0.1", 0))
        dead.setblocking(False)
        api = ControlPlane(tmp_path)
        api.port = dead.getsockname()[1]
        call = asyncio.create_task(directory(api).status("team-a", "buyer"))
        silent, _ = await asyncio.wait_for(asyncio.get_running_loop().sock_accept(dead), 5)
        dead.close()
        await api.start(api.port)
        try:
            assert (await call).uid == UID
        finally:
            silent.close()
            await api.server.stop(None)
    asyncio.run(go())


@pytest.mark.parametrize("client", ["ate-api", "credential provider"])
def test_a_server_that_is_gone_with_its_node_costs_one_call(tmp_path, monkeypatch, client):
    """Nothing says that this connection is dead, and the kernel gives up only after some 15 minutes. Until then every call of every actor waited in vain."""
    monkeypatch.setattr(ateapi_client, "RPC_TIMEOUT", 1.0)

    async def scenario(api):
        lines, lost = [], set()

        async def carry(reader, writer, line):
            while data := await reader.read(65536):
                if line not in lost:
                    writer.write(data)

        async def node(reader, writer):
            lines.append(line := len(lines))
            up_reader, up_writer = await asyncio.open_connection("localhost", api.port)
            await asyncio.gather(carry(reader, up_writer, line), carry(up_reader, writer, line))

        port = (await asyncio.start_server(node, "localhost", 0)).sockets[0].getsockname()[1]
        d = AteApiDirectory(f"localhost:{port}", api.ca_file, api.bundle, timeout=1.0)
        creds = CredentialProviderClient(f"localhost:{port}", "localhost", api.ca_file, api.bundle)

        async def ask():
            return (await d.status("team-a", "buyer")).uid == UID if client == "ate-api" else await creds.fetch("ate-secret://x", "spiffe://a") == b"s3cret"
        assert await ask() and await ask() and lines == [0]     # one connection for all of them
        lost.add(0)
        calls = await asyncio.gather(*(ask() for _ in range(5)), return_exceptions=True)
        assert all(isinstance(c, (grpc.aio.AioRpcError, LookupError)) for c in calls)
        assert await ask() and await ask() and lines == [0, 1]
    run(tmp_path, scenario)


def test_both_clients_pick_up_a_rotated_certificate(tmp_path):
    """The pod certificate is short-lived and replaced in place: a client that keeps the old one stops working when it expires."""
    async def scenario(api):
        d = directory(api)
        creds = CredentialProviderClient(f"localhost:{api.port}", "localhost", api.ca_file, api.bundle)
        await d.status("team-a", "buyer")
        assert await creds.fetch("ate-secret://x", "spiffe://a") == b"s3cret" and api.secrets == [("ate-secret://x", "spiffe://a")]
        assert len(set(api.peers)) == 1
        write_bundle(Path(api.bundle), api.ca, "agentflick-egress")
        await d.status("team-a", "buyer")
        await creds.fetch("ate-secret://x", "spiffe://a")
        assert api.peers[-2] == api.peers[-1] != api.peers[0]
        with pytest.raises(LookupError, match="NOT_FOUND"):
            await creds.fetch("ate-secret://missing", "spiffe://a")
    run(tmp_path, scenario)


def test_gateway_process_end_to_end(tmp_path):
    """`python -m agentflick.substrate` with the files and variables of deploy/substrate/pep.yaml."""
    pki = Pki(tmp_path)
    bundle = tmp_path / "serving.pem"
    bundle.write_bytes(Path(pki.server_key).read_bytes() + Path(pki.server_cert).read_bytes())
    with socket.create_server(("127.0.0.1", 0)) as s:
        port = s.getsockname()[1]
    events = tmp_path / "events.jsonl"
    root = Path(__file__).resolve().parents[3]

    async def scenario(api):
        env = {k: v for k, v in os.environ.items() if not k.startswith("RELAY_")} | {
            "PYTHONPATH": str(root), "PEP_PORT": str(port), "SERVING_BUNDLE": str(bundle), "ACTOR_CA_FILE": pki.actor_ca_file,
            "ATEAPI_ADDRESS": f"dns:///localhost:{api.port}", "ATEAPI_CA_FILE": api.ca_file,
            "ATEAPI_CLIENT_BUNDLE": api.bundle, "MITM_CA_POOL": pool_json(pki, CA("mitm")), "TMPDIR": str(tmp_path),
            "UPSTREAM_CA_FILE": str(tmp_path / "optional-configmap-that-is-not-there.crt"),
            "RELAY_CONFIG": str(root / "deploy/substrate/relay-config.yaml"), "RELAY_ZONES": str(root / "deploy/substrate/zones.yaml"),
            "RELAY_EVENTS_PATH": str(events), "RELAY_CTL_SOCKET": f"/tmp/aft-{os.getpid()}.sock", "SPLIT": "https://reader.example/mcp"}
        proc = await asyncio.create_subprocess_exec(sys.executable, "-m", "agentflick.substrate", env=env, cwd=tmp_path,
                                                    stderr=asyncio.subprocess.STDOUT, stdout=asyncio.subprocess.PIPE)
        log = b""
        try:
            while b"PEP listening" not in log:
                line = await asyncio.wait_for(proc.stdout.readline(), 20)
                assert line, log.decode()
                log += line

            async def dial(sni: str | None, name: str = "buyer", uid: str = UID, answer: bytes = b"") -> bytes:
                r, w, status = await atunnel(pki, port, pki.atunnel_cert("team-a", name, uid))
                if sni and b" 200 " in status:
                    w.write(client_hello(sni))
                    assert (await r.read(1) if answer else await closed(r)) == answer
                w.close()
                return status

            assert b" 200 " in await dial("evil.example", answer=b"\x16")  # not in the policy: the gateway itself answers
            assert b" 200 " in await dial("localhost")                # listed, but resolves to loopback: never dialled
            assert b" 403 " in await dial(None, name="nobody")        # no such actor
            assert b" 403 " in await dial(None, uid="an-older-life")  # the certificate of a deleted actor with the same name
            api.down = True
            assert b" 403 " in await dial("saas.test")                # control plane down: refused, and it is in the log
            reasons = [e["reason"] for e in map(json.loads, events.read_text().splitlines()) if e["ev"] == "close"]
            assert reasons == ["egress_policy_block", "upstream_error", "actor_not_live", "actor_not_live", "control_plane_error"]
            ctl = await asyncio.create_subprocess_exec(sys.executable, "-m", "agentflick.relay.ctl", "mode", env=env,
                                                       stdout=asyncio.subprocess.PIPE)
            assert json.loads((await ctl.communicate())[0]) == {"ok": True, "mode": "strict"}
            ctl = await asyncio.create_subprocess_exec(sys.executable, "-m", "agentflick.relay.ctl", "config", env=env, stdout=asyncio.subprocess.PIPE)
            assert "reader.example" in json.loads((await ctl.communicate())[0])["config"]["zones"]["shared_store"]
        finally:
            proc.terminate()
            log += (await proc.communicate())[0]
            Path(env["RELAY_CTL_SOCKET"]).unlink(missing_ok=True)
        assert b"Traceback" not in log, log.decode()

    run(tmp_path, scenario)
