"""Two gateways as real processes: one is killed or told to end, and the other one goes on with what it knew."""

from __future__ import annotations

import asyncio
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

import grpc
import pytest
from envoy.service.ext_proc.v3 import external_processor_pb2_grpc as pb_grpc

from agentflick.substrate.kube import Kube, KubeError, Lease, Names
from agentflick.substrate.tests.control_plane import ControlPlane, write_bundle
from agentflick.substrate.tests.kube_api import KubeApi
from agentflick.substrate.tests.simulator import Pki, atunnel
from agentflick.substrate.tests.test_extproc import bundle_parts, headers_request

ROOT = Path(__file__).parents[3]
WHO = "team-a/buyer"


def test_only_who_has_seen_the_last_state_writes_to_the_lease(tmp_path, monkeypatch):
    api = KubeApi(tmp_path)
    for name, value in api.env.items():
        monkeypatch.setenv(name, value)
    lease, other = (Lease(Kube(), "ate-system", "agentflick-egress") for _ in range(2))
    nobody = lease.read()
    assert nobody == Names() and other.read() == Names()
    assert lease.write(nobody, "a/1", "10.0.0.1:8444", "") and not other.write(nobody, "b/1", "10.0.0.2:8444", "")
    seen = other.read()
    assert (seen.holder, seen.address, seen.copy) == ("a/1", "10.0.0.1:8444", "")
    assert lease.write(lease.read(), "a/1", "10.0.0.1:8444", "b/1") and not other.write(seen, "b/1", "10.0.0.2:8444", "")
    assert lease.read().copy == "b/1"
    api.objects["/api/v1/namespaces/ate-system/pods/a"] = {"metadata": {"name": "a"}}
    assert lease.gone("b/1") and not lease.gone("a/1")
    api.down = True
    with pytest.raises(KubeError):
        lease.gone("b/1")
    with pytest.raises(KubeError) as error:
        lease.read()
    assert error.value.status == 0  # no answer: nobody knows
    api.down = False
    (tmp_path / "token").write_text("another")
    with pytest.raises(KubeError) as error:
        lease.read()
    assert error.value.status == 401


def free_port() -> int:
    with socket.create_server(("", 0)) as sock:
        return sock.getsockname()[1]


class Pod:
    """A gateway's pod: its process, which can end and start again, and ports of its own, because all are on this computer."""

    def __init__(self, module: str, name: str, tmp: Path, env: dict[str, str]) -> None:
        self.module, self.name, self.tmp, self.starts = module, name, tmp, 0
        self.port, self.health_port = free_port(), free_port()
        self.ctl = f"{tempfile.gettempdir()}/{name[-1]}{self.port}"  # the name of a socket has to be short
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("RELAY_")} | env | {
            "PYTHONPATH": str(ROOT), "POD_NAME": name, "POD_IP": "127.0.0.1", "PEP_PORT": str(self.port), "EXTPROC_PORT": str(self.port), "PAIR_PORT": str(free_port()),
            "HEALTH_PORT": str(self.health_port), "RELAY_CTL_SOCKET": self.ctl, "RELAY_EVENTS_PATH": str(tmp / f"{name}.jsonl")}

    async def start(self) -> None:
        self.starts += 1
        with open(self.tmp / f"{self.name}-{self.starts}.log", "w") as log:
            self.process = subprocess.Popen([sys.executable, "-m", self.module], env=self.env, cwd=self.tmp, stdout=log, stderr=log)
        async with asyncio.timeout(20):
            while not self.ready():
                assert self.process.poll() is None, self.log()
                await asyncio.sleep(0.05)

    def ready(self) -> bool:
        """As the kubelet asks."""
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{self.health_port}/ready", timeout=2) as answer:
                return answer.status == 200
        except OSError:
            return False

    def log(self) -> str:
        return (self.tmp / f"{self.name}-{self.starts}.log").read_text()

    async def tell(self, **command) -> dict:
        reader, writer = await asyncio.open_unix_connection(self.ctl)
        writer.write(json.dumps(command).encode() + b"\n")
        answer = json.loads(await reader.readline())
        writer.close()
        return answer


@pytest.mark.parametrize("module", ["agentflick.substrate", "agentflick.substrate.extproc"])
def test_the_other_gateway_goes_on(tmp_path, module):
    async def go():
        for name in "kube", "serving":
            (tmp_path / name).mkdir()
        api, control, pki = KubeApi(tmp_path / "kube"), await ControlPlane(tmp_path).start(), Pki(tmp_path / "serving")
        serving = write_bundle(tmp_path / "extproc.pem", control.ca, "agentflick-extproc")
        if module == "agentflick.substrate":
            serving = str(tmp_path / "pep.pem")
            Path(serving).write_bytes(Path(pki.server_key).read_bytes() + Path(pki.server_cert).read_bytes())
        env = api.env | {"PAIR_LEASE": "gateway", "POD_NAMESPACE": "ate-system", "PAIR_CA_FILE": control.ca_file, "SERVING_BUNDLE": serving, "RELAY_MODE": "strict",
                         "ACTOR_CA_FILE": pki.actor_ca_file, "CALLER_CA_FILE": control.ca_file, "ATEAPI_ADDRESS": f"dns:///localhost:{control.port}",
                         "ATEAPI_CA_FILE": control.ca_file, "ATEAPI_CLIENT_BUNDLE": control.bundle, "GRPC_VERBOSITY": "ERROR"}
        one, two = (Pod(module, f"gateway-{n}", tmp_path, env) for n in range(2))
        actor = pki.atunnel_cert("team-a", "buyer", "3f2a-uid")
        key, chain = bundle_parts(write_bundle(tmp_path / "envoy.pem", control.ca, "atenet-egress"))
        envoy = grpc.ssl_channel_credentials(Path(control.ca_file).read_bytes(), key, chain)

        async def asks(pod: Pod) -> str:
            """What the actor hears at this pod's door, of whichever gateway."""
            if module == "agentflick.substrate":
                _, writer, status = await atunnel(pki, pod.port, actor)
                writer.close()
                return status.decode()
            async with grpc.aio.secure_channel(f"localhost:{pod.port}", envoy, options=[("grpc.ssl_target_name_override", "pep")]) as channel:
                async def one_request():
                    yield headers_request("saas.test", length=10)
                async for answer in pb_grpc.ExternalProcessorStub(channel).Process(one_request(), timeout=10):
                    return str(answer)
            return ""

        async def quarantined(pod: Pod) -> list[str]:
            return (await pod.tell(cmd="config"))["config"]["quarantined"]

        pod_path = "/api/v1/namespaces/ate-system/pods/gateway-0"
        api.objects |= {f"{pod_path[:-1]}{n}": {"metadata": {"name": f"gateway-{n}"}} for n in range(2)}
        try:
            await one.start()
            await two.start()
            assert "stands by" in one.log() and "is at work now" not in two.log()
            assert (await two.tell(cmd="quarantine", session=WHO, on=True))["ok"]  # said to the standby, carried out by the one at work
            assert await quarantined(one) == await quarantined(two) == [WHO]
            before = await asks(two)
            assert before == await asks(one) != ""

            one.process.kill()  # at once, as when its node dies
            one.process.wait()
            began = time.monotonic()
            assert await asks(two) == before  # a connection from now waits, but no client gives up
            assert 3 < time.monotonic() - began < 9.5
            assert await quarantined(two) == [WHO]
            assert [c["status"] for c in api.objects[pod_path]["status"]["conditions"]] == ["False"]  # its Service has to know at once

            await one.start()  # the same pod again: now it is the standby
            assert await quarantined(one) == [WHO]
            two.process.send_signal(signal.SIGTERM)
            began = time.monotonic()
            assert await asks(one) == before
            assert time.monotonic() - began < 3
            assert await asks(two) == before  # who still has the address of the pod that ends comes to the other one, too
            assert two.process.poll() is None and not two.ready() and one.ready()
            if module == "agentflick.substrate":  # Envoy may have the address for longer
                assert two.process.wait(8) == 0
            two.process.kill()
            two.process.wait()

            await two.start()
            assert one.log().endswith("stands by\n")
            for what in signal.SIGSTOP, signal.SIGTERM, signal.SIGCONT:  # now it is the standby that ends. After it has stood still any thread may get the signal.
                two.process.send_signal(what)                            # What goes through it in this moment breaks
            await asyncio.sleep(0.5)
            assert await asks(two) == before
            assert two.process.poll() is None and await asks(one) == before
            assert await quarantined(one) == [WHO]

            api.down = True  # who is at work needs no API
            assert await asks(one) == before
        finally:
            for pod in one, two:
                if hasattr(pod, "process"):
                    pod.process.kill()
                Path(pod.ctl).unlink(missing_ok=True)
            await control.server.stop(None)
            api.shutdown()
    asyncio.run(asyncio.wait_for(go(), 100))
