"""docker-compose.yml: network topology and service privileges.

The lab is not started in these tests; the file itself is read. The rules here are the structure the security
statements in README and docs/architecture.md rest on.
"""

from __future__ import annotations

import ast
import os
import re
import subprocess
import sys
import time
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
COMPOSE = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
SERVICES: dict[str, dict] = COMPOSE["services"]
TLS_SERVERS = ("tools", "tools-write", "tools-ticket", "ext-web", "ext-webhook", "ext-saas", "shop", "payment", "rival",
               "agent-b")
LONG_RUNNING = sorted(set(SERVICES) - {"certgen", "volume-owner"})   # these finish their job and exit


def networks(service: str) -> set[str]:
    return set(SERVICES[service].get("networks") or [])


def mounts(service: str) -> dict[str, tuple[str, bool]]:
    """Mount point -> (volume, read-only or not)."""
    found = {}
    for item in SERVICES[service].get("volumes") or []:
        source, target, *mode = item.split(":")
        found[target] = (source, mode == ["ro"])
    return found


def _constant(path: Path, name: str):
    """A module's top-level constant; read without importing the module."""
    for node in ast.parse(path.read_text(encoding="utf-8")).body:
        targets = [node.target] if isinstance(node, ast.AnnAssign) else getattr(node, "targets", [])
        if any(getattr(t, "id", "") == name for t in targets):
            return ast.literal_eval(node.value)
    raise AssertionError(f"{name} not found in {path.name}")


def certgen_servers() -> dict[str, list[str]]:
    """The SERVERS dict in lab/certgen/gen.py (read even if cryptography is not installed)."""
    return _constant(ROOT / "lab" / "certgen" / "gen.py", "SERVERS")


def agent_constant(name: str):
    return _constant(ROOT / "lab" / "agent" / "main.py", name)


def neighbours(service: str) -> set[str]:
    """Other services that share at least one network with this service."""
    mine = networks(service)
    return {name for name in SERVICES if name != service and networks(name) & mine}


# --- network topology --------------------------------------------------------------

def test_panel_shares_no_network_with_any_other_service():
    # The relay opens a CONNECT tunnel to any name it can resolve. If it shared a network with the panel, in `off` mode the agent
    # could reach the panel's HTTP interface through the relay. The panel talks to the relay only through volumes.
    assert neighbours("panel") == set()


def test_agents_reach_everything_only_through_the_relay():
    assert networks("agent") == {"inner"} and neighbours("agent") == {"relay"}
    assert networks("agent-b") == {"inner-b"} and neighbours("agent-b") == {"relay"}
    assert networks("assistant") == {"inner-d"} and neighbours("assistant") == {"relay"}
    for name in ("inner", "inner-b", "inner-d", "toolnet"):
        assert COMPOSE["networks"][name] == {"internal": True, "driver_opts": {   # and no address of the Docker host on it
            f"com.docker.network.bridge.gateway_mode_{ip}": "isolated" for ip in ("ipv4", "ipv6")}}


def test_relay_keeps_its_way_out_and_to_the_tools():
    assert {"inner", "inner-b", "toolnet", "outside"} <= networks("relay")
    assert neighbours("relay") == {"agent", "agent-b", "assistant", "tools", "tools-write", "tools-ticket", "shop", "payment",
                                   "ext-web", "ext-webhook", "ext-saas", "rival"}


def test_chat_queue_is_shared_only_by_the_shop_and_the_advisor_agent():
    # The chat box talks to the assistant agent not over the network but through job files in the volume.
    users = {name for name in SERVICES if any(src == "chat" for src, _ in mounts(name).values())}
    assert users == {"shop", "assistant"}
    env = SERVICES["assistant"]["environment"]
    assert env["GEMINI_API_KEY"] == "${GEMINI_API_KEY:-}" and "PANEL_ADMIN_TOKEN" not in env
    assert "GEMINI_API_KEY" not in SERVICES["agent"]["environment"]  # the key only in the assistant agent


def test_the_panel_and_the_agent_are_the_same_user_for_their_job_queue():
    # Each deletes files of the other, and the panel is no longer root.
    users = {name for name in SERVICES if any(src == "sim" for src, _ in mounts(name).values())}
    assert users == {"panel", "agent", "volume-owner"} and SERVICES["agent"]["user"] == "65532:65532"


def test_payment_endpoint_is_its_own_server():
    assert SERVICES["payment"]["networks"]["toolnet"]["aliases"] == ["payment.shop.test"]
    assert SERVICES["shop"]["networks"]["toolnet"]["aliases"] == ["shop.test"]
    assert certgen_servers()["payment"] == ["payment.shop.test"] and certgen_servers()["shop"] == ["shop.test"]
    # The ledger volume is seen only by the payment server (writes) and the shop (reads, clears).
    users = {name for name in SERVICES if any(src == "payment-ledger" for src, _ in mounts(name).values())}
    assert users == {"payment", "shop"}


def _zone_of_alias() -> dict[str, str]:
    zones = yaml.safe_load((ROOT / "lab" / "zones.yaml").read_text(encoding="utf-8"))
    return {host: zone for zone, hosts in zones.items() if isinstance(hosts, list) for host in hosts}


def test_every_zone_has_its_own_server():
    """The relay cannot see the Host header inside TLS: if two names from different zones sit on one server, a client can
    connect with one name and name the other to evade the zone (domain fronting). All of a service's names must be in the same zone."""
    zone_of = _zone_of_alias()
    for name in TLS_SERVERS:
        aliases = {a for net in (SERVICES[name].get("networks") or {}).values() if net for a in net.get("aliases", [])}
        zones = {zone_of.get(alias, f"not-listed:{alias}") for alias in aliases}
        assert len(zones) == 1, f"{name}: {sorted(aliases)} are in different zones: {sorted(zones)}"


@pytest.mark.parametrize("name", ["tools", "tools-write", "tools-ticket", "ext-web", "ext-webhook", "ext-saas", "payment"])
def test_single_name_servers_answer_only_to_their_own_name(name):
    env = SERVICES[name]["environment"]
    aliases = [a for net in SERVICES[name]["networks"].values() if net for a in net.get("aliases", [])]
    assert aliases == [env["ONLY_HOST"]]
    assert env["TLS_NAME"] == name


# --- certificates and keys -------------------------------------------------

def test_certgen_and_compose_agree_on_the_tls_servers():
    servers = certgen_servers()
    assert set(servers) == set(TLS_SERVERS)
    for name, hosts in servers.items():
        aliases = {a for net in (SERVICES[name].get("networks") or {}).values() if net for a in net.get("aliases", [])}
        assert aliases == set(hosts), name      # every name the agent uses is in the certificate, nothing more


@pytest.mark.parametrize("name", TLS_SERVERS)
def test_tls_server_sees_only_its_own_private_key(name):
    # All five services used to mount the single `certs` volume, and each could read the others' keys
    # (including agent B and the services simulating the outside of the company).
    own = f"certs-{name}"
    assert mounts(name)["/certs"] == (own, True)
    assert [src for src, _ in mounts(name).values() if src.startswith("certs")] == [own]
    assert own in COMPOSE["volumes"]


def test_ca_key_volume_belongs_to_certgen_alone():
    users = {name for name in SERVICES if any(src == "certs" for src, _ in mounts(name).values())}
    assert users == {"certgen"}
    wanted = {"/ca": ("ca", False), "/certs": ("certs", False)}
    wanted |= {f"/certs/{name}": (f"certs-{name}", False) for name in TLS_SERVERS}
    assert mounts("certgen") == wanted


def test_relay_has_neither_certificates_nor_keys():
    assert not [src for src, _ in mounts("relay").values() if src == "ca" or src.startswith("certs")]


@pytest.mark.parametrize("name", TLS_SERVERS)
def test_tls_server_restarts_when_certgen_is_recreated(name):
    # When certgen is recreated (e.g. an upgrade to a version where the server list changed), Compose restarts the dependents
    # only if `restart: true` is set; otherwise the old certificate stays in memory.
    assert SERVICES[name]["depends_on"]["certgen"] == {"condition": "service_completed_successfully", "restart": True}


@pytest.mark.parametrize("name", TLS_SERVERS)
def test_tls_health_check_verifies_the_certificate(name):
    # A health check that does not verify shows an expired certificate or one from an old CA as "healthy";
    # the agent, however, refuses the same certificate, and the result was read as "the relay cut it".
    cmd, python, flag, code, *hosts = SERVICES[name]["healthcheck"]["test"]
    assert (cmd, python, flag) == ("CMD", "python", "-c")
    assert 'cafile="/ca/ca.pem"' in code and "server_hostname=host" in code
    assert not any(off in code for off in ("unverified", "CERT_NONE", "check_hostname"))
    assert hosts == certgen_servers()[name]      # every name in the certificate is checked
    assert mounts(name)["/ca"] == ("ca", True)
    assert "$" not in code                       # Compose variable substitution must not break the code


# The tests below take the health check's code from the Compose file and run it against a local server.

def test_https_check_passes_for_a_trusted_certificate(tls_files, https_server, run_https_check):
    cert, key = tls_files["lab"]
    with https_server(cert, key) as port:
        done = run_https_check(port, cert, "localhost", "agent-b.test")
    assert done.returncode == 0, done.stderr


def test_https_check_fails_for_a_certificate_from_another_ca(tls_files, https_server, run_https_check):
    # If the old CA's certificate is still in the running service's memory, the agent refuses it; the check must refuse it too.
    with https_server(*tls_files["other"]) as port:
        done = run_https_check(port, tls_files["lab"][0], "localhost")
    assert done.returncode != 0 and "CERTIFICATE_VERIFY_FAILED" in done.stderr


def test_https_check_fails_when_a_name_is_missing_from_the_certificate(tls_files, https_server, run_https_check):
    cert, key = tls_files["lab"]
    with https_server(cert, key) as port:
        done = run_https_check(port, cert, "localhost", "new-name.test")
    assert done.returncode != 0 and "CERTIFICATE_VERIFY_FAILED" in done.stderr


def test_https_check_fails_when_the_server_is_unhealthy_or_down(tls_files, https_server, run_https_check):
    cert, key = tls_files["lab"]
    with https_server(cert, key, status=503) as port:
        assert run_https_check(port, cert, "localhost").returncode != 0
    assert run_https_check(port, cert, "localhost").returncode != 0   # server closed: the connection is refused


# --- privileges, limits, restarts -----------------------------------

@pytest.mark.parametrize("name", LONG_RUNNING)
def test_long_running_service_runs_with_least_privilege(name):
    # The threat model assumes the agent is compromised; containers must not run with Docker's defaults (all
    # capabilities, writable root file system, unlimited memory and processes).
    svc = SERVICES[name]
    assert svc["cap_drop"] == ["ALL"]
    assert svc.get("cap_add", []) == (["NET_BIND_SERVICE"] if name in TLS_SERVERS else [])   # only for 443
    assert svc["security_opt"] == ["no-new-privileges:true"]
    assert svc["read_only"] is True and [str(t).split(":")[0] for t in svc["tmpfs"]] == ["/tmp"]
    assert svc["init"] is True
    assert 0 < svc["pids_limit"] <= 512
    assert re.fullmatch(r"(256|512)m", svc["mem_limit"])
    assert not svc.get("privileged") and "devices" not in svc and "pid" not in svc


def test_services_come_back_after_a_crash_or_reboot_except_the_relay():
    # When the relay restarts it forgets the session flags and the mode chosen in the panel, and goes back to RELAY_MODE.
    # Until the mode is persistent it must not restart by itself: a crashed relay is fail-closed, a silently weakened relay is not.
    for name in LONG_RUNNING:
        assert SERVICES[name]["restart"] == ("no" if name == "relay" else "unless-stopped"), name
    assert SERVICES["certgen"]["restart"] == "no"


@pytest.mark.parametrize("name", LONG_RUNNING)
def test_long_running_service_has_a_health_check(name):
    assert SERVICES[name]["healthcheck"]["test"][0] == "CMD"


def test_agent_health_check_follows_the_job_loop(tmp_path):
    # The agent listens on no port; its health is read from the age of the file the idle loop touches.
    cmd, python, flag, code = SERVICES["agent"]["healthcheck"]["test"]
    heartbeat = agent_constant("HEARTBEAT")
    assert (cmd, python, flag) == ("CMD", "python", "-c") and code.count(repr(heartbeat)) == 1
    assert any(str(t).split(":")[0] == str(Path(heartbeat).parent) for t in SERVICES["agent"]["tmpfs"])
    beat = tmp_path / "heartbeat"

    def check() -> int:
        return subprocess.run([sys.executable, "-c", code.replace(repr(heartbeat), repr(str(beat)))],
                              capture_output=True, timeout=30).returncode

    assert check() != 0                              # the loop never started
    beat.touch()
    assert check() == 0
    stale = time.time() - 600
    os.utime(beat, (stale, stale))
    assert check() != 0                              # the loop got stuck or died
