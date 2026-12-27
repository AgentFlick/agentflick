"""Invariants of the installation files: the production Compose file, the zone template, agentflick.sh and connect.sh.

The scripts run with fake `docker`, `openssl` and `ssh` commands instead of real Docker; this measures that keys
never reach the screen or the arguments, and that re-running does not change an existing key.
"""

from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from agentflick.relay.config import parse_zones

ROOT = Path(__file__).resolve().parents[2]
DEPLOY = ROOT / "deploy"
PROD = yaml.safe_load((DEPLOY / "compose.yml").read_text(encoding="utf-8"))


def nets(service: str) -> set[str]:
    raw = PROD["services"][service]["networks"]
    return set(raw) if isinstance(raw, (list, dict)) else set()


# --- production Compose file ------------------------------------------------------------------------------

def test_production_runs_only_relay_and_panel():
    assert set(PROD["services"]) == {"relay", "panel", "volume-owner"}   # the last one finishes its job and exits


ISOLATED = {f"com.docker.network.bridge.gateway_mode_{ip}": "isolated" for ip in ("ipv4", "ipv6")}   # no address of the Docker host


@pytest.mark.parametrize(("network", "name"), [("agents", "agentflick-agents"), ("agents-b", "agentflick-agents-b")])
def test_every_agent_has_a_closed_network_of_its_own(network, name):
    assert PROD["networks"][network] == {"name": name, "internal": True, "driver_opts": ISOLATED}
    assert PROD["services"]["relay"]["networks"][network] == {"aliases": [f"relay.{network}"]}


def test_relay_and_panel_share_no_network_and_relay_publishes_no_port():
    assert nets("relay") == {"agents", "agents-b", "egress"}
    assert nets("panel") == {"publish"}
    assert "ports" not in PROD["services"]["relay"]
    assert all(str(p).startswith("127.0.0.1:") for p in PROD["services"]["panel"]["ports"])


def test_relay_listens_only_on_the_agent_networks():
    env = PROD["services"]["relay"]["environment"]
    assert env["RELAY_LISTEN_HOSTS"] == "relay.agents,relay.agents-b,127.0.0.1"


@pytest.mark.parametrize("name", ["relay", "panel"])
def test_production_services_are_hardened(name):
    svc = PROD["services"][name]
    assert svc["cap_drop"] == ["ALL"] and "cap_add" not in svc
    assert svc["read_only"] is True and svc["security_opt"] == ["no-new-privileges:true"]
    assert svc["restart"] == "unless-stopped" and svc["mem_limit"] and svc["pids_limit"] > 0
    assert svc["logging"]["options"]["max-size"]


@pytest.mark.parametrize("image", ["agentflick/relay", "agentflick/panel", "deploy/substrate"])
def test_no_image_runs_as_root(image):
    lines = (ROOT / image / "Dockerfile").read_text(encoding="utf-8").splitlines()
    assert [line for line in lines if line.startswith("USER")] == ["USER 65532:65532"]
    assert any(line.startswith("RUN chmod -R a+rX /app") for line in lines)   # COPY keeps the modes of the checkout: after `umask 077; git clone` only root could read the code


@pytest.mark.parametrize("image, program", [("agentflick/relay", "relay.main"), ("agentflick/panel", "panel.main"), ("deploy/substrate", "substrate.__main__")])
def test_an_image_has_every_part_of_ours_that_its_program_needs(tmp_path, image, program):
    """The other tests run where all parts are: an import of one that the image lacks is seen only when the relay does not start."""
    for line in (ROOT / image / "Dockerfile").read_text(encoding="utf-8").splitlines():
        if line.startswith("COPY agentflick"):
            source, to = ROOT / line.split()[1], tmp_path / line.split()[2].removeprefix("/app/")
            to.parent.mkdir(parents=True, exist_ok=True)
            shutil.copytree(source, to, dirs_exist_ok=True) if source.is_dir() else shutil.copyfile(source, to)
    subprocess.run([sys.executable, "-c", f"import agentflick.{program}"], cwd=tmp_path, env={"PATH": os.environ["PATH"]}, check=True)


def test_what_we_ship_is_built_from_parts_that_cannot_change_behind_their_name():
    """A tag is moved by whoever owns it, or has stolen it: then our next image holds something else, and nobody is told."""
    def hashed(file):
        return set(re.findall(r"^([\w.-]+==\S+) \\$", (ROOT / file).read_text(encoding="utf-8"), re.M))

    images = {path: (ROOT / path).read_text(encoding="utf-8") for path in ("agentflick/relay/Dockerfile", "agentflick/panel/Dockerfile", "deploy/substrate/Dockerfile")}
    base = {line.split()[1] for text in images.values() for line in text.splitlines() if line.startswith("FROM ")}
    base.add(yaml.safe_load((DEPLOY / "model-door.yml").read_text(encoding="utf-8"))["services"]["model"]["image"])
    assert len(base) == 1 and re.fullmatch(r"python:3\.\d+-slim@sha256:[0-9a-f]{64}", base.pop())   # one for all of them
    for path, text in images.items():
        [install] = re.findall(r"^RUN pip install .*$", text, re.M)
        files = re.findall(r"-r (?:/app/)?(\S+)", install)
        assert files and "--require-hashes" in install and "==" not in install, path
        for file in files:
            wanted = {pin.lower() for pin in re.findall(r"^[\w.-]+==[\w.]+", (ROOT / file).with_suffix(".in").read_text(encoding="utf-8"), re.M)}
            assert wanted and wanted <= hashed(file) <= hashed("requirements-dev.txt"), file   # and the tests run with what the images have
    used = [line.split("uses:")[1] for path in (ROOT / ".github" / "workflows").glob("*.yml") for line in path.read_text(encoding="utf-8").splitlines() if "uses:" in line]
    assert len(used) > 8 and [u for u in used if not re.match(r" [\w./-]+@[0-9a-f]{40} # v\d+\.\d+\.\d+", u)] == []


@pytest.mark.parametrize("file", ["deploy/compose.yml", "docker-compose.yml"])
def test_the_volumes_of_an_older_installation_get_their_new_owner_before_the_relay_starts(file):
    """Up to 0.0.2 the relay was root. What it left behind belongs to root: the new one could not write there and would refuse every connection."""
    services = yaml.safe_load((ROOT / file).read_text(encoding="utf-8"))["services"]
    owner = services["volume-owner"]
    named = {str(v) for name in ("relay", "panel") for v in services[name]["volumes"] if re.match(r"[a-z-]+:", str(v))}
    written = {v for v in named if not v.endswith(":ro")}
    assert set(owner["volumes"]) == written and len(written) >= 3
    assert owner["command"][:3] == ["chown", "-R", "65532:65532"] and set(owner["command"][3:]) == {v.split(":")[1] for v in written}
    assert (owner["user"], owner["network_mode"], owner["cap_drop"], owner["cap_add"]) == ("0:0", "none", ["ALL"], ["CHOWN"])
    assert owner["read_only"] is True and owner["security_opt"] == ["no-new-privileges:true"] and owner["restart"] == "no"
    assert owner["build"] == services["relay"]["build"]
    assert services["relay"]["depends_on"] == {"volume-owner": {"condition": "service_completed_successfully"}}
    assert services["panel"]["depends_on"] == {"relay": {"condition": "service_healthy"}}


def test_production_panel_has_no_simulator_and_requires_identity_by_default():
    assert PROD["services"]["panel"]["environment"]["PANEL_SIM_DIR"] == ""
    assert "sim" not in str(PROD["services"]["panel"].get("volumes"))
    assert PROD["services"]["relay"]["environment"]["RELAY_AUTH_UNAUTHENTICATED"] == "${RELAY_AUTH_UNAUTHENTICATED:-reject}"


def test_zone_template_is_valid_and_empty():
    zones = parse_zones(yaml.safe_load((DEPLOY / "zones.example.yaml").read_text(encoding="utf-8")))
    assert zones.hosts == {} and zones.default == "external_sink"


def test_operator_files_are_not_tracked():
    assert "/deploy/production/" in (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()


# --- agentflick.sh and connect.sh -----------------------------------------------------------------------------------

def _exe(path: Path, body: str) -> None:
    path.write_text("#!/usr/bin/env bash\n" + body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)


@pytest.fixture
def repo_copy(tmp_path):
    """The part of the repository agentflick.sh touches, and the fake commands."""
    repo = tmp_path / "repo"
    shutil.copytree(DEPLOY, repo / "deploy", ignore=shutil.ignore_patterns("tests", "production", "__pycache__"))
    shutil.copy(ROOT / ".env.example", repo / ".env.example")
    (repo / "lab").mkdir()
    shutil.copy(ROOT / "lab" / "zones.yaml", repo / "lab" / "zones.yaml")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    log = tmp_path / "commands.log"
    # Fake docker: records every call's arguments. `ps -q` is empty (the other profile is not running).
    _exe(bin_dir / "docker", f'echo "docker $*" >> {log}\n[ "$1" = version ] && echo 29.6.2\nexit 0\n')
    _exe(bin_dir / "openssl", 'echo "$(date +%s%N)$RANDOM$RANDOM" | shasum -a 256 | cut -c1-48\n')
    _exe(bin_dir / "ssh", f'echo "ssh $*" >> {log}\n')
    env = {**os.environ, "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}"}
    return repo, env, log


def install(repo: Path, env: dict, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["bash", str(repo / "deploy" / "agentflick.sh"), *args], env=env, capture_output=True,
                          text=True, timeout=60)


def dotenv(repo: Path) -> dict[str, str]:
    lines = (repo / ".env").read_text(encoding="utf-8").splitlines()
    return dict(line.split("=", 1) for line in lines if "=" in line and not line.startswith("#"))


def test_lab_install_creates_private_env_with_admin_token_and_never_prints_it(repo_copy):
    repo, env, log = repo_copy
    out = install(repo, env)
    assert out.returncode == 0, out.stderr
    values = dotenv(repo)
    token = values["PANEL_ADMIN_TOKEN"]
    assert len(token) == 48
    assert stat.S_IMODE((repo / ".env").stat().st_mode) == 0o600
    assert token not in out.stdout + out.stderr + log.read_text()
    assert "COMPOSE_FILE" not in values
    assert "docker compose up --build -d --wait" in log.read_text()


def test_rerun_keeps_existing_tokens(repo_copy):
    repo, env, _ = repo_copy
    install(repo, env, "production")
    first = dotenv(repo)
    install(repo, env, "production")
    assert dotenv(repo) == first


def test_production_install_selects_compose_file_requires_identity_and_copies_zones(repo_copy):
    repo, env, log = repo_copy
    out = install(repo, env, "production")
    assert out.returncode == 0, out.stderr
    values = dotenv(repo)
    assert values["COMPOSE_FILE"] == "deploy/compose.yml"
    assert values["RELAY_AUTH_UNAUTHENTICATED"] == "reject" and values["RELAY_MODE"] == "strict"
    assert len(values["AGENT_A_TOKEN"]) == 48 and values["AGENT_A_TOKEN"] not in out.stdout + log.read_text()
    assert (repo / "deploy" / "production" / "zones.yaml").read_text() == (DEPLOY / "zones.example.yaml").read_text()
    # Back to the lab: the production choice is removed, the keys stay.
    install(repo, env, "lab")
    assert "COMPOSE_FILE" not in dotenv(repo) and dotenv(repo)["AGENT_A_TOKEN"] == values["AGENT_A_TOKEN"]


def test_an_older_production_that_never_named_a_mode_is_asked(repo_copy):
    """There it was shield. An update must not begin to refuse work, or go on with little protection, without anybody knowing."""
    repo, env, log = repo_copy
    (repo / ".env").write_text("COMPOSE_FILE=deploy/compose.yml\nRELAY_MODE=\n", encoding="utf-8")
    out = install(repo, env, "production")
    assert out.returncode == 1 and "Choose: write RELAY_MODE=strict or RELAY_MODE=shield" in out.stderr and "compose up" not in log.read_text()
    (repo / ".env").write_text("COMPOSE_FILE=deploy/compose.yml\nRELAY_MODE=shield\n", encoding="utf-8")
    assert install(repo, env, "production").returncode == 0 and dotenv(repo)["RELAY_MODE"] == "shield"
    assert "${RELAY_MODE:?" in PROD["services"]["relay"]["environment"]["RELAY_MODE"], "who starts Compose without the script is asked too"
    text = PS1.decode("utf-8")
    assert "Choose: write RELAY_MODE=strict or RELAY_MODE=shield" in text and 'Env-Set "RELAY_MODE" "strict"' in text


@pytest.mark.parametrize(("profile", "zones"), [("production", "deploy/production/zones.yaml"), ("lab", "lab/zones.yaml")])
def test_the_relay_can_read_its_zones_as_a_user_of_its_own(repo_copy, profile, zones):
    """The script's own umask made the file private, and so does a strict umask at `git clone`. On Linux the relay would not start."""
    repo, env, _ = repo_copy
    for _ in range(2):   # the second time it is there already, as after an update
        assert install(repo, env, profile).returncode == 0
        assert stat.S_IMODE((repo / zones).stat().st_mode) & 0o444 == 0o444
        (repo / zones).chmod(0o600)
    assert stat.S_IMODE((repo / ".env").stat().st_mode) == 0o600


def test_install_refuses_while_the_other_profile_runs(repo_copy):
    repo, env, log = repo_copy
    _exe(Path(env["PATH"].split(os.pathsep)[0]) / "docker",
         f'echo "docker $*" >> {log}\n[ "$1" = version ] && echo 29.6.2\n[ "$1" = ps ] && echo abc123\nexit 0\n')
    out = install(repo, env, "production")
    assert out.returncode != 0 and "the other installation" in out.stderr
    assert "compose up" not in log.read_text()


@pytest.mark.parametrize("version", ["27.5.1", "", "none"])
def test_install_refuses_a_docker_that_leaves_this_machine_open_to_the_agents(repo_copy, version):
    repo, env, log = repo_copy
    _exe(Path(env["PATH"].split(os.pathsep)[0]) / "docker", f'echo "docker $*" >> {log}\n[ "$1" = version ] && echo "{version}"\nexit 0\n')
    out = install(repo, env, "production")
    assert out.returncode != 0 and "Docker Engine 28 or newer" in out.stderr
    assert "compose up" not in log.read_text() and not (repo / ".env").exists()


def test_unknown_profile_is_rejected(repo_copy):
    repo, env, _ = repo_copy
    assert install(repo, env, "live").returncode == 2


def test_tunnel_forwards_only_loopback_ports(repo_copy):
    repo, env, log = repo_copy
    run = subprocess.run(["bash", str(repo / "deploy" / "connect.sh"), "user@server"], env=env,
                         capture_output=True, text=True, timeout=30)
    assert run.returncode == 0, run.stderr
    line = log.read_text().strip()
    assert "-L 8000:127.0.0.1:8000 -L 8081:127.0.0.1:8081 -L 8082:127.0.0.1:8082 user@server" in line
    assert "ExitOnForwardFailure=yes" in line


def test_tunnel_production_forwards_only_the_panel_and_ports_can_move(repo_copy):
    repo, env, log = repo_copy
    subprocess.run(["bash", str(repo / "deploy" / "connect.sh"), "server", "production"],
                   env={**env, "LOCAL_PANEL": "18000"}, capture_output=True, text=True, timeout=30, check=True)
    line = log.read_text()
    assert "-L 18000:127.0.0.1:8000" in line and "8081" not in line and "8082" not in line
    subprocess.run(["bash", str(repo / "deploy" / "connect.sh"), "server", "production"],
                   env={**env, "PANEL_PORT": "9000"}, capture_output=True, text=True, timeout=30, check=True)
    assert "-L 9000:127.0.0.1:9000" in log.read_text()   # the port .env gives the panel on the server


@pytest.mark.skipif(shutil.which("shellcheck") is None, reason="shellcheck is not installed")
@pytest.mark.parametrize("script", ["agentflick.sh", "connect.sh"])
def test_scripts_pass_shellcheck(script):
    subprocess.run(["shellcheck", str(DEPLOY / script)], check=True)


def test_local_agent_overlay_opens_the_relay_only_on_loopback():
    overlay = yaml.safe_load((DEPLOY / "local-agent.yml").read_text(encoding="utf-8"))
    relay = overlay["services"]["relay"]
    assert set(overlay["services"]) == {"relay"}
    assert all(str(p).startswith("127.0.0.1:") for p in relay["ports"])
    assert "relay.local" in relay["environment"]["RELAY_LISTEN_HOSTS"].split(",")


# --- Windows: agentflick.ps1 / agentflick.cmd (static checks only on a non-Windows machine) ----------------------

PS1 = (DEPLOY / "agentflick.ps1").read_bytes()
CMD = (DEPLOY / "agentflick.cmd").read_bytes()


def test_ps1_has_utf8_bom_for_windows_powershell_51():
    assert PS1.startswith(b"\xef\xbb\xbf")


def test_cmd_uses_crlf_and_bypasses_policy_for_this_run_only():
    assert b"\r\n" in CMD and b"\n" not in CMD.replace(b"\r\n", b"")
    assert b"-ExecutionPolicy Bypass" in CMD and b"-File" in CMD


def test_ps1_generates_token_securely_and_never_prints_it():
    text = PS1.decode("utf-8")
    assert "RandomNumberGenerator" in text
    for line in text.splitlines():
        if line.lstrip().startswith(("Write-Host", "Info ", "Ok ")):
            assert "Env-Get" not in line and "New-Key" not in line and "$value" not in line


def test_ps1_writes_env_without_bom_and_starts_compose():
    text = PS1.decode("utf-8")
    assert "UTF8Encoding $false" in text
    assert "docker compose up --build -d --wait" in text
    code = "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#"))
    assert "Out-File" not in code and "Set-Content" not in code


def test_ps1_asks_for_the_same_docker_as_the_shell_script():
    assert "-lt 28)" in PS1.decode("utf-8") and "-ge 28 ]" in (DEPLOY / "agentflick.sh").read_text(encoding="utf-8")


def test_gitattributes_keeps_scripts_runnable():
    attrs = (ROOT / ".gitattributes").read_text(encoding="utf-8")
    assert "*.cmd" in attrs and "eol=crlf" in attrs
    assert "*.sh" in attrs or "eol=lf" in attrs


def test_cmd_starts_a_script_that_exists():
    name = CMD.decode().split("%~dp0")[1].split('"')[0]
    assert (DEPLOY / name).is_file()


# --- Substrate gateway image ------------------------------------------------------------------------------

def test_everything_the_substrate_image_copies_is_sent_to_the_build():
    """The .dockerignore starts with `*`: a file that is copied but not listed there breaks the build, and nothing else notices."""
    copied = [line.split()[1] for line in (DEPLOY / "substrate/Dockerfile").read_text().splitlines() if line.startswith("COPY ")]
    sent = {line[1:] for line in (DEPLOY / "substrate/Dockerfile.dockerignore").read_text().splitlines() if line.startswith("!")}
    assert copied and all((ROOT / path).exists() for path in copied)
    assert {path for path in copied if not path.startswith("agentflick/")} == sent   # what lies below `agentflick` is sent with it


def test_every_augment_scenario_is_in_the_table():
    import importlib.util
    spec = importlib.util.spec_from_file_location("run_augment", DEPLOY / "substrate/augment/run-augment-scenarios.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    written = {name for name, f in vars(module).items() if callable(f) and getattr(f, "__code__", None) and f.__code__.co_varnames[:1] == ("mode",)}
    assert written == {f.__name__ for _, _, f in module.SCENARIOS if f.__module__ == module.__name__} and len(module.SCENARIOS) == 15


def test_the_extproc_manifest_names_what_the_service_reads():
    """Variables the manifest sets must be the ones the program reads, or the pod starts and then fails on a KeyError."""
    import re
    manifest = (DEPLOY / "substrate/augment/extproc.yaml").read_text()
    code = (ROOT / "agentflick/substrate/extproc.py").read_text()
    needed = set(re.findall(r'env\["([A-Z_]+)"\]', code))
    assert needed <= set(re.findall(r"name: ([A-Z_]+)", manifest))


def test_every_cluster_scenario_is_in_the_table():
    """run-scenarios.py needs a cluster; here it only has to load, and no scenario may be written but never run."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("run_scenarios", DEPLOY / "substrate/scenarios/run-scenarios.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    written = {name for name, f in vars(module).items() if callable(f) and getattr(f, "__code__", None) and f.__code__.co_varnames[:1] == ("mode",)}
    assert written == {f.__name__ for _, _, f in module.SCENARIOS} and len(module.SCENARIOS) == 24


@pytest.mark.parametrize("name", ["pep.yaml", "augment/extproc.yaml"])
def test_substrate_manifests_take_the_zones_from_a_required_config_map(name):
    """The image carries the lab's zones: a manifest that fell back to them would guard none of the user's hosts, silently."""
    docs = yaml.safe_load_all((DEPLOY / "substrate" / name).read_text())
    pod = next(d for d in docs if d["kind"] == "StatefulSet")["spec"]["template"]["spec"]
    volume = next(v["configMap"] for v in pod["volumes"] if v["name"] == "zones")
    assert volume == {"name": "agentflick-zones"}  # not optional
    box = pod["containers"][0]
    mount = next(m["mountPath"] for m in box["volumeMounts"] if m["name"] == "zones")
    assert {"name": "RELAY_ZONES", "value": f"{mount}/zones.yaml"} in box["env"]


def container(name: str) -> tuple[dict, dict]:
    """(pod spec, its container) of a Substrate manifest."""
    docs = yaml.safe_load_all((DEPLOY / "substrate" / name).read_text(encoding="utf-8"))
    spec = next(d for d in docs if d and d["kind"] == "StatefulSet")["spec"]["template"]["spec"]
    return spec, spec["containers"][0]


def test_an_install_checks_the_addresses_of_outside_names():
    """The configuration in the images has the lab's setting, because the lab's outside world has private addresses too. Left like that, whoever
    owns the DNS of a listed outside name could point it at an internal service."""
    assert PROD["services"]["relay"]["environment"]["RELAY_DENY_PRIVATE_OUTSIDE"] == "${RELAY_DENY_PRIVATE_OUTSIDE:-true}"
    env = {e["name"]: e.get("value") for e in container("pep.yaml")[1]["env"]}
    assert env["RELAY_DENY_PRIVATE_OUTSIDE"] == "true"
    assert "RELAY_DENY_PRIVATE_OUTSIDE=false" in (DEPLOY / "substrate" / "run-kind-demo.sh").read_text(encoding="utf-8")


@pytest.mark.parametrize("name", ["pep.yaml", "augment/extproc.yaml"])
def test_the_event_log_fits_into_the_memory_of_the_pod(name):
    spec, box = container(name)
    size = next(v for v in spec["volumes"] if v["name"] == "tmp")["emptyDir"]["sizeLimit"]
    log = yaml.safe_load((DEPLOY / "substrate" / "relay-config.yaml").read_text(encoding="utf-8"))["events_max_bytes"]
    assert 2 * log < int(size.removesuffix("Mi")) * 2**20   # the current file and the one before it
    assert box["resources"]["requests"]["memory"]           # without a request it is the first pod a full node throws out


@pytest.mark.parametrize("file", ["deploy/compose.yml", "docker-compose.yml"])
def test_a_panel_setting_from_the_docs_reaches_the_panel(file):
    """`.env` only fills in what the Compose file passes on. A setting that is missing there is ignored without a word."""
    docs = "".join((ROOT / "docs" / name).read_text(encoding="utf-8") for name in ("install.md", "architecture.md"))
    env = yaml.safe_load((ROOT / file).read_text(encoding="utf-8"))["services"]["panel"]["environment"]
    named = set(re.findall(r"\bPANEL_[A-Z_]+\b", docs)) - {"PANEL_PORT"}   # the published port; not for the container
    assert "PANEL_VIEW_AUTH" in named and named <= set(env)


@pytest.mark.parametrize("file", ["deploy/compose.yml", "docker-compose.yml"])
def test_hardened_reaches_the_relay(file):
    env = yaml.safe_load((ROOT / file).read_text(encoding="utf-8"))["services"]["relay"]["environment"]
    assert env["RELAY_HARDENED"] == "${RELAY_HARDENED:-false}" and env["RELAY_GATE_SOURCE_BUDGET"] == "${RELAY_GATE_SOURCE_BUDGET:-}"
