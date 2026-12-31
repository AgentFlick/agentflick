"""The Helm chart renders the same objects as the plain manifests: only the image, the mode and the address list differ."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from agentflick.relay.tool_door import tool_doors

DEPLOY = Path(__file__).resolve().parents[1]
CHART = DEPLOY / "helm" / "agentflick-substrate"
ZONES = DEPLOY / "zones.example.yaml"
RAW = {"replace": DEPLOY / "substrate" / "pep.yaml", "augment": DEPLOY / "substrate" / "augment" / "extproc.yaml"}

pytestmark = pytest.mark.skipif(not shutil.which("helm"), reason="helm is not installed (CI has it)")


def helm(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["helm", "template", "x", str(CHART), *args], capture_output=True, text=True)


def objects(text: str) -> dict[tuple[str, str, str], dict]:
    return {(d["kind"], d["metadata"].get("namespace", ""), d["metadata"]["name"]): d for d in yaml.safe_load_all(text) if d}


@pytest.mark.parametrize("way", ["replace", "augment"])
@pytest.mark.parametrize("mode", ["", "shield", "strict"])
def test_chart_equals_the_plain_manifests(way, mode):
    done = helm("--set", f"way={way},relayMode={mode},image.tag=t", "--set-file", f"zones={ZONES}")
    assert done.returncode == 0, done.stderr
    got, want = objects(done.stdout), objects(RAW[way].read_text(encoding="utf-8")) | objects((DEPLOY / "substrate" / "approvals.yaml").read_text(encoding="utf-8"))
    zones = got.pop(("ConfigMap", "ate-system", "agentflick-zones"))
    assert zones["data"]["zones.yaml"] == ZONES.read_text(encoding="utf-8")
    deploy, = (d for d in want.values() if d["kind"] == "StatefulSet")
    container = deploy["spec"]["template"]["spec"]["containers"][0]
    container["image"] = "ghcr.io/agentflick/agentflick-egress:t"
    shipped = next(e for e in container["env"] if e["name"] == "RELAY_MODE")
    assert shipped["value"] == "strict", "protection is what you get if you say nothing"
    shipped["value"] = mode or "strict"
    assert got == want


@pytest.mark.parametrize("way", ["replace", "augment"])
def test_one_gateway_or_two(way):
    for args, want in (([], 2), (["--set", "replicas=1"], 1)):
        pods, = (d for d in objects(helm("--set", f"way={way}", "--set-file", f"zones={ZONES}", *args).stdout).values() if d["kind"] == "StatefulSet")
        assert pods["spec"]["replicas"] == want
    assert "only one gateway can be at work" in helm("--set", f"way={way},replicas=3", "--set-file", f"zones={ZONES}").stderr


@pytest.mark.parametrize("way", ["replace", "augment"])
def test_clean_source_tags_reach_the_container(way):
    done = helm("--set", f"way={way}", "--set", "cleanSourceTags={a/base,b/*}", "--set-file", f"zones={ZONES}")
    deploy, = (d for d in objects(done.stdout).values() if d["kind"] == "StatefulSet")
    env = {e["name"]: e.get("value") for e in deploy["spec"]["template"]["spec"]["containers"][0]["env"]}
    assert env["CLEAN_SOURCE_TAGS"] == "a/base,b/*"


def test_fixed_pages_reach_the_container():
    done = helm("--set", "way=replace", "--set", "fixedPages={https://a.test/x?y=1,https://b.test/}", "--set-file", f"zones={ZONES}")
    deploy, = (d for d in objects(done.stdout).values() if d["kind"] == "StatefulSet")
    env = {e["name"]: e.get("value") for e in deploy["spec"]["template"]["spec"]["containers"][0]["env"]}
    assert env["FIXED_PAGES"] == "https://a.test/x?y=1 https://b.test/"


@pytest.mark.parametrize("switch, name", [("searchPages", "SEARCH_PAGES"), ("packagePages", "PACKAGE_PAGES")])
def test_the_switches_for_found_pages_reach_the_container(switch, name):
    for args, value in (([], "false"), (["--set", f"{switch}=true"], "true")):
        done = helm("--set", "way=replace", "--set-file", f"zones={ZONES}", *args)
        deploy, = (d for d in objects(done.stdout).values() if d["kind"] == "StatefulSet")
        env = {e["name"]: e.get("value") for e in deploy["spec"]["template"]["spec"]["containers"][0]["env"]}
        assert env[name] == value


@pytest.mark.parametrize("way", ["replace", "augment"])
def test_write_paths_reach_the_container(way):
    done = helm("--set", f"way={way}", "--set", "writePaths={https://a.test/x.git,https://b.test/y}", "--set-file", f"zones={ZONES}")
    deploy, = (d for d in objects(done.stdout).values() if d["kind"] == "StatefulSet")
    env = {e["name"]: e.get("value") for e in deploy["spec"]["template"]["spec"]["containers"][0]["env"]}
    assert env["WRITE_PATHS"] == "https://a.test/x.git https://b.test/y"


@pytest.mark.parametrize("way", ["replace", "augment"])
def test_the_reader_reaches_the_container(way):
    """One setting for both ways: https://reader..."""
    for args, value in (([], ""), (["--set", "split=https://reader.test/mcp"], "https://reader.test/mcp")):
        done = helm("--set", f"way={way}", "--set-file", f"zones={ZONES}", *args)
        deploy, = (d for d in objects(done.stdout).values() if d["kind"] == "StatefulSet")
        env = {e["name"]: e.get("value") for e in deploy["spec"]["template"]["spec"]["containers"][0]["env"]}
        assert env["SPLIT"] == value


def test_the_tools_reach_the_container(tmp_path):
    said = {"https://a.test/mcp": {"free": ["get_*"], "to": {"send": ["to", "cc"]}, "known": ["@example.com", "Zoë \"Z\" <z@b.test>"]}}
    (tmp_path / "v.yaml").write_text(yaml.safe_dump({"tools": said}), encoding="utf-8")
    done = helm("--set", "way=replace", "-f", str(tmp_path / "v.yaml"), "--set-file", f"zones={ZONES}")
    deploy, = (d for d in objects(done.stdout).values() if d["kind"] == "StatefulSet")
    env = {e["name"]: e.get("value") for e in deploy["spec"]["template"]["spec"]["containers"][0]["env"]}
    assert json.loads(env["TOOLS"]) == said and tool_doors(env["TOOLS"])["a.test"]["/mcp"].free == ("get_*",)


def test_an_installation_says_what_is_off(tmp_path):
    """`helm template` leaves the notes out, and Helm 3 wants a cluster even for a trial installation: here they are a value in a template of a copy."""
    chart = shutil.copytree(CHART, tmp_path / "chart")
    text = (chart / "templates" / "NOTES.txt").read_text(encoding="utf-8")
    (chart / "templates" / "notes.yaml").write_text('{{ define "notes" }}' + text + '{{ end }}notes: {{ include "notes" . | toJson }}\n', encoding="utf-8")

    def notes(*args, **tools):
        (tmp_path / "v.yaml").write_text(yaml.safe_dump({"tools": {name.replace("others", "*").replace("mine", "https://a.test/mcp"): said for name, said in tools.items()}}), encoding="utf-8")
        done = subprocess.run(["helm", "template", "x", str(chart), "--show-only", "templates/notes.yaml", "--set-file", f"zones={ZONES}", "-f", str(tmp_path / "v.yaml"), *args], capture_output=True, text=True)
        assert done.returncode == 0, done.stderr
        return yaml.safe_load(done.stdout)["notes"]
    plain = notes("--set", "way=replace,relayMode=strict")
    assert all(switch in plain for switch in ("searchPages=true", "packagePages=true", "relay.ctl tools"))
    all_on = "--set", "way=replace,relayMode=strict,searchPages=true,packagePages=true"
    on = notes(*all_on, mine={"free": ["get_*"], "watch": True})
    assert "Off" not in on and "Only watched: the tools of https://a.test/mcp" in on and "relay.ctl tools" not in on
    assert "servers that you have not named" in notes(*all_on, others={"watch": True}) and "Off:" in notes(*all_on, others={"free": ["*"]}, mine={"free": ["get_*"]})
    assert "relayMode=strict" in notes("--set", "way=replace,relayMode=shield") and "Off in this way" in notes("--set", "way=augment")
    asks = [notes("--set", f"way={way},relayMode={mode},split=https://reader.test/mcp") for way in ("replace", "augment") for mode in ("strict", "shield")]
    assert ["Not in this trial" in text for text in asks] == [False, True] * 2 and all("Split: an agent asks https://reader.test/mcp" in text for text in asks) and "Split:" not in plain
    split = "--set", "split=https://reader.test/mcp"
    assert "Split" not in plain and "asks https://reader.test/mcp" in notes(*all_on, *split) and "--check" not in notes(*all_on, *split) and "--check" in notes("--set", "way=augment", *split)
    # `split` alone saves no question: an agent that connects to its mail server counts as having read, until the owner says `reads` of that server
    alone, reader, mail = "No server in `tools` has `reads`", {"https://reader.test/mcp": {"only": {"ask_number": "number"}, "reads": {}}}, {"mine": {"to": {"send_email": ["to"]}, "reads": {}}}
    assert all(alone in notes(*all_on, *split, **tools) for tools in ({}, reader, {"mine": {"free": ["get_*"]}}))
    assert not any(alone in text for text in (plain, notes(*all_on, *split, **mail), notes("--set", "way=augment", *split))) and "shared_store" in notes("--set", "way=augment", *split)


def test_worker_namespaces_get_the_policy():
    done = helm("--set", "way=replace,workerNamespaces={a,b}", "--set-file", f"zones={ZONES}")
    got = objects(done.stdout)
    want = yaml.safe_load((DEPLOY / "substrate" / "worker-egress.yaml").read_text(encoding="utf-8"))
    for ns in ("a", "b"):
        assert got[("NetworkPolicy", ns, "agentflick-egress")]["spec"] == want["spec"]


@pytest.mark.parametrize("args", [
    ["--set-file", f"zones={ZONES}"],                                                  # no way chosen
    ["--set", "way=replace"],                                                          # no address list
    ["--set", "way=replace,relayMode=off", "--set-file", f"zones={ZONES}"],            # would run without protection
    ["--set", "way=augment,workerNamespaces={a}", "--set-file", f"zones={ZONES}"],
    ["--set", "way=augment,fixedPages={https://a.test/}", "--set-file", f"zones={ZONES}"],   # ext_proc cannot write the request
    ["--set", "way=augment,searchPages=true", "--set-file", f"zones={ZONES}"],         # nor read the provider's answers
    ["--set", "way=replace,searchPages=yes", "--set-file", f"zones={ZONES}"],
    ["--set", "way=augment,packagePages=true", "--set-file", f"zones={ZONES}"],        # nor a registry's
    ["--set", "way=replace,packagePages=yes", "--set-file", f"zones={ZONES}"],
    ["--set", "way=augment", "--set-json", 'tools={"https://a.test/mcp": {}}', "--set-file", f"zones={ZONES}"],   # it never sees a body
    ["--set", "way=replace,denyPrivateOutside=no-thanks", "--set-file", f"zones={ZONES}"],
])
def test_incomplete_values_are_refused(args):
    assert helm(*args).returncode != 0


def test_private_addresses_of_outside_names_can_be_allowed():
    done = helm("--set", "way=replace,denyPrivateOutside=false", "--set-file", f"zones={ZONES}")
    deploy, = (d for d in objects(done.stdout).values() if d["kind"] == "StatefulSet")
    env = {e["name"]: e.get("value") for e in deploy["spec"]["template"]["spec"]["containers"][0]["env"]}
    assert env["RELAY_DENY_PRIVATE_OUTSIDE"] == "false"


@pytest.mark.parametrize("way", ["replace", "augment"])
def test_hardened_reaches_the_pod(way):
    for args, value in (([], "false"), (["--set", "hardened=true"], "true")):
        done = helm("--set", f"way={way}", "--set-file", f"zones={ZONES}", *args)
        deploy, = (d for d in objects(done.stdout).values() if d["kind"] == "StatefulSet")
        env = {e["name"]: e.get("value") for e in deploy["spec"]["template"]["spec"]["containers"][0]["env"]}
        assert env["RELAY_HARDENED"] == value


@pytest.mark.parametrize("way", ["replace", "augment"])
def test_the_resources_reach_the_pod(way):
    """Many clusters take no pod without a memory limit."""
    done = helm("--set", f"way={way},resources.limits.memory=1Gi,resources.requests.cpu=2", "--set-file", f"zones={ZONES}")
    pods, = (d for d in objects(done.stdout).values() if d["kind"] == "StatefulSet")
    assert pods["spec"]["template"]["spec"]["containers"][0]["resources"] == {"requests": {"cpu": 2, "memory": "256Mi"}, "limits": {"memory": "1Gi"}}
    done = helm("--set", f"way={way},resources=null", "--set-file", f"zones={ZONES}")
    pods, = (d for d in objects(done.stdout).values() if d["kind"] == "StatefulSet")
    assert pods["spec"]["template"]["spec"]["containers"][0]["resources"] == {"requests": {"cpu": "100m", "memory": "256Mi"}}, "an update with --reuse-values from a version without it"


@pytest.mark.parametrize("way", ["replace", "augment"])
def test_the_source_budget_reaches_the_pod(way, tmp_path):
    (tmp_path / "v.yaml").write_text("sourceBudgetBytes: 10485760\n")          # Helm reads it as 1.048576e+07
    for args, value in (([], ""), (["--set", "sourceBudgetBytes=0"], "0"), (["-f", str(tmp_path / "v.yaml")], "10485760")):
        done = helm("--set", f"way={way}", "--set-file", f"zones={ZONES}", *args)
        deploy, = (d for d in objects(done.stdout).values() if d["kind"] == "StatefulSet")
        env = {e["name"]: e.get("value") for e in deploy["spec"]["template"]["spec"]["containers"][0]["env"]}
        assert env["RELAY_GATE_SOURCE_BUDGET"] == value
    assert helm("--set", f"way={way},sourceBudgetBytes=1MB", "--set-file", f"zones={ZONES}").returncode != 0
