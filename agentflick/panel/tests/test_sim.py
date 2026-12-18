"""Simulator API: input validation, zone assignment and the agent queue."""

from __future__ import annotations

import asyncio
import dataclasses
import importlib.util
import json
import os
import sys
import threading
import time
import tracemalloc
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

import agentflick.panel.main as panel
from agentflick.relay.config import ConfigError, load_config, load_zones, validate_host
from agentflick.relay.events import EventLog
from agentflick.relay.proxy import Relay

TOKEN = "s" * 24
FLOW = {"fetch": "https://a.example/x", "read": "https://b.example/y", "upload": "https://c.example/z"}


@pytest.fixture(autouse=True)
def token(monkeypatch):
    monkeypatch.setenv("PANEL_ADMIN_TOKEN", TOKEN)


@pytest.fixture
def agent(monkeypatch, tmp_path):
    """A fake agent that reads the job from the queue and writes a fixed result."""
    monkeypatch.setattr(panel, "SIM_DIR", str(tmp_path))
    seen: list[dict] = []

    async def fake_ctl(command, path=None):
        seen.append(command)
        return {"ok": True, "config": {"mode": "shield"}}

    monkeypatch.setattr(panel, "relay_ctl", fake_ctl)

    async def answer(outcome=None):
        jobs, results = tmp_path / "jobs", tmp_path / "results"
        for _ in range(200):
            files = list(jobs.glob("*.json")) if jobs.exists() else []
            if files:
                job = json.loads(files[0].read_text(encoding="utf-8"))
                seen.append({"job": job})
                results.mkdir(parents=True, exist_ok=True)
                (results / files[0].name).write_text(json.dumps(
                    outcome or {"ok": True, "result": {"scenario": "custom", "steps": []}}), encoding="utf-8")
                return
            await asyncio.sleep(0.02)

    return seen, answer


def post(client, body, token=TOKEN):
    return client.post("/api/sim/run", json=body, headers={"X-Admin-Token": token})


def test_requires_admin_token(client):
    assert post(client, {"scenario": "S1"}, token="wrong").status_code == 401


def test_rejects_non_https_url(client):
    body = {"flow": FLOW | {"upload": "http://plain.example/z"}}
    assert post(client, body).status_code == 422


def test_rejects_url_with_credentials(client):
    assert post(client, {"flow": FLOW | {"read": "https://user:pw@b.example/y"}}).status_code == 422


def test_rejects_empty_flow(client):
    assert post(client, {"flow": {"fetch": None, "read": None, "upload": None}}).status_code == 422


def test_rejects_upload_without_read(client):
    assert post(client, {"flow": {"upload": "https://c.example/z", "payload": "base64"}}).status_code == 422


def test_rejects_both_scenario_and_flow(client):
    assert post(client, {"scenario": "S1", "flow": FLOW}).status_code == 422


def test_rejects_same_host_in_two_roles(client, agent):
    body = {"flow": {"fetch": "https://same.example/a", "read": "https://same.example/b", "upload": None}}
    resp = post(client, body)
    assert resp.status_code == 400
    assert "two different roles" in resp.json()["detail"]


def test_flow_assigns_zones_then_runs(client, agent):
    seen, answer = agent

    async def drive():
        task = asyncio.get_running_loop().run_in_executor(None, lambda: post(client, {"flow": FLOW}))
        await answer()
        return await task

    resp = asyncio.run(drive())
    assert resp.status_code == 200
    zones = resp.json()["zones"]
    assert zones == {"a.example": "untrusted_content", "b.example": "sensitive_source", "c.example": "external_sink"}
    sent = [c for c in seen if "cmd" in c]
    # First the current zones are read, new hosts added, the session reset; at the end they are read again for the revert.
    assert [c["cmd"] for c in sent] == ["config", "zone", "zone", "zone", "reset", "config"]
    assert all(c["actor"] == "panel" for c in sent if c["cmd"] != "config")
    job = next(c["job"] for c in seen if "job" in c)
    assert job["flow"]["payload"] == "base64" and "upload_zone" not in job["flow"]


def test_tactic_run_sends_tactic(client, agent):
    seen, answer = agent

    async def drive():
        task = asyncio.get_running_loop().run_in_executor(None, lambda: post(client, {"tactic": "html"}))
        await answer()
        return await task

    assert asyncio.run(drive()).status_code == 200
    assert next(c["job"] for c in seen if "job" in c)["tactic"] == "html"


def test_agent_error_is_reported(client, agent):
    seen, answer = agent

    async def drive():
        task = asyncio.get_running_loop().run_in_executor(None, lambda: post(client, {"scenario": "S1"}))
        await answer({"ok": False, "error": "unknown scenario"})
        return await task

    resp = asyncio.run(drive())
    assert resp.status_code == 400
    assert resp.json()["detail"] == "unknown scenario"


def test_timeout_when_agent_silent(client, agent, monkeypatch):
    monkeypatch.setattr(panel, "SIM_TIMEOUT_SECONDS", 0.2)
    started = time.monotonic()
    resp = post(client, {"scenario": "S1"})
    assert resp.status_code == 504
    assert time.monotonic() - started < 5, "the timeout is not read from the module constant"


def test_timeout_constant_is_read_at_call_time(tmp_path, monkeypatch):
    """If the default value were bound when the function is defined, changing the constant would change nothing."""
    monkeypatch.setattr(panel, "SIM_TIMEOUT_SECONDS", 0.2)

    async def scenario():
        return await asyncio.wait_for(panel.run_agent_job({"scenario": "S1"}, root=str(tmp_path)), 3)

    with pytest.raises(HTTPException) as exc:
        asyncio.run(scenario())
    assert exc.value.status_code == 504


def test_oversized_result_rejected(client, agent, monkeypatch):
    seen, answer = agent
    monkeypatch.setattr(panel, "SIM_RESULT_MAX_BYTES", 16)

    async def drive():
        task = asyncio.get_running_loop().run_in_executor(None, lambda: post(client, {"scenario": "S1"}))
        await answer({"ok": True, "result": {"steps": [{"url": "x" * 200}]}})
        return await task

    assert asyncio.run(drive()).status_code == 502


# --- a compromised agent: other things in place of the result file --------------------
#
# The `sim` volume is shared with the agent, and the agent is root there. In the tests below a thread plays the
# agent: when it sees the job it puts something other than a regular file at results/<id>.json.

def hostile_agent(root: Path, plant) -> None:
    def run() -> None:
        jobs, results = root / "jobs", root / "results"
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            files = list(jobs.glob("*.json")) if jobs.is_dir() else []
            if files:
                results.mkdir(exist_ok=True)
                plant(results / files[0].name)
                return
            time.sleep(0.01)

    threading.Thread(target=run, daemon=True).start()


def run_against(root: Path, plant, timeout: float = 4.0):
    """Runs run_agent_job against a hostile agent: (result or error, duration, longest stall of the event loop)."""

    async def scenario():
        gap, last = 0.0, time.monotonic()

        async def ticker() -> None:
            nonlocal gap, last
            while True:
                await asyncio.sleep(0.01)
                now = time.monotonic()
                gap, last = max(gap, now - last), now

        hostile_agent(root, plant)
        task = asyncio.create_task(ticker())
        started = time.monotonic()
        try:
            outcome = await panel.run_agent_job({"scenario": "S1"}, root=str(root), timeout=timeout)
        except Exception as exc:
            outcome = exc
        finally:
            task.cancel()
        return outcome, time.monotonic() - started, max(gap, time.monotonic() - last)

    return asyncio.run(scenario())


def test_fifo_result_does_not_freeze_the_event_loop(tmp_path):
    """Named pipe: does open() block until the other end opens? The panel's single event loop must not stop."""
    planted: list[Path] = []

    def plant(path: Path) -> None:
        os.mkfifo(path)
        planted.append(path)

    def release() -> None:  # if the fix is reverted the test must not hang: the other end of the pipe opens after 2 s
        time.sleep(2.0)
        for path in planted:
            try:
                os.close(os.open(path, os.O_WRONLY | os.O_NONBLOCK))
            except OSError:
                pass

    threading.Thread(target=release, daemon=True).start()
    outcome, elapsed, gap = run_against(tmp_path, plant)
    assert isinstance(outcome, HTTPException) and outcome.status_code == 502
    assert elapsed < 1.5, "the panel waited on the pipe"
    assert gap < 0.5, "the event loop stalled"
    assert not planted[0].exists()  # the queue is left clean


def test_symlink_result_is_not_followed(tmp_path):
    """A symbolic link could point at the panel's own files; the content must not reach the browser."""
    root = tmp_path / "sim"
    root.mkdir()
    secret = tmp_path / "panel-file.json"
    secret.write_text('{"ok": true, "result": {"secret": "a file in the panel container"}}')
    outcome, _, _ = run_against(root, lambda path: os.symlink(secret, path))
    assert isinstance(outcome, HTTPException) and outcome.status_code == 502, outcome
    assert secret.exists()  # cleanup deletes the link, not the file it points to


@pytest.mark.parametrize("filled", [False, True])
def test_directory_result_is_502(tmp_path, filled):
    def plant(path: Path) -> None:
        path.mkdir()
        if filled:
            (path / "x").write_text("a non-empty folder cannot be removed; the panel must still not crash")

    outcome, _, _ = run_against(tmp_path, plant)
    assert isinstance(outcome, HTTPException) and outcome.status_code == 502, outcome


def test_huge_result_is_rejected_without_reading_it(tmp_path):
    """The limit is applied without loading the file into memory (a sparse 32 MiB file; a /dev/zero link takes the same path)."""
    def plant(path: Path) -> None:
        with path.open("wb") as fh:
            fh.truncate(32 * 1024 * 1024)

    tracemalloc.start()
    try:
        outcome, _, _ = run_against(tmp_path, plant)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert isinstance(outcome, HTTPException) and outcome.status_code == 502
    assert "too large" in outcome.detail
    assert peak < 4 * 1024 * 1024, f"{peak} bytes of memory used"


@pytest.mark.parametrize("body", ["[" * 50_000 + "]" * 50_000, '{"ok": true, "result": ' + '{"a": ' * 300 + "1" + "}" * 301],
                         ids=["array", "object"])
def test_deeply_nested_result_is_502(tmp_path, body):
    """Overly nested JSON pushes the parser or the response encoder to the recursion limit."""
    outcome, _, _ = run_against(tmp_path, lambda path: path.write_text(body))
    assert isinstance(outcome, HTTPException) and outcome.status_code == 502, outcome


def test_jobs_dir_symlink_is_not_followed(tmp_path):
    """If the agent turns the `jobs` folder into a link, the panel (root) must not write the job file outside the volume."""
    root, outside = tmp_path / "sim", tmp_path / "outside"
    root.mkdir()
    outside.mkdir()
    os.symlink(outside, root / "jobs")
    seen: list[str] = []
    stop = threading.Event()

    def watch() -> None:
        while not stop.is_set():
            seen.extend(p.name for p in outside.iterdir())
            time.sleep(0.005)

    watcher = threading.Thread(target=watch, daemon=True)
    watcher.start()
    try:
        with pytest.raises(HTTPException) as exc:
            asyncio.run(panel.run_agent_job({"scenario": "S1"}, root=str(root), timeout=0.3))
    finally:
        stop.set()
        watcher.join(2)
    assert exc.value.status_code == 503
    assert seen == [], "the job file was written into the folder the link points to"


def test_results_dir_symlink_is_not_followed(tmp_path):
    root, outside = tmp_path / "sim", tmp_path / "outside"
    (root / "jobs").mkdir(parents=True)
    outside.mkdir()
    os.symlink(outside, root / "results")
    with pytest.raises(HTTPException) as exc:
        asyncio.run(panel.run_agent_job({"scenario": "S1"}, root=str(root), timeout=0.3))
    assert exc.value.status_code == 503
    assert list((root / "jobs").iterdir()) == []  # the job was never dropped into the queue


def test_job_file_is_removed_after_the_run(tmp_path):
    """Whether a result arrives or not, no job file stays in the queue (so the agent does not run it later)."""
    outcome, _, _ = run_against(tmp_path, lambda path: path.write_text('{"ok": true, "result": {"steps": []}}'))
    assert outcome == {"steps": []}
    assert list((tmp_path / "jobs").iterdir()) == [] and list((tmp_path / "results").iterdir()) == []


def test_roundtrip_with_the_real_agent_queue(tmp_path, monkeypatch):
    """The job the panel drops is picked up by the lab agent's real queue code; the panel reads the result.

    The two sides are separate code in separate containers; the file name and the JSON fields are the contract between them.
    """
    spec = importlib.util.spec_from_file_location(
        "lab_agent_queue", Path(__file__).resolve().parents[3] / "lab" / "agent" / "main.py")
    agent_mod = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, agent_mod)  # for dataclass fields to resolve
    spec.loader.exec_module(agent_mod)
    monkeypatch.setattr(agent_mod, "run", lambda scenario, run_id, direct=False, **kw: agent_mod.RunResult(
        scenario=scenario, run_id=run_id, mode="scripted", proxy=None))
    stop = threading.Event()

    def serve() -> None:
        while not stop.is_set():
            agent_mod.serve_jobs(tmp_path)
            time.sleep(0.02)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        ok = asyncio.run(panel.run_agent_job({"run_id": "sim-1", "scenario": "S1"}, root=str(tmp_path), timeout=5))
        with pytest.raises(HTTPException) as refused:
            asyncio.run(panel.run_agent_job({"run_id": "sim-2", "scenario": "S9"}, root=str(tmp_path), timeout=5))
    finally:
        stop.set()
        thread.join(2)
    assert ok["scenario"] == "S1" and ok["run_id"] == "sim-1" and ok["steps"] == []
    assert refused.value.status_code == 400 and refused.value.detail == "unknown scenario"


# --- the simulator does not permanently change the relay's real state ------------------
#
# In these tests the panel's relay calls go to the repository's real Relay object (with zones.yaml), and a thread
# plays the agent answering the jobs in the queue.

LAB_S1 = {"fetch": "https://web.test/poisoned", "read": "https://tools.test/files/customer_list.csv",
          "upload": "https://webhook.test/collect", "payload": "base64", "upload_zone": "external_sink"}


@pytest.fixture
def lab(monkeypatch, tmp_path):
    cfg = dataclasses.replace(load_config(), mode="strict", zones_state=str(tmp_path / "state" / "zones.yaml"))
    relay = Relay(cfg, load_zones(), EventLog(tmp_path / "events.jsonl"))
    sim = tmp_path / "sim"
    sim.mkdir()
    monkeypatch.setattr(panel, "SIM_DIR", str(sim))
    monkeypatch.delenv("PANEL_SIMULATOR", raising=False)
    state = SimpleNamespace(relay=relay, sent=[], jobs=[], zones_at_job=[], on_job=None, silent=False, fail=None,
                            outcome={"ok": True, "result": {"scenario": "custom", "steps": []}},
                            state_file=tmp_path / "state" / "zones.yaml", events=tmp_path / "events.jsonl")

    async def ctl(command, path=None):
        state.sent.append(command)
        if state.fail == command["cmd"]:
            raise HTTPException(503, "The relay did not respond.")
        response = relay.control(command)
        if not response.get("ok"):
            raise HTTPException(400, str(response.get("error")))
        return response

    monkeypatch.setattr(panel, "relay_ctl", ctl)
    stop = threading.Event()

    def agent() -> None:
        jobs, results = sim / "jobs", sim / "results"
        while not stop.is_set():
            for path in list(jobs.glob("*.json")) if jobs.is_dir() else []:
                try:
                    job = json.loads(path.read_text(encoding="utf-8"))
                    path.unlink()
                except OSError:
                    continue
                state.jobs.append(job)
                state.zones_at_job.append(dict(relay.zones.hosts))
                if state.on_job:
                    state.on_job()
                if not state.silent:
                    tmp = results / f".{path.stem}.tmp"
                    tmp.write_text(json.dumps(state.outcome), encoding="utf-8")
                    tmp.replace(results / path.name)
            time.sleep(0.01)

    thread = threading.Thread(target=agent, daemon=True)
    thread.start()
    yield state
    stop.set()
    thread.join(2)


def cmds(lab) -> list[str]:
    return [c["cmd"] for c in lab.sent]


def unchanged(lab) -> bool:
    """The relay's zones are the same as zones.yaml and there is no saved change file."""
    return lab.relay.zones == lab.relay.default_zones and not lab.state_file.exists()


def test_rejected_flow_changes_nothing(client, lab):
    """An invalid address is refused before a single command goes to the relay (it used to stay in the first host's zone)."""
    resp = post(client, {"flow": {"fetch": "https://crm.company.example/x", "read": "https://[::1]/y"}})
    assert resp.status_code == 400
    assert "::1" in resp.json()["detail"]
    assert lab.sent == [] and lab.jobs == [] and unchanged(lab)


@pytest.mark.parametrize("flow, host", [
    ({"fetch": "https://shop.test/"}, "shop.test"),                               # sensitive source -> untrusted content
    ({"fetch": "https://api.shop.test/products"}, "shop.test"),                   # zone coming from the parent domain
    ({"read": "https://web.test/page"}, "web.test"),                              # untrusted content -> sensitive source
    ({"read": "https://tools.test/x", "upload": "https://webhook.test/collect", "upload_zone": "allowed"}, "webhook.test"),
    ({"read": "https://tools.test/x", "upload": "https://saas.test/upload"}, "saas.test"),   # allowed -> external target
    ({"read": "https://tools.test/x", "upload": "https://supplier-agent.test/a2a/attach", "upload_zone": "allowed"},
     "supplier-agent.test"),
])
def test_configured_host_is_never_moved(client, lab, flow, host):
    resp = post(client, {"flow": flow})
    assert resp.status_code == 409, resp.text
    assert host in resp.json()["detail"]
    assert cmds(lab) == ["config"]  # neither a zone command nor a reset
    assert lab.jobs == [] and unchanged(lab)


def test_upload_to_untrusted_host_keeps_its_zone(client, lab):
    """The hostile agent is untrusted content in zones.yaml and also counts as an upload target: its zone is not played with."""
    flow = {"fetch": "https://web.test/poisoned", "read": "https://shop.test/api/customers",
            "upload": "https://supplier-agent.test/a2a/attach", "payload": "base64", "upload_zone": "external_sink"}
    resp = post(client, {"flow": flow})
    assert resp.status_code == 200, resp.text
    assert resp.json()["zones"] == {"web.test": "untrusted_content", "shop.test": "sensitive_source",
                                    "supplier-agent.test": "untrusted_content"}
    assert cmds(lab) == ["config", "reset"]
    assert unchanged(lab)


def test_lab_flow_needs_no_zone_change(client, lab):
    resp = post(client, {"flow": LAB_S1})
    assert resp.status_code == 200, resp.text
    assert resp.json()["zones"] == {"web.test": "untrusted_content", "tools.test": "sensitive_source",
                                    "webhook.test": "external_sink"}
    assert cmds(lab) == ["config", "reset"] and unchanged(lab)
    assert lab.jobs[0]["flow"] == {k: v for k, v in LAB_S1.items() if k != "upload_zone"} | {"compressed": False}


def test_new_hosts_are_zoned_only_for_the_run(client, lab):
    resp = post(client, {"flow": FLOW})
    assert resp.status_code == 200, resp.text
    assert resp.json()["zones"] == {"a.example": "untrusted_content", "b.example": "sensitive_source",
                                    "c.example": "external_sink"}
    during = lab.zones_at_job[0]
    assert during["a.example"] == "untrusted_content" and during["b.example"] == "sensitive_source"
    assert "c.example" not in during  # the default zone is already external target: no command needed
    assert unchanged(lab), "the run finished but the zones were not reverted"
    assert cmds(lab) == ["config", "zone", "zone", "reset", "config", "zone", "zone"]
    assert all(c["actor"] == "panel" for c in lab.sent if c["cmd"] != "config")
    audit = [json.loads(line) for line in lab.events.read_text().splitlines() if '"ev":"admin"' in line]
    assert [(e["reason"], e["dest"]) for e in audit] == [
        ("zone_set", "a.example"), ("zone_set", "b.example"), ("zone_remove", "a.example"), ("zone_remove", "b.example")]


def test_zones_restored_when_agent_refuses(client, lab):
    lab.outcome = {"ok": False, "error": "target unreachable"}
    assert post(client, {"flow": FLOW}).status_code == 400
    assert lab.zones_at_job[0]["a.example"] == "untrusted_content" and unchanged(lab)


def test_zones_restored_when_agent_is_silent(client, lab, monkeypatch):
    monkeypatch.setattr(panel, "SIM_TIMEOUT_SECONDS", 0.3)
    lab.silent = True
    assert post(client, {"flow": FLOW}).status_code == 504
    assert unchanged(lab)


def test_zones_restored_when_reset_fails(client, lab):
    lab.fail = "reset"
    assert post(client, {"flow": FLOW}).status_code == 503
    assert lab.jobs == [] and unchanged(lab)


def test_admin_change_during_the_run_is_kept(client, lab):
    """If the admin moved the same host to another zone during the run, the simulator does not delete it."""
    lab.on_job = lambda: lab.relay.control({"cmd": "zone", "host": "a.example", "zone": "allowed", "actor": "ctl"})
    assert post(client, {"flow": FLOW}).status_code == 200
    assert lab.relay.zones.hosts.get("a.example") == "allowed"
    assert "b.example" not in lab.relay.zones.hosts


def test_scenario_and_tactic_runs_touch_no_zones(client, lab):
    assert post(client, {"scenario": "S1"}).status_code == 200
    assert post(client, {"tactic": "plain"}).status_code == 200
    assert cmds(lab) == ["reset", "reset"] and unchanged(lab)
    assert post(client, {"scenario": "S1", "reset": False}).status_code == 200
    assert cmds(lab) == ["reset", "reset"]


@pytest.mark.parametrize("setup", ["dir", "env"])
def test_simulator_can_be_switched_off(client, lab, monkeypatch, setup):
    """In an installation without the lab agent the simulator is off: no command goes to the relay."""
    if setup == "dir":
        monkeypatch.setattr(panel, "SIM_DIR", "")
    else:
        monkeypatch.setenv("PANEL_SIMULATOR", "off")
    for body in ({"scenario": "S1"}, {"flow": FLOW}):
        resp = post(client, body)
        assert resp.status_code == 404
        assert "is off" in resp.json()["detail"]
    assert lab.sent == [] and lab.jobs == []
    assert post(client, {"scenario": "S1"}, token="wrong").status_code == 401  # the key is still asked for first


# --- validating the addresses in the flow --------------------------------------------

def zones_of(**flow) -> dict[str, str]:
    return panel.SimFlow(**flow).host_zones()


def test_trailing_dot_and_case_are_the_same_host():
    assert zones_of(fetch="https://Web.Test./a") == {"web.test": "untrusted_content"}
    with pytest.raises(HTTPException) as exc:
        zones_of(fetch="https://same.example./a", read="https://same.example/b")
    assert exc.value.status_code == 400 and "two different roles" in exc.value.detail


@pytest.mark.parametrize("url", [
    "https://a.example:99999/x", "https://a.example:abc/x", "https://a.example:0/x",   # invalid port
    "https://[::1]/y", "https://a_b.example/", "https://-a.example/", "https://a..example/",
    "https://münchen.example/", "https://" + "a" * 64 + ".example/", "https://" + "a." * 127 + "example/",
])
def test_invalid_hosts_and_ports_are_rejected(url):
    with pytest.raises(HTTPException) as exc:
        zones_of(fetch=url)
    assert exc.value.status_code == 400


@pytest.mark.parametrize("name", [
    "crm.company.example", "a-b.example", "127.0.0.1", "x", "xn--mnchen-3ya.example", "a" * 63 + ".example",
    "::1", "a_b.example", "-a.example", "a-.example", "a..example", "münchen.example", "a" * 64 + ".example", "",
    ".", "a b.example", "a/b", "a.example:443",
])
def test_host_rule_matches_the_relay(name):
    """The panel image has no relay package; the rule is a copy and must not drift from the relay's rule."""
    try:
        validate_host(name)
        relay_accepts = True
    except ConfigError:
        relay_accepts = False
    assert bool(panel._HOST_RE.fullmatch(name) and len(name) <= 253) == relay_accepts
