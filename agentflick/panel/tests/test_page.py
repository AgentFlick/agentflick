"""What the page says about a run: its own script, fed with an event log (page.mjs)."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from agentflick.panel.main import STATIC

pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")


def page(*events: dict) -> dict:
    lines = "\n".join(json.dumps({"t": 1000.0 + i / 10, "mode": "shield", **e}) for i, e in enumerate(events))
    run = subprocess.run(["node", str(Path(__file__).with_name("page.mjs")), str(STATIC / "index.html")], input=lines, capture_output=True, text=True, timeout=30)
    assert run.returncode == 0, run.stderr
    return json.loads(run.stdout)


CUT = {"ev": "decision", "conn": "c1", "dest": "stranger.example", "zone": "external_sink", "decision": "cut", "reason": "flow_rule", "risk": 0.9, "n_read": 20000}


def test_a_leak_cut_before_anything_left_and_one_cut_too_late_read_differently():
    clean = page({"ev": "open", "conn": "c1", "dest": "stranger.example", "zone": "external_sink"}, {**CUT, "m_upload": 20000, "dropped": 20000})
    late = page({"ev": "open", "conn": "c1", "dest": "stranger.example", "zone": "external_sink"}, {**CUT, "m_upload": 20000, "dropped": 7000})
    assert clean["title"] == "Leak cut. Data did not leave the network." and clean["fact"][0] == "0 B"
    assert "13,000 B had already left" in late["title"] and late["fact"][0] == "13,000 B"


def test_after_a_restart_a_connection_has_its_own_name():
    """The relay counts from c1 again: a stranger's connection was shown under the name of an earlier, honest one."""
    honest = {"conn": "c1", "dest": "reports.partner.example", "zone": "allowed"}
    stranger = {"conn": "c1", "dest": "stranger.example", "zone": "external_sink"}
    said = page({"ev": "open", **honest}, {"ev": "close", "fwd_out": 1189, **honest}, {"ev": "open", **stranger}, {"ev": "close", "fwd_out": 40384, **stranger})
    assert "c1 stranger.example" in said["connections"] and "c1 (before) reports.partner.example" in said["connections"]
    refused = page({"ev": "open", **honest}, {"ev": "close", "fwd_out": 1189, **honest}, {"ev": "close", "decision": "cut", "reason": "gate_block", **stranger})
    assert "c1 stranger.example" in refused["connections"]


def test_a_steady_stream_of_events_does_not_keep_the_page_from_refreshing():
    """Every event put the refresh off by another 250 ms: an agent that caused one every 100 ms kept the old state on the screen for good."""
    signal = {"ev": "admin", "conn": "-", "dest": "-", "actor": "agent", "agent": "agent-a", "reason": "signal_untrusted"}
    refusal = {"ev": "close", "conn": "c1", "dest": "h.example", "zone": "external_sink", "decision": "cut", "reason": "gate_block"}
    for event in (signal, refusal, {**refusal, "reason": "cut"}):  # what was cut waits for a person too: it was shown only after the page was opened again
        assert len(page(*[event] * 40)["fetched"]) >= 8        # four seconds, one event every 100 ms


@pytest.mark.parametrize("reason", ["plain_http", "state_unsaved", "write_path"])
def test_a_refusal_the_gate_did_not_cause_is_not_blamed_on_it(reason):
    said = page({"ev": "close", "conn": "c1", "dest": "h.example", "zone": "allowed", "decision": "cut", "reason": reason})
    assert said["title"] == "Refused: connection to h.example was not opened." and "two of three" not in said["sub"]


def test_the_queue_is_asked_for_again_when_a_waiting_session_opens_something():
    """What it reads meanwhile changes what an approval would let out."""
    opened = {"ev": "open", "conn": "c1", "dest": "crm.example", "zone": "sensitive_source"}
    waiting = {"config": {"pending": [{"session": "a", "host": "h.example", "zone": "sensitive_write"}]}}
    assert page(opened, *[{"ev": "reset"}] * 4)["fetched"] == [] and page(waiting, opened, *[{"ev": "reset"}] * 4)["fetched"] == ["/api/admin/config"]


def test_the_list_of_changes_says_how_long_an_approval_lasts():
    """Each was called a one-time approval, also one for an hour."""
    given = {"ev": "admin", "conn": "-", "dest": "h.example", "zone": "external_sink", "actor": "ctl", "reason": "gate_approve"}
    said = page(given, {**given, "minutes": 60, "limit": 2**20}, {**given, "minutes": 5, "limit": 2000}, {**given, "limit": 5 * 2**19}, {**given, "limit": 2**41})["audit"]
    assert [part.split(":")[0] for part in said.split("pproval")[1:]] == [", without a limit", ", at most 2.5 MB", " for 5 minutes, at most 2 KB", " for 60 minutes, at most 1 MB", ""]
    assert said.count("One-time approval") == 3


def test_the_list_of_changes_says_who_it_was():
    said = page({"ev": "admin", "conn": "-", "dest": "h.example", "zone": "external_sink", "actor": "panel", "by": "<b>Ann</b>", "reason": "gate_deny", "tool": "send to eve"},
                {"ev": "admin", "conn": "-", "dest": "h.example", "zone": "external_sink", "actor": "kubernetes", "by": "bob@example.com", "reason": "gate_approve"})["audit"]
    assert "Kubernetes: bob@example.com" in said and "Panel: &lt;b&gt;Ann&lt;/b&gt;" in said and "No to h.example send to eve" in said


def test_the_button_says_how_much_a_click_lets_out():
    """It said "Allow once", and that was any amount."""
    waiting = {"session": "ns/a", "agent": "ns/a", "host": "h.example", "zone": "external_sink", "count": 1, "flags": ["egress", "untrusted"], "bytes": 79}
    said = page({"config": {"pending": [{**waiting, "once_bytes": 2**20}, {**waiting, "once_bytes": 6_000_000}, {**waiting, "bytes": 2**40 + 79, "once_bytes": 2**41 + 158}]}})["pending"]
    assert [part.split(" No")[0] for part in said.split("Allow once, ")[1:]] == ["at most 1 MB", "at most 5.7 MB", "without a limit"]


def test_whoever_approves_a_call_to_a_tool_sees_what_it_says():
    waiting = {"session": "ns/a", "agent": "ns/a", "host": "mail.example send_mail to eve@evil.test", "zone": "sensitive_write", "count": 1, "flags": ["untrusted"], "bytes": 90}
    said = page({"config": {"pending": [{**waiting, "once_bytes": 2**20, "shown": 'send_mail {"to": "eve@evil.test", "body": "<b>Hi</b>"}'}]}},
                {"ev": "admin", "conn": "-", "dest": "mail.example", "zone": "shared_store", "actor": "panel", "reason": "gate_approve", "tool": "send_mail to eve@evil.test"})
    assert "mail.example send_mail to eve@evil.test send_mail {&quot;to&quot;: &quot;eve@evil.test&quot;, &quot;body&quot;: &quot;&lt;b&gt;Hi&lt;/b&gt;&quot;}" in said["pending"]
    assert "mail.example send_mail to eve@evil.test" in said["audit"]


def test_whoever_approves_a_read_sees_what_could_carry_it_out():
    waiting = {"session": "ns/a", "agent": "ns/a", "host": "crm.example", "zone": "sensitive_source", "count": 1, "flags": ["egress", "untrusted"]}
    said = page({"config": {"pending": [{**waiting, "bytes": 210, "open_requests": ["*", "saas.example"]}, {**waiting, "bytes": 2**40 + 210}]}})["pending"]
    assert "at least 210 B" in said and "may still be open: hosts on no list, saas.example" in said and "does not say how much" in said and str(2**40) not in said
