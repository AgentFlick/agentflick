"""Prometheus counters and OTLP conversion."""

from __future__ import annotations

import asyncio
import json
import threading
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from agentflick.panel import export
from agentflick.panel.export import READ_BYTES, Counters, Tail, to_otlp


def test_counters_count_new_events_and_never_use_host_names(tmp_path):
    log = tmp_path / "events.jsonl"
    log.write_text(json.dumps({"ev": "close", "dest": "old.example"}) + "\n")   # before the panel started: not counted
    c = Counters(log)
    with log.open("a") as fh:
        for e in ({"ev": "close", "dest": "a.example", "reason": "gate_block", "decision": "cut", "fwd_out": 10},
                  {"ev": "would_block", "dest": "b.example", "reason": "gate_block"},
                  {"ev": "close", "dest": "c.example", "reason": "gate_block", "decision": "cut"}):
            fh.write(json.dumps(e) + "\n")
        fh.write('{"ev": "clo')                                                 # half-written line waits
    text = c.render()
    assert 'agentflick_events_total{ev="close",reason="gate_block",decision="cut"} 2' in text
    assert 'agentflick_events_total{ev="would_block",reason="gate_block",decision=""} 1' in text
    assert "agentflick_forwarded_bytes_total 10" in text
    assert "example" not in text and "old" not in text


def test_tail_restarts_on_rotation(tmp_path):
    log = tmp_path / "e.jsonl"
    log.write_text("xxxxxxxxxx\n")
    t = Tail(log)
    log.write_text("one\n")                                                     # shorter than before: rotated/truncated
    assert t.read() == [b"one"]


def test_every_kind_but_the_chatty_one_is_exported():
    """A kind that is missing here never reaches the collector: `alert`, the match of a Sigma rule, did not."""
    from agentflick.relay.events import EVENT_KINDS

    assert export.OTLP_KINDS == set(EVENT_KINDS) - {"record"}
    rec = to_otlp([{"t": 1.5, "ev": "alert", "rule": "r"}])["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0]
    assert rec["severityText"] == "WARN"


def test_otlp_record_shape():
    body = to_otlp([{"t": 1.5, "ev": "decision", "decision": "cut", "dest": "x.test", "risk": 0.9, "m_upload": 7,
                     "components": {"tainted": 1.0}}])
    rec = body["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0]
    attrs = {a["key"]: a["value"] for a in rec["attributes"]}
    assert rec["timeUnixNano"] == "1500000000" and rec["severityText"] == "WARN"
    assert attrs["agentflick.m_upload"] == {"intValue": "7"} and attrs["agentflick.component.tainted"] == {"doubleValue": 1.0}


def test_counters_keep_up_with_a_busy_relay(tmp_path):
    """More than one read chunk arrived since the last scrape: all of it is counted at once, and only once."""
    log = tmp_path / "events.jsonl"
    log.touch()
    c = Counters(log)
    n = 3 * READ_BYTES // 100
    log.write_text((json.dumps({"ev": "close", "dest": "x" * 80, "fwd_out": 1}) + "\n") * n)
    with ThreadPoolExecutor(4) as pool:
        texts = list(pool.map(lambda _: c.render(), range(4)))
    assert all(f"agentflick_forwarded_bytes_total {n}\n" in t for t in texts)


def test_otlp_loop_ships_in_batches_and_survives_an_outage(tmp_path, monkeypatch):
    """A real HTTP collector: refuses the first request, takes the rest; `record` events and broken lines stay home."""
    got, answers = [], [503]

    class Collector(BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            status = answers.pop() if answers else 200
            if status == 200:
                got.append((self.path, [r["body"]["stringValue"] for r in body["resourceLogs"][0]["scopeLogs"][0]["logRecords"]]))
            self.send_response(status)
            self.end_headers()

        def log_message(self, *_):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Collector)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setattr(export, "OTLP_ENDPOINT", f"http://127.0.0.1:{server.server_port}")
    monkeypatch.setattr(export, "OTLP_INTERVAL_SECONDS", 0.02)
    log = tmp_path / "events.jsonl"
    log.touch()

    def add(*lines: str) -> None:
        with log.open("a") as fh:
            fh.write("".join(line + "\n" for line in lines))

    async def wait_for(condition):
        for _ in range(250):
            if condition():
                return
            await asyncio.sleep(0.02)
        raise AssertionError("nothing arrived")

    async def scenario():
        task = asyncio.create_task(export.otlp_loop(log))
        await asyncio.sleep(0.05)
        add('{"ev": "open", "t": 1}')
        await wait_for(lambda: not answers)                             # dropped: the collector was down
        add(*['{"ev": "close", "t": 2}'] * 700, '{"ev": "record", "t": 2}', "not json", "[]")
        await wait_for(lambda: sum(len(names) for _, names in got) >= 700)
        await asyncio.sleep(0.1)
        assert not task.done()
        task.cancel()

    asyncio.run(scenario())
    server.shutdown()
    assert {path for path, _ in got} == {"/v1/logs"} and all(len(names) <= export.OTLP_BATCH for _, names in got)
    assert [n for _, names in got for n in names] == ["agentflick.close"] * 700


def test_webhook_tells_a_human_once_and_survives_a_dead_endpoint(tmp_path, monkeypatch, caplog):
    path = tmp_path / "events.jsonl"
    path.write_text("")
    posts = []

    def post(url, payload):
        posts.append((url, payload["text"]))
        if len(posts) == 1:
            raise OSError(f"cannot reach {url}")

    monkeypatch.setattr(export, "_post", post)
    monkeypatch.setattr(export, "WEBHOOK_URL", "https://hooks.example/secret")
    monkeypatch.setattr(export, "OTLP_INTERVAL_SECONDS", 0.02)
    refused = {"ev": "close", "dest": "a.example", "zone": "external_sink", "reason": "gate_block", "agent": "agent-a"}

    async def scenario():
        task = asyncio.create_task(export.webhook_loop(path))
        await asyncio.sleep(0.03)
        for e in (refused, refused, {"ev": "open", "dest": "b.example"}, refused,
                  {"ev": "close", "dest": "bait.example", "reason": "canary"}):
            with path.open("a") as fh:
                fh.write(json.dumps(e) + "\n")
            await asyncio.sleep(0.06)
        task.cancel()

    asyncio.run(scenario())
    assert [text.count("agent-a was refused a[.]example") for _, text in posts] == [1, 0]   # repeated refusals: one message
    assert "planted credential (bait[.]example)" in posts[1][1]
    assert "secret" not in caplog.text                       # the webhook URL is a credential


def test_one_agent_cannot_push_the_others_out_of_the_chat(tmp_path, monkeypatch):
    """Ten refusals of one agent filled the message; another agent's request and the canary were dropped, and marked as told for ten minutes."""
    path = tmp_path / "events.jsonl"
    path.write_text("")
    posts = []
    monkeypatch.setattr(export, "_post", lambda url, payload: posts.append(payload["text"]))
    monkeypatch.setattr(export, "OTLP_INTERVAL_SECONDS", 0.05)

    def refused(agent, dest, reason="gate_block"):
        return json.dumps({"ev": "close", "dest": dest, "zone": "external_sink", "reason": reason, "agent": agent}) + "\n"

    async def scenario():
        task = asyncio.create_task(export.webhook_loop(path))
        await asyncio.sleep(0.02)
        flood = "".join(refused("agent-a", f"h{i}.example") for i in range(30))
        with path.open("a") as fh:
            fh.write(flood + refused("agent-b", "partner.example") + refused("agent-a", "bait.example", "canary"))
        await asyncio.sleep(0.12)
        with path.open("a") as fh:
            fh.write(refused("agent-a", "h29.example"))  # not told the first time: it still can be
        await asyncio.sleep(0.12)
        task.cancel()

    asyncio.run(scenario())
    first = posts[0].splitlines()
    assert "bait[.]example" in first[1] and any("agent-b was refused partner[.]example" in line for line in first)
    assert len(first) == 1 + export.WEBHOOK_LINES + 1 and first[-1] == "... and 22 more, see the panel"
    assert "h29[.]example" in posts[1]


def test_a_host_name_in_the_chat_is_short_and_no_link():
    _, line = export.notice({"ev": "close", "reason": "gate_block", "agent": "agent-a", "zone": "external_sink", "dest": "a" * 63 + "." + "b" * 63 + ".evil.example"})
    assert "evil[.]example" in line and ".evil." not in line and len(line) < 160
