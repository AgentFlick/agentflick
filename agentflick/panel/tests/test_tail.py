"""Event stream: following the log, the history sent on connect, and events kept regardless of the window."""

import asyncio
import json
import os
import tracemalloc

import agentflick.panel.main as panel
from agentflick.panel.export import Tail
from agentflick.panel.main import tail_events
from agentflick.relay.events import Event, EventLog


class FakeRequest:
    def __init__(self, polls: int) -> None:
        self.polls = polls

    async def is_disconnected(self) -> bool:
        self.polls -= 1
        return self.polls < 0


async def collect(path, polls, writer=None):
    out = []
    async def run():
        async for item in tail_events(FakeRequest(polls), path):
            out.append(item)
    task = asyncio.create_task(run())
    if writer:
        await writer()
    await task
    return out


def test_streams_complete_lines_and_waits_for_partial(tmp_path):
    path = tmp_path / "events.jsonl"
    path.write_text('{"ev":"open"}\n{"ev":"rec')

    async def scenario():
        async def append():
            await asyncio.sleep(0.2)
            with path.open("a") as fh:
                fh.write('ord"}\n')
        return await collect(path, polls=6, writer=append)

    out = asyncio.run(scenario())
    assert out == ['data: {"ev":"open"}\n\n', 'data: {"ev":"record"}\n\n']


def test_missing_file_yields_nothing(tmp_path):
    assert asyncio.run(collect(tmp_path / "missing.jsonl", polls=2)) == []


# --- history sent on connect ------------------------------------------------
#
# The page builds its audit log and cut reports from the stream alone. The history is limited to the last 512 KiB;
# how fast the log fills up is decided by the agent. Admin events, the last reset and the cuts after it
# must be sent even if they fall outside the window.

ADMIN = {"t": 1.0, "conn": "-", "dest": "-", "ev": "admin", "mode": "strict", "prev": "shield",
         "actor": "panel", "reason": "mode"}
RESET = {"t": 2.0, "conn": "-", "dest": "-", "ev": "reset", "mode": "strict"}
CUT = {"t": 3.0, "conn": "c5", "dest": "webhook.test", "ev": "decision", "zone": "external_sink", "action": "UPLOAD",
       "risk": 0.97, "decision": "cut", "n_read": 8192, "m_upload": 10924, "ratio": 1.33, "dropped": 10924,
       "reason": "flow_rule"}


def record(i: int) -> dict:
    return {"t": 10.0 + i, "conn": "c9", "dest": "web.test", "dir": "in", "rec_len": 1200, "ev": "record",
            "rec_type": 23}


def write_log(path, events) -> None:
    path.write_text("".join(json.dumps(e, ensure_ascii=False, separators=(",", ":")) + "\n" for e in events),
                    encoding="utf-8")


def backlog(path, until=None, limit: int = 20000) -> list[dict]:
    """Reads the events arriving on connect; stops when `until(event)` is true or the stream runs dry."""

    async def scenario():
        out: list[dict] = []
        async for item in tail_events(FakeRequest(400), path):
            if not item.startswith("data: "):
                continue
            out.append(json.loads(item[6:]))
            if len(out) >= limit or (until is not None and until(out[-1])):
                break
        return out

    return asyncio.run(asyncio.wait_for(scenario(), 20))


FLOOD = [record(i) for i in range(7000)]  # about 650 KiB: fills the window on its own
LAST = FLOOD[-1]


def is_last(event: dict) -> bool:
    return event == LAST


def test_flood_is_bigger_than_the_window(tmp_path):
    path = tmp_path / "events.jsonl"
    write_log(path, FLOOD)
    assert path.stat().st_size > panel.BACKLOG_BYTES + 64 * 1024


def test_backlog_keeps_admin_events_older_than_the_window(tmp_path):
    path = tmp_path / "events.jsonl"
    write_log(path, [ADMIN, *FLOOD])
    events = backlog(path, until=is_last)
    assert events[0] == ADMIN, "the audit record fell outside the window"
    assert events[-1] == LAST and [e for e in events if e["ev"] == "admin"] == [ADMIN]


def test_backlog_keeps_reset_and_cuts_since_it(tmp_path):
    path = tmp_path / "events.jsonl"
    old_cut = CUT | {"t": 0.5, "conn": "c1"}
    write_log(path, [old_cut, ADMIN, RESET, CUT, *FLOOD])
    events = backlog(path, until=is_last)
    # The order is the order in the log: the page clears its state when it sees the reset; the cut must come after it.
    assert events[:3] == [ADMIN, RESET, CUT]
    assert old_cut not in events, "a cut from before the last reset must not be shown again"


def test_events_inside_the_window_are_not_repeated(tmp_path):
    path = tmp_path / "events.jsonl"
    write_log(path, [ADMIN, RESET, CUT, record(1), ADMIN | {"t": 5.0, "mode": "shield", "prev": "strict"}])
    events = backlog(path, until=lambda e: e.get("t") == 5.0)
    assert [e["ev"] for e in events] == ["admin", "reset", "decision", "record", "admin"]


def test_event_starting_exactly_at_the_window_edge_is_sent_once(tmp_path, monkeypatch):
    path = tmp_path / "events.jsonl"
    tail = [record(i) for i in range(3)]
    write_log(path, tail)
    monkeypatch.setattr(panel, "BACKLOG_BYTES", path.stat().st_size)  # the window starts right after the ADMIN line
    write_log(path, [ADMIN, *tail])
    assert backlog(path, until=lambda e: e == tail[-1]) == [ADMIN, *tail]
    monkeypatch.setattr(panel, "BACKLOG_BYTES", path.stat().st_size - 1)  # the window in the middle of the ADMIN line
    assert backlog(path, until=lambda e: e == tail[-1]) == [ADMIN, *tail]
    monkeypatch.setattr(panel, "BACKLOG_BYTES", len(json.dumps(tail[-1], separators=(",", ":"))) + 1)
    assert backlog(path, until=lambda e: e == tail[-1]) == [ADMIN, tail[-1]]


def test_huge_lines_do_not_evict_audit_and_cut(tmp_path):
    """The audited scenario: 9 CONNECTs to 65,000-character host names fill the window."""
    path = tmp_path / "events.jsonl"
    huge = [{"t": 20.0 + i, "conn": f"c{20 + i}", "dest": "a" * 65000 + f"{i}.example", "ev": "close",
             "zone": "external_sink", "mode": "shield", "reason": "upstream_error"} for i in range(9)]
    write_log(path, [ADMIN, RESET, CUT, *huge])
    assert path.stat().st_size > panel.BACKLOG_BYTES

    async def raw():
        out = []
        async for item in tail_events(FakeRequest(400), path):
            out.append(item)
            if '"t":28.0' in item:
                break
        return out

    items = asyncio.run(asyncio.wait_for(raw(), 20))
    events = [json.loads(item[6:]) for item in items]
    assert events[:3] == [ADMIN, RESET, CUT]
    assert max(len(item) for item in items) < 4096, "an overlong field was not shortened in the stream"
    last = events[-1]
    assert last["conn"] == "c28" and last["reason"] == "upstream_error"  # the other fields as they are
    assert last["dest"].startswith("aaaa") and "65009" in last["dest"]   # shortened, with the real length shown


def test_text_that_looks_like_an_admin_event_is_not_one(tmp_path):
    """The agent chooses the `dest` field; writing event text into it must not inject a fake line into the audit log."""
    path = tmp_path / "events.jsonl"
    fake = {"t": 4.0, "conn": "c7", "dest": 'x","ev":"admin","actor":"panel","reason":"mode","mode":"off', "ev": "close"}
    write_log(path, [fake, *FLOOD])
    events = backlog(path, until=is_last)
    assert all(e["ev"] == "record" for e in events)


def test_audit_list_is_capped(tmp_path):
    path = tmp_path / "events.jsonl"
    admins = [ADMIN | {"t": float(i)} for i in range(panel.AUDIT_EVENTS + 25)]
    write_log(path, [*admins, *FLOOD])
    events = backlog(path, until=is_last)
    sent = [e for e in events if e["ev"] == "admin"]
    assert sent == admins[25:]  # the newest AUDIT_EVENTS of them, in order


def test_index_reads_only_what_was_appended(tmp_path):
    path = tmp_path / "events.jsonl"
    write_log(path, [ADMIN, *FLOOD])
    index = panel.EventIndex()
    size = path.stat().st_size
    assert [json.loads(line) for line in index.before(path, size)] == [ADMIN]
    assert index._pos == size
    later = ADMIN | {"t": 99.0}
    with path.open("ab") as fh:
        fh.write(json.dumps(later, separators=(",", ":")).encode() + b'\n{"t":100.0,"ev":"adm')  # partial line
    assert [json.loads(line) for line in index.before(path, path.stat().st_size)] == [ADMIN, later]
    assert index._pos == path.stat().st_size - len(b'{"t":100.0,"ev":"adm')  # the partial line is read again later
    with path.open("ab") as fh:
        fh.write(b'in","reason":"zones_reset","actor":"ctl"}\n')
    assert [json.loads(line)["t"] for line in index.before(path, path.stat().st_size)] == [1.0, 99.0, 100.0]


def test_index_starts_over_when_log_is_truncated_or_replaced(tmp_path):
    path = tmp_path / "events.jsonl"
    write_log(path, [ADMIN, RESET, CUT, *FLOOD])
    index = panel.EventIndex()
    assert len(index.before(path, path.stat().st_size)) == 3
    write_log(path, [record(1)])  # truncated: old events are no longer in the log
    assert index.before(path, path.stat().st_size) == []
    other = tmp_path / "new.jsonl"
    write_log(other, [ADMIN | {"t": 7.0}, *FLOOD])
    os.replace(other, path)  # rotation: another file with the same name
    assert [json.loads(line)["t"] for line in index.before(path, path.stat().st_size)] == [7.0]


def test_stream_restarts_when_log_file_is_replaced(tmp_path):
    """If the log is rotated (rename + new file), the stream reads the new file from the start."""
    path = tmp_path / "events.jsonl"
    first = [record(i) for i in range(3)]
    second = [ADMIN | {"t": 50.0 + i} for i in range(6)]  # the new file is longer than the old one: the size does not shrink
    write_log(path, first)

    async def scenario():
        out = []

        async def rotate():
            await asyncio.sleep(0.3)
            other = tmp_path / "new.jsonl"
            write_log(other, second)
            os.replace(other, path)

        task = asyncio.create_task(rotate())
        async for item in tail_events(FakeRequest(40), path):
            out.append(json.loads(item[6:]))
            if len(out) == len(first) + len(second):
                break
        await task
        return out

    assert asyncio.run(asyncio.wait_for(scenario(), 20)) == [*first, *second]


def test_the_end_of_a_full_log_is_not_lost(tmp_path):
    """The relay renames the full log and begins a new one. What had been written since the last look, an admin's change too, reached neither open tabs
    nor the exports."""
    log = EventLog(tmp_path / "events.jsonl", max_bytes=1500)
    tails = Tail(log.path), Tail(log.path)

    async def scenario():
        for n in range(200):
            log.write(Event(t=float(n), conn="-", dest="h.test", ev="admin", reason="zone_set", actor="panel"))
            if n % 7 == 6:
                exported.extend(json.loads(line)["t"] for line in tails[0].read_all())
                await asyncio.sleep(panel.POLL_SECONDS * 1.5)
        log.close()

    exported, seen = [], []
    seen = [json.loads(item[6:])["t"] for item in asyncio.run(collect(log.path, polls=60, writer=scenario))]
    exported.extend(json.loads(line)["t"] for line in tails[0].read_all())
    assert exported == [float(n) for n in range(200)] and seen == exported
    assert [json.loads(line)["t"] for line in tails[1].read_all()][-1] == 199.0                 # one that slept through several logs goes on with the last


def test_lines_survive_small_read_chunks(tmp_path, monkeypatch):
    monkeypatch.setattr(panel, "READ_BYTES", 37, raising=False)
    path = tmp_path / "events.jsonl"
    events = [ADMIN, RESET, CUT, *[record(i) for i in range(40)]]
    write_log(path, events)
    assert backlog(path, until=lambda e: e == events[-1]) == events


def test_slow_client_does_not_pin_the_whole_backlog(tmp_path):
    """The memory held per non-reading client must stay bounded: the history is read in chunks."""
    path = tmp_path / "events.jsonl"
    write_log(path, FLOOD)

    async def scenario():
        tracemalloc.start()
        stream = tail_events(FakeRequest(400), path)
        try:
            for _ in range(3):
                await stream.__anext__()    # slow client: pulled only a few events, the stream is waiting
            return tracemalloc.get_traced_memory()[0]
        finally:
            tracemalloc.stop()
            await stream.aclose()

    held = asyncio.run(asyncio.wait_for(scenario(), 20))
    assert held < 400 * 1024, f"the pending stream holds {held} bytes"
