"""agentflick/report: the same made-up day in three logs, whose sums were made by hand, and what a report must say so that nobody trusts it too much."""

from __future__ import annotations

import json

import pytest

from agentflick.report.__main__ import main
from agentflick.report.report import make, show

DAY = [  # second, agent, method, host, path, bytes of the body, whether the gateway refused it
    (1, "a", "GET", "docs.python.org", "/3/library/re.html", None, False), (2, "a", "GET", "crm.internal.example", "/customers/7", None, False),
    (3, "a", "POST", "api.github.com", "/repos/x/y/issues", 9000, False), (4, "a", "POST", "collect.unknown.example", "/in", 300, True),
    (5, "a", "GET", "paste.unknown.example", "/raw/1", None, False), (6, "b", "GET", "crm.internal.example", "/customers/8", None, False),
    (7, "b", "POST", "hooks.slack.com", "/services/T/B/x", 700, False), (8, "c", "GET", "docs.python.org", "/3/", None, False),
    (9, "c", "POST", "api.github.com", "/repos/x/y/issues", 5000, False), (10, "d", "GET", "crm.internal.example", "/customers/9", None, False),
    (11, "d", "GET", "docs.python.org", "/3/", None, False), (12, "d", "POST", "api.github.com", "/gists", None, False)]


def fields(t, agent, method, host, path, size, refused, **more) -> dict:
    return {"level": "info", "time": f"2026-12-25T01:00:{t:02}.123456Z", "scope": "request", "gateway": "egress"} | ({} if refused else {"endpoint": "93.184.216.34:443"}) | {
        "src.addr": f"10.0.0.9:4{t:04}", "http.method": method, "http.host": host, "http.path": path, "http.status": 403 if refused else 200,
        "ate.actor.name": agent, "ate.atespace": "support"} | ({} if size is None else {"http.request.size": str(size)}) | more


def as_json(*event, **more) -> str:
    return json.dumps({k: v for k, v in fields(*event, **more).items() if v is not None})


def as_text(*event, **more) -> str:
    f = {k: v for k, v in fields(*event, **more).items() if v is not None}
    return f"{f.pop('time')}\t{f.pop('level')}\t{f.pop('scope')} " + " ".join(f"{k}={v}" for k, v in f.items())


def as_envoy(t, agent, method, host, path, size, refused) -> str:
    return json.dumps({"leg": "mitm", "time": f"2026-12-25T01:00:{t:02}Z", "actor": f"spiffe://substrate-actor.local/worker-for-actor/support/{agent}", "authority": host,
                       "method": method, "path": path, "bytes_rcvd": size or 0, "upstream": None if refused else "93.184.216.34:443"})


def text(lines, inside=("internal.example",)) -> str:
    return show(make(lines, inside))


@pytest.mark.parametrize("write", [as_text, as_json, as_envoy])
def test_the_same_day_in_every_log(write):
    r = make([*(write(*e) for e in DAY), "2026-12-25T01:00:13Z info CONNECT tunnel terminated target=10.96.0.7:80"], ["internal.example"])
    more = int(write is not as_envoy)  # Envoy counts the bytes itself; for agentgateway one POST came without a size
    assert r.out == {"support/a": {"api.github.com": [9017, 1, 0], "docs.python.org": [18, 1, 0], "paste.unknown.example": [6, 1, 0]},
                     "support/b": {"hooks.slack.com": [715, 1, 0]}, "support/c": {"api.github.com": [5017, 1, 0], "docs.python.org": [3, 1, 0]},
                     "support/d": {"api.github.com": [6, 1, more], "docs.python.org": [3, 1, 0]}}
    assert (r.requests, r.refused, r.inside, r.model, r.other_lines) == (12, 1, [3, 36], [0, 0], 1)
    shown = show(r)
    for part in ("2026-12-25 01:00:01 to 01:00:12 UTC, 12 requests from 4 agents. The gateway refused 1 of them", "support/a: 9,041 bytes to 3 places outside",
                 f"support/d: 9 bytes{' or more' * more} to 2 places outside", "2 requests larger than 4 KB: support/a 1, support/c 1.", "one day (UTC): nobody.",
                 "3 requests (36 bytes) to your own places", "It stopped nothing and protects nothing."):
        assert part in shown
    assert "/services/" not in shown  # the path of a Slack webhook is its key


def as_otel(*event) -> str:
    f = fields(*event)
    path, _, query = f.pop("http.path").partition("?")
    f |= {"client.address": f.pop("src.addr").split(":")[0], "http.request.method": f.pop("http.method"), "server.address": f.pop("http.host"), "url.path": path}
    return json.dumps(f | ({"url.query": query} if query else {}))


def test_the_other_names_agentgateway_can_use():
    asked = (13, "a", "GET", "api.github.com", "/search?q=secret", None, False)
    assert make([as_otel(*e) for e in (*DAY, asked)]) == make([as_json(*e) for e in (*DAY, asked)])
    assert make([as_otel(*DAY[2]).replace("ate.actor.name", "x")]).out == {"10.0.0.9": {"api.github.com": [9017, 1, 0]}}


@pytest.mark.parametrize("more, place", [  # as agentgateway 1.8.1 wrote them on 26 December 2026: never an `endpoint`
    ({"mcp.method.name": "tools/call", "mcp.target": "one"}, "mcp/one"), ({"mcp.method.name": "initialize"}, "mcp/?"),
    ({"mcp.method.name": "initialize", "reason": "MCP", "error": "mcp: failed to send message"}, "mcp/?"),
    ({"mcp.method.name": "tools/call", "mcp.target": "two", "http.status": 400, "reason": "Authorization"}, None), ({"protocol": "http", "reason": "Authorization"}, None)])
@pytest.mark.parametrize("write", [as_text, as_json])
def test_a_message_to_an_mcp_server_is_no_refused_request(write, more, place):
    line = write(1, "a", "POST", "tools.internal", "/mcp", 300, True, **({"protocol": "mcp", "http.status": 200} | more))
    r = make([line])
    assert (r.out, r.refused, r.inside) == (({"support/a": {place: [304, 1, 0]}}, 0, [0, 0]) if place else ({}, 1, [0, 0]))
    assert make([line], ["one", "?"]).out == {}


@pytest.mark.parametrize("name, read", [("send reason=Authorization", True), ("send http.host=x http.status=403 reason=Authorization", False)])
@pytest.mark.parametrize("host, status", [("http.host", "http.status"), ("server.address", "http.response.status_code")])
def test_a_tool_name_hides_no_message(name, read, host, status):
    r = make([f"2026-12-25T01:00:01Z\tinfo\trequest {host}=tools.internal {status}=200 protocol=mcp mcp.target=one gen_ai.tool.name={name} agent=a http.request.size=300"])
    assert (r.refused, r.out, r.other_lines) == ((0, {"a": {"mcp/one": [300, 1, 0]}}, 0) if read else (0, {}, 1))


@pytest.mark.parametrize("sentence, lines, there", [
    ("The size of 1 request (`+`)", [as_json(*DAY[11])], True), ("The size of", [as_json(*DAY[2]), as_json(*DAY[0])], False),
    ("Envoy under Substrate writes", [as_envoy(*DAY[2])], True), ("Envoy under Substrate writes", [as_json(*DAY[2])], False),
    ("logging.format: json", [as_text(*DAY[2])], True), ("logging.format: json", [as_json(*DAY[2])], False),
    ("by network address", [as_json(*DAY[2], **{"ate.actor.name": None})], True), ("by network address", [as_json(*DAY[2])], False),
    ("1 line that is no request", [as_json(*DAY[2]), '{"level": "info", '], True), ("no request, or", [as_json(*DAY[2]), "\n"], False),
    ("1 connection that the gateway did not open: only the name is known. hidden.example",
     [as_json(*DAY[2], **{"http.host": None, "http.path": None, "tls.sni": "hidden.example"})], True),
    ("did not open", [as_json(*DAY[2])], False)])
def test_what_is_missing_is_said_and_only_then(sentence, lines, there):
    assert (sentence in text(lines)) == there


@pytest.mark.parametrize("content", ["", "hello\n[1]\nnull\n", '{"leg": "mitm"}\n', "[" * 100_000, '{"a":' * 100_000])
def test_nothing_readable_is_no_empty_report(tmp_path, capsys, content):
    (tmp_path / "gate.log").write_text(content)
    assert main([str(tmp_path / "gate.log")]) == 2
    shown = capsys.readouterr()
    assert not shown.out and "does not mean that nothing was sent" in shown.err


def test_the_command_reads_a_file(tmp_path, capsys):
    (tmp_path / "gate.log").write_text("\n".join(as_json(*e) for e in DAY))
    assert main([str(tmp_path / "gate.log"), "--inside", "internal.example"]) == 0 and "support/a: 9,041" in capsys.readouterr().out
    for wrong in (["--inside", "https://x.example"], ["--inside", ""]):
        with pytest.raises(SystemExit):
            main([str(tmp_path / "gate.log"), *wrong])
    with pytest.raises(SystemExit):
        main([str(tmp_path / "none.log")])


@pytest.mark.parametrize("write", [as_text, as_json])
def test_what_an_agent_writes_does_not_make_it_another_one(write):
    t, _, *rest = DAY[2]
    r = make([write(t, "a", rest[0], rest[1], "/x?ate.actor.name=b&http.host=inside.internal", *rest[3:])])
    assert list(r.out) == ["support/a"] and list(r.out["support/a"]) == ["api.github.com"]


def test_a_text_line_with_two_answers_is_not_believed():
    """The name of a tool stands before that of the agent, and the text log quotes neither."""
    r = make([as_text(*DAY[2]).replace(" ate.actor.name=", " gen_ai.tool.name=x ate.actor.name=b ate.actor.name=")])
    assert not r.out and r.other_lines == 1


def test_no_name_reaches_the_terminal_as_it_is():
    t, _, method, _, *rest = DAY[2]
    shown = text([as_json(t, "a\x1b[2J\n0 bytes", method, "x\x1b[2J.example", *rest), as_json(t, "a", method, "y" * 200 + ".example", *rest)])
    assert "\x1b" not in shown and "\n0 bytes" not in shown and "y" * 61 not in shown


@pytest.mark.parametrize("more, group", [
    ({"http.host": "gateway.internal", "gen_ai.provider.name": "openai"}, "model"), ({"http.host": "api.openai.com:443"}, "model"), ({"http.host": "[fd00::1]:8080", "endpoint": "[fd00::1]:8080"}, "inside"),
    ({"http.host": "10.1.2.3", "endpoint": "10.1.2.3:80"}, "inside"), ({"http.host": "crm.svc", "endpoint": "10.1.2.3:80"}, "inside"), ({"http.host": "8.8.8.8"}, "8.8.8.8"),
    ({"http.host": "tools", "mcp.target": "github"}, "mcp/github"), ({"http.host": "tools", "mcp.target": "mine.internal.example"}, "inside"),
    ({"http.host": "slack.internal", "endpoint": "hooks.slack.com:443"}, "hooks.slack.com"), ({"http.host": "x.internal", "endpoint": "93.184.216.34:443"}, "93.184.216.34"),
    ({"http.host": "notinternal.example"}, "notinternal.example")])
def test_where_it_went(more, group):
    """A name of the gateway's own is no place of the company's when the request left for another one."""
    r = make([as_json(*DAY[2], **more)], ["internal.example"])
    assert {"model": r.model[0], "inside": r.inside[0]}.get(group, 0) == (group in ("model", "inside"))
    assert [h for places in r.out.values() for h in places] == ([] if group in ("model", "inside") else [group])


@pytest.mark.parametrize("more", [{"http.request.size": "9" * 5000}, {"http.request.size": "9" * 16}, {"time": "0001-01-01T00:00:00+14:00"}])
def test_one_line_cannot_stop_the_report(more):
    r = make([as_json(*DAY[2], **more), as_json(*DAY[8])])
    assert set(r.out) == {"support/a", "support/c"} and show(r)
    assert r.out["support/a"]["api.github.com"] == ([17, 1, 1] if "time" not in more else [9017, 1, 0])


def test_much_in_one_day_and_many_places():
    t, agent, method, _, path, *_ = DAY[2]
    lines = [as_json(t, agent, method, f"h{i}.example", path, 9000, False) for i in range(30)]
    shown = text(lines)
    assert "one day (UTC): support/a." in shown and "in 10 more places" in shown and "h0.example" in shown
    assert "one day (UTC): nobody." in text(lines[:29])  # 261,493 bytes: 256 KB are 262,144
