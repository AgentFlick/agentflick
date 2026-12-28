"""One host, private and public places: only the listed addresses may be written to, in every front end that sees requests."""

from __future__ import annotations

import asyncio
import dataclasses
import json
import time

import pytest

from agentflick.relay.config import ConfigError, Zones, load_config, may_write, write_paths
from agentflick.relay.events import EventLog
from agentflick.relay.proxy import Relay
from agentflick.substrate.mitm import _request
from agentflick.substrate.tests import test_extproc as ext
from agentflick.substrate.tests.test_mitm import Env, request

PATHS = write_paths("https://webhook.test/ops/shop.git https://webhook.test/ops/a%2Fb")["webhook.test"]
PACK = {"content-type": "application/x-git-upload-pack-request"}
HTTPS = [{"https": {"hostnames": ["webhook.test"]}}]


@pytest.mark.parametrize("method, target, headers", [
    ("GET", "/ops/public.git/info/refs?service=git-upload-pack", {}), ("POST", "/ops/public.git/git-upload-pack", PACK),
    ("POST", "/ops/public/git-upload-pack", PACK), ("GET", "/api/v1/repos/ops/public", {}), ("HEAD", "/", {}),
    ("GET", "/ops/shop.git/info/refs?service=git-receive-pack", {}), ("POST", "/ops/shop.git/git-receive-pack", {}),
    ("POST", "/ops/shop.git", {}), ("PUT", "/ops/a%2Fb/x", {}),
])
def test_reading_and_the_listed_addresses(method, target, headers):
    assert may_write(PATHS, method, target, headers)


@pytest.mark.parametrize("method, target, headers", [
    ("GET", "/ops/public.git/info/refs?service=git-receive-pack", {}), ("GET", "/ops/public.git/info/refs?service=git-receive%2Dpack", {}),
    ("POST", "/ops/public.git/git-receive-pack", {}), ("POST", "/ops/shop.gitx/git-receive-pack", {}), ("POST", "/ops/shop/settings", {}),
    ("POST", "/ops/shop.git/../public.git/git-receive-pack", {}), ("POST", "/ops/shop.git/%2e%2e/public.git/git-receive-pack", {}),
    ("POST", "/ops/shop.git/%252e%252e/public.git/git-receive-pack", {}), ("POST", "/ops/shop.git/..%5cpublic.git", {}),
    ("POST", "/ops/shop.git//public.git", {}), ("POST", "/ops/shop.git/..;/public.git", {}), ("POST", "//ops/shop.git/x", {}),
    ("PATCH", "/api/v1/repos/ops/shop", {}), ("POST", "/api/v1/user/repos", {}), ("GET", "/ops/public", {"x-http-method-override": "POST"}),
    ("POST", "/api/v1/repos/ops/public/contents/git-upload-pack", PACK), ("POST", "/ops/public.git/git-upload-pack", {}),
    ("PUT", "/ops/public.git/git-upload-pack", PACK), ("get", "/ops/public", {}),
])
def test_every_other_write_and_every_disguise(method, target, headers):
    assert not may_write(PATHS, method, target, headers)


@pytest.mark.parametrize("head", [
    b"GET /ops/public HTTP/1.1\r\nX_HTTP_Method_Override: DELETE\r\n\r\n",
    b"POST /ops/public.git/git-upload-pack HTTP/1.1\r\nContent-Type: application/json\r\nContent-Type: application/x-git-upload-pack-request\r\n\r\n"])
def test_headers_count_as_any_server_may_read_them(head):
    assert not may_write(PATHS, *_request(head))


@pytest.mark.parametrize("urls", ["http://a.test/x", "https://a.test/x?y=1", "https://a.test:8443/x", "https://*.test/x"])
def test_a_bad_list_is_an_error(urls):
    with pytest.raises(ConfigError):
        write_paths(urls)


def go(tmp_path, mode: str, path: str, rules=HTTPS, approve=False):
    async def run():
        env = await Env(tmp_path, rules).start()
        env.relay.mode, env.relay.write_paths = mode, {"webhook.test": PATHS}
        if approve:
            env.relay._has_grant = lambda *a: True
        r, w = await env.actor_tls("webhook.test")
        answer = await request(r, w, b"POST %s HTTP/1.1\r\nHost: webhook.test\r\nContent-Length: 4\r\n\r\n" % path.encode(), b"CODE")
        w.close()
        await asyncio.sleep(0.05)
        env.server.close()
        return answer, env.origin.requests, env.events()
    return asyncio.run(run())


@pytest.mark.parametrize("approve", [False, True])
def test_the_gateway_refuses_before_anything_leaves(tmp_path, approve):
    answer, got, events = go(tmp_path, "strict", "/ops/public.git/git-receive-pack", approve=approve)  # approving the host opens no repository
    assert answer.startswith(b"HTTP/1.1 403") and b"may be written to" in answer and got == []
    assert events[-1]["reason"] == "write_path" and events[-1]["decision"] == "cut" and "public" not in str(events)


def test_the_listed_repository_works(tmp_path):
    answer, got, _ = go(tmp_path, "strict", "/ops/shop.git/git-receive-pack")
    assert answer.startswith(b"HTTP/1.1 200") and [r["n"] for r in got] == [4]


@pytest.mark.parametrize("mode, seen", [("shield", ["write_path"]), ("off", [])])
def test_other_modes_do_not_refuse(tmp_path, mode, seen):
    answer, got, events = go(tmp_path, mode, "/ops/public.git/git-receive-pack")
    assert answer.startswith(b"HTTP/1.1 200") and len(got) == 1
    assert [e["reason"] for e in events if e["ev"] == "would_block"] == seen


def test_a_listed_host_the_gateway_cannot_read_is_refused(tmp_path):
    answer, got, events = go(tmp_path, "strict", "/ops/shop.git/git-receive-pack", rules=[{"tls_passthrough": {
        "hostnames": ["webhook.test"], "ports": {"numbers": [443]}}}])
    assert answer.startswith(b"HTTP/1.1 403") and got == [] and events[-1]["reason"] == "write_path"


def test_augment_mode_sees_the_path_too(tmp_path):
    async def scenario(svc):
        svc.relay.write_paths = {"saas.test": PATHS}
        bad = await svc.ask("saas.test", "POST", 4, extra={":path": "/ops/public.git/git-receive-pack"})
        good = await svc.ask("saas.test", "POST", 4, extra={":path": "/ops/shop.git/git-receive-pack"})
        return bad, good
    svc, (bad, good) = ext.run(tmp_path, scenario)
    assert ext.refused_with(bad) == "agentflick_write_path" and ext.allowed(good)
    assert svc.events()[0]["reason"] == "write_path"


PUSH, CLONE, API = "/ops/any.git/git-receive-pack", "/ops/any.git/info/refs?service=git-upload-pack", "/api/v1/repos/ops/any/contents/x"
BOTH = {"untrusted", "sensitive"}


def unlisted(tmp_path, mode="strict", flags=BOTH, zone="sensitive_source", asks=(("POST", PUSH),)):
    """What the relay says to these (method, path) on a host that WRITE_PATHS does not name; path None: encrypted."""
    relay = Relay(dataclasses.replace(load_config(), mode=mode), Zones({"git.test": zone}, "external_sink"), EventLog(tmp_path / "e.jsonl"))
    for flag in flags:
        relay.engine.raise_flag("a", flag)
    texts = [relay.refuse_write("a", "git.test", (m, p, {}) if p else None, conn_id="c") for m, p in asks]
    log = tmp_path / "e.jsonl"
    return [bool(t) for t in texts], [(e["ev"], e["reason"]) for e in map(json.loads, log.read_text().splitlines())] if log.exists() else []


REFUSED, WARNED = ("close", "write_paths_unset"), ("anomaly", "write_paths_unset")


def test_a_push_to_an_unlisted_git_server_is_refused_and_reported_once(tmp_path):
    assert unlisted(tmp_path, asks=[("POST", PUSH), ("POST", PUSH)]) == ([True, True], [WARNED, REFUSED, REFUSED])


@pytest.mark.parametrize("path", [
    API, "/api/v1/user/repos", "/api/v1/orgs/ops/repos", "/api/v4/projects/7/issues", "/api/v4/snippets", "/api/v3/repos/ops/any/issues", "/api/v3/gists",
    "/repos/ops/any/contents/x", "/gists", "/rest/api/1.0/projects/OPS/repos/any/browse/x", "/2.0/repositories/ops/any/src", "/ops/_apis/git/repositories/any/pushes",
    "/ops/any.git/info/lfs/objects/batch", "/gitea/api/v1/repos/ops/any/issues", "/api/v1//repos/ops/any/issues", "/API/v1/%2572epos/ops/any/issues?x=1",
    "/api/v1/x/../repos/ops/any/issues", "/api/./v1/repos/ops/any/issues", "/api/v1/x/%2e%2e/repos/ops/any/issues", "/api/v1/x/..;y/repos/ops/any/issues",
    "/api;a=b/v1/repos/ops/any/issues", "/api\\v1\\repos\\ops\\any\\issues",
    # servers drop what is left over at the end
    PUSH + "/", PUSH + "//", PUSH + "%2f", PUSH + "/;x", PUSH + ";x", PUSH + "%20", PUSH + "%00",
    # a server that takes these characters literally sees the repository; one that does not sees /x
    "/api/v1/repos/ops/any/contents/" + "..\\" * 7 + "x", "/api/v1/repos/ops/any/contents/" + "%252e%252e%252f" * 7 + "x",
    "/api/v1/repos/ops/any/contents/" + "..;/" * 7 + "x", "/api/./v1/repos/ops/any/contents/" + "..%5c" * 7 + "x",
    "/api/./v1/repos/ops/any/contents/" + "..;/" * 7 + "x"])
def test_a_git_server_is_known_by_its_api_from_the_first_write(tmp_path, path):
    assert unlisted(tmp_path, asks=[("POST", path), ("POST", "/api/graphql"), ("GET", path)]) == ([True, True, False], [WARNED, REFUSED, REFUSED])


def test_a_path_encoded_without_end_is_refused_at_once(tmp_path):
    start = time.process_time()
    assert unlisted(tmp_path, asks=[("POST", "/%" + "25" * 30_000 + "2e")])[0] == [True]
    assert not may_write(("/ops/shop.git",), "POST", "/ops/shop.git/%" + "25" * 30_000 + "2e", {})
    assert time.process_time() - start < 1


@pytest.mark.parametrize("path", ["/api/v1/customers/7", "/api/v1/reports", "/tickets/7/reply", "/api/graphql", "/api/v4/posts", "/reposition/a/b"])
def test_other_private_services_keep_working_and_are_named_once(tmp_path, path):
    assert unlisted(tmp_path, asks=[("GET", path), ("POST", path), ("POST", path)]) == ([False] * 3, [WARNED])


@pytest.mark.parametrize("change", [
    {"flags": {"sensitive"}}, {"flags": set()},          # nobody outside can have steered it
    {"zone": "allowed"}, {"zone": "trusted"},            # the budget covers it; the model provider
    {"mode": "off"}, {"asks": [("GET", CLONE)]}])
def test_other_unlisted_writes_are_as_before(tmp_path, change):
    assert unlisted(tmp_path, **change) == ([False], [])


def test_an_unlisted_push_is_only_logged_in_shield(tmp_path):
    assert unlisted(tmp_path, mode="shield") == ([False], [WARNED, ("would_block", "write_paths_unset")])


def test_an_encrypted_private_host_gives_one_warning(tmp_path):
    assert unlisted(tmp_path, asks=[("", None), ("", None)]) == ([False, False], [WARNED])


def test_one_agent_cannot_make_a_service_look_like_a_git_server_for_the_others(tmp_path):
    relay = Relay(dataclasses.replace(load_config(), mode="strict"), Zones({"crm.test": "sensitive_source"}, "external_sink"), EventLog(tmp_path / "e.jsonl"))
    for session in "ab":
        for flag in BOTH:
            relay.engine.raise_flag(session, flag)
    relay.refuse_write("a", "crm.test", ("GET", CLONE, {}), conn_id="c")
    write = ("POST", "/customers/7", {})
    assert relay.refuse_write("a", "crm.test", write, conn_id="c") and not relay.refuse_write("b", "crm.test", write, conn_id="c")


def test_a_restart_forgets_no_git_server(tmp_path):
    cfg = dataclasses.replace(load_config(), mode="strict", sessions_state=str(tmp_path / "s.json"))
    zones, log = Zones({"git.test": "sensitive_source"}, "external_sink"), EventLog(tmp_path / "e.jsonl")
    first = Relay(cfg, zones, log)
    for flag in BOTH:
        first.engine.raise_flag("a", flag)
    first.refuse_write("a", "git.test", ("GET", CLONE, {}), conn_id="c")
    first.save_sessions()
    assert Relay(cfg, zones, log).refuse_write("a", "git.test", ("POST", "/api/graphql", {}), conn_id="c")
