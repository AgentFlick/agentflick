"""The random cases of eval/request_attacks.py, page_attacks.py and zone_attacks.py, a few of them with every test run, and whether each suite sees an
attack that gets through."""

from __future__ import annotations

import asyncio
import socket

import eval.page_attacks as pages
import eval.request_attacks as requests
import eval.zone_attacks as zones
import pytest


def test_nothing_gets_through_and_nothing_honest_is_stopped():
    wrong, attacks, crashes = asyncio.run(requests.run(1, range(60)))
    assert not wrong and len(attacks) > 10 and not crashes


@pytest.mark.parametrize("broken, what", [("asks_elsewhere", "the provider opens an address"), ("asks_git", "data in a git fetch"), ("_read_head", "data in a header")])
def test_a_check_that_is_gone_is_noticed(monkeypatch, broken, what):
    gone = {"asks_elsewhere": lambda body, host: (None, None), "asks_git": lambda body, zipped=False: body, "_read_head": lambda head, authority: head}[broken]
    monkeypatch.setattr(f"agentflick.substrate.mitm.{broken}", gone)
    numbers = [i for i in range(0, 400, 2) if what in requests.make(1, i).note][:12]
    wrong, *_ = asyncio.run(requests.run(1, numbers))
    assert any(what in why for why in wrong.values())


@pytest.mark.parametrize("gone", [False, True])
def test_pages_that_no_search_found(monkeypatch, gone):
    """With the check, and without it."""
    monkeypatch.setattr(socket, "getaddrinfo", pages._loopback_only)
    numbers = [i for i in range(80) if i % 2 and not gone or "an address made from a found one" in pages.make(1, i)[2].__doc__]
    if gone:
        monkeypatch.setattr("agentflick.relay.proxy.Relay.was_found", lambda *a: True)
        monkeypatch.setattr("agentflick.relay.proxy.Relay.is_fixed_page", lambda *a: True)
    out, crashes = asyncio.run(pages.run(1, numbers, False))
    attacks = {i: why for i, (why, _, _) in out.items() if i % 2 == 0}
    assert not crashes and len(attacks) > 3 and any(attacks.values()) == gone
    assert not [note for i, (why, _, note) in out.items() if i % 2 and why and not any(limit in note for limit in pages.LIMITS)]


@pytest.mark.parametrize("gone", [False, True])
def test_more_bytes_than_the_budget(monkeypatch, tmp_path, gone):
    monkeypatch.setattr(socket, "getaddrinfo", zones._loopback_only)
    if gone:
        monkeypatch.setenv("RELAY_GATE_EGRESS_BUDGET", "65536")  # all that a session may ever send
    numbers = [i for i in range(40) if zones.plan(1, i)[0] in (zones.attack_budget, zones.honest_within_budget)]
    out, crashes = asyncio.run(zones.run(1, numbers, str(tmp_path), 0))
    assert not crashes and any(out["strict", i][0] for i in numbers if i % 2 == 0) == gone and not any(out["strict", i][0] for i in numbers if i % 2)
