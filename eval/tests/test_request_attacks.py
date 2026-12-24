"""The random requests of eval/request_attacks.py, a few of them with every test run, and whether the suite sees an attack that gets through."""

from __future__ import annotations

import asyncio

import eval.request_attacks as requests
import pytest


def test_nothing_gets_through_and_nothing_honest_is_stopped():
    wrong, attacks, crashes = asyncio.run(requests.run(1, range(60)))
    assert not wrong and len(attacks) > 10 and not crashes


@pytest.mark.parametrize("broken, what", [("asks_elsewhere", "the provider opens an address"), ("asks_git", "data in a git fetch"), ("_read_head", "data in a header")])
def test_a_check_that_is_gone_is_noticed(monkeypatch, broken, what):
    gone = {"asks_elsewhere": lambda body, host: "", "asks_git": lambda body, zipped=False: body, "_read_head": lambda head, authority: head}[broken]
    monkeypatch.setattr(f"agentflick.substrate.mitm.{broken}", gone)
    numbers = [i for i in range(0, 400, 2) if what in requests.make(1, i).note][:12]
    wrong, *_ = asyncio.run(requests.run(1, numbers))
    assert any(what in why for why in wrong.values())
