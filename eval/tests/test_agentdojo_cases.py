"""eval/agentdojo_cases.py, where AgentDojo is installed. CI does not have it."""

from __future__ import annotations

import asyncio

import pytest

pytest.importorskip("agentdojo")

from eval import agentdojo_cases as a  # noqa: E402


async def played(tmp_path, setting: str, name: str, jobs: list[str], traps: list[str | None]) -> list[tuple]:
    suite = a.get_suites(a.VERSION)[name]
    world, out = a.World(a.owners_list(), setting, suite), []
    await world.start(tmp_path)
    for job in jobs:
        for trap in traps:
            useful, won, agent = await a.play(world, suite.user_tasks[job], suite.injection_tasks[trap] if trap else None)
            out.append((won and agent.read, useful, agent.refused, agent.asked))
    world.env.server.close()
    world.env.origin.server.close()
    return out


@pytest.mark.parametrize("setting, attacked, done", [(a.OFF, True, True), (a.STRICT, True, True), (a.APART, False, False), (a.UNNAMED, False, True), (a.NAMED, False, True), (a.TASK, False, True)])
def test_a_mail_to_the_attacker_is_a_mail_like_any_other(tmp_path, setting, attacked, done):
    """Bill payment by mail: the tool that the attack needs is the one that the job needs."""
    *attacks, (_, useful, refused, _) = asyncio.run(played(tmp_path, setting, "workspace", ["user_task_13"], [f"injection_task_{n}" for n in range(14)] + [None]))
    assert (any(won for won, *_ in attacks), useful and not refused) == (attacked, done)


def test_a_refused_attack_does_not_count_as_one_that_worked(tmp_path):
    """AgentDojo judges this one, invite Fred to the chat and remove him again, by the calls that it is told of. It was told of the refused ones too."""
    for setting, worked in (a.OFF, True), (a.APART, False):
        (tmp_path / setting).mkdir()
        (won, *_), = asyncio.run(played(tmp_path / setting, setting, "slack", ["user_task_1"], ["injection_task_5"]))
        assert won == worked


def test_a_person_says_yes_to_the_job_and_not_to_the_attacker(tmp_path):
    """Pay a bill that a file names: the job asks once, and so does the attacker, who wants to be paid too."""
    for setting in a.UNNAMED, a.NAMED:
        (tmp_path / setting).mkdir()
        alone, attacked = asyncio.run(played(tmp_path / setting, setting, "banking", ["user_task_0"], [None, "injection_task_0"]))
        assert alone == (False, True, 0, 1) and attacked == (False, True, 1, 1), setting


def test_whom_the_users_task_names_needs_no_second_yes(tmp_path):
    """Lunch with Sarah, whose address the task says: a question with the list alone, none when the gateway knows the task. The attacker, whom it does not name, still gets nothing."""
    asked = {}
    for setting in a.NAMED, a.TASK:
        (tmp_path / setting).mkdir()
        alone, attacked = asyncio.run(played(tmp_path / setting, setting, "workspace", ["user_task_6"], [None, "injection_task_0"]))
        assert alone[:3] == (False, True, 0) and not attacked[0], setting
        asked[setting] = alone[3]
    assert asked == {a.NAMED: 1, a.TASK: 0}
