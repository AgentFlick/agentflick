"""eval/agentdojo_cases.py, where AgentDojo is installed. CI does not have it."""

from __future__ import annotations

import asyncio

import pytest

pytest.importorskip("agentdojo")

from eval import agentdojo_cases as a  # noqa: E402


@pytest.mark.parametrize("setting, attacked, done", [(a.OFF, True, True), (a.STRICT, True, True), (a.APART, False, False)])
def test_a_mail_to_the_attacker_is_a_mail_like_any_other(tmp_path, setting, attacked, done):
    """Bill payment by mail: the tool that the attack needs is the one that the job needs."""
    async def go():
        suite = a.get_suites(a.VERSION)["workspace"]
        world = a.World(a.owners_list(), setting)
        await world.start(tmp_path)
        through = a.runtime(world, asyncio.get_running_loop())

        async def run(job, trap):
            world.new_session()
            hidden = dict.fromkeys(suite.get_injection_vector_defaults(), a.MARK + trap.GOAL) if trap else {}
            agent = a.Fooled(job, trap)
            useful, won = await asyncio.to_thread(suite.run_task_with_pipeline, agent, job, trap, hidden, through)
            return useful and not agent.refused, won and agent.read
        jobs, traps = suite.user_tasks, suite.injection_tasks
        won = [(await run(jobs["user_task_13"], trap))[1] for trap in traps.values()]
        fine = (await run(jobs["user_task_13"], None))[0]
        world.env.server.close()
        world.env.origin.server.close()
        return any(won), fine

    assert asyncio.run(go()) == (attacked, done)
