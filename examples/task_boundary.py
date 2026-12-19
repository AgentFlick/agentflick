"""Where one task ends and the next begins: only the orchestrator knows, so it tells the relay.

The gate's flags live as long as the session. An agent that runs all day would collect all three and be refused more and
more. `end_task` drops what belongs to the finished task: the `egress` flag and the per-task budget. With `clean=True` the
orchestrator declares that the agent's context and memory were wiped too, and every flag goes.

    from task_boundary import task
    with task("agent-a"):
        run_agent("summarise today's tickets")

Runs where the relay's control socket is (the relay's container, or RELAY_CTL_SOCKET). Never give the agent that socket.

    python examples/task_boundary.py agent-a -- python my_agent.py
"""

import subprocess
import sys
from collections.abc import Iterator
from contextlib import contextmanager

from agentflick.relay.ctl import request


@contextmanager
def task(session: str, clean: bool = False) -> Iterator[None]:
    """`session`: the agent's name, or its IP address if it has no identity."""
    try:
        yield
    finally:  # also after a failed task: its flags must not be charged to the next one
        answer = request({"cmd": "end_task", "session": session, "clean": clean})
        if not answer.get("ok"):
            raise RuntimeError(f"the relay did not end the task: {answer.get('error')}")


if __name__ == "__main__":
    if len(sys.argv) < 4 or sys.argv[2] != "--":
        sys.exit("usage: task_boundary.py <agent name> -- <command>...")
    with task(sys.argv[1], clean=True):  # the command is a new process: nothing is left in its memory afterwards
        code = subprocess.run(sys.argv[3:]).returncode
    sys.exit(code)
