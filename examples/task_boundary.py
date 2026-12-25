"""Where one task ends and the next begins: only the orchestrator knows, so it tells the relay.

The gate's flags live as long as the session. An agent that runs all day would collect all three and be refused more and
more. `end_task` drops what belongs to the finished task: the `egress` flag and the per-task budget. With `clean=True` every flag
goes. That is the orchestrator's word, and the relay cannot check it: no text of the task is left (context, memory, files that the
next task reads), and none of its programs. A new process has an empty memory, but a program that a fooled task started in the
background goes on, and would send the private data out under a clean session. A container that ends with the task takes all of them along.

    from task_boundary import task
    with task("agent-a"):
        run_agent("summarise today's tickets")

Runs where the relay's control socket is (the relay's container, or RELAY_CTL_SOCKET). Never give the agent that socket.

    python examples/task_boundary.py agent-a -- python my_agent.py
    python examples/task_boundary.py --clean agent-a -- docker run --rm my-agent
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
    args = sys.argv[1:]
    if clean := args[:1] == ["--clean"]:
        args = args[1:]
    if len(args) < 3 or args[1] != "--":
        sys.exit("usage: task_boundary.py [--clean] <agent name> -- <command>...")
    with task(args[0], clean):
        code = subprocess.run(args[2:]).returncode
    sys.exit(code)
