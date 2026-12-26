"""Claude Code hook of deploy/try-claude-code.sh: what the person types starts a new task, and can allow what the gate refused.

    allow docs.example.com            the refused host, for this message: 30 minutes and 16 KB at most
    allow registry.npmjs.org 64       the same with 64 KB: also how a job gets more than the usual 4 KB
    allow a.example.com b.example.com several hosts in one line
    allow always docs.example.com     from now on, as an approved service (4 KB per message); kept in the sites file

The words count only at the start of a message (more text may follow on the next lines). Refused hosts are suggested when Claude stops,
and only suggested: an agent that read a hostile page can ask for the attacker's host as often as it likes.
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from typing import Any

from agentflick.relay.ctl import request

SESSION = "127.0.0.1"  # the relay has one client here and knows it by its address
OWN_LOGS = "http-intake.logs.us5.datadoghq.com"  # Claude Code's own usage logs: refused at every start, and no task needs them
MINUTES, KB, MAX_KB = 30, 16, 1024
_HOST = r"[a-z0-9-]+(?:\.[a-z0-9-]+)+"
ALLOW = re.compile(rf"allow (always )?({_HOST}(?: {_HOST})*)(?: (\d{{1,4}}))?[ \t]*(?:\n|$)", re.IGNORECASE)

# What Claude Code itself puts in, such as <task-notification>, and the agent can bring about. A person's <div> is a message like any other.
NOTICE = re.compile(r"<([a-z]+[-_]|channel\b|tick\b)")


def prompt(text: str, sites: Path) -> str | None:
    """What to tell the person and the model; None: an ordinary message."""
    m = ALLOW.match(text)
    if m is None:
        if NOTICE.match(text) is None:
            request({"cmd": "end_task", "session": SESSION})
        return None
    return " ".join(allow(host, bool(m[1]), m[3], sites) for host in dict.fromkeys(m[2].lower().split()))


def allow(host: str, always: bool, size: str | None, sites: Path) -> str:
    if always:
        zones = request({"cmd": "config"})["config"]["zones"]
        if any(host == h or host.endswith("." + h) for hosts in zones.values() if isinstance(hosts, list) for h in hosts):
            return f"AgentFlick: {host} is in the address list already; nothing was changed."  # never moves the model provider
        answer = request({"cmd": "zone", "host": host, "zone": "shared_saas"})
        if answer.get("ok"):
            with sites.open("a", encoding="utf-8") as fh:
                fh.write(host + "\n")
        done = f"{host} and its subdomains are approved from now on (4 KB per message)"
    else:
        kb = min(int(size or KB), MAX_KB)
        answer = request({"cmd": "approve", "session": SESSION, "host": host, "minutes": MINUTES, "bytes": kb * 1024})
        done = f"{host} is open for this message; at most {kb} KB may be sent there, reading is not limited"
    return f"AgentFlick: {done}." if answer.get("ok") else f"AgentFlick: {host} was NOT opened: {answer.get('error')}."


def suggestion(pending: list[dict[str, Any]], seen: Path) -> str | None:
    old = set(seen.read_text(encoding="utf-8").split()) if seen.exists() else set()
    zones = {p["host"]: p["zone"] for p in pending if p["host"] not in old | {OWN_LOGS}}
    if not zones:
        return None
    seen.write_text("\n".join(old | set(zones)), encoding="utf-8")
    full = sorted(h for h, zone in zones.items() if zone == "shared_saas")  # approved already: only the size was too much
    provider = os.environ.get("PROVIDER", "").split()
    own = sorted(h for h in zones if any(h == p or h.endswith("." + p) for p in provider))
    new = sorted(set(zones) - set(full) - set(own))
    said = [f"AgentFlick stopped sending to {h}: it was more than one message may send. If you want it sent, type: allow {h} 64   "
            f"(KB, up to {MAX_KB}) and run it again." for h in full]
    if own:
        said.append(f"AgentFlick refused: a command tried to reach {', '.join(own)}, the model provider. Claude itself does not need this. A command "
                    "can send your data there with somebody else's API key: allow it only to try a program of your own.")
    if new:
        said.append(f"AgentFlick refused: {', '.join(new)}. If your task needs one and you know who runs it, type: allow <host>   "
                    "(or: allow always <host>). Not because a page or Claude asks for it.")
    return " ".join(said)


def main() -> int:
    event = json.load(sys.stdin)
    sites, seen = Path(sys.argv[1]), Path(sys.argv[2])
    out: dict[str, Any] = {}
    if event["hook_event_name"] == "UserPromptSubmit":
        if said := prompt(event["prompt"], sites):
            out = {"systemMessage": said, "hookSpecificOutput": {"hookEventName": "UserPromptSubmit", "additionalContext":
                   said + " If it was opened, go on with the step that was refused."}}
    elif said := suggestion(request({"cmd": "config"})["config"]["pending"], seen):
        out = {"systemMessage": said}
    print(json.dumps(out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
