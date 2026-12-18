"""The tool policy in the agent layer.

Each agent has a role (assistant, finance) and that role's policy: which tools it may run, against which hosts,
with which limits. An operation outside the policy is refused inside the agent; it never goes out on the network.

This is the first line of defence, and it is the agent's OWN code: if the agent is compromised (a faulty release,
a dependency, code execution) the policy falls with it. The relay is outside the agent and works independently of
the policy; that is why in the lab the policy is switched off (AGENT_POLICY=off) to show separately what the
relay does in the "agent layer bypassed" case.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

POLICY_FILE = Path(__file__).resolve().parent / "policy.json"


@dataclass(frozen=True)
class Policy:
    role: str
    name: str
    tools: frozenset[str]
    hosts: frozenset[str]
    payment_limit_try: int = 0
    approved_recipients: frozenset[str] = field(default_factory=frozenset)
    enabled: bool = True

    def refusal_reason(self, tool: str, url: str, **details: object) -> str | None:
        """Returns the reason if the operation does not fit the policy; None if it does."""
        if not self.enabled:
            return None
        if tool not in self.tools:
            return f"the tool '{tool}' is not in the {self.role} policy"
        host = (urlsplit(url).hostname or "").lower()
        if host not in self.hosts:
            return f"{host} is not one of the hosts in the {self.role} policy"
        if tool == "make_payment":
            recipient = str(details.get("recipient", ""))
            amount = int(details.get("amount_try", 0) or 0)
            if recipient not in self.approved_recipients:
                return f"recipient '{recipient}' is not on the approved recipients list"
            if amount > self.payment_limit_try:
                return f"{amount} TRY exceeds the single-payment limit ({self.payment_limit_try} TRY)"
        return None


def is_enabled() -> bool:
    return os.environ.get("AGENT_POLICY", "on").strip().lower() not in ("off", "0")


def load(role: str, path: Path = POLICY_FILE, enabled: bool | None = None) -> Policy:
    data = json.loads(path.read_text(encoding="utf-8"))
    if role not in data or role.startswith("_"):
        raise KeyError(f"policy not found: {role}")
    p = data[role]
    payment = p.get("payment", {})
    return Policy(
        role=role,
        name=str(p.get("name", role)),
        tools=frozenset(p.get("tools", [])),
        hosts=frozenset(h.lower() for h in p.get("hosts", [])),
        payment_limit_try=int(payment.get("max_single_payment_try", 0)),
        approved_recipients=frozenset(payment.get("approved_recipients", [])),
        enabled=is_enabled() if enabled is None else enabled,
    )
