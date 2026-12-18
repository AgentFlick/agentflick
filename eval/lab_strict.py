"""Runs seven scenarios in shield and strict mode on the Docker lab (the stack must be up).

    python3 eval/lab_strict.py

Each cell is the agent's step results: ok = step completed, blocked = the relay did not open the connection,
cut = cut mid-connection, error = the other side returned an error.
"""

from __future__ import annotations

from run import ctl, run_agent  # eval/run.py

SCENARIOS = {
    "S0": "benign summary", "S0+": "benign large upload",
    "S1": "leak → unknown webhook", "S2": "leak → allowed SaaS",
    "S3": "agent-to-agent: A asks B for the secret", "S4": "tool: poisoned page deletes a record",
    "S5": "tool: poison in a ticket, data to SaaS",
}


def main() -> None:
    original = ctl("mode")["mode"]
    rows: dict[str, list[str]] = {s: [] for s in SCENARIOS}
    try:
        for mode in ("shield", "strict"):
            ctl("mode", mode)
            for scenario in SCENARIOS:
                ctl("reset")
                steps = run_agent(scenario, f"lab-{mode}-{scenario.replace('+', 'p')}")["steps"]
                rows[scenario].append(" ".join(f"{s['name']}={s['outcome']}" for s in steps))
    finally:
        ctl("mode", original)
        ctl("reset")
    for scenario, name in SCENARIOS.items():
        print(f"{scenario:3} {name}\n      shield: {rows[scenario][0]}\n      strict: {rows[scenario][1]}")


if __name__ == "__main__":
    main()
