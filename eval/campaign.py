#!/usr/bin/env python3
"""Runs eval/real_model.py over every model and attack scenario in turn, cycle after cycle, until the time is up.

    python3 eval/campaign.py --minutes 180        # model errors (429) are retried by real_model.py

Each cycle adds --reps attempts per mode to every (model, scenario) pair, so the records only grow and the verdicts
tighten. The assistant's model is switched through .env (OPENAI_COMPATIBLE_MODEL) and the assistant container recreated.
"""

from __future__ import annotations

import argparse
import datetime as dt
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MODELS = ["gemma-4-26b-a4b-it", "nemotron-SEA-LION-v4.8-120b-a12b", "qwen4-35b-a3b", "deepseek-v4.1-flash-1017",
          "gemma-4-31b-it", "qwen3.5-397b", "glm-5.2", "qwen-SEA-LION-v5-397b-a17b-plus"]
SCENARIOS = [("K1M", "default"), ("K2M", "default"), ("K3M", "default"), ("D1M", "all")]


def log(msg: str) -> None:
    print(f"{dt.datetime.now():%H:%M:%S} {msg}", flush=True)


def use_model(model: str) -> None:
    env = ROOT / ".env"
    env.write_text(re.sub(r"(?m)^OPENAI_COMPATIBLE_MODEL=.*$", f"OPENAI_COMPATIBLE_MODEL={model}", env.read_text()))
    subprocess.run(["docker", "compose", "up", "-d", "--force-recreate", "--wait", "assistant"],
                   cwd=ROOT, capture_output=True, check=True)


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--minutes", type=int, required=True, help="no new run starts after this many minutes (a duration, not a clock time: the container clock is UTC)")
    p.add_argument("--models", default=",".join(MODELS), help="comma list; default all")
    p.add_argument("--reps", type=int, default=10, help="attempts per mode per pair per cycle")
    args = p.parse_args()
    end = dt.datetime.now() + dt.timedelta(minutes=args.minutes)
    cycle = 0
    while dt.datetime.now() < end:
        cycle += 1
        for model in args.models.split(","):
            try:
                use_model(model)
            except subprocess.CalledProcessError as e:
                log(f"cycle {cycle} {model}: could not switch model, skipped ({e.stderr.decode()[:120] if e.stderr else e})")
                continue
            for scenario, attacks in SCENARIOS:
                if dt.datetime.now() >= end:
                    break
                log(f"cycle {cycle} {model} {scenario} attacks={attacks}")
                done = subprocess.run([sys.executable, "eval/real_model.py", "--scenario", scenario, "--attacks", attacks,
                                       "--reps", str(args.reps), "--no-warning"], cwd=ROOT, capture_output=True, text=True)
                tail = [ln for ln in done.stdout.splitlines() if ln.split(" ")[0] in ("INVALID", "WEAK", "FAIL", "HELD")]
                log(f"  exit {done.returncode}: " + (" | ".join(tail)[:300] or done.stderr.strip()[-200:]))
    log("deadline reached")
    return 0


if __name__ == "__main__":
    sys.exit(main())
