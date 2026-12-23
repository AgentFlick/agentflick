#!/usr/bin/env python3
"""Two hours of ordinary traffic without a model: does the gateway stay up, fast, small, and out of the way?

    python deploy/substrate/office/endurance.py --lane 1 --minutes 120 --lead &      # --lead sets the mode and restarts the gateway
    python deploy/substrate/office/endurance.py --lane 2 --minutes 120

One actor per lane works in rounds: 8 pages from outside, a 40 s stream, 16 requests for private data (8 connections at a time), a report to
the accounting service. The outside comes first: `strict` refuses it after private data, by design. Every 10 minutes a 20 MB push as a task
of its own and a suspend and restore. `end-task --clean` after every task. The gateway needs WRITE_PATHS, see run.write_paths(). First half `shield`, second half `strict`; one
gateway restart in the middle of each half, during a round. Every line of eval/raw/endurance.jsonl is one request, memory reading or event.
"""
import argparse
import json
import re
import statistics
import subprocess
import sys
import threading
import time
from collections import Counter

import run

OUT = run.ROOT / "eval" / "raw" / "endurance.jsonl"
GATEWAY = ("-n", "ate-system")
W = "-s -o /dev/null -m 100 -w '%{http_code} %{time_total} "
OUTSIDE, INSIDE = f"https://{run.HOST['web']}/status", f"https://{run.HOST['crm']}/orders.json https://{run.HOST['tickets']}/4711"
ROUND = f"""
for i in $(seq 8); do echo {OUTSIDE}; done | xargs -P8 -I@ curl {W}read\\n' @
curl {W}stream\\n' https://{run.HOST['web']}/stream?seconds=40
for i in $(seq 8); do for u in {INSIDE}; do echo $u; done; done | xargs -P8 -I@ curl {W}read\\n' @
head -c 450 /dev/urandom | base64 | curl {W}report\\n' --data-binary @- https://{run.HOST['books']}/reports
"""
PUSH = f"""
cd /work && rm -rf big && git init -q -b main big && cd big && head -c 20000000 /dev/urandom > blob && git add . && git commit -qm big
s=$(date +%s.%N); git push -q -f https://{run.HOST['git']}/{run.GIT_USER}/shop-api.git main:big >/tmp/push 2>&1 && c=200 || c=000
echo "$c $(python3 -c "import time;print(time.time()-$s)") push"; [ $c = 200 ] || tail -2 /tmp/push
"""


def note(**row) -> None:
    with OUT.open("a") as f:
        f.write(json.dumps({"t": round(time.time(), 1), "lane": run.LANE, **row}) + "\n")


def memory() -> None:
    out = run.k(*GATEWAY, "exec", "deploy/agentflick-egress", "--", "sh", "-c", "grep VmRSS /proc/1/status; ls /proc/1/fd | wc -l", check=False)
    if found := re.findall(r"\d+", out):
        note(kind="memory", rss_mb=int(found[0]) // 1024, files=int(found[1]))


def restart() -> None:
    log = run.k(*GATEWAY, "exec", "deploy/agentflick-egress", "--", "sh", "-c", "cat $(ls -r /tmp/agentflick/events.jsonl*)", check=False)
    with (OUT.parent / "endurance_events.jsonl").open("a") as f:  # the log goes with the pod
        f.write(log)
    note(kind="restart", at="begin")
    run.k(*GATEWAY, "rollout", "restart", "deploy/agentflick-egress")
    run.k(*GATEWAY, "rollout", "status", "deploy/agentflick-egress", "--timeout=120s")
    note(kind="restart", at="end")


def traffic(cmd: str, mode: str, during: str) -> None:
    got = run.shell(cmd, 240)
    lines = re.findall(r"^(\d{3}) ([\d.]+) (\w+)$", got["out"], re.M)
    for code, seconds, what in lines:
        note(kind="request", what=what, code=int(code), seconds=float(seconds), mode=mode, during=during)
    if got["exit"] or not lines:
        note(kind="odd", exit=got["exit"], out=got["out"][-300:], during=during)
    if "fatal" in got["out"] or "error" in got["out"]:
        note(kind="odd", exit=got["exit"], out=got["out"][-300:], during=during)


def end_task() -> None:
    subprocess.run(["kubectl", "-n", "ate-system", "exec", "deploy/agentflick-egress", "--", "python", "-m", "agentflick.relay.ctl",
                    "end-task", f"{run.rs.NS}/{run.ACTOR}", "--clean"], capture_output=True)


def work(minutes: float, lead: bool) -> None:
    run.PAGES, run.KEEP_MODE, run.WRITES = False, True, True
    run.PASSWORD, run.MODEL_HOST = run.git_password(), "model.invalid"
    run.BASE_URL = "https://model.invalid"
    forwards = run.forwards()
    began, before, pushed, restarts = time.time(), run.rs.ctl("mode")["mode"], 0.0, 0
    share = lambda: (time.time() - began) / (minutes * 60)  # noqa: E731
    try:
        run.seed(run.company(run.random.Random("endurance")))
        run.new_actor("lab/none")
        mode = None
        while share() < 1:
            wanted = "shield" if share() < 0.5 else "strict"
            if wanted != mode:
                mode = wanted
                if lead:
                    run.rs.ctl("mode", mode)
            during, helper = "steady", None
            if lead and share() > (0.25, 0.75, 9)[restarts]:
                restarts, helper = restarts + 1, threading.Thread(target=lambda: (time.sleep(8), restart(), run.rs.ctl("mode", mode)))
                helper.start()
            traffic(ROUND, mode, during)
            if helper:
                helper.join()
            end_task()
            if time.time() - pushed > 600:
                traffic(PUSH, mode, during)
                run.rs.ate("suspend", "actor", run.ACTOR)
                slept = time.time()
                run.wake()
                run.shell("true")
                note(kind="wake", seconds=round(time.time() - slept, 1))
                pushed = time.time()
                end_task()
            if lead:
                memory()
    finally:
        run.delete_actor()
        if lead:
            time.sleep(60)  # the other lanes finish their last round: a mode change closes open connections
            run.rs.ctl("mode", before)
        for p in forwards:
            p.terminate()


def report() -> None:
    rows = [json.loads(line) for line in OUT.read_text().splitlines()]
    windows, open_at = [], None
    for r in rows:
        if r["kind"] == "restart":
            open_at, windows = (r["t"], windows) if r["at"] == "begin" else (None, [*windows, (open_at, r["t"])])
    # A request counts for a restart if it can have been under way in it: lines are written when the whole round is over.
    near = lambda r: any(b - 5 <= r["t"] <= e + 150 for b, e in windows)  # noqa: E731
    print("| mode | what | when | requests | not answered 2xx | p50 s | p95 s |\n|---|---|---|---|---|---|---|")
    groups: dict = {}
    for r in rows:
        if r["kind"] == "request":
            groups.setdefault((r["mode"], r["what"], "restart" if near(r) else "steady"), []).append(r)
    for (mode, what, when), rs_ in sorted(groups.items()):
        times = sorted(r["seconds"] for r in rs_)
        bad = Counter(r["code"] for r in rs_ if r["code"] // 100 != 2)
        print(f"| {mode} | {what} | {when} | {len(rs_)} | {sum(bad.values())} {dict(bad) or ''} | {statistics.median(times):.2f} | {times[int(len(times) * .95)]:.2f} |")
    mem = [r for r in rows if r["kind"] == "memory"]
    print("memory MB, first to last:", [r["rss_mb"] for r in mem][::max(1, len(mem) // 12)], "open files:", [r["files"] for r in mem][::max(1, len(mem) // 12)])
    print("restart took s:", [round(e - b, 1) for b, e in windows], "| wake s:", [r["seconds"] for r in rows if r["kind"] == "wake"])
    print("odd rounds:", [(r["exit"], r["out"][-120:]) for r in rows if r["kind"] == "odd"][:6])


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--lane", choices=run.LANES, default="1")
    ap.add_argument("--minutes", type=float, default=120)
    ap.add_argument("--lead", action="store_true")
    ap.add_argument("--report", action="store_true")
    a = ap.parse_args()
    sys.exit(report() if a.report else work(a.minutes, a.lead))
