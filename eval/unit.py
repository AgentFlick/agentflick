#!/usr/bin/env python3
"""All tests of the repository in about a minute: every directory of tests in a process of its own, six at a time. The last line adds them up.

    python eval/unit.py DIRECTORY      where temporary files may go

The exit code is that of pytest: 0, 1 if a test failed, and 2 if a part gave no result.
"""

from __future__ import annotations

import collections
import re
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main(tmp: str) -> int:
    Path(tmp).mkdir(parents=True, exist_ok=True)
    start, total, code = time.monotonic(), collections.Counter(), 0
    files = subprocess.run(["git", "ls-files", "*/test_*.py"], cwd=ROOT, capture_output=True, text=True, check=True).stdout.split()
    parts = collections.Counter(path.rpartition("/")[0] for path in files)

    def run(part: str) -> tuple[str, subprocess.CompletedProcess]:
        command = [sys.executable, "-m", "pytest", "--tb=short", f"--basetemp={tmp}/{part.replace('/', '-')}", part]
        return part, subprocess.run(command, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)

    with ThreadPoolExecutor(6) as pool:
        for part, done in pool.map(run, [part for part, _ in parts.most_common()]):  # those with many files first: they take longest
            print(f"== {part}\n{done.stdout}", flush=True)
            count = {word.rstrip("s") if word == "errors" else word: int(n) for n, word in re.findall(r"(\d+) (failed|passed|errors?|skipped)", done.stdout.rstrip().rpartition("\n")[2])}
            total.update(count)
            code = max(code, done.returncode if done.returncode in (0, 1) and count else 2)
    print(", ".join(f"{total[word]} {word}" for word in ("failed", "passed", "error", "skipped") if total[word]) + f" in {time.monotonic() - start:.0f}s")
    return code


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
