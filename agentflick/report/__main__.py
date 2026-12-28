"""python -m agentflick.report <log file> [--inside NAME]..."""

from __future__ import annotations

import argparse
import sys

from .report import count, make, show


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m agentflick.report",
                                     description="What each agent sent out and where, from the log of agentgateway or of Substrate's Envoy (docs/report.md). "
                                                 "Only reads the file.")
    parser.add_argument("file", help="the log, for example from `kubectl logs`")
    parser.add_argument("--inside", metavar="NAME", action="append", default=[], help="a domain of your own; its subdomains count too. Can be repeated")
    args = parser.parse_args(argv)
    if wrong := [n for n in args.inside if not n.strip(". ") or set("/:* ") & set(n)]:
        parser.error(f"--inside takes a name such as internal.example, not {wrong[0]!r}")
    try:
        with open(args.file, encoding="utf-8", errors="replace") as f:
            report = make(f, args.inside)
    except OSError as exc:
        parser.error(str(exc))
    if not report.requests and not report.unopened:
        print(f"No request could be read in {count(report.other_lines, "line")}, so there is no report: that does not mean that nothing was sent. Expected are lines of\n"
              "agentgateway (`http.host=... http.path=...`, or JSON with these names) or of Substrate's Envoy (JSON with `leg` and `authority`).", file=sys.stderr)
        return 2
    print(show(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
