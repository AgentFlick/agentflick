"""python3 -m agentflick.scanner <file or folder>... [--json] [--strict]"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .scan import other_types, printable, scan_paths

ICON = {"clean": "✓", "suspicious": "?", "quarantine": "✗"}
LABEL = {"clean": "CLEAN", "suspicious": "SUSPICIOUS", "quarantine": "QUARANTINE"}


def main(argv: list[str] | None = None) -> int:
    args_list = sys.argv[1:] if argv is None else argv
    if args_list[:1] == ["mcp"]:  # MCP tool descriptions: scan + pin (agentflick/scanner/mcp.py)
        from .mcp import main as mcp_main
        return mcp_main(args_list[1:])
    parser = argparse.ArgumentParser(prog="python3 -m agentflick.scanner",
                                     description="Looks for known signs of hidden instructions in downloaded skills (read-only). A clean "
                                                 "result does not mean that a skill is safe.")
    parser.add_argument("paths", nargs="+", type=Path)
    parser.add_argument("--json", action="store_true", help="print the result as JSON")
    parser.add_argument("--all", action="store_true", help="also list clean files")
    parser.add_argument("--strict", action="store_true", help="exit code 1 for suspicious files too, and for what could not be scanned")
    args = parser.parse_args(args_list)
    missing = [str(p) for p in args.paths if not p.exists()]
    if missing:
        parser.error("not found: " + ", ".join(missing))

    reports = scan_paths(args.paths)
    if args.json:
        print(json.dumps([r.as_dict() for r in reports], indent=2))
    else:
        for r in reports:
            if r.verdict == "clean" and not args.all:
                continue
            print(f"{ICON[r.verdict]} {LABEL[r.verdict]:10} {printable(r.name)}")
            for b in r.findings:
                print(f"    line {b.line:<4} {b.level:6} {b.rule:17} {b.description}")
                if b.sample:
                    print(f"{'':34}» {printable(b.sample)}")
        counts = {k: sum(r.verdict == k for r in reports) for k in ICON}
        print(f"\n{len(reports)} files scanned: {counts['clean']} clean, {counts['suspicious']} suspicious, "
              f"{counts['quarantine']} quarantined.")
    if skipped := other_types(args.paths):
        print(f"{skipped.total()} files of other types were not scanned: " + ", ".join(f"{n} {printable(s)}" for s, n in skipped.most_common(8)),
              file=sys.stderr if args.json else sys.stdout)
    return 1 if any(r.verdict == "quarantine" or args.strict and r.verdict != "clean" for r in reports) else 0


if __name__ == "__main__":
    sys.exit(main())
