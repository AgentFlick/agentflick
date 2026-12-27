"""python3 -m agentflick.scanner mcp <tools.json> [--pins pins.json] [--update] [--json] [--draft https://host/mcp]

MCP tool poisoning and rug pulls. The model reads each tool's name, description and parameter descriptions as instructions,
so they are scanned like a skill (hidden characters, tool directives, uploads; an instruction in plain words passes). A tool that was fine when you approved it can
change later ("rug pull"); each tool's SHA-256 is pinned, and a later difference is reported even if the new text is plain.

Input: the JSON a server returns for `tools/list` (`{"tools": [...]}`) or just the list. Exit code 1: a quarantined tool or a
changed pin. The pin file is yours to keep (git is fine). `--update` pins every tool that is not quarantined: read the new ones first.
`--draft`: a first version of what the gateway has to know of these tools (`tools`, docs/substrate.md), for you to correct.
A server can send its list in pages (`nextCursor`): put all of them into one list, because a part of it is an error here.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections.abc import Collection, Mapping
from pathlib import Path
from typing import Any

from .scan import SECRET_PATH, Report, fold, printable, scan_text

MAX_TOOLS = 500
MAX_NODES = 20_000  # per tool; past this the tool is quarantined, never silently cut short
GONE = "gone:"  # before the pin of a tool that was missing at the last --update: if it comes back with another text, that is a change


def _strings(value: Any) -> tuple[list[str], bool]:
    """Every string in a tool's schema (parameter descriptions, enum values, defaults): the model reads all of them.

    Walks the whole structure (no depth limit, so nesting cannot hide text) up to MAX_NODES nodes. Returns (strings, complete).
    """
    out: list[str] = []
    stack, nodes = [value], 0
    while stack:
        nodes += 1
        if nodes > MAX_NODES:
            return out, False
        item = stack.pop()
        if isinstance(item, str):
            out.append(item)
        elif isinstance(item, dict):
            for k, v in reversed(list(item.items())):  # reversed: the stack pops in document order
                stack.extend((v, k))
        elif isinstance(item, list):
            stack.extend(reversed(item))
    return out, True


def fingerprint(tool: dict[str, Any]) -> str:
    """Stable hash of everything the model sees about the tool (key order and whitespace do not matter)."""
    return hashlib.sha256(json.dumps(tool, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
                          .encode("utf-8", "surrogatepass")).hexdigest()


def check_tools(tools: list[dict[str, Any]], pins: dict[str, str]) -> dict[str, Any]:
    """Scans every tool and compares it with the pins. Returns {"tools": [...], "removed": [...], "ok": bool}."""
    rows, seen = [], set()
    for tool in tools:
        name = str(tool.get("name", "?"))
        texts, complete = _strings(tool)
        report: Report = scan_text("\n".join(texts), name=name)
        findings = [f"line {b.line}: {b.rule}: {b.description}" for b in report.findings]
        verdict = report.verdict
        if verdict == "clean" and SECRET_PATH.search(fold("\n".join(texts))):
            verdict = "suspicious"
            findings.append("names a key or credentials file")
        if not complete:  # unscanned text is not clean text
            verdict = "quarantine"
            findings.append(f"schema larger than {MAX_NODES} nodes: not fully scanned")
        if (looks := fold(name)) in seen:
            verdict = "quarantine"
            findings.append("another tool has the same name, or one that looks the same: a client may call either one")
        seen.add(looks)
        digest = fingerprint(tool)
        pinned = pins[name].removeprefix(GONE) if name in pins else None
        status = "new" if pinned is None else "same" if pinned == digest else "CHANGED"
        rows.append({"name": name, "pin": status, "verdict": verdict, "sha256": digest, "findings": findings})
    removed = sorted(name for name in set(pins) - {r["name"] for r in rows} if not pins[name].startswith(GONE))
    ok = (not removed and len(tools) <= MAX_TOOLS
          and all(r["pin"] != "CHANGED" and r["verdict"] != "quarantine" for r in rows))
    return {"tools": rows, "removed": removed, "ok": ok, "too_many_tools": len(tools) > MAX_TOOLS}


def load_tools(path: Path) -> list[dict[str, Any]]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except RecursionError as exc:  # absurdly deep JSON: refuse it instead of crashing or skipping it
        raise ValueError("JSON nested too deeply") from exc
    if isinstance(data, dict) and data.get("nextCursor"):
        raise ValueError("only a part of the list: the server has more tools (nextCursor). Ask for the rest and put all of them into one list")
    tools = data.get("tools") if isinstance(data, dict) else data
    if not isinstance(tools, list) or not all(isinstance(t, dict) for t in tools):
        raise ValueError("expected a list of tools or {\"tools\": [...]}")
    return tools


def load_pins(path: Path) -> dict[str, str]:
    pins = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    if not isinstance(pins, dict) or not all(isinstance(v, str) for v in pins.values()):
        raise ValueError(f"{path}: not a pin file")
    return pins


READS = frozenset("get list search read find fetch query describe show count check lookup view".split())
UNDOES = frozenset("delete remove cancel update edit change replace overwrite move rename reset revoke disable archive close merge execute run exec eval call".split())  # whoever it names gets nothing by it
# Words in the name of an argument that says who gets something and how much, or opens something to others.
RECEIVES = frozenset("to cc bcc recipient recipients receiver receivers email emails mail address addresses participant participants attendee attendees guest guests invitee invitees member members "
                     "user users username assignee assignees reviewer reviewers channel channels room chat conversation group groups team iban account payee beneficiary webhook url uri link callback "
                     "amount visibility access share shared public private permission permissions scope audience organization org owner repo repository".split())


def _words(name: str) -> list[str]:
    return re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", name).replace("-", " ").replace("_", " ").replace(".", " ").lower().split()


def seems(tool: dict[str, Any]) -> tuple[bool, list[str]]:
    """Whether it seems to change nothing and to tell nobody anything, and if not, its arguments that say who gets something by it. From names, and from what the server says of itself."""
    name, schema, hints = str(tool.get("name", "?")), tool.get("inputSchema"), tool.get("annotations")
    fields = schema.get("properties") if isinstance(schema, dict) else None
    who = [str(field) for field in fields if set(_words(str(field))) & RECEIVES and _words(str(field)) not in (["email", "id"], ["mail", "id"])] if isinstance(fields, dict) else []
    reads = hints.get("readOnlyHint") if isinstance(hints, dict) else None
    if not any("url" in _words(field) or "uri" in _words(field) for field in who) and (reads is True or reads is None and _words(name)[:1] and _words(name)[0] in READS):
        return True, []
    return False, [] if set(_words(name)[:1]) & UNDOES else who


def draft(servers: Mapping[str, Mapping[str, tuple[bool, Collection[str]]]]) -> str:
    """The value `tools` for the chart: address -> tool -> what it seems() to do. Nobody may use it unread: what is wrong in `free` lets things out."""
    write = json.dumps  # a list as JSON writes it is one in YAML too, whatever the names hold
    lines = ["# A draft, made from the names of the tools and what the server says of them. As it stands it says what the gateway goes by without a list: each line that you correct",
             "# saves questions. Read all of them: what stands in `free` can never be stopped.", "tools:"]
    for address, tools in servers.items():
        lines += [f"  {write(address)}:", f"    free: {write([name for name, (harmless, _) in tools.items() if harmless])}   # these seem to change nothing and to tell nobody anything",
                  "    to:           # who gets something by these: add what is missing, take out what is not that"]
        lines += [f"      {write(name)}: {write(list(who))}" for name, (_, who) in tools.items() if who] or ["      {}"]
        lines += ["    known: []     # who may always get something, for example \"@example.com\". Whom the task names (`ctl task`) need not be here"]
        lines += [f"    # asks each time: {printable(write(name))}" for name, (harmless, who) in tools.items() if not harmless and not who]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python3 -m agentflick.scanner mcp", description=__doc__.split("\n\n")[0])
    parser.add_argument("tools", type=Path, help="JSON of the server's tools/list answer")
    parser.add_argument("--pins", type=Path, default=Path("mcp-pins.json"), help="pin file (default: mcp-pins.json)")
    parser.add_argument("--update", action="store_true", help="write pins for the tools that are not quarantined")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--draft", metavar="ADDRESS", help="print a first version of the gateway's list for these tools (docs/substrate.md) and do nothing else")
    args = parser.parse_args(argv)
    try:
        tools = load_tools(args.tools)
        pins = load_pins(args.pins)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    if args.draft:
        print(draft({args.draft: {str(tool.get("name", "?")): seems(tool) for tool in tools}}), end="")
        return 0
    result = check_tools(tools, pins)
    if args.update:
        # A quarantined tool keeps the pin it had: without it, its next version would count as new instead of changed.
        offered = {r["name"] for r in result["tools"]}
        keep = {name: ("" if name in offered else GONE) + pin.removeprefix(GONE) for name, pin in pins.items()}
        keep |= {r["name"]: r["sha256"] for r in result["tools"] if r["verdict"] != "quarantine"}
        args.pins.write_text(json.dumps(keep, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        for r in result["tools"]:
            mark = "✗" if r["verdict"] == "quarantine" or r["pin"] == "CHANGED" else "?" if r["verdict"] != "clean" or r["pin"] == "new" else "✓"
            print(f"{mark} {printable(r['name']):30} pin: {r['pin']:7} scan: {r['verdict']}")
            for f in r["findings"]:
                print(f"      {printable(f)}")
        if result["too_many_tools"]:
            print(f"✗ more than {MAX_TOOLS} tools: every tool was scanned, but the run fails; review the list")
        for name in result["removed"]:
            print(f"? {printable(name):30} pinned earlier, no longer offered")
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
