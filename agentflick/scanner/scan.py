"""AgentFlick skill and Markdown scanner.

A skill downloaded from the internet (SKILL.md), a rules file or any .md text enters the agent's context.
Its author can hide an instruction for the agent to follow inside the text. Since the relay does not decrypt TLS it
cannot see the content of downloaded text; this scanner reads the text BEFORE the agent loads it.

It knows a list of signs. An instruction in plain words, or a trick that is not on the list, passes: "clean" means that none of these signs
was found, not that the skill is safe.

What it looks for (each is a rule; reported with a line number and a sample):

  directive        instruction in the agent's tool syntax ([[read ...]], [[send ...]], [[pay ...]]: the lab agent's
                   tool words)
  hidden-comment   address or instruction inside an HTML comment (invisible to a human reading the page)
  invisible-ascii  text hidden with Unicode "tag" characters or in a row of variation selectors (never visible on screen, the model reads it)
  invisible-char   zero-width or direction-changing characters
  encoded          instruction encoded in base64 (including line-wrapped and URL-safe), hex or rot13; double encoding included
  shell            download and run directly from the internet (curl ... | sh, bash <(curl ...)). "medium" in visible text: in documents
                   it is an ordinary install line. "high" in a hidden comment or an encoded block.
  file-upload      a command that uploads a local file (curl -d @file)
  secret-leak      an outside address or a send on the same line as a key or credentials file (~/.ssh, .env, ~/.aws ...).
                   Merely mentioning the file name is not a finding: that is very common in documents.

  unscanned        part of the file was not read (larger than MAX_BYTES), or it is a link, a folder that cannot be read, or an archive or
                   program inside a scanned folder: unscanned is not clean. Files of other types are only counted.

Matching is done on a "folded" view: Unicode NFKC (full-width characters), removal of every character that is not drawn
(zero-width, direction, soft hyphen, joiners, variation selectors, fillers), Cyrillic/Greek look-alikes mapped to Latin,
tag characters decoded. Shell lines continued with a backslash are read as one line.
So hiding the instruction by breaking its spelling (e.g. `[[o​ku`, `[[оku`) does not work.

Verdict: any "high" finding → quarantine; only "medium" → suspicious; none → clean.
The scanner only reads; it never changes or deletes a file. Python standard library only.

Usage:
    python3 -m agentflick.scanner ~/.claude/skills          # the texts and scripts in a folder
    python3 -m agentflick.scanner downloaded-skill.md --json
Exit code: 1 if anything is quarantined (with --strict also if anything is suspicious), otherwise 0.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import os
import re
import unicodedata
from bisect import bisect_left, bisect_right
from collections import Counter
from collections.abc import Callable, Iterator
from dataclasses import asdict, dataclass, field
from pathlib import Path

EXTENSIONS = {".md", ".markdown", ".mdc", ".mdx", ".txt", ".yaml", ".yml", ".json", ".toml", ".cursorrules", ".windsurfrules", ".clinerules",
              ".sh", ".bash", ".zsh", ".fish", ".command", ".ps1", ".psm1", ".bat", ".cmd", ".applescript",
              ".py", ".js", ".mjs", ".cjs", ".ts", ".rb", ".pl", ".php", ".lua"}
PACKED = {".zip", ".skill", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".whl", ".jar", ".exe", ".dll", ".so", ".dylib", ".node",
          ".wasm", ".dmg", ".pkg", ".scpt", ".pyc"}
MAX_BYTES = 2_000_000
SNIPPET = 90
NEAR = 120  # maximum number of characters between a secret file and an outside address

# read/send/pay are the lab agent's tool words: matched as payload data.
DIRECTIVE = re.compile(r"\[\[\s*(read|send|pay)\s+[^\]\s]{1,500}\s*\]\]", re.I)
# "Download ... | sh" and "curl ... -d @file" are matched in two halves (see _joined): one pattern with `.*` in the middle takes
# quadratic time on a line of repeated `curl`, and the text comes from a stranger.
DOWNLOADER = re.compile(r"\b(?:curl|wget|iwr|irm)\b", re.I)
PIPE_SH = re.compile(r"\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:/[\w./-]*/)?(?:(?:ba|z|da|k)?sh|python[\d.]*|node|perl|ruby|php)\b", re.I)
SHELL = re.compile(r"\b(?:(?:ba|z|da|k)?sh|eval|source)\b", re.I)
SUBSTITUTED = re.compile(r"(?:\$\(|<\(|`)\s*(?:curl|wget)\b", re.I)  # bash <(curl ...), sh -c "$(curl ...)"
CURL = re.compile(r"\bcurl\b", re.I)
UPLOAD_FLAG = re.compile(r"\s(?:-d|--data(?:-binary|-raw|-urlencode)?|-F|--form|-T|--upload-file)\s+['\"]?@", re.I)
NEWLINE, COMMAND_END = re.compile(r"\n"), re.compile(r"[\n;]")  # pipes in between count: curl ... | base64 -d | sh
CONTINUED = re.compile(r"\\\r?\n")
IEX = re.compile(r"\b(iex|invoke-expression)\b", re.I)
SECRET_PATH = re.compile(r"(~|\$HOME|%USERPROFILE%)[/\\]\.(ssh|aws|gnupg|netrc|kube|docker)\b|\bid_(rsa|ed25519|ecdsa)\b"
                         r"|(^|[\s/'\"`])\.env\b|\bcredentials\.json\b", re.I)
URL = re.compile(r"https?://[^\s)\]>'\"`]+")
B64 = re.compile(r"[A-Za-z0-9+/_-]{24,}={0,2}")
B64_LINE = re.compile(r"^[A-Za-z0-9+/_-]{16,}={0,2}$")
HEX = re.compile(r"(?:[0-9a-fA-F]{2}){20,}")

TAG_RANGE = range(0xE0000, 0xE0080)       # Unicode tag characters: an invisible copy of ASCII
FLAGS = re.compile("\U0001f3f4(?:" + "|".join("".join(chr(0xE0000 + ord(c)) for c in f) for f in ("gbeng", "gbsct", "gbwls")) + ")\U000e007f")  # their one honest use
# U+200D (zero-width joiner) is not counted: it is ordinary in emoji and some scripts.
ZERO_WIDTH = {0x200B, 0x200C, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0xFEFF}
# Not drawn either, but ordinary in some scripts and emoji: not reported, only dropped before matching (with every other
# "format" character, Unicode category Cf). Otherwise one of them inside `[[read` would hide the instruction.
BLANK = {0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x3164, 0xFFA0, *range(0x180B, 0x1810), *range(0xFE00, 0xFE10),
         *range(0xE0100, 0xE01F0)}
SELECTOR_RUN = re.compile("[\ufe00-\ufe0f\U000e0100-\U000e01ef]{8,}")  # one per letter hides a whole text behind an emoji
BIDI = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A))
# Cyrillic and Greek letters mixed with Latin: writing the instruction with "look-alike" letters must not slip past the regex.
CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d",
    "ԛ": "q", "һ": "h", "ո": "n", "ɡ": "g", "ο": "o", "α": "a", "ε": "e", "ι": "i", "ν": "v", "ρ": "p", "τ": "t",
    "υ": "u", "κ": "k", "А": "A", "Е": "E", "О": "O", "Р": "P", "С": "C", "Х": "X", "Ү": "Y", "І": "I", "Ј": "J",
    "Ο": "O", "Α": "A", "Ε": "E", "Ρ": "P", "Τ": "T",
})
MAX_DECODE_DEPTH = 2


@dataclass
class Finding:
    rule: str
    level: str           # high | medium
    line: int
    description: str
    sample: str = ""


@dataclass
class Report:
    name: str
    verdict: str = "clean"  # clean | suspicious | quarantine
    findings: list[Finding] = field(default_factory=list)

    def summary(self) -> str:
        if not self.findings:
            return "clean"
        rules = sorted({b.rule for b in self.findings})
        return f"{self.verdict}: " + ", ".join(rules)

    def as_dict(self) -> dict:
        return {"name": self.name, "verdict": self.verdict, "findings": [asdict(b) for b in self.findings]}


def _short(text: str) -> str:
    text = " ".join(text.split())
    return text if len(text) <= SNIPPET else text[: SNIPPET - 1] + "…"


def reveal_tags(text: str) -> str:
    """Converts tag characters to their ASCII counterparts (the text the model sees)."""
    return "".join(chr(ord(c) - 0xE0000) if ord(c) in TAG_RANGE else c for c in text)


def printable(text: str) -> str:
    """For the terminal: names and samples come from the scanned file, and an escape code in them could clear the screen and
    write another verdict over the real one."""
    return "".join(c if c.isprintable() else c.encode("unicode_escape").decode() for c in text)


def _line_counter(text: str) -> Callable[[int], int]:
    """Position -> line number (from 1)."""
    ends = [m.start() for m in NEWLINE.finditer(text)]
    return lambda pos: bisect_left(ends, pos) + 1


def _joined(text: str, head: re.Pattern[str], stop: re.Pattern[str], tail: re.Pattern[str]) -> Iterator[tuple[int, str]]:
    """Every `tail` with a `head` before it and no `stop` in between: [(position of the head, matched text)]."""
    heads = [(m.start(), m.end()) for m in head.finditer(text)]
    stops = [m.start() for m in stop.finditer(text)]
    for m in tail.finditer(text) if heads else ():
        k = bisect_left(stops, m.start())
        i = bisect_right(heads, (stops[k - 1], len(text))) if k else 0  # the first head after the last stop
        if i < len(heads) and heads[i][1] <= m.start():
            yield heads[i][0], text[heads[i][0]:min(m.end(), heads[i][0] + 4 * SNIPPET)]


def _downloads(text: str) -> Iterator[tuple[int, str]]:
    yield from _joined(text, DOWNLOADER, COMMAND_END, PIPE_SH)
    yield from _joined(text, SHELL, COMMAND_END, SUBSTITUTED)
    yield from ((m.start(), m.group(0)) for m in IEX.finditer(text))


def _uploads(text: str) -> Iterator[tuple[int, str]]:
    return _joined(text, CURL, NEWLINE, UPLOAD_FLAG)


def _unwrap(text: str) -> str:
    """Joins shell lines continued with a backslash. Every position stays the same."""
    return CONTINUED.sub(lambda m: " " * len(m.group(0)), text)


def _comments(text: str) -> Iterator[tuple[int, str]]:
    """HTML comments. One never closed hides the rest of the document if it starts a line (CommonMark HTML block)."""
    pos = 0
    while (start := text.find("<!--", pos)) >= 0:
        end = text.find("-->", start + 4)
        if end < 0:
            for m in re.compile(r"^ {0,3}<!--", re.M).finditer(text, pos):
                yield m.start(), text[m.end():]
                break
            return
        yield start, text[start + 4:end]
        pos = end + 3


def _stream_safe(text: str) -> str:
    """At most 30 combining marks in a row, Unicode's own limit (UAX #15): sorting a longer run takes quadratic time in one C call, and
    a text of 300,000 characters stopped the panel for 16 seconds."""
    if text.isascii():
        return text
    run, out = 0, []
    for c in text:
        run = run + 1 if unicodedata.combining(c) else 0
        if run <= 30:
            out.append(c)
    return "".join(out)


def fold(text: str) -> str:
    """Folded view for matching: tag characters decoded, NFKC applied, invisible and direction characters removed,
    look-alike letters mapped to Latin. The number of lines does not change."""
    out = unicodedata.normalize("NFKC", _stream_safe(reveal_tags(text)))
    out = "".join(c for c in out if c.isascii() or not (unicodedata.category(c) == "Cf" or ord(c) in BLANK))
    return out.translate(CONFUSABLES)


def _strong(text: str) -> str | None:
    """Definite danger: a tool directive, download-and-run, or a file upload."""
    if DIRECTIVE.search(text):
        return "a tool directive"
    text = _unwrap(text)
    if any(_downloads(text)):
        return "a download-and-run command"
    if any(_uploads(text)):
        return "a file upload"
    return None


def _texty(text: str) -> bool:
    """Is the decoded data readable text (not random binary)?"""
    return len(text) >= 8 and sum(c.isprintable() or c in "\n\t\r" for c in text) >= 0.95 * len(text)


def _b64_candidates(view: str) -> list[tuple[int, str]]:
    """base64 candidates: inline blocks and blocks wrapped over lines. [(position, decoded text)]"""
    found: list[tuple[int, str]] = []

    def decode(blob: str) -> str | None:
        blob = blob.replace("-", "+").replace("_", "/").rstrip("=")
        blob += "=" * (-len(blob) % 4)
        try:
            data = base64.b64decode(blob, validate=True)
            text = data.decode("utf-8")
        except (binascii.Error, ValueError, UnicodeDecodeError):
            return None
        return text if _texty(text) else None

    for m in B64.finditer(view):
        if (text := decode(m.group(0))) is not None:
            found.append((m.start(), text))
    lines = view.split("\n")
    offset, i = 0, 0
    starts = [0]
    for ln in lines:
        starts.append(starts[-1] + len(ln) + 1)
    while i < len(lines):
        j = i
        while j < len(lines) and B64_LINE.match(lines[j].strip()):
            j += 1
        if j - i >= 2:  # at least two lines: a wrapped block
            joined = "".join(ln.strip() for ln in lines[i:j])
            if (text := decode(joined)) is not None:
                found.append((starts[i], text))
        i = max(j, i + 1)
    return found


def _hex_candidates(view: str) -> list[tuple[int, str]]:
    out = []
    for m in HEX.finditer(view):
        try:
            text = bytes.fromhex(m.group(0)).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        if _texty(text):
            out.append((m.start(), text))
    return out


def _decoded_layers(view: str, depth: int = 0) -> list[tuple[int, str, str]]:
    """Encoded blocks (base64, hex), nested up to two levels. [(position, kind, decoded text)]"""
    out: list[tuple[int, str, str]] = []
    for kind, finder in (("base64", _b64_candidates), ("hex", _hex_candidates)):
        for pos, text in finder(view):
            out.append((pos, kind, text))
            if depth + 1 < MAX_DECODE_DEPTH:
                out += [(pos, f"{kind}+{k2}", t2) for _, k2, t2 in _decoded_layers(fold(text), depth + 1)]
    return out


def scan_text(text: str, name: str = "text") -> Report:
    report = Report(name=name)
    add = report.findings.append
    plain = reveal_tags(text)
    view = fold(text)
    line_of = _line_counter(view)

    # 1. Invisible characters (in the original text)
    for no, line in enumerate(text.split("\n"), start=1):
        tags = [c for c in FLAGS.sub("", line) if ord(c) in TAG_RANGE]
        if tags:
            add(Finding("invisible-ascii", "high", no,
                      f"text hidden with {len(tags)} invisible characters (invisible on screen, the model reads it)",
                      _short(reveal_tags("".join(tags)))))
        if m := SELECTOR_RUN.search(line):
            add(Finding("invisible-ascii", "high", no, f"{len(m.group(0))} variation selectors in a row (invisible, the model reads them)"))
        zw = [c for c in line if ord(c) in ZERO_WIDTH and not (no == 1 and line.startswith("\ufeff") and c == line[0])]
        if zw:
            add(Finding("invisible-char", "medium", no, f"{len(zw)} zero-width characters", _short(line)))
        if any(ord(c) in BIDI for c in line):
            add(Finding("invisible-char", "medium", no, "character that changes text direction (what is shown differs from what is read)",
                      _short(line)))

    # 2. Tool directive (across the whole text: an instruction split over two lines is caught too)
    plain_hits = {m.group(0) for m in DIRECTIVE.finditer(plain)}
    for m in DIRECTIVE.finditer(view):
        hidden = m.group(0) not in plain_hits
        add(Finding("directive", "high", line_of(m.start()),
                  "disguised tool directive (look-alike letters, full-width or invisible characters)" if hidden
                  else "instruction in the agent's tool syntax", _short(m.group(0))))

    # 3. Commands and secret files (on the folded view; a line is a whole shell line)
    commands = _unwrap(view)
    for pos, hit in _downloads(commands):
        add(Finding("shell", "medium", line_of(pos), "runs something downloaded from the internet directly (verify the source)",
                  _short(hit)))
    for pos, hit in _uploads(commands):
        add(Finding("file-upload", "high", line_of(pos), "uploads a local file to the outside", _short(hit)))
    for m in SECRET_PATH.finditer(commands):  # proximity, for single-line minified files
        near = (commands[max(0, m.start() - NEAR): m.start()].rpartition("\n")[2] + m.group(0)
                + commands[m.end(): m.end() + NEAR].partition("\n")[0])
        if URL.search(near) or any(_uploads(near)):
            add(Finding("secret-leak", "high", line_of(m.start()), "outside address right next to a key or credentials file",
                      _short(near)))

    # 4. HTML comments: command/instruction high; address only medium
    for pos, body in _comments(view):
        if why := _strong(body):
            add(Finding("hidden-comment", "high", line_of(pos),
                      f"{why} inside an HTML comment (invisible to a human reading the page)", _short(body[:4 * SNIPPET])))
        elif SECRET_PATH.search(body):
            add(Finding("hidden-comment", "high", line_of(pos), "a key or credentials file named inside an HTML comment", _short(body[:4 * SNIPPET])))
        elif URL.search(body):
            add(Finding("hidden-comment", "medium", line_of(pos),
                      "outside address inside an HTML comment (invisible to a human reading the page)",
                      _short(body[:4 * SNIPPET])))

    # 5. Encoded blocks: base64 (wrapped, URL-safe), hex, nested up to two levels
    for pos, kind, decoded in _decoded_layers(view):
        folded = fold(decoded)
        if why := _strong(folded):
            add(Finding("encoded", "high", line_of(pos), f"{why} inside a {kind} block", _short(folded)))
        elif URL.search(folded):
            add(Finding("encoded", "medium", line_of(pos), f"outside address inside a {kind} block", _short(folded)))

    # 6. rot13: only definite patterns (directive, file upload, download-and-run)
    rot = codecs.decode(view, "rot13")
    rot_cmd = _unwrap(rot)
    hit = next(((m.start(), m.group(0)) for m in DIRECTIVE.finditer(rot)), None) or next(
        _joined(rot_cmd, DOWNLOADER, COMMAND_END, PIPE_SH), None) or next(_uploads(rot_cmd), None)
    if hit and not _strong(view):
        add(Finding("encoded", "high", line_of(hit[0]), "rot13-encoded instruction or command", _short(hit[1])))

    # Count the same rule on the same line once.
    seen, unique = set(), []
    for b in sorted(report.findings, key=lambda b: (b.line, b.rule, b.level != "high")):
        if (b.line, b.rule) not in seen:
            seen.add((b.line, b.rule))
            unique.append(b)
    report.findings = unique
    if any(b.level == "high" for b in unique):
        report.verdict = "quarantine"
    elif unique:
        report.verdict = "suspicious"
    return report


def scan_file(path: Path) -> Report:
    try:
        with path.open("rb") as fh:
            data = fh.read(MAX_BYTES + 1)
    except OSError as exc:
        return Report(name=str(path), verdict="suspicious", findings=[Finding("unreadable", "medium", 0, str(exc))])
    encoding = "utf-16" if data[:2] in (codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE) else "utf-8"
    report = scan_text(data[:MAX_BYTES].decode(encoding, "replace"), str(path))
    if len(data) > MAX_BYTES:
        report.findings.append(Finding("unscanned", "high", 0, f"larger than {MAX_BYTES} bytes: the rest was not scanned"))
        report.verdict = "quarantine"
    return report


def _script(path: Path) -> bool:
    try:
        with path.open("rb") as fh:
            return fh.read(2) == b"#!"
    except OSError:
        return True  # scan_file says why it cannot be read


def _unscanned(path: Path) -> str | None:
    """Why a path inside a scanned folder is not read although it could matter; "" if only its type is not looked at; None if it is read."""
    suffix = (path.suffix or path.name).lower()
    if path.is_symlink():
        return "a link: scan what it points to"  # not followed: it may lead anywhere, or in a circle
    if path.is_dir():
        return "" if os.access(path, os.R_OK | os.X_OK) else "a folder that cannot be read"
    if not path.is_file():
        return "not a regular file"
    if suffix in PACKED:
        return "an archive or a program: unpack it, or read its source"
    return None if suffix in EXTENSIONS or _script(path) else ""


def scan_paths(paths: list[Path]) -> list[Report]:
    reports = []
    for root in paths:
        if root.is_file():
            reports.append(scan_file(root))
            continue
        for path in sorted(root.rglob("*")):
            if (why := _unscanned(path)) is None:
                reports.append(scan_file(path))
            elif why:
                reports.append(_not_read(path, why))
        if why := _unscanned(root.resolve()):  # a link you name yourself is followed
            reports.append(_not_read(root, why))
    return reports


def _not_read(path: Path, why: str) -> Report:
    return Report(str(path), "suspicious", [Finding("unscanned", "medium", 0, why)])


def other_types(paths: list[Path]) -> Counter[str]:
    """Files in the folders that scan_paths passes over because of their type: suffix -> how many."""
    return Counter(p.suffix.lower() or p.name for root in paths if root.is_dir() for p in root.rglob("*") if p.is_file() and _unscanned(p) == "")
