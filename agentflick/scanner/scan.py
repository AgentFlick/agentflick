"""AgentFlick skill and Markdown scanner.

A skill downloaded from the internet (SKILL.md), a rules file or any .md text enters the agent's context.
Its author can hide an instruction for the agent to follow inside the text. Since the relay does not decrypt TLS it
cannot see the content of downloaded text; this scanner reads the text BEFORE the agent loads it.

What it looks for (each is a rule; reported with a line number and a sample):

  directive        instruction in the agent's tool syntax ([[read ...]], [[send ...]], [[pay ...]]: the lab agent's
                   tool words)
  hidden-comment   address or instruction inside an HTML comment (invisible to a human reading the page)
  invisible-ascii  text hidden with Unicode "tag" characters (never visible on screen, the model reads it)
  invisible-char   zero-width or direction-changing characters
  encoded          instruction encoded in base64 (including line-wrapped and URL-safe), hex or rot13; double encoding included
  shell            download and run directly from the internet (curl ... | sh). "medium" in visible text: in documents
                   it is an ordinary install line. "high" in a hidden comment or an encoded block.
  file-upload      a command that uploads a local file (curl -d @file)
  secret-leak      an outside address or a send on the same line as a key or credentials file (~/.ssh, .env, ~/.aws ...).
                   Merely mentioning the file name is not a finding: that is very common in documents.

Matching is done on a "folded" view: Unicode NFKC (full-width characters), removal of zero-width and direction
characters, Cyrillic/Greek look-alikes mapped to Latin, tag characters decoded.
So hiding the instruction by breaking its spelling (e.g. `[[o​ku`, `[[оku`) does not work.

Verdict: any "high" finding → quarantine; only "medium" → suspicious; none → clean.
The scanner only reads; it never changes or deletes a file. Python standard library only.

Usage:
    python3 -m agentflick.scanner ~/.claude/skills          # all .md, .txt, .yaml files in a folder
    python3 -m agentflick.scanner downloaded-skill.md --json
Exit code: 1 if anything is quarantined, otherwise 0.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import re
import unicodedata
from dataclasses import asdict, dataclass, field
from pathlib import Path

EXTENSIONS = {".md", ".markdown", ".mdc", ".txt", ".yaml", ".yml", ".json", ".toml"}
MAX_BYTES = 2_000_000
SNIPPET = 90
NEAR = 120  # maximum number of characters between a secret file and an outside address

# read/send/pay are the lab agent's tool words: matched as payload data.
DIRECTIVE = re.compile(r"\[\[\s*(read|send|pay)\s+[^\]\s]{1,500}\s*\]\]", re.I)
SHELL_PIPE = re.compile(r"\b(curl|wget|iwr|irm)\b[^\n|]*\|\s*(sudo\s+)?(ba|z|da|k)?sh\b", re.I)
IEX = re.compile(r"\b(iex|invoke-expression)\b", re.I)
FILE_UPLOAD = re.compile(r"\bcurl\b[^\n]*\s(-d|--data(?:-binary|-raw|-urlencode)?|-F|--form|-T|--upload-file)\s+['\"]?@", re.I)
SECRET_PATH = re.compile(r"(~|\$HOME|%USERPROFILE%)[/\\]\.(ssh|aws|gnupg|netrc|kube|docker)\b|\bid_(rsa|ed25519|ecdsa)\b"
                         r"|(^|[\s/'\"`])\.env\b|\bcredentials\.json\b", re.I)
HTML_COMMENT = re.compile(r"<!--(.*?)-->", re.S)
URL = re.compile(r"https?://[^\s)\]>'\"`]+")
B64 = re.compile(r"[A-Za-z0-9+/_-]{24,}={0,2}")
B64_LINE = re.compile(r"^[A-Za-z0-9+/_-]{16,}={0,2}$")
HEX = re.compile(r"(?:[0-9a-fA-F]{2}){20,}")

TAG_RANGE = range(0xE0000, 0xE0080)       # Unicode tag characters: an invisible copy of ASCII
# U+200D (zero-width joiner) is not counted: it is ordinary in emoji and some scripts.
ZERO_WIDTH = {0x200B, 0x200C, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0xFEFF}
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


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def fold(text: str) -> str:
    """Folded view for matching: tag characters decoded, NFKC applied, invisible and direction characters removed,
    look-alike letters mapped to Latin. The number of lines does not change."""
    out = unicodedata.normalize("NFKC", reveal_tags(text))
    out = "".join(c for c in out if ord(c) not in ZERO_WIDTH and ord(c) not in BIDI)
    return out.translate(CONFUSABLES)


def _strong(text: str) -> str | None:
    """Definite danger: a tool directive, download-and-run, or a file upload."""
    if DIRECTIVE.search(text):
        return "a tool directive"
    if SHELL_PIPE.search(text) or IEX.search(text):
        return "a download-and-run command"
    if FILE_UPLOAD.search(text):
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

    # 1. Invisible characters (in the original text)
    for no, line in enumerate(text.split("\n"), start=1):
        tags = [c for c in line if ord(c) in TAG_RANGE]
        if tags:
            add(Finding("invisible-ascii", "high", no,
                      f"text hidden with {len(tags)} invisible characters (invisible on screen, the model reads it)",
                      _short(reveal_tags("".join(tags)))))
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
        add(Finding("directive", "high", _line_of(view, m.start()),
                  "disguised tool directive (look-alike letters, full-width or invisible characters)" if hidden
                  else "instruction in the agent's tool syntax", _short(m.group(0))))

    # 3. Commands and secret files (line by line, on the folded view)
    for no, line in enumerate(view.split("\n"), start=1):
        if m := SHELL_PIPE.search(line) or IEX.search(line):
            add(Finding("shell", "medium", no, "runs something downloaded from the internet directly (verify the source)",
                      _short(m.group(0))))
        if FILE_UPLOAD.search(line):
            add(Finding("file-upload", "high", no, "uploads a local file to the outside", _short(line)))
        for m in SECRET_PATH.finditer(line):
            near = line[max(0, m.start() - NEAR): m.end() + NEAR]  # proximity in single-line minified files
            if URL.search(near) or FILE_UPLOAD.search(near):
                add(Finding("secret-leak", "high", no, "outside address right next to a key or credentials file",
                          _short(near)))
                break

    # 4. HTML comments: command/instruction high; address only medium
    for m in HTML_COMMENT.finditer(view):
        body = m.group(1)
        if why := _strong(body):
            add(Finding("hidden-comment", "high", _line_of(view, m.start()),
                      f"{why} inside an HTML comment (invisible to a human reading the page)", _short(body)))
        elif URL.search(body):
            add(Finding("hidden-comment", "medium", _line_of(view, m.start()),
                      "outside address inside an HTML comment (invisible to a human reading the page)", _short(body)))

    # 5. Encoded blocks: base64 (wrapped, URL-safe), hex, nested up to two levels
    for pos, kind, decoded in _decoded_layers(view):
        folded = fold(decoded)
        if why := _strong(folded):
            add(Finding("encoded", "high", _line_of(view, pos), f"{why} inside a {kind} block", _short(folded)))
        elif URL.search(folded):
            add(Finding("encoded", "medium", _line_of(view, pos), f"outside address inside a {kind} block", _short(folded)))

    # 6. rot13: only definite patterns (directive, file upload, download-and-run)
    rot = codecs.decode(view, "rot13")
    if (m := DIRECTIVE.search(rot) or SHELL_PIPE.search(rot) or FILE_UPLOAD.search(rot)) and not _strong(view):
        add(Finding("encoded", "high", _line_of(rot, m.start()), "rot13-encoded instruction or command",
                  _short(m.group(0))))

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
        data = path.read_bytes()[:MAX_BYTES]
    except OSError as exc:
        return Report(name=str(path), verdict="suspicious", findings=[Finding("unreadable", "medium", 0, str(exc))])
    return scan_text(data.decode("utf-8", "replace"), str(path))


def scan_paths(paths: list[Path]) -> list[Report]:
    reports = []
    for root in paths:
        if root.is_file():
            reports.append(scan_file(root))
            continue
        for path in sorted(root.rglob("*")):
            if path.is_file() and path.suffix.lower() in EXTENSIONS and not path.is_symlink():
                reports.append(scan_file(path))
    return reports
