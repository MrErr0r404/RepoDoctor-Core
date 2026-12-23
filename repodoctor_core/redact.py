"""Everything a report stores goes through here, so that no password or key ends up in it."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from urllib.parse import quote

from . import config
from .checks.secrets import PATTERNS
from .models import SEVERITIES, Finding, Target

HIDDEN, HIDDEN_LINE = "[hidden: possible secret]", "[line hidden: possible secret]"
_SHAPE = re.compile("|".join(p for _, p in PATTERNS.values()) + r"|\bgh[pousr]_\w{20,}|\beyJ[\w-]{10,}\.[\w-]{10,}(?:\.[\w-]*)?"
                    r"|(?<=://)[^/\s:@]*:[^/\s@]+(?=@)")
_NAME = r"passw(?:or)?d|pwd|passphrase|secret|token|credential|api[\s_-]?key|access[_-]?key|private[_-]?key"
_GIVEN = re.compile(rf"(?:{_NAME})[\w-]{{0,100}}[\"']?\s{{0,20}}[=:]\s{{0,20}}[\"']?[^\s\"'&]{{6,}}", re.I)
_SECRET_LINE = re.compile(rf"(?:{_NAME})[^\n]*?[=:][^\n]*?[\"'`]|(?:{_NAME})\w*\s*[=:]\s*\S", re.I)
_INVISIBLE = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f\u00ad\u061c\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]")


def visible(text: str) -> str:
    """Show control and direction characters instead of letting them act."""
    return _INVISIBLE.sub(lambda m: f"\\u{ord(m[0]):04x}", text.replace("\t", "    "))


def clean(value, most: int = 500):
    """The same text, list or dictionary without anything that looks like a secret."""
    if isinstance(value, dict):
        return {clean(k): clean(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [clean(v) for v in value]
    if not isinstance(value, str):
        return value
    text = visible(_GIVEN.sub(HIDDEN, _SHAPE.sub(HIDDEN, value)))
    return text if len(text) <= most else text[:most - 1] + "…"


class Excerpts:
    """The lines around a problem. `allowed` is False when nobody knows which lines hold a secret."""

    def __init__(self, root: Path, secrets: list[Finding], allowed: bool):
        self.root, self.allowed = root, allowed
        self.secret_lines: dict[str, set[int]] = {}
        for f in secrets:
            self.secret_lines.setdefault(f.path, set()).update(range(f.line, f.end_line + 1))
        self._files: dict[str, list[str]] = {}

    def _lines(self, path: str) -> list[str]:
        if path not in self._files:
            if len(self._files) > 50:
                self._files.clear()
            try:
                self._files[path] = (self.root / path).read_bytes().decode("utf-8", "replace").split("\n")
            except OSError:
                self._files[path] = []
        return self._files[path]

    def hides(self, path: str | None, number: int | None) -> bool:
        if not path or not number:
            return False
        lines = self._lines(path)
        text = lines[number - 1] if number <= len(lines) else ""
        return number in self.secret_lines.get(path, ()) or bool(_SHAPE.search(text) or _SECRET_LINE.search(text))

    def of(self, f: Finding) -> list[dict] | None:
        if not self.allowed or f.secret or not f.path or not f.line:
            return None
        lines, end = self._lines(f.path), min(f.end_line or f.line, f.line + config.EXCERPT_LINES - 1)
        return [
            {"line": n, "marked": f.line <= n <= end, "text": HIDDEN_LINE if self.hides(f.path, n)
             else visible(lines[n - 1].rstrip("\r"))[:config.EXCERPT_WIDTH]}
            for n in range(max(1, f.line - config.EXCERPT_CONTEXT), min(len(lines), end + config.EXCERPT_CONTEXT) + 1)
        ] or None


def store(findings: list[Finding], check: str, target: Target, sha: str, excerpts: Excerpts) -> list[dict]:
    """The findings of one check as they are stored and shown, the most serious first."""
    ordered = sorted(findings, key=lambda f: (SEVERITIES.index(f.severity), f.rule, f.path or "", f.line or 0))
    rows = []
    for f in ordered[:config.MAX_FINDINGS]:
        path, link = clean(f.path), None
        if f.path and path == f.path:  # a changed path would lead to the wrong place
            link = f"{target.url}/blob/{sha}/{quote(f.path)}" + (f"#L{f.line}" if f.line else "")
        message = f.title if excerpts.hides(f.path, f.line) and not f.secret else f.message
        place = "|".join(map(str, (f.rule, f.path, f.line, f.details.get("version"), f.details.get("ids"))))
        rows.append({
            "id": hashlib.sha256(place.encode("utf-8", "replace")).hexdigest()[:16], "check": check, "rule": f.rule,
            "title": clean(f.title), "severity": f.severity, "message": clean(message), "fix": clean(f.fix), "path": path,
            "line": f.line, "github": link, "help": f.help_url, "excerpt": excerpts.of(f), "details": clean(f.details),
        })
    return rows
