"""Reading Markdown for the README and link checks. It runs in the child process, like the safety check."""

from __future__ import annotations

import posixpath
import re
import unicodedata
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote

from markdown_it import MarkdownIt

from . import files


class _Html(HTMLParser):
    """Headings, links and anchors that a Markdown file writes as HTML."""

    def __init__(self, page: Page, line: int):
        super().__init__()
        self.page, self.line, self.heading = page, line, None

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        self.page.anchors.update(v for k in ("id", "name") if (v := values.get(k)))
        if target := values.get("href" if tag == "a" else "src" if tag == "img" else ""):
            self.page.links.append((self.line + self.getpos()[0] - 1, target))
        if re.fullmatch("h[1-6]", tag):
            self.heading = ""

    def handle_endtag(self, tag):
        if self.heading is not None and re.fullmatch("h[1-6]", tag):
            self.page.add_heading(self.heading)
            self.heading = None

    def handle_data(self, data):
        if self.heading is not None:
            self.heading += data
        else:
            self.page.prose.append(data)


class Page:
    def __init__(self, text: str):
        self.anchors: set[str] = set()
        self.headings: list[str] = []
        self.links: list[tuple[int, str]] = []  # (line, target)
        self.prose: list[str] = []
        self._slugs: dict[str, int] = {}
        parser = MarkdownIt("commonmark").enable("table")
        parser.validateLink = lambda url: True
        parser.normalizeLink = lambda url: url
        tokens = parser.parse(text)
        for before, token in zip([None, *tokens], tokens, strict=False):
            line = token.map[0] + 1 if token.map else 1
            if token.type == "html_block":
                self._html(token.content, line)
            elif token.type == "inline":
                words = "".join(t.content for t in token.children if t.type in ("text", "code_inline"))
                if before and before.type == "heading_open":
                    self.add_heading(words)
                else:
                    self.prose.append(words)
                for t in token.children:
                    if t.type in ("softbreak", "hardbreak"):
                        line += 1
                    elif t.type == "html_inline":
                        self._html(t.content, line)
                    elif target := t.attrGet("href") if t.type == "link_open" else t.attrGet("src") if t.type == "image" else None:
                        self.links.append((line, str(target)))

    def _html(self, text: str, line: int) -> None:
        parser = _Html(self, line)
        parser.feed(text)
        parser.close()

    def add_heading(self, text: str) -> None:
        """GitHub's rule for anchors: lower case, no punctuation, hyphens, and a number for each repetition."""
        text = " ".join(text.split())
        self.headings.append(text)
        slug = "".join(c for c in text.lower() if c in " -_" or c.isalnum() or unicodedata.category(c)[0] == "M" and c != "\ufe0f")
        slug = name = slug.replace(" ", "-")
        while name in self._slugs:
            self._slugs[slug] += 1
            name = f"{slug}-{self._slugs[slug]}"
        self._slugs[name] = 0
        self.anchors.add(name)


def _read(root: Path, path: str) -> Page | None:
    try:
        return Page((root / path).read_bytes().decode("utf-8"))
    except (OSError, UnicodeDecodeError, RecursionError):
        return None


# Links

_LINE = re.compile(r"L\d+(C\d+)?(-L\d+(C\d+)?)?")


def check_links(job: dict) -> dict:
    """Compare links with the list of files in the commit, not with the disk: Windows ignores letter case, GitHub does not."""
    root, tree = Path(job["root"]), set(job["tree"])
    folders = {""}
    for path in tree:
        while path := posixpath.dirname(path):
            if path in folders:
                break
            folders.add(path)
    folded = {p.casefold() for p in tree | folders}
    pages = {path: _read(root, path) for path in job["paths"]}
    broken, external, unread = [], 0, [p for p, page in pages.items() if page is None]
    for path, page in pages.items():
        for line, target in dict.fromkeys(page.links if page else ()):
            target = target.strip()
            if target.startswith("//") or re.match(r"[A-Za-z][A-Za-z0-9+.-]*:", target):
                external += 1
                continue
            name, _, anchor = target.partition("#")
            name, anchor = unquote(name.partition("?")[0]), unquote(anchor)
            if name.startswith("/"):
                to = posixpath.normpath(name.lstrip("/") or ".")
            else:
                to = posixpath.normpath(posixpath.join(posixpath.dirname(path), name)) if name else path
            to = "" if to == "." else to
            if to == ".." or to.startswith("../") or any(to == s or to.startswith(s + "/") for s in job["submodules"]):
                continue  # leads to a page of GitHub, or into another repository
            if to not in tree and to not in folders:
                broken.append({"path": path, "line": line, "target": name, "kind": "file", "case": to.casefold() in folded})
            elif anchor and anchor.lower() not in ("top", "readme") and not _LINE.fullmatch(anchor) and (there := pages.get(to)):
                if anchor.removeprefix("user-content-") not in there.anchors and anchor not in there.anchors:
                    broken.append({"path": path, "line": line, "target": name, "kind": "anchor",
                                   "case": anchor.casefold() in {a.casefold() for a in there.anchors}})
    return {"broken": broken, "external": external, "unread": unread}


# README

SECTIONS = {
    "purpose": r"purpose|about|overview|description|introduction|what (is|does|it)|why|features",
    "setup": r"set ?up|install\w*|get(ting)? started|quick ?start|prerequisites|requirements",
    "usage": r"usage|use|using|examples?|run(ning)?|quick ?start|how to",
    "license": r"licen[cs]\w+|copyright",
    "configuration": r"config\w*|settings|environment( variables)?",
}
_COMMON = {"the", "and", "for", "with", "this", "you", "from", "your", "that", "is", "to", "of"}


def check_readme(job: dict) -> dict:
    root, path = Path(job["root"]), job["path"]
    page = _read(root, path)
    if page is None:
        return {"problem": "The README could not be read."}
    words = re.findall(r"[^\W\d_]+", " ".join([*page.headings, *page.prose]).casefold())
    if len(words) >= 40 and sum(w in _COMMON for w in words) * 50 < len(words):
        return {"problem": "The README does not seem to be in English, so its sections were not checked."}
    headings = [" ".join(re.findall(r"[a-z]+", h.casefold())) for h in page.headings]
    found = {s for s, pattern in SECTIONS.items() if any(re.search(rf"\b(?:{pattern})\b", h) for h in headings)}
    if any(len(re.findall(r"[^\W\d_]+", re.sub(r"https?://\S+", "", p))) >= 5 for p in page.prose[:6]):
        found.add("purpose")  # an introduction does not need a heading
    if re.search(rb"(?i)\.env\b|environment variable", (root / path).read_bytes()):
        found.add("configuration")
    return {"found": sorted(found)}


def readme_of(paths: list[str]) -> str | None:
    """The README that GitHub shows: in .github, then at the top, then in docs. Markdown first."""
    order = {".github": 0, "": 1, "docs": 2}
    found = [
        (order[folder], name.count(".") > 1, not name.endswith(files.MARKDOWN), p) for p in paths
        for folder, _, name in [p.casefold().rpartition("/")]
        if folder in order and re.fullmatch(r"readme(\..+)?\.(md|markdown|mdown|mkd|rst|txt|adoc|org)|readme", name)
    ]
    return min(found)[3] if found else None
