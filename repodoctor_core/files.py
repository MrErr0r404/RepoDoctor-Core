"""What kind of file a path is, and whether it may be written to disk."""

from __future__ import annotations

import re
from pathlib import PurePosixPath

from . import config

LANGUAGES = {
    ".py": "Python", ".pyi": "Python", ".ipynb": "Jupyter Notebook", ".js": "JavaScript", ".jsx": "JavaScript",
    ".mjs": "JavaScript", ".cjs": "JavaScript", ".ts": "TypeScript", ".tsx": "TypeScript", ".mts": "TypeScript",
    ".cts": "TypeScript", ".java": "Java", ".kt": "Kotlin", ".scala": "Scala", ".go": "Go", ".rs": "Rust",
    ".c": "C", ".h": "C", ".cpp": "C++", ".cc": "C++", ".hpp": "C++", ".cs": "C#", ".rb": "Ruby", ".php": "PHP",
    ".swift": "Swift", ".dart": "Dart", ".lua": "Lua", ".r": "R", ".ex": "Elixir", ".exs": "Elixir",
    ".hs": "Haskell", ".sh": "Shell", ".bash": "Shell", ".ps1": "PowerShell", ".sql": "SQL", ".html": "HTML",
    ".css": "CSS", ".scss": "SCSS", ".vue": "Vue", ".svelte": "Svelte",
}
NOT_CODE = {None, "HTML", "CSS", "SCSS", "SQL", "Shell", "PowerShell", "Jupyter Notebook"}
MARKDOWN = (".md", ".markdown", ".mdown", ".mkd")
LOCKFILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "poetry.lock", "uv.lock", "pdm.lock",
             "pipfile.lock"}
LFS = b"version https://git-lfs.github.com/spec/"

_OTHER_TEXT = (".md", ".txt", ".json", ".toml", ".yaml", ".yml", ".lock", ".cfg", ".ini", ".env")
_GENERATED_FOLDER = {"vendor", "vendors", "third_party", "bower_components", "site-packages", "dist", ".next",
                     ".nuxt", "__pycache__", ".venv", "venv"}
_GENERATED_NAME = re.compile(r"[.-]min\.(js|css|mjs)$|\.bundle\.js$|_pb2(_grpc)?\.pyi?$|\.map$", re.I)
_GENERATED_HEAD = re.compile(
    rb"^\s*(?:#|//|/\*|\*|<!--).{0,80}?(?:@generated\b|\bauto[- ]?generated (?:by|from|file|code)\b"
    rb"|\bgenerated\b.{0,80}\bdo not edit\b)", re.I | re.M)
# Windows opens a device instead of a file for these names.
_DEVICE = re.compile(r"(con|prn|aux|nul|(com|lpt)[0-9\u00b9\u00b2\u00b3])\s*(\.|$)", re.I)
_BAD_CHARACTER = re.compile(r'[<>:"|?*\\\x00-\x1f]')


def language(path: str) -> str | None:
    return LANGUAGES.get(PurePosixPath(path).suffix.lower())


def name_of(path: str) -> str:
    return path.rpartition("/")[2].lower()


def is_generated(path: str, head: bytes) -> bool:
    if not _GENERATED_FOLDER.isdisjoint(path.lower().split("/")[:-1]) or _GENERATED_NAME.search(path):
        return True
    if language(path) is None:
        return False
    if _GENERATED_HEAD.search(b"\n".join(head.split(b"\n", 5)[:5])[:1000]):
        return True
    return language(path) == "JavaScript" and any(len(line) > 5000 for line in head.split(b"\n"))


def content_problem(path: str, head: bytes, size: int) -> str | None:
    """Why the checks cannot read a file with this beginning."""
    if b"\0" in head:
        # A text file with null bytes, such as UTF-16, should have been read. An image should not.
        return "not_plain_text" if language(path) or path.lower().endswith(_OTHER_TEXT) else "binary"
    if head.startswith(LFS) and size < 1024:
        return "lfs_pointer"
    if size > (config.MAX_LOCKFILE if name_of(path) in LOCKFILES else config.MAX_TEXT_FILE):
        return "too_large"
    return None


class PathGuard:
    """Decides which paths may be written. A repository can hold names that escape its folder or clash."""

    def __init__(self, root_length: int):
        self.root_length = root_length
        self.files: set[str] = set()
        self.folders: set[str] = set()

    def problem(self, mode: str, path: str, valid: bool) -> str | None:
        # Windows and macOS ignore case, so protected names are compared that way everywhere.
        parts = [p.casefold() for p in path.split("/")]
        if mode == "120000":
            return "symlink"
        if mode == "160000":
            return "submodule"
        if "node_modules" in parts[:-1]:
            return "vendored"
        if parts in ([".gitleaksignore"], [".gitleaks.toml"]):
            return "scanner_settings"
        if any(p in ("", ".", "..", ".git", "git~1") for p in parts):
            return "unsafe_path"
        if not valid or any(_BAD_CHARACTER.search(p) or p[-1] in ". " or _DEVICE.match(p) for p in parts):
            return "not_valid_on_windows"
        if self.root_length + 1 + len(path) > config.MAX_PATH:
            return "path_too_long"
        full = "/".join(parts)
        parents = {"/".join(parts[:i]) for i in range(1, len(parts))}
        if full in self.files or full in self.folders or parents & self.files:
            return "name_clash"
        self.files.add(full)
        self.folders |= parents
        return None
