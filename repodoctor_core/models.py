"""The types that the parts of RepoDoctor pass to each other."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path


class Status(StrEnum):
    pending = "pending"
    running = "running"
    passed = "passed"  # everything was read, nothing was found
    findings = "findings"  # everything was read, something was found
    partial = "partial"  # some of it could not be read
    not_needed = "not_needed"  # the repository has nothing for this check
    unavailable = "unavailable"  # the check could not start
    failed = "failed"
    timed_out = "timed_out"


GAPS = frozenset({Status.partial, Status.unavailable, Status.failed, Status.timed_out})
USABLE = frozenset({Status.passed, Status.findings, Status.partial})
SEVERITIES = ("critical", "high", "unrated", "medium", "low", "info")  # most serious first


class ScanError(Exception):
    """There can be no report. The message is shown to the user, so it never quotes a tool."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code, self.message = code, message


@dataclass(frozen=True)
class Target:
    """A repository address, already validated."""

    owner: str
    repo: str
    branch: str | None = None  # None: the default branch

    @property
    def url(self) -> str:
        return f"https://github.com/{self.owner}/{self.repo}"


@dataclass(frozen=True)
class File:
    """One entry of the commit. `skipped` says why no check can read it."""

    path: str  # exactly as Git lists it
    size: int
    skipped: str | None = None
    generated: bool = False  # written to disk, but only the secret check reads it


# Left out on purpose. Every other reason is a gap for a check that would have read the file.
SKIPPED_ON_PURPOSE = frozenset({"vendored", "binary", "symlink", "submodule", "scanner_settings"})


@dataclass
class Inventory:
    files: list[File] = field(default_factory=list)
    lines: dict[str, int] = field(default_factory=dict)  # path of a source file -> number of lines

    def __post_init__(self) -> None:
        self.by_path = {f.path: f for f in self.files}

    def choose(self, wanted: Callable[[str], bool], *, generated: bool = False) -> Eligible:
        chosen = [f for f in self.files if wanted(f.path)]
        return Eligible(
            [f.path for f in chosen if not f.skipped and (generated or not f.generated)],
            [f.path for f in chosen if f.skipped and f.skipped not in SKIPPED_ON_PURPOSE],
        )


@dataclass(frozen=True)
class Eligible:
    """What a check should read, and what it should have read but cannot."""

    paths: list[str]
    unreadable: list[str] = field(default_factory=list)

    @property
    def total(self) -> int:
        return len(self.paths) + len(self.unreadable)


@dataclass
class Finding:
    rule: str  # "ruff:F401"
    title: str
    severity: str
    message: str
    fix: str
    path: str | None = None
    line: int | None = None
    end_line: int | None = None
    help_url: str | None = None
    secret: bool = False  # its lines are never shown
    details: dict = field(default_factory=dict)


@dataclass
class Result:
    status: Status
    reason: str | None = None  # one plain sentence, needed for every gap
    eligible: int = 0
    analysed: int = 0
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    version: str | None = None
    facts: dict = field(default_factory=dict)  # only for the score, never stored


@dataclass(frozen=True)
class Tools:
    """Programs found at the start. None: not installed."""

    git: Path | None = None
    ruff: Path | None = None
    node: Path | None = None
    gitleaks: Path | None = None
