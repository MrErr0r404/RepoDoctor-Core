"""What every check gets and gives back."""

from __future__ import annotations

import re
import tempfile
from dataclasses import dataclass
from pathlib import Path

from .. import proc
from ..models import Eligible, Finding, Inventory, Result, Status

STOPPED = {
    "timed_out": (Status.timed_out, "It took too long and was stopped."),
    "cancelled": (Status.failed, "The scan was cancelled."),
    "memory": (Status.failed, "It needed more memory than allowed and was stopped."),
    "output": (Status.failed, "It produced too much output and was stopped."),
    "not_started": (Status.failed, "The tool could not be started."),
    "crashed": (Status.failed, "It stopped with an error."),
}


@dataclass(frozen=True)
class Context:
    root: Path  # the files of the repository
    scratch: Path  # a folder for this check only, outside the repository
    inventory: Inventory
    eligible: Eligible
    cancel: proc.Cancel

    @property
    def env(self) -> dict[str, str]:
        return proc.clean_env(self.scratch / "home")


def stopped(why: str) -> Result:
    status, reason = STOPPED.get(why, STOPPED["crashed"])
    return Result(status, reason)


def failed(reason: str) -> Result:
    return Result(Status.failed, reason)


def conclude(eligible: Eligible, analysed: int, findings: list[Finding], *, problem: str | None = None,
             notes: list[str] | None = None) -> Result:
    """The one place that decides between passed, findings and partial. A gap never looks like a good result."""
    missing = eligible.total - analysed
    if not problem and missing:
        problem = f"{missing} {'file was' if missing == 1 else 'files were'} not fully read."
    status = Status.partial if problem else Status.findings if findings else Status.passed
    return Result(status, problem, eligible.total, analysed, findings, notes or [])


def version(exe: Path | None, *args: str) -> str | None:
    """The version that a tool prints, or None when it is missing or does not start."""
    if exe is None:
        return None
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        at = Path(folder)
        done = proc.run([exe, *args], cwd=at, env=proc.clean_env(at / "home"), out=at / "out", name="version",
                        cancel=proc.Cancel().within(15))
        found = re.search(r"\d+\.\d+(\.\d+)?", done.out.read_text("utf-8", "replace")) if done.ok else None
        return found[0] if found else None
