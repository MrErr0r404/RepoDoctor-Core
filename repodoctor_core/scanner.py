"""One scan from the address to the report, and the thread that runs the scans one after the other."""

from __future__ import annotations

import logging
import os
import shutil
import stat
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import child, config, files, proc, redact, score
from .checks.base import Context, stopped
from .gitrepo import Repository, build_workspace
from .models import GAPS, Finding, Result, ScanError, Status, Target, Tools
from .safety import CONTROLS, LIMIT, SUSPICIOUS, THREAT
from .store import Store

log = logging.getLogger("repodoctor")
_TOO_LONG = "This repository took too long to scan."


class Progress:
    """What the page shows while a scan runs."""

    def __init__(self, checks):
        self.stage = "resolving"
        self.checks = {c.key: {"key": c.key, "label": c.label, "status": Status.pending, "found": 0} for c in checks}

    def view(self) -> dict:
        return {"stage": self.stage, "checks": list(self.checks.values())}


def scan(target: Target, folder: Path, tools: Tools, checks: list, cancel: proc.Cancel, progress: Progress,
         *, url: str | None = None, protocol: str = "https") -> dict:
    """The finished report. Raises ScanError when there can be none, and Stopped when it was cancelled."""
    if tools.git is None:
        raise ScanError("no_git", "Git is not installed on this computer, so nothing can be downloaded.")
    url = url or f"{target.url}.git"
    git = Repository(tools.git, folder / "git", protocol)
    branch, sha = git.resolve(url, target.branch, cancel)
    progress.stage = "downloading"
    git.fetch(url, sha, cancel)
    root = folder / "src"
    copies = git.copy_out(sha, folder / "copies", root, cancel)

    progress.stage = "safety"
    safety = _safety(copies, folder / "safety", cancel)
    results: dict[str, Result] = {}
    if safety["status"] == THREAT:
        inventory = build_workspace([], root, cancel)
        results = {c.key: Result(Status.unavailable, "It was not run, because the safety check found a threat.") for c in checks}
    else:
        inventory = build_workspace(copies, root, cancel)
        progress.stage = "checking"
        results = _run_checks(checks, folder, root, inventory, cancel, progress)
    cancel.check()

    progress.stage = "finishing"
    points = score.calculate(results, safety, root, inventory)
    secrets = results["secrets"]
    excerpts = redact.Excerpts(root, [f for f in secrets.findings if f.secret], secrets.facts.get("excerpts", False))
    findings = redact.store(safety["findings"], "safety", target, sha, excerpts)
    for c in checks:
        findings += redact.store(results[c.key].findings, c.key, target, sha, excerpts)
    everything = [*safety["findings"], *(f for r in results.values() for f in r.findings)]
    counts = Counter(f.severity for f in everything)
    skipped = Counter(f.skipped for f in inventory.files if f.skipped)
    languages = Counter()
    for path, n in inventory.lines.items():
        file = inventory.by_path[path]
        if not file.generated:
            languages[files.language(path)] += n
    return {
        "branch": redact.clean(branch), "commit": sha, "score": redact.clean(points),
        "verdict": _verdict(results, safety, counts),
        "safety": {"status": safety["status"], "controls": redact.clean(safety["controls"])},
        "checks": [{
            "key": c.key, "label": c.label, "tool": c.tool, "version": r.version or c.version, "status": r.status,
            "reason": redact.clean(r.reason), "eligible": r.eligible, "analysed": r.analysed, "found": len(r.findings),
            "notes": redact.clean(r.notes),
        } for c in checks for r in [results[c.key]]],
        "findings": findings, "counts": dict(counts), "total": len(everything),
        "files": len(copies), "languages": languages.most_common(8), "skipped": skipped.most_common(),
        "excerpts": excerpts.allowed,
    }


def _safety(copies, scratch: Path, cancel: proc.Cancel) -> dict:
    """The answer of the child process as findings, and one line for each control."""
    scratch.mkdir()
    job = {"files": [{"path": c.file.path, "size": c.file.size, "mode": c.mode, "at": str(c.at) if c.at else None} for c in copies]}
    broken = None
    try:
        seen = child.call("safety", job, scratch, cancel.within(config.SAFETY_SECONDS))
    except proc.Stopped as stop:
        cancel.check()
        broken = f"The safety check did not finish: {stopped(stop.why).reason}"
        seen = {"hits": [], "checked": {}, "gaps": {}}
    level = {THREAT: "critical", LIMIT: "info"}
    findings = [Finding(f"safety:{h['rule']}", h["title"], level.get(h["kind"]) or ("high" if h["strong"] else "medium"),
                        h["message"], h["fix"], h["path"], details={"kind": h["kind"]}) for h in seen["hits"]]
    controls, order = [], (THREAT, SUSPICIOUS, LIMIT)
    for key, label in CONTROLS.items():
        kinds = {h["kind"] for h in seen["hits"] if h["control"] == key}
        gap = broken or seen["gaps"].get(key)
        status = next((k for k in order if k in kinds), None) or (
            "not_checked" if gap else "passed" if seen["checked"].get(key) else "not_needed")
        controls.append({"key": key, "label": label, "status": status, "gap": gap})
    worst = [c["status"] for c in controls]
    return {"status": next((s for s in (*order, "not_checked") if s in worst), "passed"), "controls": controls, "findings": findings}


def _run_checks(checks, folder, root, inventory, cancel, progress) -> dict[str, Result]:
    end = cancel.deadline - config.RESERVE_SECONDS if cancel.deadline else None
    limited = proc.Cancel(end, cancel.event)

    def one(c) -> Result:
        row = progress.checks[c.key]
        row["status"] = Status.running
        try:
            eligible = c.eligible(inventory)
            if not eligible.total:
                result = Result(Status.not_needed, c.nothing)
            elif c.missing:
                result = Result(Status.unavailable, c.missing, eligible.total)
            elif not eligible.paths:
                result = Result(Status.failed, "None of its files could be read.", eligible.total)
            else:
                scratch = folder / "work" / c.key
                scratch.mkdir(parents=True)
                result = c.run(Context(root, scratch, inventory, eligible, limited.within(config.CHECK_SECONDS[c.key])))
                result.eligible = eligible.total
        except proc.Stopped as stop:
            result = stopped(stop.why)
        except Exception as exc:
            # The text of the error can quote the repository, so only its kind goes into the log.
            log.error("check %s: %s", c.key, type(exc).__name__)
            result = Result(Status.failed, "RepoDoctor made a mistake while running this check.")
        row |= {"status": result.status, "found": len(result.findings)}
        return result

    with ThreadPoolExecutor(len(checks)) as pool:
        return dict(zip([c.key for c in checks], pool.map(one, checks), strict=True))


def _verdict(results: dict[str, Result], safety: dict, counts: Counter) -> str:
    if safety["status"] == THREAT:
        return "A threat was found. The other checks were not run."
    problems = sum(n for s, n in counts.items() if s != "info")
    serious = counts["critical"] + counts["high"]
    gaps = sum(r.status in GAPS for r in results.values()) + any(c["gap"] or c["status"] == LIMIT for c in safety["controls"])
    if serious:
        text = f"{serious} serious {'problem' if serious == 1 else 'problems'} found, {problems} in total."
    elif problems:
        text = f"{problems} {'problem' if problems == 1 else 'problems'} found, none of them rated serious."
    else:
        text = "No problems found in what was checked. That does not prove that there are none."
    if counts["unrated"]:
        text += f" {counts['unrated']} without a published rating."
    return text + (" Some things could not be checked." if gaps else "")


class Worker:
    """Runs one scan at a time in a thread of its own."""

    def __init__(self, store: Store, folder: Path, tools: Tools, checks: list, run=scan):
        self.store, self.folder, self.tools, self.checks, self._scan = store, folder, tools, checks, run
        self.progress: dict[int, Progress] = {}
        self._events: dict[int, threading.Event] = {}
        self._wake, self._closing = threading.Event(), threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True)

    def start(self) -> None:
        self.store.recover()
        remove(self.folder)  # what a crash left behind
        self.folder.mkdir(parents=True, exist_ok=True)
        self._thread.start()

    def wake(self) -> None:
        self._wake.set()

    def cancel(self, scan_id: int) -> None:
        self._events.setdefault(scan_id, threading.Event()).set()
        if scan_id not in self.progress:
            row = self.store.get(scan_id)
            if row and row["state"] == "waiting":
                self.store.end(scan_id, "cancelled")

    def stop(self) -> None:
        self._closing.set()
        for event in list(self._events.values()):
            event.set()
        self._wake.set()
        if self._thread.is_alive():
            self._thread.join(10)

    def _loop(self) -> None:
        while not self._closing.is_set():
            self._wake.clear()
            try:
                if found := self.store.next():
                    self._one(*found)
                    continue
            except Exception as exc:
                log.error("worker: %s", type(exc).__name__)
                self._closing.wait(1)
                continue
            self._wake.wait()

    def _one(self, scan_id: int, target: Target) -> None:
        folder, started = self.folder / str(scan_id), time.monotonic()
        event = self._events.setdefault(scan_id, threading.Event())
        cancel = proc.Cancel(started + config.SCAN_SECONDS, event)
        self.progress[scan_id] = progress = Progress(self.checks)
        end: dict = {"state": "failed", "error": "RepoDoctor made a mistake and stopped this scan."}
        try:
            folder.mkdir(parents=True)
            report = self._scan(target, folder, self.tools, self.checks, cancel, progress)
            report["seconds"] = round(time.monotonic() - started)
            cancel.check()
            end = {"state": "completed", "report": report}
        except ScanError as exc:
            end = {"state": "failed", "error": exc.message}
        except (proc.Stopped, OSError, EOFError) as exc:
            # A program that was killed also ends as a broken pipe.
            why = cancel.why() or getattr(exc, "why", None)
            if why == "timed_out":
                end = {"state": "failed", "error": _TOO_LONG}
            else:
                end = {"state": "failed", "error": "The repository could not be read. Try again."}
        except Exception as exc:
            log.error("scan %d: %s", scan_id, type(exc).__name__)
        finally:
            if event.is_set():
                end = {"state": "cancelled"}
            self.store.end(scan_id, **end)
            self.progress.pop(scan_id, None)
            self._events.pop(scan_id, None)
            log.info("scan %d: %s after %d s", scan_id, end["state"], time.monotonic() - started)
            if not remove(folder):
                log.warning("scan %d: some downloaded files are deleted at the next start", scan_id)


def remove(folder: Path) -> bool:
    """Delete a folder. Git makes its files read-only, and an antivirus program can hold one for a moment."""
    def writable(function, path, _):
        os.chmod(path, stat.S_IWRITE | stat.S_IREAD | stat.S_IEXEC)
        function(path)

    for _ in range(10):
        if not folder.exists():
            return True
        try:
            shutil.rmtree(folder, onexc=writable)
        except OSError:
            time.sleep(0.3)
    return not folder.exists()
