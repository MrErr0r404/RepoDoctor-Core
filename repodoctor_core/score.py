"""Points from 0 to 100 for seven areas, and one total. Every lost point has a reason in the report."""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path

from . import files
from .checks.docs import has_license
from .models import GAPS, SEVERITIES, USABLE, Finding, Inventory, Result, Status

AREAS = {"security": ("Security", 25), "code": ("Code quality", 20), "tests": ("Testing", 15), "docs": ("Documentation", 15),
         "packages": ("Packages", 15), "upkeep": ("Maintainability", 5), "setup": ("Project setup", 5)}
MOST_WITH_GAPS = 89  # what was not checked must not look very good
MOST_WITH_SERIOUS = 79  # a good README must not hide a serious problem
LONG_FILE = 500

# The worst problem decides the range, and the number of problems the place in it.
_RANGE = {"critical": (0, 39), "high": (40, 59), "unrated": (40, 59), "medium": (60, 84), "low": (85, 97)}
_WEIGHT = {"critical": 10, "high": 4, "unrated": 4, "medium": 1.5, "low": 0.4}
_CHECKED_LANGUAGES = {"Python", "JavaScript", "TypeScript"}
_TEST = re.compile(r"(^|/)(tests?|__tests__|specs?|e2e)/|(^|/)test_[^/]*\.\w+$|_test\.\w+$|[._-](test|spec)\.[cm]?[jt]sx?$"
                   r"|(?-i:Tests?\.(java|kt|cs|swift|php))$", re.I)
_CI = re.compile(r"\.github/workflows/[^/]+\.ya?ml|\.gitlab-ci\.yml|\.travis\.yml|\.circleci/config\.yml|azure-pipelines\.yml|Jenkinsfile")
_RUNS_TESTS = re.compile(rb"\b(pytest|unittest|tox|nox|vitest|jest|mocha|playwright|cypress|phpunit|rspec)\b"
                         rb"|\b(npm|pnpm|yarn|bun|go|cargo|dotnet|make|mvn|gradlew?)\b[^\n#]{0,60}\b(test|verify|check)\b")
_JUNK = re.compile(r"(^|/)(node_modules|__pycache__|\.venv|venv)/|(^|/)(\.env(\.local|\.production)?|\.DS_Store|Thumbs\.db)$|\.pyc$", re.I)
_OTHER_PACKAGES = re.compile(r"(^|/)(go\.mod|cargo\.toml|composer\.json|gemfile|pom\.xml|build\.gradle(\.kts)?|[^/]+\.csproj)$", re.I)


def _area(points: float | None, items: list[tuple[str, bool]] = (), *, partial: bool = False, needed: bool = True) -> dict:
    return {"points": None if points is None else round(max(0, min(100, points))), "partial": partial, "needed": needed,
            "items": [{"text": text, "ok": ok} for text, ok in items]}


def _without(reason: str, *, needed: bool = True) -> dict:
    return _area(None, [(reason, False)], needed=needed)


def _some(n: int, one: str, many: str | None = None) -> str:
    return f"{n:,} {one if n == 1 else many or one + 's'}"


def calculate(results: dict[str, Result], safety: dict, root: Path, inventory: Inventory) -> dict:
    if safety["status"] == "threat":
        return {"total": None, "reason": "There is no score, because a threat was found and the other checks were not run.", "areas": []}
    code = [p for p in inventory.lines if files.language(p) not in files.NOT_CODE and not inventory.by_path[p].skipped
            and not inventory.by_path[p].generated]
    own = [p for p in code if not _TEST.search(p)]
    areas = {
        "security": _security(results, safety), "code": _code(results, code), "tests": _tests(root, inventory, code, own),
        "docs": _docs(results), "packages": _packages(results, inventory), "upkeep": _upkeep(results, inventory, own),
        "setup": _setup(inventory, bool(code)),
    }
    rows = [{"key": k, "name": AREAS[k][0], "weight": AREAS[k][1], **a} for k, a in areas.items()]
    points = {k: a["points"] for k, a in areas.items() if a["points"] is not None}
    if "security" not in points:
        return {"total": None, "reason": "There is no score, because the check for passwords and keys gave no result.", "areas": rows}
    limited = any(a["partial"] or a["needed"] and a["points"] is None for a in areas.values())
    average = sum(p * AREAS[k][1] for k, p in points.items()) / sum(AREAS[k][1] for k in points)
    weaker = min(points[k] for k in ("security", "packages") if k in points)
    total = min(round(0.7 * average + 0.3 * weaker), MOST_WITH_GAPS if limited else 100, MOST_WITH_SERIOUS if weaker < 60 else 100)
    reason = f"Something could not be checked, so the score cannot be more than {MOST_WITH_GAPS}." if limited else None
    return {"total": total, "reason": reason, "areas": rows}


def _worst(findings: list[Finding], good: str, what: str, partial: bool) -> dict:
    counts = Counter(f.severity for f in findings if f.severity != "info")
    if not counts:
        return _area(100, [(good, True)], partial=partial)
    kinds = [s for s in SEVERITIES if counts[s]]
    low, high = _RANGE[kinds[0]]
    size = sum(_WEIGHT[s] * counts[s] for s in kinds) / _WEIGHT[kinds[0]]
    return _area(low + (high - low) / size ** 0.5, [(_some(counts[s], f"{s} {what}"), False) for s in kinds], partial=partial)


def _security(results: dict[str, Result], safety: dict) -> dict:
    secrets = results["secrets"]
    if secrets.status not in USABLE:
        return _without(secrets.reason or "The files could not be searched for passwords and keys.")
    gap = secrets.status in GAPS or any(c["gap"] or c["status"] == "limit" for c in safety["controls"])
    return _worst([*secrets.findings, *safety["findings"]], "No passwords, keys or suspicious files found", "problem", gap)


def _packages(results: dict[str, Result], inventory: Inventory) -> dict:
    check = results["packages"]
    if any(_OTHER_PACKAGES.search(p) for p in inventory.by_path) and check.status is Status.not_needed:
        return _without("Only the packages of npm and Python projects can be checked.")
    if check.status is Status.not_needed:
        return _without("There are no package files.", needed=False)
    if check.status not in USABLE:
        return _without(check.reason)
    return _worst(check.findings, "No known security holes", "security hole", check.status in GAPS)


def _code(results: dict[str, Result], code: list[str]) -> dict:
    checks = [r for k in ("ruff", "eslint") if (r := results[k]).status is not Status.not_needed]
    other = sum(files.language(p) not in _CHECKED_LANGUAGES for p in code)
    if not checks:
        return _without("Only Python and JavaScript code can be checked for mistakes.") if other else _without("There is no program code.", needed=False)
    findings = [f for r in checks for f in r.findings if r.status in USABLE]
    broken = {f.path for f in findings if f.rule in ("ruff:invalid-syntax", "eslint:syntax")}
    n = sum(r.analysed for r in checks if r.status in USABLE) + len(broken)
    if not n:
        return _without(checks[0].reason or "The code could not be read.")
    bugs = {f.path for f in findings if f.severity != "low"}
    small = {f.path for f in findings} - bugs
    items = [(f"{len(paths)} of {_some(n, 'file')} with {kind}", False) for paths, kind in ((bugs, "a likely mistake"), (small, "a small problem")) if paths]
    partial = any(r.status in GAPS for r in checks) or other > len(code) / 2
    return _area(100 - (100 * len(bugs) + 100 / 3 * len(small)) / n, items or [(f"No mistakes found in {_some(n, 'file')}", True)], partial=partial)


def _tests(root: Path, inventory: Inventory, code: list[str], own: list[str]) -> dict:
    if not code:
        return _without("There is no program code.", needed=False)
    tests, ci = [p for p in code if _TEST.search(p)], [p for p in inventory.by_path if _CI.fullmatch(p)]
    if not tests:
        return _area(0, [("This repository has no test files, so it gets no points here", False)])
    enough = min(1.0, 3 * len(tests) / max(1, len(own)))
    runs = any(_RUNS_TESTS.search(_read(root, p)) for p in ci)
    return _area(50 + 30 * enough + 20 * runs, [
        ("There are tests", True), (f"{_some(len(tests), 'test file')} for {_some(len(own), 'code file')}", enough == 1),
        ("The tests run automatically" if runs else "No automatic check runs the tests", runs)])


def _read(root: Path, path: str) -> bytes:
    try:
        return re.sub(rb"(?m)(^|\s)#.*$", b"", (root / path).read_bytes())
    except OSError:
        return b""


def _docs(results: dict[str, Result]) -> dict:
    readme, links = results["readme"], results["links"]
    if any(f.rule == "readme:missing" for f in readme.findings):
        return _area(0, [("There is no README file", False)])
    sections = readme.facts.get("sections")
    if sections is None:
        return _without(readme.reason or "The README could not be read.")
    items = [("There is a README file", True, 30)]
    names = {"purpose": ("what the project is", 15), "usage": ("how to use it", 20), "setup": ("how to install it", 15),
             "configuration": ("the settings", 10)}
    for key, (what, weight) in names.items():
        if key in sections:
            items.append((f"The README {'explains' if sections[key] else 'may not explain'} {what}", sections[key], weight))
    full, got = sum(w for *_, w in items), sum(w for _, ok, w in items if ok)
    if links.status in USABLE:
        n = len(links.findings)
        full, got = full + 10, got + 10 / (1 + n)
        items.append((f"{_some(n, 'broken link')} between files" if n else "The links between files work", not n, 10))
    return _area(100 * got / full, [(t, ok) for t, ok, _ in items], partial=readme.status in GAPS or links.status in GAPS)


def _upkeep(results: dict[str, Result], inventory: Inventory, own: list[str]) -> dict:
    if not own:
        return _without("There is no program code apart from tests.", needed=False)
    total, names = sum(inventory.lines[p] for p in own) or 1, set(own)
    long = [p for p in own if inventory.lines[p] > LONG_FILE]
    hard = [p for k in ("ruff", "eslint") for p, _ in results[k].facts.get("complicated", ()) if p in names]
    lost = 100 * sum(inventory.lines[p] - LONG_FILE for p in long) / total + 20 * len(hard) / max(1, total / 1000)
    return _area(100 - lost, [
        (f"{_some(len(long), 'file')} with more than {LONG_FILE} lines" if long else f"No file has more than {LONG_FILE} lines", not long),
        (_some(len(hard), "very complicated function") if hard else "No very complicated functions found", not hard),
    ], partial=any(results[k].status in GAPS for k in ("ruff", "eslint")))


def _setup(inventory: Inventory, has_code: bool) -> dict:
    paths = list(inventory.by_path)
    junk = [p for p in paths if _JUNK.search(p) and not _TEST.search(p)]
    items = [("There is a license file", "There is no license file", has_license(paths), 35),
             ("No files that do not belong in the project", f"{_some(len(junk), 'file')} that should not be in the project, such as {junk[0] if junk else ''}", not junk, 15)]
    if has_code:
        items += [("There are automatic checks, such as GitHub Actions", "No automatic checks, such as GitHub Actions", any(_CI.fullmatch(p) for p in paths), 35),
                  ("There is a .gitignore file", "There is no .gitignore file", any(files.name_of(p) == ".gitignore" for p in paths), 15)]
    return _area(100 * sum(w for *_, ok, w in items if ok) / sum(w for *_, w in items), [(good if ok else bad, ok) for good, bad, ok, _ in items])
