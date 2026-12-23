"""Packages with known security holes. Names and versions from the lockfiles are sent to osv.dev."""

from __future__ import annotations

import json
import posixpath
import re
import tomllib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import httpx

from .. import files
from ..models import Eligible, Finding, Inventory, Result
from . import base

API = "https://api.osv.dev/v1"
_BATCH, _MAX_ADVISORIES = 1000, 500
_NPM_LOCKS = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock"}
_PY_LOCKS = {"poetry.lock", "uv.lock", "pdm.lock", "pipfile.lock"}
_LEVEL = {"CRITICAL": "critical", "HIGH": "high", "MODERATE": "medium", "MEDIUM": "medium", "LOW": "low"}
Package = tuple[str, str, str]  # ecosystem, name, version


def transport() -> httpx.BaseTransport | None:
    """Tests replace this."""
    return None


def _is_requirements(path: str) -> bool:
    folder, _, name = path.lower().rpartition("/")
    return name.endswith(".txt") and (name.startswith("requirements") or folder.rpartition("/")[2] == "requirements")


def _wanted(path: str) -> bool:
    return files.name_of(path) in _NPM_LOCKS | _PY_LOCKS | {"package.json", "pyproject.toml", "pipfile"} or _is_requirements(path)


def _pypi(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


# Lockfiles. Each reader gives the packages, and whether some of them had no exact version.


def read_lock(name: str, text: str) -> tuple[set[Package], bool]:
    if name == "package-lock.json":
        return _package_lock(json.loads(text))
    if name == "yarn.lock":
        return _yarn(text), False
    if name == "pnpm-lock.yaml":
        return _pnpm(text), False
    if name == "pipfile.lock":
        data = json.loads(text)
        rows = [(n, str(about.get("version", ""))) for group in ("default", "develop") for n, about in data.get(group, {}).items()]
        return {("PyPI", _pypi(n), v[2:]) for n, v in rows if v.startswith("==")}, any(not v.startswith("==") for _, v in rows)
    if name in _PY_LOCKS:
        found = set()
        for p in tomllib.loads(text).get("package", []):
            source = p.get("source", {})
            if "version" in p and not {"editable", "virtual", "directory", "path"} & source.keys():  # those are the project itself
                found.add(("PyPI", _pypi(p["name"]), p["version"]))
        return found, False
    return _requirements(text)


def _package_lock(data: dict) -> tuple[set[Package], bool]:
    found = set()
    if "packages" in data:
        for place, about in data["packages"].items():
            if "node_modules/" in place and not about.get("link") and "version" in about:
                found.add(("npm", about.get("name") or place.rpartition("node_modules/")[2], about["version"]))
        return found, False
    waiting = [data.get("dependencies", {})]  # the format of npm 6
    while waiting:
        for name, about in waiting.pop().items():
            if re.match(r"\d", str(about.get("version", ""))):
                found.add(("npm", name, about["version"]))
            waiting.append(about.get("dependencies", {}))
    return found, False


def _yarn(text: str) -> set[Package]:
    found, name = set(), None
    for line in text.splitlines():
        if line and line[0] not in " #":
            first = re.match(r'"?((?:@[^@/"]+/)?[^@"]+)@', line)
            name = first[1] if first and "@workspace:" not in line else None
        elif name and (m := re.match(r'  version:? "?([^"\s]+)"?', line)):
            found.add(("npm", name, m[1]))
            name = None
    return found


def _pnpm(text: str) -> set[Package]:
    section = re.search(r"(?ms)^packages:\n(.*?)(?=^\S|\Z)", text)
    return {("npm", m[1], m[2]) for m in re.finditer(
        r"(?m)^  ['\"]?/?((?:@[^/@'\"]+/)?[^/@'\"\s]+)[@/](\d[^('\":_\s]*)", section[1] if section else "")}


def _requirements(text: str) -> tuple[set[Package], bool]:
    found, loose = set(), False
    for line in re.sub(r"\\\r?\n", " ", text).splitlines():
        line = re.sub(r"(^|\s)#.*", "", line).strip()
        if not line or line.startswith("-"):
            continue
        if m := re.match(r"([\w.-]+)(?:\[[^]]*\])?\s*===?\s*([\w+.!-]+)(?=[\s;]|$)", line):
            found.add(("PyPI", _pypi(m[1]), m[2]))
        else:
            loose = True
    return found, loose


def _asks_for_packages(name: str, text: str) -> bool:
    """Whether a manifest needs packages, so that a project without a lockfile is shown as a gap."""
    if name == "package.json":
        data = json.loads(text)
        return any(data.get(k) for k in ("dependencies", "devDependencies", "optionalDependencies"))
    data = tomllib.loads(text)
    if name == "pipfile":
        return bool(data.get("packages") or data.get("dev-packages"))
    poetry = data.get("tool", {}).get("poetry", {}).get("dependencies", {})
    return bool(data.get("project", {}).get("dependencies") or data.get("dependency-groups") or poetry.keys() - {"python"})


# Advisories


def _numbers(version: str) -> tuple:
    return tuple(int(n) for n in re.findall(r"\d+", version.partition("+")[0].partition("-")[0]))


def _fixed(advisory: dict, package: Package) -> str | None:
    """The lowest version after this one in which the hole is closed."""
    ecosystem, name, version = package
    later = {
        event["fixed"] for a in advisory.get("affected", [])
        if a.get("package", {}).get("ecosystem") == ecosystem
        and (_pypi(a["package"]["name"]) if ecosystem == "PyPI" else a["package"]["name"]) == name
        for r in a.get("ranges", []) if r.get("type") != "GIT" for event in r.get("events", []) if "fixed" in event
        and _numbers(event["fixed"]) > _numbers(version)
    }
    return min(later, key=_numbers) if later else None


def ask(packages: list[Package], cancel) -> tuple[dict[Package, list[dict]], str | None]:
    """The advisories of each package, and what is missing from the answer."""
    problem, ids = None, {}
    # trust_env keeps the proxy of a company network working. No key or password is ever sent.
    with httpx.Client(timeout=20, transport=transport()) as client:
        for start in range(0, len(packages), _BATCH):
            cancel.check()
            part = packages[start:start + _BATCH]
            reply = client.post(f"{API}/querybatch", json={"queries": [
                {"package": {"ecosystem": e, "name": n}, "version": v} for e, n, v in part]})
            reply.raise_for_status()
            answers = reply.json()["results"]
            if len(answers) != len(part):
                raise ValueError
            for package, answer in zip(part, answers, strict=True):
                if answer.get("next_page_token"):
                    problem = "osv.dev has more entries than RepoDoctor reads for one package."
                if found := [v["id"] for v in answer.get("vulns", [])]:
                    ids[package] = found
        wanted = sorted({i for found in ids.values() for i in found})
        if len(wanted) > _MAX_ADVISORIES:
            problem = f"Only {_MAX_ADVISORIES} of {len(wanted)} security notices were read."

        def read(one: str) -> dict:
            cancel.check()
            reply = client.get(f"{API}/vulns/{one}")
            reply.raise_for_status()
            return reply.json()

        with ThreadPoolExecutor(8) as pool:
            advisories = {a["id"]: a for a in pool.map(read, wanted[:_MAX_ADVISORIES])}
    return {p: [advisories[i] for i in found if i in advisories] for p, found in ids.items()}, problem


def merge(advisories: list[dict]) -> list[list[dict]]:
    """The same hole often has several names, such as a CVE and a GHSA number. Each group is one hole."""
    groups: list[tuple[set[str], list[dict]]] = []
    for a in advisories:
        if a.get("withdrawn"):
            continue
        names, members = {a["id"], *a.get("aliases", [])}, [a]
        for group in [g for g in groups if g[0] & names]:
            groups.remove(group)
            names |= group[0]
            members = group[1] + members
        groups.append((names, members))
    return [members for _, members in groups]


def _findings(package: Package, advisories: list[dict], places: list[str]) -> list[Finding]:
    ecosystem, name, version = package
    result = []
    for group in merge(advisories):
        levels = [_LEVEL.get(str(a.get("database_specific", {}).get("severity")).upper()) for a in group]
        severity = next((s for s in ("critical", "high", "medium", "low") if s in levels), "unrated")
        main = min(group, key=lambda a: (not a["id"].startswith("GHSA"), a["id"]))
        fixed = next((f for a in group if (f := _fixed(a, package))), None)
        names = sorted({n for a in group for n in (a["id"], *a.get("aliases", []))}, key=lambda n: (not n.startswith("CVE"), n))
        result.append(Finding(
            f"packages:{name}", f"Security hole in {name}", severity,
            f"{name} {version}: {main.get('summary') or 'a known security hole.'}",
            f"Update {name} to {fixed} or later." if fixed else "There is no fixed version yet. Look for another package, or read the notice.",
            places[0], help_url=f"https://osv.dev/vulnerability/{main['id']}",
            details={"package": name, "version": version, "ecosystem": ecosystem, "fixed": fixed, "ids": names[:6], "files": places[:20]}))
    return result


class PackagesCheck:
    key, label, tool, area = "packages", "Packages", "osv.dev", "packages"
    nothing = "There are no npm or Python package files."
    missing = version = None

    def __init__(self, tools):
        pass

    def eligible(self, inventory: Inventory) -> Eligible:
        return inventory.choose(_wanted)

    def run(self, ctx: base.Context) -> Result:
        packages, gaps, analysed = self._collect(ctx.root, ctx.eligible)
        findings: list[Finding] = []
        if packages:
            try:
                answers, problem = ask(sorted(packages), ctx.cancel)
            except (httpx.HTTPError, ValueError, KeyError, TypeError):
                return base.failed("osv.dev could not be reached, or its answer could not be read.")
            for package, advisories in answers.items():
                findings += _findings(package, advisories, sorted(packages[package]))
            if problem:
                gaps.append(problem)
        reason = " ".join(gaps[:3]) + (f" And {len(gaps) - 3} more." if len(gaps) > 3 else "") if gaps else None
        return base.conclude(ctx.eligible, analysed, findings, problem=reason, notes=[
            f"{len(packages)} packages were checked. Their names and versions were sent to osv.dev." if packages
            else "No package was sent to osv.dev."])

    def _collect(self, root: Path, eligible: Eligible) -> tuple[dict[Package, list[str]], list[str], int]:
        packages: dict[Package, list[str]] = {}
        gaps, analysed, asking = [], 0, []
        locks: dict[str, dict[str, str]] = {"npm": {}, "PyPI": {}}  # folder -> text of its lockfile
        texts: dict[str, str] = {}
        for path in eligible.paths:
            name, folder = files.name_of(path), posixpath.dirname(path)
            kind = "npm" if name in _NPM_LOCKS | {"package.json"} else "PyPI"
            try:
                texts[path] = text = (root / path).read_text("utf-8-sig")
                if name in ("package.json", "pyproject.toml", "pipfile"):
                    if _asks_for_packages(name, text):
                        asking.append((kind, folder, path))
                else:
                    if folder.rpartition("/")[2].lower() == "requirements":
                        folder = posixpath.dirname(folder)
                    locks[kind][folder] = locks[kind].get(folder, "") + text
                    if name == "bun.lock":
                        gaps.append(f"{path} is a kind of lockfile that RepoDoctor cannot read.")
                        continue
                    found, loose = read_lock(name, text)
                    for package in found:
                        packages.setdefault(package, []).append(path)
                    if loose:
                        gaps.append(f"{path} has packages without an exact version.")
            except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
                gaps.append(f"{path} could not be read.")
                continue
            analysed += 1
        for kind, folder, path in asking:
            if not _is_locked(folder, locks[kind], texts):
                gaps.append(f"{path} names packages, but there is no lockfile with their exact versions.")
        return packages, gaps, analysed


def _is_locked(folder: str, locks: dict[str, str], texts: dict[str, str]) -> bool:
    """Whether a lockfile next to the project, or the one of its workspace further up, holds its packages."""
    if folder in locks:
        return True
    above = folder
    while above:
        above = posixpath.dirname(above)
        inside = re.escape(posixpath.relpath(folder, above or "."))
        # The lockfile of a workspace names its members. Only the old format of Yarn does not.
        if above in locks and (re.search(rf"[\"':]{inside}[\"',@]|(?m:^  {inside}:)", locks[above])
                               or "yarn lockfile v1" in locks[above] and '"workspaces"' in texts.get(posixpath.join(above, "package.json"), "")):
            return True
    return False
