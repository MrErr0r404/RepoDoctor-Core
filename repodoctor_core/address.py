"""Turns what the user typed into a repository address. The typed text itself never reaches a command."""

import re

from .models import ScanError, Target

_SITE = re.compile(r"(?:https?://)?(?:www\.)?github\.com/", re.I)
_OWNER = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})")
_REPO = re.compile(r"[A-Za-z0-9._][A-Za-z0-9._-]{0,99}")
_BRANCH = re.compile(r"[\w.+@#=-]+(?:/[\w.+@#=-]+)*")
_PAGES = {"explore", "issues", "marketplace", "orgs", "pulls", "settings", "topics", "trending"}


def parse(text: str) -> Target:
    wrong = ScanError("invalid_address", "Enter a GitHub address such as https://github.com/owner/project.")
    text = text.strip()
    if len(text) > 500 or re.search(r"[\s?\\]|[^\x20-\x7e]", text):
        raise wrong
    site = _SITE.match(text)
    owner, _, rest = text[site.end() if site else 0:].partition("/")
    repo, _, rest = rest.partition("/")
    repo = repo.removesuffix(".git")
    if not _OWNER.fullmatch(owner) or owner.lower() in _PAGES or not _REPO.fullmatch(repo) or repo in (".", ".."):
        raise wrong
    if not rest:
        return Target(owner, repo)
    kind, _, branch = rest.partition("/")
    branch = branch.rstrip("/")
    if not site or kind != "tree" or not _valid_branch(branch):
        raise wrong
    return Target(owner, repo, branch)


def _valid_branch(name: str) -> bool:
    return (
        _BRANCH.fullmatch(name) is not None and len(name) <= 255 and not name.startswith("-")
        and ".." not in name and "@{" not in name and name not in ("@", "HEAD") and not name.endswith(".")
        and not any(part.startswith(".") or part.endswith(".lock") for part in name.split("/"))
    )
