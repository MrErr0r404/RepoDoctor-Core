import shutil
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest

from repodoctor_core import proc, scanner
from repodoctor_core.__main__ import find_tools
from repodoctor_core.checks import ALL, packages
from repodoctor_core.models import Target, Tools

GIT = shutil.which("git")


@pytest.fixture(scope="session")
def tools() -> Tools:
    return find_tools()


@pytest.fixture(autouse=True)
def osv(monkeypatch):
    """A made-up osv.dev, so that no test goes online. A test fills `answers`: package name -> notices."""
    answers: dict[str, list[dict]] = {}

    def reply(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/querybatch":
            import json
            queries = json.loads(request.content)["queries"]
            return httpx.Response(200, json={"results": [
                {"vulns": [{"id": a["id"]} for a in answers[q["package"]["name"]]]} if q["package"]["name"] in answers else {} for q in queries]})
        wanted = request.url.path.rpartition("/")[2]
        return httpx.Response(200, json=next(a for found in answers.values() for a in found if a["id"] == wanted))

    monkeypatch.setattr(packages, "transport", lambda: httpx.MockTransport(reply))
    return answers


class Project:
    """A small Git repository on this computer."""

    def __init__(self, folder: Path):
        self.folder = folder
        folder.mkdir()
        self.git("init", "-q", "-b", "main")

    def git(self, *args: str, stdin: bytes | None = None) -> bytes:
        # Git for Windows refuses names such as aux.py, and the tests need them in a hostile repository.
        who = ["-c", "core.protectNTFS=false", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "core.autocrlf=false", "-c", "commit.gpgsign=false"]
        return subprocess.run([GIT, *who, *args], cwd=self.folder, input=stdin, check=True, capture_output=True).stdout

    def add(self, files: dict[str, str | bytes]) -> None:
        for path, content in files.items():
            at = self.folder / path
            at.parent.mkdir(parents=True, exist_ok=True)
            at.write_bytes(content.encode() if isinstance(content, str) else content)
        self.git("add", "-A", "-f")

    def add_raw(self, mode: str, path: str, content: bytes) -> None:
        """An entry that this computer could not create as a file, such as a symbolic link on Windows."""
        oid = self.git("hash-object", "-w", "--stdin", stdin=content).decode().strip()
        self.git("update-index", "--add", "--cacheinfo", f"{mode},{oid},{path}")

    def commit(self) -> None:
        self.git("commit", "-q", "--allow-empty", "-m", "x")


@pytest.fixture
def project(tmp_path) -> Project:
    return Project(tmp_path / "project")


@pytest.fixture
def scan(tmp_path, project, tools):
    def run(files: dict | None = None, *, tools=tools, branch=None, seconds=120) -> dict:
        if files is not None:
            project.add(files)
        project.commit()
        folder = tmp_path / "scan"
        shutil.rmtree(folder, ignore_errors=True)
        folder.mkdir()
        checks = [c(tools) for c in ALL]
        report = scanner.scan(Target("owner", "repo", branch), folder, tools, checks, proc.Cancel(time.monotonic() + seconds),
                              scanner.Progress(checks), url=project.folder.as_uri(), protocol="file")
        report["folder"] = folder
        return report

    return run


def check(report: dict, key: str) -> dict:
    return next(c for c in report["checks"] if c["key"] == key)


def rules(report: dict) -> list[str]:
    return [f["rule"] for f in report["findings"]]


sys.modules.setdefault("helpers", sys.modules[__name__])
