"""Whole scans of small repositories, with the real Git and the real tools."""

import json

import pytest
from helpers import check, rules

from repodoctor_core import config
from repodoctor_core.checks import secrets
from repodoctor_core.models import ScanError, Tools

README = "# Demo\n\nThis small project shows how a scan works for tests.\n\n## Usage\n\nRun it.\n\n## Install\n\nCopy it.\n"
GOOD = {"README.md": README, "LICENSE": "MIT", ".gitignore": "x\n", "app.py": "def one():\n    return 1\n",
        "tests/test_app.py": "from app import one\n\n\ndef test_one():\n    assert one() == 1\n",
        ".github/workflows/t.yml": "jobs:\n  t:\n    steps:\n      - run: pytest\n"}


def test_clean_project(scan, tools):
    report = scan(GOOD)
    assert report["findings"] == []
    assert check(report, "ruff")["status"] == "passed" and check(report, "ruff")["analysed"] == 2
    assert check(report, "packages")["status"] == check(report, "eslint")["status"] == "not_needed"
    assert report["score"]["total"] == (100 if tools.gitleaks else 89)
    assert report["branch"] == "main" and len(report["commit"]) == 40


def test_problems_in_python(scan):
    report = scan({**GOOD, "bad.py": "import os\n\n\ndef f(x=[]):\n    return y\n", "broken.py": "def (:\n"})
    assert {"ruff:F401", "ruff:B006", "ruff:F821", "ruff:invalid-syntax"} <= set(rules(report))
    assert check(report, "ruff")["status"] == "partial" and check(report, "ruff")["analysed"] == 3
    f = next(f for f in report["findings"] if f["rule"] == "ruff:F401")
    assert f["github"].endswith("/bad.py#L1") and f["severity"] == "low"


def test_javascript(scan, tools):
    if not tools.node or not (config.TOOLS / "eslint/node_modules").is_dir():
        pytest.skip("ESLint is not installed")
    report = scan({
        "a.js": "/* eslint no-debugger: off */\ndebugger;\n", "app/[slug]/page.tsx": "import { B } from './b';\nexport const A = () => <B />;\n",
        "ok.ts": "// eslint-disable-next-line no-empty\nif (1 as number) {}\n", "broken.js": "let = ;\n",
        # Settings of the repository that would hide everything, or run code
        "eslint.config.js": "throw new Error('ran');\n", "node_modules/eslint/index.js": "throw 1"})
    assert sorted(r for r in rules(report) if r.startswith("eslint")) == ["eslint:no-debugger", "eslint:syntax"]
    assert check(report, "eslint")["analysed"] == 4 and check(report, "eslint")["eligible"] == 5


def test_settings_of_the_repository_are_ignored(scan):
    report = scan({"ruff.toml": "lint.select = []\nexclude = ['*']\n", "pyproject.toml": "[tool.ruff]\nrequired-version = '0.0.1'\n",
                   "sub/.ruff.toml": "exclude = ['*']", "sub/bad.py": "import os\n", "bad.py": "import os\n", ".gitignore": "*.py\n"})
    assert rules(report).count("ruff:F401") == 2


def test_secrets_are_found_and_never_stored(scan, tools):
    key = secrets.fake_key()
    report = scan({**GOOD, "conf.py": f'import os\nKEY = "{key}"\n', ".gitleaksignore": "conf.py:aws-access-token:2\n",
                   ".gitleaks.toml": "[allowlist]\npaths = ['.*']\n"})
    found = [f for f in report["findings"] if f["check"] == "secrets"]
    assert [(f["path"], f["line"], f["severity"], f["excerpt"]) for f in found] == [("conf.py", 2, "critical", None)]
    del report["folder"]
    assert key not in json.dumps(report)
    assert report["score"]["total"] <= 79
    if tools.gitleaks:  # the unused import on line 1 shows line 2 around it
        near = next(f for f in report["findings"] if f["rule"] == "ruff:F401")
        assert "hidden" in near["excerpt"][1]["text"]


def test_without_gitleaks(scan, tools):
    key = secrets.fake_key()
    report = scan({"conf.py": f'import os\nKEY = "{key}"\n'}, tools=Tools(tools.git, tools.ruff))
    assert check(report, "secrets")["status"] == "partial" and "secrets:aws-access-token" in rules(report)
    assert all(f["excerpt"] is None for f in report["findings"])


def test_a_broken_secret_scanner_is_noticed(scan, tools, monkeypatch):
    if not tools.gitleaks:
        pytest.skip("Gitleaks is not installed")
    monkeypatch.setattr(secrets, "fake_key", lambda: "nothing to see")
    report = scan(GOOD)
    assert check(report, "secrets")["status"] == "failed" and report["score"]["total"] is None


def test_readme_and_links(scan):
    text = README + ("[ok](docs/a.md#part-two) [case](Docs/a.md) [gone](no.md) [heading](#nope) [mine](#usage) [web](https://example.com)\n"
                     "[issues](../../issues) [line](app.py#L3) `[code](x.md)` <a href='gone.md'>x</a>\n")
    report = scan({"README.md": text, "docs/a.md": "# A\n\n## Part two\n", "app.py": "x = 1\n", "package.json": "{}"})
    links = [(f["rule"], f["line"], f["message"]) for f in report["findings"] if f["check"] == "links"]
    assert [r for r, *_ in links] == ["links:file"] * 3 + ["links:heading"]
    assert "Only upper and lower case" in " ".join(m for *_, m in links)
    assert check(report, "links")["notes"] == ["1 links to websites were counted, but not opened."]
    assert [f["details"]["section"] for f in report["findings"] if f["rule"] == "readme:section"] == ["license"]


def test_no_readme(scan):
    report = scan({"app.py": "x = 1\n"})
    assert "readme:missing" in rules(report) and check(report, "readme")["status"] == "findings"


def test_packages(scan, osv):
    osv["lodash"] = [
        {"id": "GHSA-1", "aliases": ["CVE-1"], "summary": "Bad", "database_specific": {"severity": "HIGH"},
         "affected": [{"package": {"ecosystem": "npm", "name": "lodash"},
                       "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "3.10.2"}, {"introduced": "4.0.0"}, {"fixed": "4.17.21"}]}]}]},
        {"id": "OTHER-1", "aliases": ["CVE-1"]}]
    osv["jinja2"] = [{"id": "PYSEC-1"}]
    lock = {"lockfileVersion": 3, "packages": {"": {"name": "me"}, "member": {}, "node_modules/lodash": {"version": "4.17.20"}, "node_modules/a/node_modules/b": {"version": "1.0.0"}}}
    report = scan({"package.json": '{"dependencies": {"lodash": "^4"}}', "package-lock.json": json.dumps(lock),
                   "requirements.txt": "Jinja2==2.0  # old\nflask>=1\n", "other/package.json": '{"dependencies": {"x": "1"}}',
                   "member/package.json": '{"dependencies": {"x": "1"}}'})
    found = {f["details"]["package"]: f for f in report["findings"] if f["check"] == "packages"}
    assert found["lodash"]["severity"] == "high" and found["lodash"]["details"]["fixed"] == "4.17.21"  # two notices, one hole
    assert found["jinja2"]["severity"] == "unrated"
    row = check(report, "packages")
    assert row["status"] == "partial" and "requirements.txt" in row["reason"] and "other/package.json" in row["reason"]
    assert "member" not in row["reason"]  # it belongs to the workspace of the lockfile at the top


def test_unreadable_files_are_a_gap(scan):
    report = scan({**GOOD, "wide.py": "x = 1\n".encode("utf-16"), "big.md": "a " * (2 * config.MB), "pic.png": b"\x89PNG\0\0"})
    assert check(report, "ruff")["status"] == "partial" and check(report, "links")["status"] == "partial"
    assert dict(report["skipped"]) == {"not_plain_text": 1, "too_large": 1, "binary": 1}
    assert report["score"]["total"] <= 89


def test_dangerous_paths_are_not_written(scan, project):
    project.add_raw("120000", "link", b"../../etc/passwd")
    project.add_raw("100644", "aux.py", b"import os\n")
    project.add_raw("100644", "a/B.py", b"import os\n")
    project.add_raw("100644", "a/b.py", b"import os\n")
    report = scan()
    assert dict(report["skipped"]) == {"symlink": 1, "not_valid_on_windows": 1, "name_clash": 1}
    assert "safety:link-outside" in rules(report)
    written = [p for p in (report["folder"] / "src").rglob("*") if p.is_file()]
    assert len(written) == 1


def test_unknown_branch_and_address(scan, project, tmp_path):
    with pytest.raises(ScanError) as problem:
        scan({"a": "b"}, branch="nope")
    assert problem.value.code == "no_branch"


def test_too_many_files(scan, monkeypatch):
    monkeypatch.setattr(config, "MAX_FILES", 3)
    with pytest.raises(ScanError) as problem:
        scan({f"f{i}": "x" for i in range(5)})
    assert problem.value.code == "too_many_files"
