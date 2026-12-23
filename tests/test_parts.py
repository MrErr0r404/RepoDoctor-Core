import sys
import threading
import time

import pytest

from repodoctor_core import config, proc, redact
from repodoctor_core.checks import packages
from repodoctor_core.checks.base import conclude
from repodoctor_core.markdown import Page, readme_of
from repodoctor_core.models import Eligible, Finding, Status


def python(tmp_path, code, **options):
    return proc.run([sys.executable, "-c", code], cwd=tmp_path, env=proc.clean_env(tmp_path / "home"), out=tmp_path / "out",
                    name="t", **{"cancel": proc.Cancel(), **options})


def test_programs_are_limited(tmp_path, monkeypatch):
    assert python(tmp_path, "print(1)").ok
    assert python(tmp_path, "import time; time.sleep(60)", cancel=proc.Cancel().within(0.5)).stopped == "timed_out"
    assert python(tmp_path, "import time; x = b'1' * 300_000_000; time.sleep(60)", memory=100 * config.MB).stopped == "memory"
    monkeypatch.setattr(config, "MAX_OUTPUT", 1000)
    assert python(tmp_path, "import time; print('x' * 5000, flush=True); time.sleep(60)").stopped == "output"
    event = threading.Event()
    threading.Timer(0.3, event.set).start()
    started = time.monotonic()
    # The program that it starts must end as well
    assert python(tmp_path, "import subprocess, sys; subprocess.run([sys.executable, '-c', 'import time; time.sleep(60)'])",
                  cancel=proc.Cancel(event=event)).stopped == "cancelled"
    assert time.monotonic() - started < 5


def test_the_environment_is_empty(tmp_path, monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "x")
    assert not {"GITHUB_TOKEN", "NODE_OPTIONS", "PYTHONPATH"} & proc.clean_env(tmp_path).keys()


def test_a_gap_never_looks_like_a_good_result():
    assert conclude(Eligible(["a"]), 1, []).status is Status.passed
    assert conclude(Eligible(["a"], ["b"]), 1, []).status is Status.partial
    assert conclude(Eligible(["a", "b"]), 1, []).status is Status.partial
    assert conclude(Eligible(["a"]), 1, [], problem="x").status is Status.partial


def test_clean():
    token = "gh" + "p_" + "a1B2" * 10
    assert token not in redact.clean(f"see {token} here")
    assert "hunter2" not in redact.clean('password = "hunter2"')
    assert redact.clean({"a": [f"x{token}", 1, None]})["a"][1:] == [1, None]
    assert redact.clean("a\u202eb") == "a\\u202eb"
    assert redact.clean("The secret check read 3 files") == "The secret check read 3 files"


def test_excerpts(tmp_path):
    (tmp_path / "a.py").write_text("one\ntoken: str = 'abc'\nthree\nfour\n" + "x" * 1000)
    f = Finding("r", "t", "low", "m", "f", "a.py", 3, 3)
    shown = redact.Excerpts(tmp_path, [Finding("s", "t", "low", "m", "f", "a.py", 4, 4, secret=True)], True).of(f)
    assert [r["text"] for r in shown] == ["one", redact.HIDDEN_LINE, "three", redact.HIDDEN_LINE, "x" * 240]
    assert redact.Excerpts(tmp_path, [], False).of(f) is None


def test_headings_and_readme():
    page = Page("# Hello, World!\n\n## A\n\n## A\n\n<h2 id='own'>B & c</h2>\n\n## `code` d_e\n")
    assert {"hello-world", "a", "a-1", "own", "b--c", "code-d_e"} <= page.anchors
    assert readme_of(["docs/README.md", "README.de.md", "readme.rst", "Readme.md", "readme.py"]) == "Readme.md"
    assert readme_of(["src/README.md"]) is None


@pytest.mark.parametrize(("name", "text", "wanted"), [
    ("yarn.lock", '# yarn lockfile v1\n\n"@a/b@^1.0.0", "@a/b@^1.1.0":\n  version "1.2.3"\n\nc@^2:\n  version "2.0.0"\n', {("npm", "@a/b", "1.2.3"), ("npm", "c", "2.0.0")}),
    ("yarn.lock", '__metadata:\n  version: 8\n\n"d@npm:^1":\n  version: 1.5.0\n\n"me@workspace:.":\n  version: 0.0.0\n', {("npm", "d", "1.5.0")}),
    ("pnpm-lock.yaml", "lockfileVersion: '9.0'\npackages:\n\n  '@a/b@1.0.0':\n    x: 1\n\n  c@2.0.0-rc.1:\n    y: 1\n\nsnapshots:\n\n  z@1.0.0: {}\n",
     {("npm", "@a/b", "1.0.0"), ("npm", "c", "2.0.0-rc.1")}),
    ("pnpm-lock.yaml", "packages:\n\n  /@a/b@1.0.0(react@18.0.0):\n    x: 1\n\n  /c/2.0.0:\n    x: 1\n", {("npm", "@a/b", "1.0.0"), ("npm", "c", "2.0.0")}),
    ("package-lock.json", '{"dependencies": {"a": {"version": "1.0.0", "dependencies": {"b": {"version": "2.0.0"}}}}}', {("npm", "a", "1.0.0"), ("npm", "b", "2.0.0")}),
    ("uv.lock", '[[package]]\nname = "Me_X"\nversion = "1"\nsource = { editable = "." }\n[[package]]\nname = "Foo_Bar"\nversion = "2.0"\n', {("PyPI", "foo-bar", "2.0")}),
    ("pipfile.lock", '{"default": {"a": {"version": "==1.0"}}}', {("PyPI", "a", "1.0")}),
    ("requirements.txt", "a[x]==1.0 ; python_version > '3'\n-r other.txt\nb==2.0 \\\n    --hash=sha256:1\n", {("PyPI", "a", "1.0"), ("PyPI", "b", "2.0")}),
])
def test_lockfiles(name, text, wanted):
    assert packages.read_lock(name, text) == (wanted, False)
