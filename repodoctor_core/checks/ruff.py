"""Likely bugs and unused code in Python, found by Ruff with RepoDoctor's own rules."""

import json
import os

from .. import config, proc
from ..models import Eligible, Finding, Inventory, Result
from . import base

_UNUSED = {"F401", "F504", "F522", "F523", "F541", "F811", "F841", "F842", "B005", "B007", "B009", "B010", "B011",
           "B013", "B014", "B018", "B904", "B905"}
_FIX = {
    "invalid-syntax": "Fix the syntax. Python cannot run this file as it is.",
    "F401": "Remove the import, or use it.",
    "F821": "Define or import the name, or correct its spelling.",
    "F841": "Remove the variable, or use it.",
    "F541": "Remove the f before the text. It has no placeholders.",
    "B006": "Use None as the default, and create the value inside the function.",
    "B904": "Add 'from err' or 'from None', so that the first error stays visible.",
    "B905": "Pass strict=True or strict=False to zip().",
}


class RuffCheck:
    key, label, tool, area = "ruff", "Python code", "Ruff", "code"
    nothing = "There are no Python files."

    def __init__(self, tools):
        self.exe = tools.ruff
        self.version = base.version(self.exe, "--version")
        self.missing = None if self.version else "Ruff is not installed on this computer."

    def eligible(self, inventory: Inventory) -> Eligible:
        return inventory.choose(lambda p: p.lower().endswith((".py", ".pyi")))

    def run(self, ctx: base.Context) -> Result:
        listing = ctx.scratch / "files.txt"
        # "./" keeps a file name from being read as an option.
        listing.write_text("".join(f"./{p}\n" for p in ctx.eligible.paths), "utf-8", newline="\n")
        common = [self.exe, "check", "--config", config.TOOLS / "ruff.toml", "--no-cache", "--no-respect-gitignore"]

        def ruff(name, *args):
            return proc.run([*common, *args, f"@{listing}"], cwd=ctx.root, env=ctx.env, out=ctx.scratch, name=name, cancel=ctx.cancel)

        done, listed = ruff("ruff", "--output-format", "json"), ruff("listed", "--show-files")
        if why := done.stopped or listed.stopped:
            return base.stopped(why)
        if done.code not in (0, 1) or listed.code != 0:
            return base.failed("Ruff stopped with an error.")
        try:
            rows = json.loads(done.out.read_bytes())
        except ValueError:
            return base.failed("Ruff's report could not be read.")

        wanted = {_plain(ctx.root / p): p for p in ctx.eligible.paths}
        read = {wanted[p] for line in listed.out.read_text("utf-8", "replace").splitlines() if (p := _plain(ctx.root / line)) in wanted}
        findings, complicated = [], []
        for row in rows:
            path = wanted.get(_plain(ctx.root / row["filename"]))
            code = row["code"] or "invalid-syntax"
            if path is None:
                continue
            if code == "E902":  # it could not be opened: a gap, not a mistake in the code
                read.discard(path)
            elif code == "C901":  # only the score counts it
                complicated.append((path, row["location"]["row"]))
            else:
                if code == "invalid-syntax":
                    read.discard(path)
                name = (row.get("url") or "").rstrip("/").rpartition("/")[2].replace("-", " ").capitalize()
                findings.append(Finding(
                    f"ruff:{code}", "Syntax error" if code == "invalid-syntax" else name or f"Ruff rule {code}",
                    "low" if code in _UNUSED else "medium", row["message"],
                    _FIX.get(code, "Read the linked rule, then change the code. If it is intended, add a noqa comment."),
                    path, row["location"]["row"], row["end_location"]["row"], row.get("url")))
        result = base.conclude(ctx.eligible, len(read), findings, notes=["Style and Jupyter notebooks are not checked."])
        result.facts["complicated"] = complicated
        return result


def _plain(path) -> str:
    return os.path.normcase(os.path.realpath(path))
