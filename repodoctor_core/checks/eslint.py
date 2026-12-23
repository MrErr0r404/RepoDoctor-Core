"""Likely bugs and unused code in JavaScript and TypeScript, found by ESLint through tools/eslint/run.mjs."""

import json

from .. import config, proc
from ..models import Eligible, Finding, Inventory, Result
from . import base

_FOLDER = config.TOOLS / "eslint"
_UNUSED = {"@typescript-eslint/no-unused-vars", "no-empty", "no-extra-boolean-cast", "no-regex-spaces",
           "no-unused-labels", "no-unused-private-class-members", "no-useless-assignment", "no-useless-catch",
           "no-useless-escape", "preserve-caught-error"}


class EslintCheck:
    key, label, tool, area = "eslint", "JavaScript code", "ESLint", "code"
    nothing = "There are no JavaScript or TypeScript files."

    def __init__(self, tools):
        self.node, self.version = tools.node, None
        self.missing = None if tools.node else "Node.js is not installed on this computer."
        if tools.node:
            try:
                self.version = json.loads((_FOLDER / "node_modules/eslint/package.json").read_text("utf-8"))["version"]
            except (OSError, ValueError, KeyError):
                self.missing = "ESLint is not installed yet. Run the setup again."

    def eligible(self, inventory: Inventory) -> Eligible:
        return inventory.choose(lambda p: p.lower().endswith((".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts")))

    def run(self, ctx: base.Context) -> Result:
        job = {"root": str(ctx.root), "files": ctx.eligible.paths}
        # Started in our own folder: a repository must not be able to supply a package that ESLint loads.
        done = proc.run([self.node, _FOLDER / "run.mjs"], cwd=_FOLDER, env=ctx.env, out=ctx.scratch, name="eslint",
                        cancel=ctx.cancel, stdin=json.dumps(job).encode())
        if done.stopped:
            return base.stopped(done.stopped)
        if done.code != 0:
            return base.failed("ESLint stopped with an error.")
        try:
            files = json.loads(done.out.read_bytes())
        except ValueError:
            return base.failed("ESLint's report could not be read.")
        findings, complicated, analysed, wanted = [], [], 0, set(ctx.eligible.paths)
        for file in files:
            if file["path"] not in wanted:
                continue
            analysed += not any(m["rule"] == "syntax" for m in file["messages"])
            for m in file["messages"]:
                rule = m["rule"]
                if rule == "complexity":
                    complicated.append((file["path"], m["line"]))
                    continue
                findings.append(Finding(
                    f"eslint:{rule}", m["title"], "low" if rule in _UNUSED else "medium", m["message"],
                    "Correct the syntax at this line." if rule == "syntax" else "Read the linked rule, then change the code.",
                    file["path"], m["line"], m["endLine"], m["url"]))
        result = base.conclude(ctx.eligible, analysed, findings, notes=["Types are not checked."])
        result.facts["complicated"] = complicated
        return result
