"""The README and the links between the files of the project."""

from .. import child, files, markdown, proc
from ..models import Eligible, Finding, Inventory, Result, Status
from . import base

_ADVICE = {
    "purpose": "Say what the project does near the top of the README.",
    "setup": "Add a section that says how to install the project.",
    "usage": "Show how to use the project.",
    "license": "Add a LICENSE file, or a section about the license.",
    "configuration": "Describe the settings and environment variables.",
}
_MANIFESTS = {"package.json", "pyproject.toml", "setup.py", "requirements.txt", "cargo.toml", "go.mod", "pom.xml",
              "build.gradle", "composer.json", "gemfile"}
_ENV_FILES = {".env.example", ".env.sample", ".env.template", "example.env", "sample.env"}


def has_license(paths) -> bool:
    return any("/" not in p and files.name_of(p).startswith(("license", "licence", "copying", "unlicense")) for p in paths)


class ReadmeCheck:
    key, label, tool, area = "readme", "README", "built in", "docs"
    nothing = ""
    missing = version = None

    def __init__(self, tools):
        pass

    def eligible(self, inventory: Inventory) -> Eligible:
        path = markdown.readme_of(list(inventory.by_path))
        if path is None:
            return Eligible([""])  # a missing README is a finding, so this check always runs
        return Eligible([], [path]) if inventory.by_path[path].skipped else Eligible([path])

    def run(self, ctx: base.Context) -> Result:
        path = ctx.eligible.paths[0]
        if not path:
            return base.conclude(ctx.eligible, 1, [Finding(
                "readme:missing", "No README", "medium", "This project has no README file.",
                "Add a README.md that says what the project is and how to use it.")])
        if not path.lower().endswith(files.MARKDOWN):
            return base.conclude(ctx.eligible, 0, [], problem="There is a README, but its sections are only checked in Markdown.")
        try:
            answer = child.call("readme", {"root": str(ctx.root), "path": path}, ctx.scratch, ctx.cancel)
        except proc.Stopped as stop:
            return base.stopped(stop.why)
        if "problem" in answer:
            return base.conclude(ctx.eligible, 0, [], problem=answer["problem"])
        names = {files.name_of(p) for p in ctx.inventory.by_path}
        found, needed = set(answer["found"]), {"purpose", "usage", "license"}
        if names & _MANIFESTS:
            needed.add("setup")
        if names & _ENV_FILES:
            needed.add("configuration")
        if has_license(ctx.inventory.by_path):
            found.add("license")
        findings = [Finding("readme:section", "Missing README section", "low", f"The README may not have a part about {s}.",
                            _ADVICE[s], path, details={"section": s}) for s in _ADVICE if s in needed - found]
        result = base.conclude(ctx.eligible, 1, findings)
        result.facts["sections"] = {s: s in found for s in _ADVICE if s in needed}
        return result


class LinksCheck:
    key, label, tool, area = "links", "Links between files", "built in", "docs"
    nothing = "There are no Markdown files."
    missing = version = None

    def __init__(self, tools):
        pass

    def eligible(self, inventory: Inventory) -> Eligible:
        return inventory.choose(lambda p: p.lower().endswith(files.MARKDOWN))

    def run(self, ctx: base.Context) -> Result:
        job = {"root": str(ctx.root), "paths": ctx.eligible.paths, "tree": list(ctx.inventory.by_path),
               "submodules": [f.path for f in ctx.inventory.files if f.skipped == "submodule"]}
        try:
            answer = child.call("links", job, ctx.scratch, ctx.cancel)
        except proc.Stopped as stop:
            return base.stopped(stop.why)
        findings = []
        for b in answer["broken"]:
            case = " Only upper and lower case letters differ." if b["case"] else ""
            if b["kind"] == "file":
                rule, title, message = "links:file", "Broken link", f"There is no {b['target']} in this project."
            else:
                rule, title, message = "links:heading", "Link to a missing heading", f"{b['target'] or 'This file'} has no such heading."
            findings.append(Finding(rule, title, "low", message + case, "Correct the link, or remove it.", b["path"], b["line"], b["line"]))
        notes = [f"{answer['external']} links to websites were counted, but not opened."] if answer["external"] else []
        if not ctx.eligible.total:
            return Result(Status.not_needed, self.nothing)
        return base.conclude(ctx.eligible, len(ctx.eligible.paths) - len(answer["unread"]), findings, notes=notes)
