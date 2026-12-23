"""Passwords and keys in the files of the commit.

Gitleaks does the work when it is installed. It does not say which files it read, so a fake key is planted before
each run: if Gitleaks misses it, the result is not trusted. Without Gitleaks, a short list of our own patterns looks
for the most common keys, and the check is marked as partly done.
"""

import json
import re
import secrets as random

from .. import config, proc
from ..models import Eligible, Finding, Inventory, Result
from . import base

FIX = ("If this is real, revoke it and create a new one first. Then remove it from the code. "
       "Deleting it is not enough, because the Git history keeps it.")
# Rule -> (name, pattern)
PATTERNS = {
    "aws-access-token": ("AWS access key", r"\b(?:AKIA|ASIA)[A-Z2-7]{16}\b"),
    "github-token": ("GitHub token", r"\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bgithub_pat_\w{60,}\b"),
    "gitlab-pat": ("GitLab token", r"\bglpat-[\w-]{20,}"),
    "slack-token": ("Slack token", r"\bxox[abprs]-[\w-]{20,}"),
    "stripe-access-token": ("Stripe key", r"\b[rs]k_live_\w{20,}"),
    "google-api-key": ("Google API key", r"\bAIza[\w-]{35}\b"),
    "openai-api-key": ("OpenAI key", r"\bsk-(?:proj-)?[A-Za-z0-9_-]{40,}"),
    "anthropic-api-key": ("Anthropic key", r"\bsk-ant-[\w-]{40,}"),
    "npm-access-token": ("npm token", r"\bnpm_[A-Za-z0-9]{36}\b"),
    "sendgrid-api-token": ("SendGrid key", r"\bSG\.[\w-]{20,}\.[\w-]{40,}"),
    "private-key": ("Private key", r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----\s*[A-Za-z0-9+/=]{40}"),
}
_COMPILED = {rule: re.compile(p.encode()) for rule, (_, p) in PATTERNS.items()}
_EXAMPLE = re.compile(r"(^|/)(tests?|__tests__|specs?|fixtures?|examples?|samples?|docs?|testdata|mocks?)/"
                      r"|(^|/)(test_[^/]*|[^/]*[._-](test|spec|example|sample)(\.[^/]*)?)$", re.I)


def fake_key() -> str:
    while True:  # Gitleaks ignores keys with too little variety
        body = "".join(random.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") for _ in range(16))
        if len(set(body)) >= 12:
            return "AK" + "IA" + body


def finding(rule: str, name: str, path: str, line: int, end: int) -> Finding:
    """Only the place and the kind are kept. The secret itself never leaves this module."""
    severity = "medium" if rule.startswith("generic") or _EXAMPLE.search(path) else "critical"
    return Finding(f"secrets:{rule}", f"Possible {name}", severity, "This line looks like it holds a password or key.",
                   FIX, path, line, max(line, end), secret=True)


class SecretsCheck:
    key, label, tool, area = "secrets", "Passwords and keys", "Gitleaks", "security"
    nothing = "There are no text files."
    missing = None  # our own patterns always work

    def __init__(self, tools):
        self.exe = tools.gitleaks
        self.version = base.version(self.exe, "version")

    def eligible(self, inventory: Inventory) -> Eligible:
        return inventory.choose(lambda p: True, generated=True)

    def run(self, ctx: base.Context) -> Result:
        return self._gitleaks(ctx) if self.version else _own(ctx)

    def _gitleaks(self, ctx: base.Context) -> Result:
        planted, report = f"rd-{random.token_hex(8)}.txt", ctx.scratch / "gitleaks.json"
        (ctx.root / planted).write_text(f'key = "{fake_key()}"\n', "utf-8")
        try:
            done = proc.run(
                [self.exe, "dir", ".", "--config", config.TOOLS / "gitleaks.toml", "--redact=100", "--exit-code", "42",
                 "--ignore-gitleaks-allow", "--no-banner", "--no-color", "--log-level", "warn",
                 "--report-format", "json", "--report-path", report],
                cwd=ctx.root, env=ctx.env, out=ctx.scratch, name="gitleaks", cancel=ctx.cancel)
        finally:
            (ctx.root / planted).unlink(missing_ok=True)
        if done.stopped:
            return base.stopped(done.stopped)
        try:
            rows = json.loads(report.read_bytes()) if done.code == 42 else []
            found = [(r["RuleID"], r["File"].replace("\\", "/").removeprefix("./"), r["StartLine"], r["EndLine"]) for r in rows]
        except (OSError, ValueError, KeyError, TypeError):
            return base.failed("Gitleaks' report could not be read.")
        if not any(path == planted for _, path, _, _ in found):
            return base.failed("Gitleaks missed a fake key that RepoDoctor had planted, so its result cannot be trusted.")
        known = ctx.inventory.by_path
        findings = [finding(rule, rule.replace("-", " "), path, line, end)
                    for rule, path, line, end in dict.fromkeys(found) if path in known]
        warned = re.search(r"\b(ERR|FTL)\b", done.err.read_text("utf-8", "replace"))
        result = base.conclude(
            ctx.eligible, len(ctx.eligible.paths), findings, problem="Gitleaks could not read every file." if warned else None,
            notes=["Only the current files are searched, not older versions.",
                   "Gitleaks skips lockfiles and images, and does not list the files it reads. A planted fake key proves that it worked."])
        result.facts["excerpts"] = not warned
        return result


def _own(ctx: base.Context) -> Result:
    findings, read = [], 0
    for path in ctx.eligible.paths:
        ctx.cancel.check()
        try:
            data = (ctx.root / path).read_bytes()
        except OSError:
            continue
        read += 1
        for rule, pattern in _COMPILED.items():
            for m in pattern.finditer(data):
                line = data.count(b"\n", 0, m.start()) + 1
                findings.append(finding(rule, PATTERNS[rule][0], path, line, line + m[0].count(b"\n")))
    result = base.conclude(ctx.eligible, read, findings,
                           problem="Gitleaks is not installed, so only the most common kinds of keys were looked for.")
    result.version = "built in"
    return result
