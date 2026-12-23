// Lints the files named on stdin with RepoDoctor's own rules, and prints what was found as JSON.
// The settings of the scanned repository are never read, and no source text is printed.
import { readFileSync } from "node:fs";
import path from "node:path";
import js from "@eslint/js";
import { ESLint } from "eslint";
import ts from "typescript-eslint";

const SCRIPT = /\.(?:[cm]?[jt]s|[jt]sx)$/i;
// Comments that change a rule, such as /* eslint no-debugger: off */. A normal eslint-disable is respected.
const CHANGES_RULES = /\/\*\s*(?:eslint(?:-env)?|globals?|exported)\s/;

const rules = { ...js.configs.recommended.rules };
delete rules["no-undef"]; // the globals of a project are not known
delete rules["no-unused-vars"];
rules["@typescript-eslint/no-unused-vars"] = ["error", { ignoreRestSiblings: true, args: "none", caughtErrors: "none", vars: "local" }];
rules.complexity = ["error", 15]; // counts only for the score

const { root, files } = JSON.parse(readFileSync(0, "utf8"));
const options = {
  cwd: root,
  overrideConfigFile: true,
  overrideConfig: [
    {
      files: [(name) => SCRIPT.test(name)],
      languageOptions: { parser: ts.parser, parserOptions: { project: false, projectService: false, ecmaFeatures: { jsx: true } } },
      linterOptions: { reportUnusedDisableDirectives: "off" },
      plugins: { "@typescript-eslint": ts.plugin },
      rules,
    },
    { files: [(name) => /\.(?:[cm]?ts|tsx)$/i.test(name)], rules: { "no-redeclare": "off" } },
  ],
  warnIgnored: false,
};
const normal = new ESLint(options);
const strict = new ESLint({ ...options, allowInlineConfig: false });
const decoder = new TextDecoder("utf-8", { fatal: true });
const report = [];

for (const name of files) {
  const filePath = path.resolve(root, name);
  try {
    const text = decoder.decode(readFileSync(filePath));
    const eslint = CHANGES_RULES.test(text) ? strict : normal;
    const [result] = await eslint.lintText(text, { filePath });
    if (!result) continue;
    const about = eslint.getRulesMetaForResults([result]);
    const messages = [];
    for (const m of result.messages) {
      if (!m.fatal && !Object.hasOwn(rules, m.ruleId ?? "")) continue; // a rule of a plugin that is not loaded
      messages.push({
        rule: m.fatal ? "syntax" : m.ruleId,
        title: m.fatal ? "Syntax error" : about[m.ruleId].docs.description,
        url: m.fatal ? null : about[m.ruleId].docs.url,
        line: m.line ?? 1,
        endLine: m.endLine ?? m.line ?? 1,
        message: m.message,
      });
    }
    report.push({ path: name, messages });
  } catch {
    // Not in the report, so RepoDoctor counts it as not read.
  }
}
process.stdout.write(JSON.stringify(report));
