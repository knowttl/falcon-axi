import assert from "node:assert/strict";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { join, resolve } from "node:path";
import { test } from "node:test";

const gateName = /(?<![.\w/-])no-mistakes(?![\w-])/i;

function markdownUnder(root: string, rel: string): string[] {
  const found: string[] = [];
  for (const entry of readdirSync(join(root, rel), { withFileTypes: true })) {
    const path = `${rel}/${entry.name}`;
    if (entry.isDirectory()) {
      if (path !== "docs/design") found.push(...markdownUnder(root, path));
    } else if (/\.md$/i.test(entry.name) && !/^CHANGELOG/i.test(entry.name))
      found.push(path);
  }
  return found;
}

function findRetiredGateProblems(root: string): string[] {
  const files = [
    "AGENTS.md",
    "CLAUDE.md",
    "CONTRIBUTING.md",
    "README.md",
  ].filter((file) => existsSync(join(root, file)));
  if (existsSync(join(root, "docs")))
    files.push(...markdownUnder(root, "docs"));
  const problems: string[] = [];
  if (existsSync(join(root, ".no-mistakes.yaml")))
    problems.push(".no-mistakes.yaml exists");
  for (const file of files)
    readFileSync(join(root, file), "utf8")
      .split(/\r?\n/)
      .forEach((line, index) => {
        if (gateName.test(line)) problems.push(`${file}:${index + 1}`);
      });
  return problems;
}

test("instruction files and docs do not name the retired gate", () => {
  assert.deepEqual(findRetiredGateProblems(resolve(".")), []);
});
