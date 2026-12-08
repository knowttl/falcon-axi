import assert from "node:assert/strict";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";

const gateName = /(?<![.\w/-])no-mistakes(?![\w-])/i;

function markdownUnder(root: string, rel: string): string[] {
  const found: string[] = [];
  for (const entry of readdirSync(join(root, rel), { withFileTypes: true })) {
    const path = `${rel}/${entry.name}`;
    if (entry.isDirectory()) {
      if (path !== "docs/design") found.push(...markdownUnder(root, path));
    } else if (
      /\.(md|markdown)$/i.test(entry.name) &&
      !/^CHANGELOG(\.[^.]+)?$/i.test(entry.name)
    )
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

test("retired gate guard scans every markdown extension and changelog-like guide names", () => {
  const root = mkdtempSync(join(tmpdir(), "retired-gate-"));
  try {
    mkdirSync(join(root, "docs", "design"), { recursive: true });
    const sample = ["no", "mistakes"].join("-") + "\n";
    writeFileSync(join(root, "docs", "changelogging-guide.md"), sample);
    writeFileSync(join(root, "docs", "guide.MD"), sample);
    writeFileSync(join(root, "docs", "notes.markdown"), sample);
    writeFileSync(join(root, "docs", "CHANGELOG.md"), sample);
    writeFileSync(join(root, "docs", "design", "old.md"), sample);
    assert.deepEqual(findRetiredGateProblems(root).sort(), [
      "docs/changelogging-guide.md:1",
      "docs/guide.MD:1",
      "docs/notes.markdown:1",
    ]);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("retired gate test file names the gate only in its guard rule", () => {
  const word = ["no", "mistakes"].join("-");
  const hits = readFileSync(import.meta.filename, "utf8")
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line.toLowerCase().includes(word));
  assert.deepEqual(hits, [
    "const gateName = /(?<![.\\w/-])" + word + "(?![\\w-])/i;",
    'if (existsSync(join(root, ".' + word + '.yaml")))',
    'problems.push(".' + word + '.yaml exists");',
  ]);
});
