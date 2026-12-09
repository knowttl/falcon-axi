import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { test } from "node:test";
import {
  budgetProblem,
  forbiddenLineProblem,
  nonNegotiableTitles,
  pastedBstackProblem,
  pointerLines,
  rulesMarker,
  testQualitySentences,
} from "./agents-guard.js";

const agents = readFileSync("AGENTS.md", "utf8");

function ofBytes(count: number): string {
  return `${"a".repeat(count - 1)}\n`;
}

function ofLines(count: number): string {
  return `${Array.from({ length: count }, (_, i) => `line ${i}`).join("\n")}\n`;
}

test("AGENTS.md is strictly under 4096 bytes and under 25 lines", () => {
  assert.equal(budgetProblem(agents), undefined);
});

test("budget accepts 4095 bytes and rejects 4096 bytes", () => {
  assert.equal(budgetProblem(ofBytes(4095)), undefined);
  assert.match(budgetProblem(ofBytes(4096)) ?? "", /4096 bytes/);
});

test("budget accepts 24 lines and rejects 25 lines", () => {
  assert.equal(budgetProblem(ofLines(24)), undefined);
  assert.match(budgetProblem(ofLines(25)) ?? "", /25 lines/);
});

test("budget counts a file padded with trailing blank lines to 25 lines", () => {
  assert.match(budgetProblem(`${ofLines(20)}\n\n\n\n\n`) ?? "", /25 lines/);
});

test("budget ignores only one final newline", () => {
  assert.equal(budgetProblem(ofLines(24).slice(0, -1)), undefined);
  assert.match(budgetProblem(`${ofLines(24)}\n`) ?? "", /25 lines/);
});

test("AGENTS.md pastes no bstack text", () => {
  assert.equal(pastedBstackProblem(agents), undefined);
});

test("pasted test-quality rules fail without any HTML comment", () => {
  const pasted = `${testQualitySentences.slice(0, 3).join("\n")}\n`;
  assert.match(pastedBstackProblem(pasted) ?? "", /test-quality rules/);
});

test("exactly two pasted test-quality sentences fail and one passes", () => {
  const two = `${testQualitySentences[1]}\n${testQualitySentences[4]}\n`;
  assert.match(pastedBstackProblem(two) ?? "", /test-quality rules/);
  assert.equal(pastedBstackProblem(`${testQualitySentences[1]}\n`), undefined);
});

test("two pasted Non-negotiable lines fail and one passes", () => {
  const two = `1. **${nonNegotiableTitles[0]}** Restate the goal.\n2. **${nonNegotiableTitles[1]}** Stop at the top.\n`;
  assert.match(pastedBstackProblem(two) ?? "", /Non-negotiables/);
  assert.equal(pastedBstackProblem(`${nonNegotiableTitles[0]}\n`), undefined);
});

test("the rules marker fails by itself", () => {
  assert.match(
    pastedBstackProblem(`<!-- ${rulesMarker} -->\n`) ?? "",
    /marker/,
  );
});

test("the three pointer lines pass", () => {
  assert.equal(pastedBstackProblem(`${pointerLines.join("\n")}\n`), undefined);
});

test("AGENTS.md carries the bstack and test-quality pointers", () => {
  const lines = agents.split("\n");
  assert.ok(lines.includes(pointerLines[0]));
  assert.ok(lines.includes(pointerLines[2]));
});

test("AGENTS.md links only to files that exist", () => {
  const paths =
    agents.match(/\b(?:docs|skills)\/[A-Za-z0-9._/-]+\.md\b/g) ?? [];
  assert.ok(paths.length > 0);
  for (const path of paths) assert.ok(existsSync(path), path);
});

test("AGENTS.md omits the forbidden line: Tests are never required first", () => {
  assert.equal(
    forbiddenLineProblem(agents, "Tests are never required first"),
    undefined,
  );
});

test("a forbidden line is caught whatever its case or surrounding words", () => {
  const forbidden = "Tests are never required first";
  assert.match(
    forbiddenLineProblem(`${forbidden}\n`, forbidden) ?? "",
    /forbidden/,
  );
  assert.match(
    forbiddenLineProblem(`- TESTS ARE NEVER REQUIRED FIRST.\n`, forbidden) ??
      "",
    /forbidden/,
  );
  assert.equal(
    forbiddenLineProblem("Tests are required first\n", forbidden),
    undefined,
  );
});
