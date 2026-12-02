import assert from "node:assert/strict";
import { existsSync, readdirSync } from "node:fs";
import { join, relative, resolve } from "node:path";
import { test } from "node:test";
import {
  LEAF_SOURCE_TESTS,
  SHARED_FALLBACK_FILES,
  selectPlan,
} from "../../scripts/typescript/test-selective.js";

function walkFiles(directory: string, base: string): string[] {
  const results: string[] = [];
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    const full = join(directory, entry.name);
    if (entry.isDirectory()) results.push(...walkFiles(full, base));
    else results.push(relative(base, full).replaceAll("\\", "/"));
  }
  return results.sort();
}

test("test:selective skips tests when there are no changed files", () => {
  const plan = selectPlan([]);
  assert.equal(plan.mode, "none");
  assert.deepEqual(plan.tests, []);
  assert.deepEqual(plan.timed, []);
});

test("test:selective skips tests for docs-only diffs", () => {
  const plan = selectPlan([
    "README.md",
    "AGENTS.md",
    "docs/design/v1.md",
    "docs/design/v1-typescript.md",
  ]);
  assert.equal(plan.mode, "docs-only");
  assert.deepEqual(plan.tests, []);
  assert.deepEqual(plan.timed, []);
  assert.equal(plan.runGenerateCheck, false);
});

test("test:selective treats generated docs and skills as selective with generate check", () => {
  for (const file of [
    "docs/commands.md",
    "skills/falcon-axi/SKILL.md",
    "skills/falcon-axi/references/host-list.md",
  ]) {
    const plan = selectPlan([file]);
    assert.equal(plan.mode, "selective", file);
    assert.deepEqual(plan.tests, ["s13"]);
    assert.equal(plan.runGenerateCheck, true);
  }
});

test("test:selective falls back to full suite for shared, config, helper, fixture, script, and unknown files", () => {
  const cases = [
    "package.json",
    "pnpm-lock.yaml",
    "tsconfig.json",
    "artium-invocations.json",
    ".github/workflows/ci.yml",
    "native/checksums.json",
    "scripts/typescript/build.ts",
    "scripts/typescript/check-slice.ts",
    "src/core.ts",
    "src/cli.ts",
    "src/auth.ts",
    "src/metadata.ts",
    "src/transport/https.ts",
    "src/transport/operations.ts",
    "tests/typescript/harness.ts",
    "tests/typescript/network-deny.c",
    "tests/typescript/netns.test.ts",
    "tests/fixtures/alerts/query-page.json",
    "tests/golden/version-long.txt",
    "tests/migration/coverage.json",
    "tests/diagnostics/response-diagnostics-vectors.json",
    "tests/offline/test_cli.py",
    "some/unclassified/file.ts",
  ];
  for (const file of cases) {
    const plan = selectPlan([file]);
    assert.equal(plan.mode, "full", `expected full fallback for ${file}`);
    assert.ok(plan.reasons.length > 0);
  }
});

test("test:selective runs self-test alongside full fallback when test-selective.ts changes", () => {
  const plan = selectPlan(["scripts/typescript/test-selective.ts"]);
  assert.equal(plan.mode, "full");
  assert.equal(plan.runSelfTest, true);
});

test("test:selective maps leaf source files to targeted tests", () => {
  const rulePlan = selectPlan(["src/identity-rule.ts"]);
  assert.equal(rulePlan.mode, "selective");
  assert.deepEqual(rulePlan.tests, [
    "identity-rule-create",
    "identity-rule-delete",
  ]);
  assert.equal(rulePlan.runArchitectureCheck, true);
  assert.equal(rulePlan.runGenerateCheck, false);

  const searchPlan = selectPlan(["src/search.ts"]);
  assert.equal(searchPlan.mode, "selective");
  assert.deepEqual(searchPlan.tests, ["s08-s10", "safety"]);
  assert.deepEqual(searchPlan.timed, ["s08-s10-timing"]);

  const fsPlan = selectPlan(["src/rtr-filesystem.ts"]);
  assert.equal(fsPlan.mode, "selective");
  assert.equal(fsPlan.runPrimitiveProbe, true);
  assert.deepEqual(fsPlan.tests, ["raw", "s11"]);

  const skillPlan = selectPlan(["src/skill.ts"]);
  assert.equal(skillPlan.mode, "selective");
  assert.deepEqual(skillPlan.tests, ["s13"]);
  assert.equal(skillPlan.runGenerateCheck, true);
});

test("test:selective handles mixed diffs conservatively", () => {
  const leafAndDocs = selectPlan(["src/identity-traffic.ts", "README.md"]);
  assert.equal(leafAndDocs.mode, "selective");
  assert.deepEqual(leafAndDocs.tests, ["identity-traffic-exclusion-remove"]);

  const leafAndShared = selectPlan(["src/identity-traffic.ts", "src/core.ts"]);
  assert.equal(leafAndShared.mode, "full");
});

test("test:selective runs directly changed test files and falls back on deleted test files", () => {
  const direct = selectPlan(["tests/typescript/raw.test.ts"], () => true);
  assert.equal(direct.mode, "selective");
  assert.deepEqual(direct.tests, ["raw"]);

  const timed = selectPlan(
    ["tests/typescript/s08-s10-timing.test.ts"],
    () => true,
  );
  assert.equal(timed.mode, "selective");
  assert.deepEqual(timed.tests, []);
  assert.deepEqual(timed.timed, ["s08-s10-timing"]);

  const primitive = selectPlan(
    ["tests/typescript/native-filesystem.test.ts"],
    () => true,
  );
  assert.equal(primitive.mode, "selective");
  assert.equal(primitive.runPrimitiveProbe, true);

  const deleted = selectPlan(["tests/typescript/raw.test.ts"], () => false);
  assert.equal(deleted.mode, "full");
});

test("test:selective accounts for every src file without overlap and references existing test files", () => {
  const root = resolve(".");
  const srcFiles = walkFiles(join(root, "src"), root);
  for (const file of srcFiles) {
    const inShared = SHARED_FALLBACK_FILES.has(file);
    const inLeaf = Object.hasOwn(LEAF_SOURCE_TESTS, file);
    assert.ok(
      inShared !== inLeaf,
      `${file} must be in exactly one of SHARED_FALLBACK_FILES or LEAF_SOURCE_TESTS`,
    );
  }
  for (const [source, names] of Object.entries(LEAF_SOURCE_TESTS)) {
    assert.ok(names.length > 0, `${source} must map to at least one test`);
    for (const name of names) {
      const testPath = join(root, "tests/typescript", `${name}.test.ts`);
      assert.ok(
        existsSync(testPath),
        `${source} references missing test file ${testPath}`,
      );
    }
  }
});
