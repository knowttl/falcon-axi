import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, relative, resolve } from "node:path";
import { test } from "node:test";
import {
  KNOWN_HARNESS_TESTS,
  LEAF_SOURCE_TESTS,
  SHARED_FALLBACK_FILES,
  buildDependencyGraph,
  discoverChangedFiles,
  selectPlan,
} from "../../scripts/typescript/test-selective.js";
import type { DependencyGraph } from "../../scripts/typescript/test-selective.js";

function walkFiles(directory: string, base: string): string[] {
  const results: string[] = [];
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    const full = join(directory, entry.name);
    if (entry.isDirectory()) results.push(...walkFiles(full, base));
    else results.push(relative(base, full).replaceAll("\\", "/"));
  }
  return results.sort();
}

function makeGraph(
  edges: Readonly<Record<string, readonly string[]>>,
): DependencyGraph {
  const importsByFile = new Map<string, Set<string>>();
  const importedBy = new Map<string, Set<string>>();
  const testFiles: string[] = [];
  for (const [from, targets] of Object.entries(edges)) {
    importsByFile.set(from, new Set(targets));
    if (/^tests\/typescript\/[^/]+\.test\.ts$/.test(from)) {
      testFiles.push(from);
    }
    for (const target of targets) {
      let reverse = importedBy.get(target);
      if (!reverse) {
        reverse = new Set<string>();
        importedBy.set(target, reverse);
      }
      reverse.add(from);
    }
  }
  return { importsByFile, importedBy, testFiles: testFiles.sort() };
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

test("test:selective keeps generated docs diffs lightweight with docs-check mode", () => {
  for (const file of [
    "docs/commands.md",
    "skills/falcon-axi/SKILL.md",
    "skills/falcon-axi/references/host-list.md",
  ]) {
    const plan = selectPlan([file]);
    assert.equal(plan.mode, "docs-check", file);
    assert.deepEqual(plan.tests, []);
    assert.deepEqual(plan.timed, []);
    assert.equal(plan.runGenerateCheck, true);
    assert.equal(plan.runArchitectureCheck, false);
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
    const plan = selectPlan([file], () => true);
    assert.equal(plan.mode, "full", `expected full fallback for ${file}`);
    assert.ok(plan.reasons.length > 0);
  }
});

test("test:selective runs self-test alongside full fallback when test-selective.ts changes", () => {
  const plan = selectPlan(["scripts/typescript/test-selective.ts"], () => true);
  assert.equal(plan.mode, "full");
  assert.equal(plan.runSelfTest, true);
});

test("test:selective maps leaf source files to targeted tests", () => {
  const rulePlan = selectPlan(["src/identity-rule.ts"], () => true);
  assert.equal(rulePlan.mode, "selective");
  assert.deepEqual(rulePlan.tests, [
    "identity-rule-create",
    "identity-rule-delete",
  ]);
  assert.equal(rulePlan.runArchitectureCheck, true);
  assert.equal(rulePlan.runGenerateCheck, false);

  const searchPlan = selectPlan(["src/search.ts"], () => true);
  assert.equal(searchPlan.mode, "selective");
  assert.deepEqual(searchPlan.tests, ["s08-s10", "safety"]);
  assert.deepEqual(searchPlan.timed, ["s08-s10-timing"]);

  const fsPlan = selectPlan(["src/rtr-filesystem.ts"], () => true);
  assert.equal(fsPlan.mode, "selective");
  assert.equal(fsPlan.runPrimitiveProbe, true);
  assert.deepEqual(fsPlan.tests, ["raw", "s11"]);

  const skillPlan = selectPlan(["src/skill.ts"], () => true);
  assert.equal(skillPlan.mode, "selective");
  assert.deepEqual(skillPlan.tests, ["s13"]);
  assert.equal(skillPlan.runGenerateCheck, true);
});

test("test:selective follows direct and transitive source imports to dependent tests", () => {
  const graph = makeGraph({
    "src/search.ts": ["src/cql.ts"],
    "tests/typescript/search-extra.test.ts": ["src/search.ts"],
  });

  const direct = selectPlan(["src/search.ts"], () => true, graph);
  assert.equal(direct.mode, "selective");
  assert.ok(direct.tests.includes("search-extra"));

  const transitive = selectPlan(["src/cql.ts"], () => true, graph);
  assert.equal(transitive.mode, "selective");
  assert.ok(transitive.tests.includes("search-extra"));
});

test("test:selective falls back to full suite when an unmapped harness test exists", () => {
  const graph = makeGraph({
    "tests/typescript/new-search-blackbox.test.ts": [
      "tests/typescript/harness.ts",
    ],
  });

  const plan = selectPlan(["src/search.ts"], () => true, graph);
  assert.equal(plan.mode, "full");
  assert.ok(
    plan.reasons.some((reason) =>
      reason.includes("tests/typescript/new-search-blackbox.test.ts"),
    ),
  );
});

test("test:selective handles mixed diffs and deleted source files conservatively", () => {
  const leafAndDocs = selectPlan(
    ["src/identity-traffic.ts", "README.md"],
    () => true,
  );
  assert.equal(leafAndDocs.mode, "selective");
  assert.deepEqual(leafAndDocs.tests, ["identity-traffic-exclusion-remove"]);

  const leafAndShared = selectPlan(
    ["src/identity-traffic.ts", "src/core.ts"],
    () => true,
  );
  assert.equal(leafAndShared.mode, "full");

  const deletedSource = selectPlan(
    ["src/identity-traffic.ts", "docs/moved.md"],
    (file) => file !== "src/identity-traffic.ts",
  );
  assert.equal(deletedSource.mode, "full");
  assert.ok(
    deletedSource.reasons.some((reason) =>
      reason.includes("deleted source file: src/identity-traffic.ts"),
    ),
  );
});

test("test:selective discoverChangedFiles disables rename detection so moving src to docs cannot skip build", () => {
  const repo = mkdtempSync(join(tmpdir(), "falcon-selective-rename-"));
  try {
    const git = (...args: string[]): void => {
      execFileSync("git", args, { cwd: repo, stdio: "ignore" });
    };
    git("init", "-b", "main");
    git("config", "user.email", "test@example.com");
    git("config", "user.name", "Test User");
    mkdirSync(join(repo, "src"), { recursive: true });
    mkdirSync(join(repo, "docs"), { recursive: true });
    writeFileSync(
      join(repo, "src/identity-traffic.ts"),
      "export const marker = 'same content across rename';\n",
    );
    git("add", ".");
    git("commit", "-m", "initial");
    git("mv", "src/identity-traffic.ts", "docs/moved.md");

    const discovered = discoverChangedFiles("HEAD", repo);
    assert.equal(discovered.fallbackReason, undefined);
    assert.deepEqual(discovered.files, [
      "docs/moved.md",
      "src/identity-traffic.ts",
    ]);
    const plan = selectPlan(discovered.files, (file) =>
      existsSync(join(repo, file)),
    );
    assert.equal(plan.mode, "full");
  } finally {
    rmSync(repo, { recursive: true, force: true });
  }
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

test("test:selective accounts for every src file and harness test without overlap", () => {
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
  const graph = buildDependencyGraph(root);
  for (const testFile of graph.testFiles) {
    const imports = graph.importsByFile.get(testFile);
    if (imports?.has("tests/typescript/harness.ts")) {
      const name = testFile
        .replace(/^tests\/typescript\//, "")
        .replace(/\.test\.ts$/, "");
      assert.ok(
        KNOWN_HARNESS_TESTS.has(name),
        `${testFile} imports harness.ts and must be accounted for in KNOWN_HARNESS_TESTS`,
      );
    }
  }
});
