import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import {
  cpSync,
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
  HARNESS_TEST_COVERAGE,
  LEAF_SOURCE_FILES,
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
  digests: Readonly<Record<string, string>> = {},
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
  return {
    importsByFile,
    importedBy,
    testFiles: testFiles.sort(),
    digests: new Map(Object.entries(digests)),
  };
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
    "tests/golden/scenarios/auth-status.json",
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

test("test:selective maps leaf source files to explicit harness and dependent tests", () => {
  const graph = buildDependencyGraph(resolve("."));

  const rulePlan = selectPlan(["src/identity-rule.ts"], () => true, graph);
  assert.equal(rulePlan.mode, "selective");
  assert.deepEqual(rulePlan.tests, [
    "identity-rule-create",
    "identity-rule-delete",
  ]);
  assert.equal(rulePlan.runArchitectureCheck, true);
  assert.equal(rulePlan.runGenerateCheck, false);

  const investigationPlan = selectPlan(
    ["src/investigation.ts"],
    () => true,
    graph,
  );
  assert.equal(investigationPlan.mode, "selective");
  assert.deepEqual(investigationPlan.tests, ["golden", "s02-s03"]);

  const searchPlan = selectPlan(["src/search.ts"], () => true, graph);
  assert.equal(searchPlan.mode, "selective");
  for (const expected of [
    "golden",
    "s01",
    "s06-s07",
    "s08-s10",
    "s11",
    "safety",
  ]) {
    assert.ok(searchPlan.tests.includes(expected), expected);
  }
  assert.deepEqual(searchPlan.timed, ["s08-s10-timing"]);

  const cqlPlan = selectPlan(["src/cql.ts"], () => true, graph);
  assert.equal(cqlPlan.mode, "selective");
  assert.ok(cqlPlan.tests.includes("s08-s10"));
  assert.deepEqual(cqlPlan.timed, ["s08-s10-timing"]);

  const fsPlan = selectPlan(["src/rtr-filesystem.ts"], () => true, graph);
  assert.equal(fsPlan.mode, "selective");
  assert.equal(fsPlan.runPrimitiveProbe, true);
  assert.ok(fsPlan.tests.includes("raw"));
  assert.ok(fsPlan.tests.includes("s11"));

  const skillPlan = selectPlan(["src/skill.ts"], () => true, graph);
  assert.equal(skillPlan.mode, "selective");
  assert.deepEqual(skillPlan.tests, ["s13"]);
  assert.equal(skillPlan.runGenerateCheck, true);
});

test("test:selective follows direct, transitive, and shared-hub source imports to dependent tests", () => {
  const graph = makeGraph({
    "src/search.ts": ["src/cql.ts"],
    "src/cli.ts": ["src/identity-traffic.ts"],
    "tests/typescript/search-extra.test.ts": ["src/search.ts"],
    "tests/typescript/cli-extra.test.ts": ["src/cli.ts"],
  });

  const direct = selectPlan(["src/search.ts"], () => true, graph);
  assert.equal(direct.mode, "selective");
  assert.ok(direct.tests.includes("search-extra"));

  const transitive = selectPlan(["src/cql.ts"], () => true, graph);
  assert.equal(transitive.mode, "selective");
  assert.ok(transitive.tests.includes("search-extra"));

  const throughShared = selectPlan(
    ["src/identity-traffic.ts"],
    () => true,
    graph,
  );
  assert.equal(throughShared.mode, "selective");
  assert.ok(throughShared.tests.includes("cli-extra"));
  assert.ok(throughShared.tests.includes("identity-traffic-exclusion-remove"));
});

test("test:selective falls back to full suite when an unmapped or modified harness test exists", () => {
  const unmappedGraph = makeGraph({
    "tests/typescript/new-search-blackbox.test.ts": [
      "tests/typescript/harness.ts",
    ],
  });

  const unmappedPlan = selectPlan(["src/search.ts"], () => true, unmappedGraph);
  assert.equal(unmappedPlan.mode, "full");
  assert.ok(
    unmappedPlan.reasons.some((reason) =>
      reason.includes("unmapped harness test"),
    ),
  );

  const modifiedGraph = makeGraph(
    {
      "tests/typescript/s02-s03.test.ts": ["tests/typescript/harness.ts"],
    },
    {
      "tests/typescript/s02-s03.test.ts": "0".repeat(64),
    },
  );

  const modifiedPlan = selectPlan(
    ["src/identity-traffic.ts"],
    () => true,
    modifiedGraph,
  );
  assert.equal(modifiedPlan.mode, "full");
  assert.ok(
    modifiedPlan.reasons.some((reason) =>
      reason.includes(
        "modified harness test with unaudited dependencies: tests/typescript/s02-s03.test.ts",
      ),
    ),
  );
});

test("test:selective invalidates golden coverage when a recorded scenario is added", () => {
  const root = resolve(".");
  const repo = mkdtempSync(join(tmpdir(), "falcon-selective-golden-"));
  try {
    mkdirSync(join(repo, "src"), { recursive: true });
    mkdirSync(join(repo, "tests/typescript"), { recursive: true });
    writeFileSync(join(repo, "src/identity-rule.ts"), "export const x = 1;\n");
    writeFileSync(join(repo, "tests/typescript/harness.ts"), "export {};\n");
    cpSync(
      join(root, "tests/typescript/golden.test.ts"),
      join(repo, "tests/typescript/golden.test.ts"),
    );
    cpSync(
      join(root, "tests/golden/scenarios"),
      join(repo, "tests/golden/scenarios"),
      { recursive: true },
    );

    const cleanGraph = buildDependencyGraph(repo);
    const cleanPlan = selectPlan(
      ["src/identity-rule.ts"],
      () => true,
      cleanGraph,
    );
    assert.equal(cleanPlan.mode, "selective");

    writeFileSync(
      join(repo, "tests/golden/scenarios/new-identity-rule-scenario.json"),
      JSON.stringify({ argv: ["identity", "rule", "list"], exit_code: 0 }),
    );
    const staleGraph = buildDependencyGraph(repo);
    const stalePlan = selectPlan(
      ["src/identity-rule.ts"],
      () => true,
      staleGraph,
    );
    assert.equal(stalePlan.mode, "full");
    assert.ok(
      stalePlan.reasons.some((reason) =>
        reason.includes("tests/typescript/golden.test.ts"),
      ),
    );
  } finally {
    rmSync(repo, { recursive: true, force: true });
  }
});

test("test:selective applies harness coverage to transitive source dependents", () => {
  const graph = makeGraph({
    "src/search.ts": ["src/cql.ts"],
  });

  const plan = selectPlan(["src/cql.ts"], () => true, graph);
  assert.equal(plan.mode, "selective");
  assert.ok(plan.timed.includes("s08-s10-timing"));
  assert.ok(plan.tests.includes("safety"));
});

test("test:selective syntax scanner captures side-effect, re-export, and dynamic imports", () => {
  const repo = mkdtempSync(join(tmpdir(), "falcon-selective-imports-"));
  try {
    mkdirSync(join(repo, "src"), { recursive: true });
    mkdirSync(join(repo, "tests/typescript"), { recursive: true });
    writeFileSync(join(repo, "src/search.ts"), "export const s = 1;\n");
    writeFileSync(join(repo, "src/cql.ts"), "export const c = 1;\n");
    writeFileSync(join(repo, "src/malquery.ts"), "export const m = 1;\n");
    writeFileSync(
      join(repo, "tests/typescript/helper.ts"),
      'export { c } from "../../src/cql.js";\nexport const helper = () => import("../../src/malquery.js");\n',
    );
    writeFileSync(
      join(repo, "tests/typescript/side-effect-search.test.ts"),
      [
        'import { test } from "node:test";',
        'import "../../src/search.js";',
        'import { helper } from "./helper.js";',
        'test("side effect", () => { void helper; });',
        "",
      ].join("\n"),
    );

    const graph = buildDependencyGraph(repo);
    assert.ok(
      graph.importsByFile
        .get("tests/typescript/side-effect-search.test.ts")
        ?.has("src/search.ts"),
    );
    assert.ok(
      graph.importsByFile.get("tests/typescript/helper.ts")?.has("src/cql.ts"),
    );
    assert.ok(
      graph.importsByFile
        .get("tests/typescript/helper.ts")
        ?.has("src/malquery.ts"),
    );

    const searchPlan = selectPlan(["src/search.ts"], () => true, graph);
    assert.equal(searchPlan.mode, "selective");
    assert.ok(searchPlan.tests.includes("side-effect-search"));
  } finally {
    rmSync(repo, { recursive: true, force: true });
  }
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

test("test:selective accounts for every src file and audits every harness test digest", () => {
  const root = resolve(".");
  const srcFiles = walkFiles(join(root, "src"), root);
  for (const file of srcFiles) {
    const inShared = SHARED_FALLBACK_FILES.has(file);
    const inLeaf = LEAF_SOURCE_FILES.has(file);
    assert.ok(
      inShared !== inLeaf,
      `${file} must be in exactly one of SHARED_FALLBACK_FILES or LEAF_SOURCE_FILES`,
    );
  }
  for (const [name, entry] of Object.entries(HARNESS_TEST_COVERAGE)) {
    const testPath = join(root, "tests/typescript", `${name}.test.ts`);
    assert.ok(
      existsSync(testPath),
      `HARNESS_TEST_COVERAGE references missing test file ${testPath}`,
    );
    for (const source of entry.sources) {
      assert.ok(
        LEAF_SOURCE_FILES.has(source),
        `HARNESS_TEST_COVERAGE[${name}] references non-leaf source ${source}`,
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
        Object.hasOwn(HARNESS_TEST_COVERAGE, name),
        `${testFile} imports harness.ts and must be accounted for in HARNESS_TEST_COVERAGE`,
      );
      assert.equal(
        graph.digests.get(testFile),
        HARNESS_TEST_COVERAGE[name]!.sha256,
        `${testFile} digest changed and must be re-audited in HARNESS_TEST_COVERAGE`,
      );
    }
  }
  for (const leaf of LEAF_SOURCE_FILES) {
    const plan = selectPlan([leaf], () => true, graph);
    assert.equal(plan.mode, "selective", `expected selective plan for ${leaf}`);
    assert.ok(
      plan.tests.length > 0 || plan.timed.length > 0 || plan.runPrimitiveProbe,
      `${leaf} must select at least one test`,
    );
  }
});
