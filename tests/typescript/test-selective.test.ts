import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { test } from "node:test";
import {
  buildDependencyGraph,
  discoverChangedFiles,
  selectPlan,
} from "../../scripts/typescript/test-selective.js";

function withTempRepo(
  files: Record<string, string>,
  run: (repo: string) => void,
): void {
  const repo = mkdtempSync(join(tmpdir(), "falcon-selective-test-"));
  try {
    if (!Object.hasOwn(files, "package.json")) {
      writeFileSync(
        join(repo, "package.json"),
        JSON.stringify({
          name: "@knowttl/falcon-axi",
          files: ["skills/falcon-axi", "LICENSE"],
        }),
      );
    }
    for (const [relPath, content] of Object.entries(files)) {
      const fullPath = join(repo, relPath);
      mkdirSync(dirname(fullPath), { recursive: true });
      writeFileSync(fullPath, content);
    }
    run(repo);
  } finally {
    rmSync(repo, { recursive: true, force: true });
  }
}

test("test:selective skips when no files changed", () => {
  const plan = selectPlan([], () => true);
  assert.equal(plan.mode, "none");
  assert.deepEqual(plan.tests, []);
  assert.deepEqual(plan.timed, []);
});

test("test:selective skips tests for unreferenced markdown docs only", () => {
  const graph = buildDependencyGraph(resolve("."));
  const plan = selectPlan(
    ["docs/design/v1.md", "docs/design/v1-typescript.md", "AGENTS.md"],
    () => true,
    graph,
  );
  assert.equal(plan.mode, "docs-only");
  assert.deepEqual(plan.tests, []);
  assert.deepEqual(plan.timed, []);
  assert.equal(plan.runSelfTest, false);
});

test("test:selective falls back to full suite with self-test on shared, config, helper, and fixture files", () => {
  const graph = buildDependencyGraph(resolve("."));
  for (const file of [
    "package.json",
    "pnpm-lock.yaml",
    "tsconfig.json",
    "src/core.ts",
    "src/cli.ts",
    "src/domain.ts",
    "src/transport/https.ts",
    "scripts/typescript/check-slice.ts",
    "scripts/typescript/test-selective.ts",
    "tests/typescript/harness.ts",
    "tests/fixtures/alerts/query-page.json",
    "tests/golden/help-top.txt",
    "tests/migration/coverage.json",
    "native/checksums.json",
    ".github/workflows/ci.yml",
  ]) {
    const plan = selectPlan([file], () => true, graph);
    assert.equal(plan.mode, "full", `expected full fallback for ${file}`);
    assert.equal(
      plan.runSelfTest,
      true,
      `expected self-test on fallback for ${file}`,
    );
  }
});

test("test:selective finding 1: src/skill.ts and src/malquery.ts select golden, s04-s05, and package-contract", () => {
  const graph = buildDependencyGraph(resolve("."));
  const skillPlan = selectPlan(["src/skill.ts"], () => true, graph);
  assert.equal(skillPlan.mode, "selective");
  assert.ok(
    skillPlan.tests.includes("golden"),
    "src/skill.ts must select golden",
  );
  assert.ok(skillPlan.tests.includes("s13"), "src/skill.ts must select s13");
  assert.equal(skillPlan.runPackageContract, true);
  assert.equal(skillPlan.runGenerateCheck, true);

  const malqueryPlan = selectPlan(["src/malquery.ts"], () => true, graph);
  assert.equal(malqueryPlan.mode, "selective");
  assert.ok(
    malqueryPlan.tests.includes("s04-s05"),
    "src/malquery.ts must select s04-s05",
  );
  assert.ok(
    malqueryPlan.tests.includes("golden"),
    "src/malquery.ts must select golden",
  );
});

test("test:selective finding 2: identity-sensor-aggregate is covered and scenario json edits fall back to full suite", () => {
  const root = resolve(".");
  const graph = buildDependencyGraph(root);
  assert.deepEqual(graph.unreachableTestFiles, []);
  assert.ok(
    graph.blackBoxTests.has("identity-sensor-aggregate"),
    "identity-sensor-aggregate must be classified as a black-box test",
  );

  const identityPlan = selectPlan(["src/identity.ts"], () => true, graph);
  assert.equal(identityPlan.mode, "selective");
  assert.ok(
    identityPlan.tests.includes("identity-sensor-aggregate"),
    "src/identity.ts must select identity-sensor-aggregate",
  );

  const domainPlan = selectPlan(["src/domain.ts"], () => true, graph);
  assert.equal(domainPlan.mode, "full");
  assert.equal(domainPlan.runSelfTest, true);

  const scenarioPlan = selectPlan(
    ["tests/golden/scenarios/home-view.json"],
    () => true,
    graph,
  );
  assert.equal(scenarioPlan.mode, "full");
  assert.equal(scenarioPlan.runSelfTest, true);

  withTempRepo(
    {
      "src/leaf.ts": "export const x = 1;\n",
      "src/unreachable.test.ts": "import './leaf.js';\n",
    },
    (repo) => {
      const repoGraph = buildDependencyGraph(repo);
      assert.deepEqual(repoGraph.unreachableTestFiles, [
        "src/unreachable.test.ts",
      ]);
      const plan = selectPlan(
        ["src/leaf.ts"],
        (file) => existsSync(join(repo, file)),
        repoGraph,
      );
      assert.equal(plan.mode, "full");
      assert.ok(
        plan.reasons.some((reason) =>
          reason.includes("unreachable test file: src/unreachable.test.ts"),
        ),
      );
    },
  );
});

test("test:selective finding 3: computed dynamic import, dynamic require, and createRequire aliases fall back to full suite", () => {
  withTempRepo(
    {
      "src/cql.ts": "export const x = 1;\n",
      "tests/typescript/unit.test.ts":
        "import { x } from '../../src/cql.js';\nconst target = './other.js';\nawait import(target);\nconsole.log(x);\n",
    },
    (repo) => {
      const graph = buildDependencyGraph(repo);
      const plan = selectPlan(
        ["src/cql.ts"],
        (file) => existsSync(join(repo, file)),
        graph,
      );
      assert.equal(plan.mode, "full");
      assert.ok(
        plan.reasons.some((reason) =>
          reason.includes("non-literal dynamic import"),
        ),
      );
    },
  );

  withTempRepo(
    {
      "src/cql.ts": "export const x = 1;\n",
      "tests/typescript/unit.test.ts":
        "import { createRequire as makeReq } from 'node:module';\nconst req = makeReq(import.meta.url);\nreq('../../src/cql.js');\n",
    },
    (repo) => {
      const graph = buildDependencyGraph(repo);
      const plan = selectPlan(
        ["src/cql.ts"],
        (file) => existsSync(join(repo, file)),
        graph,
      );
      assert.equal(plan.mode, "full");
      assert.ok(
        plan.reasons.some((reason) => reason.includes("createRequire")),
      );
    },
  );

  withTempRepo(
    {
      "src/cql.ts": "export const x = 1;\n",
      "tests/typescript/unit.test.ts":
        "import { x } from '../../src/cql.js';\nconst name = 'mod';\nrequire(name);\nconsole.log(x);\n",
    },
    (repo) => {
      const graph = buildDependencyGraph(repo);
      const plan = selectPlan(
        ["src/cql.ts"],
        (file) => existsSync(join(repo, file)),
        graph,
      );
      assert.equal(plan.mode, "full");
      assert.ok(
        plan.reasons.some((reason) => reason.includes("non-literal require")),
      );
    },
  );
});

test("test:selective finding 4: package imports alias (#), self-reference, query suffix, and unresolvable specifiers fall back", () => {
  const cases: [string, string, string][] = [
    ["import alias", "import '#internal/cql';\n", "package import alias"],
    [
      "package self-reference",
      "import '@knowttl/falcon-axi/cql';\n",
      "package self-reference",
    ],
    [
      "query suffix",
      "import '../../src/cql.js?v=1';\n",
      "query or hash suffix",
    ],
    [
      "hash suffix",
      "import '../../src/cql.js#section';\n",
      "query or hash suffix",
    ],
    [
      "extensionless import",
      "import '../../src/cql';\n",
      "unresolvable relative specifier",
    ],
  ];

  for (const [label, testSource, expectedReason] of cases) {
    withTempRepo(
      {
        "src/cql.ts": "export const x = 1;\n",
        "tests/typescript/unit.test.ts": testSource,
      },
      (repo) => {
        const graph = buildDependencyGraph(repo);
        const plan = selectPlan(
          ["src/cql.ts"],
          (file) => existsSync(join(repo, file)),
          graph,
        );
        assert.equal(plan.mode, "full", `${label} must trigger full fallback`);
        assert.ok(
          plan.reasons.some((reason) => reason.includes(expectedReason)),
          `${label} expected reason containing ${expectedReason}, got ${plan.reasons.join("; ")}`,
        );
      },
    );
  }
});

test("test:selective finding 5: helper in scripts/ re-exporting src is traversed in the import graph", () => {
  withTempRepo(
    {
      "src/cql.ts": "export const value = 42;\n",
      "src/skill.ts": "export const other = 7;\n",
      "scripts/helper.ts": "export { value } from '../src/cql.js';\n",
      "tests/typescript/unit.test.ts":
        "import { value } from '../../scripts/helper.js';\nconsole.log(value);\n",
      "tests/typescript/other.test.ts":
        "import { other } from '../../src/skill.js';\nconsole.log(other);\n",
    },
    (repo) => {
      const graph = buildDependencyGraph(repo);
      const leafPlan = selectPlan(
        ["src/cql.ts"],
        (file) => existsSync(join(repo, file)),
        graph,
      );
      assert.equal(leafPlan.mode, "selective");
      assert.deepEqual(leafPlan.tests, ["unit"]);

      const otherPlan = selectPlan(
        ["src/skill.ts"],
        (file) => existsSync(join(repo, file)),
        graph,
      );
      assert.equal(otherPlan.mode, "selective");
      assert.deepEqual(otherPlan.tests, ["other"]);
    },
  );
});

test("test:selective finding 6: test importing another test selects both when either the source or base test changes", () => {
  withTempRepo(
    {
      "src/cql.ts": "export const value = 1;\n",
      "tests/typescript/base.test.ts":
        "import { value } from '../../src/cql.js';\nexport const baseValue = value;\n",
      "tests/typescript/derived.test.ts":
        "import { baseValue } from './base.test.js';\nconsole.log(baseValue);\n",
    },
    (repo) => {
      const graph = buildDependencyGraph(repo);
      const fromSrc = selectPlan(
        ["src/cql.ts"],
        (file) => existsSync(join(repo, file)),
        graph,
      );
      assert.equal(fromSrc.mode, "selective");
      assert.deepEqual(fromSrc.tests, ["base", "derived"]);

      const fromBase = selectPlan(
        ["tests/typescript/base.test.ts"],
        (file) => existsSync(join(repo, file)),
        graph,
      );
      assert.equal(fromBase.mode, "selective");
      assert.deepEqual(fromBase.tests, ["base", "derived"]);
    },
  );
});

test("test:selective finding 7: README rename, protected files, packaged docs, referenced docs, and non-md docs/ fall back to full", () => {
  const graph = buildDependencyGraph(resolve("."));
  for (const file of [
    "README.md",
    "LICENSE",
    "CHANGELOG.md",
    "docs/commands.md",
    "skills/falcon-axi/SKILL.md",
    "skills/falcon-axi/references/host-list.md",
    "docs/fixture.json",
    "docs/diagram.svg",
  ]) {
    const plan = selectPlan([file], () => true, graph);
    assert.equal(plan.mode, "full", `${file} must not be docs-only`);
  }

  const repo = mkdtempSync(join(tmpdir(), "falcon-selective-readme-rename-"));
  try {
    const git = (...args: string[]): void => {
      execFileSync("git", args, { cwd: repo, stdio: "ignore" });
    };
    git("init", "-b", "main");
    git("config", "user.email", "test@example.com");
    git("config", "user.name", "Test User");
    mkdirSync(join(repo, "docs"), { recursive: true });
    writeFileSync(join(repo, "README.md"), "# Falcon\n");
    writeFileSync(
      join(repo, "package.json"),
      JSON.stringify({ name: "@knowttl/falcon-axi", files: ["LICENSE"] }),
    );
    git("add", ".");
    git("commit", "-m", "initial");
    git("mv", "README.md", "docs/readme-moved.md");

    const discovered = discoverChangedFiles("HEAD", repo);
    assert.equal(discovered.fallbackReason, undefined);
    assert.deepEqual(discovered.files, ["README.md", "docs/readme-moved.md"]);
    const repoGraph = buildDependencyGraph(repo);
    const plan = selectPlan(
      discovered.files,
      (file) => existsSync(join(repo, file)),
      repoGraph,
    );
    assert.equal(plan.mode, "full");
  } finally {
    rmSync(repo, { recursive: true, force: true });
  }
});

test("test:selective follows AST imports and ignores comments and string literals", () => {
  withTempRepo(
    {
      "src/leaf.ts": "export const value = 1;\n",
      "src/other.ts": "export const other = 2;\n",
      "tests/typescript/string-only.test.ts":
        "import { other } from '../../src/other.js';\nconst fake = \"import '../../src/leaf.js'; await import(dyn);\";\nconsole.log(other, fake);\n",
      "tests/typescript/real.test.ts": "export * from '../../src/leaf.js';\n",
    },
    (repo) => {
      const graph = buildDependencyGraph(repo);
      const plan = selectPlan(
        ["src/leaf.ts"],
        (file) => existsSync(join(repo, file)),
        graph,
      );
      assert.equal(plan.mode, "selective");
      assert.deepEqual(plan.tests, ["real"]);
    },
  );
});

test("test:selective src/cql.ts selects transitive search and golden coverage", () => {
  const graph = buildDependencyGraph(resolve("."));
  const plan = selectPlan(["src/cql.ts"], () => true, graph);
  assert.equal(plan.mode, "selective");
  assert.ok(plan.tests.includes("s08-s10"));
  assert.ok(plan.tests.includes("safety"));
  assert.ok(plan.tests.includes("golden"));
  assert.ok(plan.timed.includes("s08-s10-timing"));
  assert.equal(plan.runPackageContract, true);
});

test("test:selective runs directly changed test files and falls back on deleted test or source files", () => {
  const graph = buildDependencyGraph(resolve("."));
  const direct = selectPlan(
    ["tests/typescript/raw.test.ts"],
    () => true,
    graph,
  );
  assert.equal(direct.mode, "selective");
  assert.deepEqual(direct.tests, ["raw"]);
  assert.deepEqual(direct.timed, []);
  assert.equal(direct.runPackageContract, false);

  const timed = selectPlan(
    ["tests/typescript/s08-s10-timing.test.ts"],
    () => true,
    graph,
  );
  assert.equal(timed.mode, "selective");
  assert.deepEqual(timed.tests, []);
  assert.deepEqual(timed.timed, ["s08-s10-timing"]);

  const primitive = selectPlan(
    ["tests/typescript/native-filesystem.test.ts"],
    () => true,
    graph,
  );
  assert.equal(primitive.mode, "selective");
  assert.equal(primitive.runPrimitiveProbe, true);

  const deletedTest = selectPlan(
    ["tests/typescript/raw.test.ts"],
    () => false,
    graph,
  );
  assert.equal(deletedTest.mode, "full");

  const deletedSrc = selectPlan(["src/cql.ts"], () => false, graph);
  assert.equal(deletedSrc.mode, "full");
});
