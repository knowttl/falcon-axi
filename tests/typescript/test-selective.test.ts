import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { test } from "node:test";
import {
  discoverChangedFiles,
  findDocsReferences,
  selectPlan,
} from "../../scripts/typescript/test-selective.js";
import {
  buildNodeTestArgs,
  discoverNativeTests,
  findTestFileProblem,
} from "../../scripts/typescript/check-slice.js";

function withTempRepo(
  files: Record<string, string>,
  fn: (repo: string) => void,
): void {
  const repo = mkdtempSync(join(tmpdir(), "falcon-selective-test-"));
  try {
    for (const [rel, content] of Object.entries(files)) {
      const full = join(repo, rel);
      mkdirSync(dirname(full), { recursive: true });
      writeFileSync(full, content, "utf8");
    }
    fn(repo);
  } finally {
    rmSync(repo, { recursive: true, force: true });
  }
}

function initGitRepo(repo: string): (...args: string[]) => void {
  const git = (...args: string[]): void => {
    const res = spawnSync("git", args, { cwd: repo, encoding: "utf8" });
    assert.equal(res.status, 0, res.stderr);
  };
  git("init", "-b", "main");
  git("config", "user.email", "test@example.com");
  git("config", "user.name", "Test");
  git("add", ".");
  git("commit", "-m", "base");
  return git;
}

const BASE_PACKAGE_JSON = JSON.stringify(
  {
    name: "@example/pkg",
    version: "1.0.0",
    files: ["dist"],
  },
  null,
  2,
);

test("test:selective skips when no files changed", () => {
  withTempRepo({ "package.json": BASE_PACKAGE_JSON }, (repo) => {
    const plan = selectPlan([], repo);
    assert.equal(plan.mode, "none");
  });
});

test("test:selective runs full verify for a src edit", () => {
  withTempRepo(
    {
      "package.json": BASE_PACKAGE_JSON,
      "src/leaf.ts": "export const value = 1;\n",
    },
    (repo) => {
      const plan = selectPlan(["src/leaf.ts"], repo);
      assert.equal(plan.mode, "full");
      assert.ok(plan.reasons.some((r) => r.includes("src/leaf.ts")));
    },
  );
});

test("test:selective runs full verify for a test edit", () => {
  withTempRepo(
    {
      "package.json": BASE_PACKAGE_JSON,
      "tests/typescript/sample.test.ts": "export {};\n",
    },
    (repo) => {
      const plan = selectPlan(["tests/typescript/sample.test.ts"], repo);
      assert.equal(plan.mode, "full");
      assert.ok(
        plan.reasons.some((r) => r.includes("tests/typescript/sample.test.ts")),
      );
    },
  );
});

test("test:selective marks a docs/*.md edit with no references as docs-only", () => {
  withTempRepo(
    {
      "package.json": BASE_PACKAGE_JSON,
      "docs/guide.md": "# Guide\n",
      "src/index.ts": "export const ok = true;\n",
      "tests/typescript/ok.test.ts": "export const ok = true;\n",
    },
    (repo) => {
      const git = initGitRepo(repo);
      writeFileSync(join(repo, "docs/guide.md"), "# Guide updated\n", "utf8");
      const discovered = discoverChangedFiles("main", repo);
      assert.deepEqual(discovered.files, ["docs/guide.md"]);
      const plan = selectPlan(discovered.files, repo);
      assert.equal(plan.mode, "docs-only");
      assert.deepEqual(findDocsReferences(repo), []);

      const cli = spawnSync(
        process.execPath,
        [
          resolve("scripts/typescript/test-selective.ts"),
          "--base",
          "main",
          "--root",
          repo,
        ],
        { cwd: repo, encoding: "utf8" },
      );
      assert.equal(cli.status, 0, cli.stderr);
      assert.match(cli.stdout, /docs-only diff/i);
      git("status", "--short");
    },
  );
});

test("test:selective treats root COPYING.md, README.md, non-md docs, and packaged docs as full", () => {
  withTempRepo(
    {
      "package.json": BASE_PACKAGE_JSON,
      "docs/note.md": "# Note\n",
    },
    (repo) => {
      for (const file of [
        "COPYING.md",
        "README.md",
        "LICENSE",
        "CHANGELOG.md",
        "AGENTS.md",
        "docs/config.json",
        "docs/diagram.svg",
      ]) {
        const plan = selectPlan([file], repo);
        assert.equal(plan.mode, "full", `${file} must not be docs-only`);
      }
    },
  );

  withTempRepo(
    {
      "package.json": JSON.stringify({
        name: "@example/pkg",
        version: "1.0.0",
      }),
      "docs/note.md": "# Note\n",
    },
    (repo) => {
      const plan = selectPlan(["docs/note.md"], repo);
      assert.equal(plan.mode, "full");
      assert.ok(plan.reasons.some((r) => r.includes("default npm packing")));
    },
  );

  withTempRepo(
    {
      "package.json": JSON.stringify({
        name: "@example/pkg",
        version: "1.0.0",
        files: ["dist", "docs"],
      }),
      "docs/note.md": "# Note\n",
    },
    (repo) => {
      const plan = selectPlan(["docs/note.md"], repo);
      assert.equal(plan.mode, "full");
      assert.ok(plan.reasons.some((r) => r.includes("packaged")));
    },
  );
});

test("test:selective disables docs-only when any test or script references docs/ or path join with docs", () => {
  withTempRepo(
    {
      "package.json": BASE_PACKAGE_JSON,
      "docs/guide.md": "# Guide\n",
      "tests/typescript/ref.test.ts":
        'import { readFileSync } from "node:fs";\nreadFileSync("docs/guide.md", "utf8");\n',
    },
    (repo) => {
      const plan = selectPlan(["docs/guide.md"], repo);
      assert.equal(plan.mode, "full");
      assert.deepEqual(findDocsReferences(repo), [
        "tests/typescript/ref.test.ts",
      ]);
    },
  );

  withTempRepo(
    {
      "package.json": BASE_PACKAGE_JSON,
      "docs/guide.md": "# Guide\n",
      "scripts/check.ts":
        'import { join } from "node:path";\nexport const p = join("repo", "docs");\n',
    },
    (repo) => {
      const plan = selectPlan(["docs/guide.md"], repo);
      assert.equal(plan.mode, "full");
      assert.deepEqual(findDocsReferences(repo), ["scripts/check.ts"]);
    },
  );
});

test("test:selective treats a rename from docs/x.md to README.md as full", () => {
  withTempRepo(
    {
      "package.json": BASE_PACKAGE_JSON,
      "docs/x.md": "# X\n",
    },
    (repo) => {
      const git = initGitRepo(repo);
      git("mv", "docs/x.md", "README.md");
      const discovered = discoverChangedFiles("main", repo);
      assert.deepEqual(discovered.files, ["README.md", "docs/x.md"]);
      const plan = selectPlan(discovered.files, repo);
      assert.equal(plan.mode, "full");
      assert.ok(plan.reasons.some((r) => r.includes("README.md")));
    },
  );
});

test("verify does not filter tests by name pattern so an appended failing s13 test fails", () => {
  const args = buildNodeTestArgs(["s13.test.js"], false, false);
  assert.equal(
    args.some((arg) => arg.startsWith("--test-name-pattern")),
    false,
    "full verify must not pass --test-name-pattern",
  );

  withTempRepo(
    {
      "s13-appended.test.mjs": [
        'import assert from "node:assert/strict";',
        'import { test } from "node:test";',
        'test("S13 existing passing case", () => { assert.equal(1, 1); });',
        'test("newly appended failing case without slice prefix", () => { assert.fail("boom"); });',
        "",
      ].join("\n"),
    },
    (repo) => {
      const file = join(repo, "s13-appended.test.mjs");
      const runArgs = buildNodeTestArgs([file], false, false);
      const env = { ...process.env };
      delete env.NODE_TEST_CONTEXT;
      const result = spawnSync(process.execPath, runArgs, {
        cwd: repo,
        encoding: "utf8",
        env,
      });
      assert.notEqual(result.status, 0);
      assert.match(result.stdout, /^# tests 2$/m);
      assert.match(result.stdout, /^# fail 1$/m);
    },
  );
});

test("verify discovers extra native tests and rejects unlisted -artium or unreachable test files", () => {
  const realDiscovered = discoverNativeTests(resolve("."));
  assert.ok(realDiscovered.extra.includes("identity-sensor-aggregate"));
  assert.ok(realDiscovered.extra.includes("test-selective"));
  assert.deepEqual(realDiscovered.unreachable, []);
  assert.deepEqual(realDiscovered.unexpectedArtium, []);

  withTempRepo(
    {
      "tests/typescript/s11-artium.test.ts": "export {};\n",
      "tests/typescript/s13-artium.test.ts": "export {};\n",
      "tests/typescript/new-feature-artium.test.ts": "export {};\n",
      "tests/typescript/identity-sensor-aggregate.test.ts": "export {};\n",
      "tests/other/orphan.test.ts": "export {};\n",
    },
    (repo) => {
      const found = discoverNativeTests(repo);
      assert.deepEqual(found.extra, ["identity-sensor-aggregate"]);
      assert.deepEqual(found.unexpectedArtium, [
        "tests/typescript/new-feature-artium.test.ts",
      ]);
      assert.deepEqual(found.unreachable, ["tests/other/orphan.test.ts"]);
    },
  );
});

test("verify static wall-clock check rejects a new test calling performance clock", () => {
  withTempRepo(
    {
      "tests/typescript/clock-bad.test.ts": [
        'import { test } from "node:test";',
        `test("reads wall clock", () => { void ${"performance"}${".now()"}; });`,
        "",
      ].join("\n"),
    },
    (repo) => {
      const badFile = join(repo, "tests/typescript/clock-bad.test.ts");
      const problem = findTestFileProblem(badFile, true);
      assert.equal(
        problem,
        "reads wall-clock time outside a serial -timing file",
      );
    },
  );
});
