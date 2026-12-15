import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import { test } from "node:test";
import {
  buildNodeTestArgs,
  discoverNativeTests,
  findTestFileProblem,
  resolveBuiltTestFile,
} from "../../scripts/typescript/check-slice.js";
import {
  checkPrimitiveTestFile,
  primitiveTestFile,
} from "../../scripts/typescript/primitive-probe.js";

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

test("test:selective is a plain alias for pnpm run verify", () => {
  const pkg = JSON.parse(readFileSync(resolve("package.json"), "utf8")) as {
    scripts?: Record<string, string>;
  };
  assert.equal(pkg.scripts?.["test:selective"], "pnpm run verify");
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
  assert.deepEqual(realDiscovered.invalidNames, []);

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
      assert.deepEqual(found.invalidNames, []);
    },
  );
});

test("discovery flags compound test-shaped suffixes outside the discovery pattern", () => {
  for (const file of [
    "tests/fixtures/foo.test.d.ts",
    "tests/support/foo.spec.tsx.snap",
    "tests/support/foo.node.mjs",
    "tests/other/foo.test.d.ts",
    "tests/typescript/foo.test.d.ts",
    "tests/typescript/foo.spec.tsx.snap",
    "tests/typescript/foo.node.mjs",
    "tests/typescript/foo.test.js.map",
  ])
    withTempRepo({ [file]: "export {};\n" }, (repo) => {
      assert.deepEqual(discoverNativeTests(repo).unreachable, [file], file);
    });

  withTempRepo(
    {
      "tests/support/contest.ts": "export {};\n",
      "tests/support/latest.d.ts": "export {};\n",
      "tests/support/test.ts": "export {};\n",
      "native/prebuilds/linux-x64.node": "",
    },
    (repo) => {
      assert.deepEqual(discoverNativeTests(repo).unreachable, []);
    },
  );
});

test("verify rejects test-named files outside the discovery pattern and inside helper folders", () => {
  for (const file of [
    "tests/scratch.node.ts",
    "tests/support/scratch.node.ts",
    "tests/fixtures/scratch.test.ts",
    "tests/fixtures/scratch.spec.ts",
    "tests/typescript/scratch.spec.ts",
    "tests/typescript/scratch.node.ts",
    "tests/scratch.node.mjs",
    "tests/fixtures/scratch.spec.json",
    "tests/support/scratch.test.py",
  ])
    withTempRepo({ [file]: "export {};\n" }, (repo) => {
      assert.deepEqual(discoverNativeTests(repo).unreachable, [file], file);
    });

  withTempRepo(
    {
      "tests/typescript/plain.test.ts": "export {};\n",
      "tests/typescript/helper.ts": "export {};\n",
      "tests/support/helper.ts": "export {};\n",
    },
    (repo) => {
      assert.deepEqual(discoverNativeTests(repo).unreachable, []);
    },
  );
});

test("verify rejects URL-escaped test filenames and never URL-decodes test paths", () => {
  assert.equal(basename(resolveBuiltTestFile("%72aw")), "%72aw.test.js");

  withTempRepo(
    {
      "tests/typescript/%72aw.test.ts": "export {};\n",
      "tests/typescript/raw.test.ts": "export {};\n",
    },
    (repo) => {
      const found = discoverNativeTests(repo);
      assert.deepEqual(found.invalidNames, ["tests/typescript/%72aw.test.ts"]);
      assert.deepEqual(found.extra, []);
    },
  );
});

test("verify rejects focused tests and allows fixture keys named only", () => {
  withTempRepo(
    {
      "focused.test.js":
        'import { test } from "node:test"; test.only("focused", () => {});',
      "options.test.js":
        'import { test } from "node:test"; test("focused", { only: true }, () => {});',
      "fixture.test.js":
        'import { test } from "node:test"; test("fixture", () => { const profiles = { only: {} }; });',
    },
    (repo) => {
      for (const concurrent of [true, false]) {
        for (const name of ["focused.test.js", "options.test.js"])
          assert.match(
            findTestFileProblem(join(repo, name), concurrent) ?? "",
            /only/i,
            name,
          );
        assert.equal(
          findTestFileProblem(join(repo, "fixture.test.js"), concurrent),
          undefined,
        );
      }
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

test("primitive suite static check rejects a primitive test calling performance clock", () => {
  assert.equal(checkPrimitiveTestFile(primitiveTestFile), undefined);

  const original = readFileSync(
    resolve("tests/typescript/native-filesystem.test.ts"),
    "utf8",
  );
  withTempRepo(
    {
      "tests/typescript/native-filesystem.test.ts":
        original +
        `\ntest("appended clock probe", () => { void ${"performance"}${".now()"}; });\n`,
    },
    (repo) => {
      const mutated = join(repo, "tests/typescript/native-filesystem.test.ts");
      const problem = checkPrimitiveTestFile(mutated);
      assert.equal(
        problem,
        "reads wall-clock time outside a serial -timing file",
      );
    },
  );
});
