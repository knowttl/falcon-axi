import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { delimiter, join } from "node:path";
import { test } from "node:test";

test("native TAP reports both missing PowerShell metadata checks", () => {
  if (import.meta.filename.endsWith(".ts"))
    execFileSync(process.execPath, ["scripts/typescript/build.ts"]);
  const env = { ...process.env };
  delete env.NODE_TEST_CONTEXT;
  delete env.S01_EVIDENCE_DIR;
  env.PATH = (env.PATH ?? "")
    .split(delimiter)
    .filter((dir) => !existsSync(join(dir, "powershell.exe")))
    .join(delimiter);
  const result = spawnSync(
    process.execPath,
    [
      "--test",
      "--test-reporter=tap",
      "--test-name-pattern",
      "C15 PowerShell metadata check|SR-022 quoted unknown",
      ".typescript-build/tests/typescript/safety.test.js",
    ],
    { env, encoding: "utf8", timeout: 30000 },
  );
  assert.equal(result.status, 0, result.stderr + result.stdout);
  for (const name of ["accepts ordinary parents", "refuses a linked parent"])
    assert.match(
      result.stdout,
      new RegExp(
        `^ok [0-9]+ - C15 PowerShell metadata check ${name} # SKIP`,
        "m",
      ),
    );
  assert.match(result.stdout, /^# skipped 2$/m);
});
