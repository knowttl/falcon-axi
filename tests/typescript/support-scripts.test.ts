import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { basename, resolve } from "node:path";
import { test } from "node:test";

test("every tracked tests/support script is referenced by a required command path", () => {
  const listed = spawnSync("git", ["ls-files", "tests/support"], {
    encoding: "utf8",
  });
  assert.equal(listed.status, 0);
  const scripts = listed.stdout
    .split("\n")
    .filter((file) => file.endsWith(".ts"));
  const sources = spawnSync(
    "git",
    ["ls-files", "scripts", "tests/typescript", "package.json", ".github"],
    { encoding: "utf8" },
  )
    .stdout.split("\n")
    .filter((file) => file && !file.endsWith("support-scripts.test.ts"))
    .map((file) => readFileSync(resolve(file), "utf8"))
    .join("\n");
  const orphans = scripts.filter(
    (file) => !sources.includes(basename(file, ".ts")),
  );
  assert.deepEqual(orphans, []);
});
