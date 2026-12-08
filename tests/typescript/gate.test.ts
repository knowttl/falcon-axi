import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { test } from "node:test";

interface Step {
  name: string;
  env: Record<string, string>;
  command: string[];
}

function plan(): Step[] {
  const result = spawnSync(
    process.execPath,
    ["scripts/typescript/gate.ts", "--dry-run"],
    { encoding: "utf8" },
  );
  assert.equal(result.status, 0, result.stderr);
  return JSON.parse(result.stdout) as Step[];
}

test("gate script is wired in package.json", () => {
  const scripts = (
    JSON.parse(readFileSync("package.json", "utf8")) as {
      scripts: Record<string, string>;
    }
  ).scripts;
  assert.equal(scripts["verify:gate"], "node scripts/typescript/gate.ts");
});

test("gate requires the network namespace tier", () => {
  const verify = plan().find((step) => step.name === "verify");
  assert.ok(verify);
  assert.equal(verify.env.FALCON_NETNS_REQUIRED, "1");
  assert.deepEqual(verify.command.slice(-3), ["pnpm", "run", "verify"]);
});

test("gate formats changed files and regenerates before verify", () => {
  const names = plan().map((step) => step.name);
  assert.deepEqual(names, ["format", "generate-if-formatted", "verify"]);
  const format = plan()[0];
  assert.ok(format);
  assert.ok(format.command.includes("--write"));
});
