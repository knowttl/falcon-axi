import assert from "node:assert/strict";
import { test } from "node:test";
import { decode } from "@toon-format/toon";
import {
  run,
  reset,
  recordedResponse,
  dynamicResponse,
  wire,
} from "./harness.js";

const value = (stdout: string): Record<string, unknown> =>
  decode(stdout) as Record<string, unknown>;
const scoped = (): typeof wire =>
  wire.filter((request) => request.url !== "/oauth2/token");

test("S08 repository recovery survives wait expiry and polling error", async () => {
  reset();
  recordedResponse("StartSearchV1", 200, { id: "synthetic-job" });
  recordedResponse("GetSearchStatusV1", 200, { done: false });
  const args = [
    "search",
    "start",
    "--query",
    "*",
    "--repository",
    "synthetic repo",
    "--wait",
    "1",
  ];
  const running = await run(args);
  assert.equal(running.code, 0, running.stdout);
  assert.equal(value(running.stdout).state, "running");
  assert.match(running.stdout, /--repository 'synthetic repo'/);
  assert.ok(running.elapsed < 1800);
  reset();
  recordedResponse("StartSearchV1", 200, { id: "synthetic-job" });
  recordedResponse("GetSearchStatusV1", 403, {});
  const failed = await run(args);
  assert.equal(failed.code, 1);
  assert.equal(value(failed.stdout).search_id, "synthetic-job");
  assert.equal(value(failed.stdout).repository, "synthetic repo");
});
test("S08 wait acquisition bounds retry hints and known-job failures", async () => {
  reset();
  dynamicResponse("GetSearchStatusV1", () => ({
    status: 429,
    body: {},
    headers: { "x-ratelimit-retryafter": String(Date.now() / 1000 + 30) },
  }));
  const result = await run(["search", "status", "known-job", "--wait", "1"]);
  assert.equal(result.code, 0, result.stdout);
  assert.equal(value(result.stdout).state, "running");
  assert.equal(value(result.stdout).search_id, "known-job");
  assert.equal(scoped().length, 1);
  assert.ok(result.elapsed < 1800);
});
test("S08 wait acquisition settles while response bytes keep arriving", async () => {
  reset();
  dynamicResponse("GetSearchStatusV1", () => ({
    status: 200,
    body: {},
    fault: "stream",
  }));
  const result = await run(["search", "status", "known-job", "--wait", "1"]);
  assert.equal(result.code, 0, result.stdout);
  assert.equal(value(result.stdout).state, "running");
  assert.equal(value(result.stdout).search_id, "known-job");
  assert.equal(scoped().length, 1);
  assert.ok(result.elapsed < 1800, `settlement: ${result.elapsed}ms`);
});
