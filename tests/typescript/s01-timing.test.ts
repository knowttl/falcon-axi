import assert from "node:assert/strict";
import { test } from "node:test";
import { mkdtemp, writeFile, rm, copyFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";
import { VERSION } from "../../src/version.js";
import {
  assertRead,
  directory,
  executable,
  fake,
  hosted,
  json,
  reset,
  run,
  wire,
} from "./harness.js";

for (const status of [429, 500, 502, 503, 504])
  for (const failures of [1, 2, 3])
    test(`OAuth ${status} after ${failures} failures obeys three-attempt ceiling`, async () => {
      reset();
      fake.respondToken = (_request, response) =>
        fake.tokenAttempt <= failures
          ? json(response, { errors: [] }, status)
          : json(response, { access_token: "synthetic-s01-token" });
      const result = await run();
      assert.equal(fake.tokenAttempt, Math.min(failures + 1, 3));
      if (failures < 3) assertRead(result);
      else {
        assert.equal(result.code, 1);
        assert.equal(wire.length, 3);
      }
      const tokens = wire.filter((entry) => entry.url === "/oauth2/token");
      for (let i = 1; i < tokens.length; i++) {
        const elapsed = tokens[i]!.time - tokens[i - 1]!.time;
        assert.ok(
          elapsed >= 500 * 2 ** (i - 1) - 20 &&
            elapsed <= 1000 * 2 ** (i - 1) + 250,
          `retry timing ${elapsed}`,
        );
      }
    });
test("epoch-only 429 hint bounds the next send", async () => {
  reset();
  let epoch = 0;
  fake.respondToken = (_request, response) => {
    if (fake.tokenAttempt === 1) {
      epoch = Date.now() + 2000;
      json(response, {}, 429, {
        "x-ratelimit-retryafter": String(epoch / 1000),
      });
    } else json(response, { access_token: "synthetic-s01-token" });
  };
  assertRead(await run());
  assert.ok(
    wire[1]!.epoch >= epoch && wire[1]!.epoch <= epoch + 250,
    `retry arrived ${wire[1]!.epoch - epoch} ms from the supplied epoch`,
  );
});
for (const hint of ["0", "invalid", "NaN", "Infinity", "-Infinity"])
  test(`invalid epoch hint ${hint} falls back to backoff`, async () => {
    reset();
    fake.respondToken = (_request, response) =>
      fake.tokenAttempt === 1
        ? json(response, {}, 429, { "x-ratelimit-retryafter": hint })
        : json(response, { access_token: "synthetic-s01-token" });
    assertRead(await run());
    assert.ok(
      wire[1]!.time - wire[0]!.time >= 500 &&
        wire[1]!.time - wire[0]!.time <= 1250,
    );
  });
test("an inherited token deadline bounds retry sleep before any scoped send", async () => {
  reset();
  fake.respondToken = (_request, response) =>
    json(response, {}, 429, {
      "x-ratelimit-retryafter": String(Date.now() / 1000 + 10),
    });
  const result = await run([
    "search",
    "status",
    "synthetic-job",
    "--wait",
    "1",
  ]);
  assert.match(result.stdout, /code: WAIT_TIMEOUT/);
  assert.ok(result.elapsed < 1600);
  assert.equal(wire.length, 1);
});
test("cancellation during token acquisition settles without another send", async () => {
  reset();
  fake.respondToken = (_request, response) => {
    response.writeHead(200);
    response.write('{"access_token":"');
  };
  const result = await run([], {}, true);
  if (!hosted) assert.match(result.stdout, /code: WAIT_TIMEOUT/);
  assert.equal(wire.length, 1);
  assert.ok(result.elapsed < 1500);
});
test("continuous response bytes cannot extend the 30-second acquisition deadline", async () => {
  reset();
  fake.respondToken = (_request, response) => {
    response.writeHead(200);
    response.write('{"access_token":"');
    const timer = setInterval(() => response.write("x"), 100);
    response.once("close", () => clearInterval(timer));
  };
  const result = await run();
  assert.match(result.stdout, /code: WAIT_TIMEOUT/);
  assert.ok(result.elapsed >= 30_000 && result.elapsed < 31_000);
  assert.equal(wire.length, 1);
});
if (process.env.S01_ACTIVE_PATH !== "artium")
  test("version latency stays near the Node startup floor", () => {
    const env = { PATH: process.env.PATH, HOME: directory };
    const floors: number[] = [];
    const versions: number[] = [];
    for (let index = 0; index < 7; index++) {
      let start = performance.now();
      assert.equal(
        spawnSync(process.execPath, ["-e", "console.log(1)"], {
          env,
          encoding: "utf8",
        }).status,
        0,
      );
      floors.push(performance.now() - start);
      start = performance.now();
      assert.equal(
        spawnSync(executable, ["--version"], { env, encoding: "utf8" }).stdout,
        `${VERSION}\n`,
      );
      versions.push(performance.now() - start);
    }
    const median = (values: number[]): number =>
      values.sort((a, b) => a - b)[3]!;
    assert.ok(
      median(versions) <= median(floors) * 3,
      "version path loaded the command graph",
    );
  });
test("DNS resolution settles within the inherited invocation budget when the resolver never answers", async () => {
  const resolverDirectory = await mkdtemp(
    join(tmpdir(), "falcon-dns-settlement-"),
  );
  try {
    await copyFile(
      fileURLToPath(
        new URL("../../src/transport/resolver.js", import.meta.url),
      ),
      join(resolverDirectory, "resolver.js"),
    );
    await writeFile(
      join(resolverDirectory, "package.json"),
      '{"type":"module"}\n',
    );
    await writeFile(
      join(resolverDirectory, "dns-worker.js"),
      'import { writeFileSync } from "node:fs";\nwriteFileSync(new URL("./worker.pid", import.meta.url), String(process.pid));\nsetTimeout(() => {}, 5000);\n',
    );
    await writeFile(
      join(resolverDirectory, "driver.js"),
      [
        'import { readFileSync, writeSync } from "node:fs";',
        'import { createLookup } from "./resolver.js";',
        "const started = performance.now();",
        "const resolver = createLookup(new AbortController().signal, AbortSignal.timeout(1000));",
        'resolver.lookup("api.crowdstrike.com", {}, (error) => {',
        '  const pid = Number(readFileSync(new URL("./worker.pid", import.meta.url), "utf8"));',
        "  let workerAlive = true;",
        "  try { process.kill(pid, 0); } catch { workerAlive = false; }",
        '  writeSync(1, JSON.stringify({ error: error?.message, failedMs: performance.now() - started, workerAlive }) + "\\n");',
        "});",
        'process.on("exit", () => writeSync(1, JSON.stringify({ settledMs: performance.now() - started }) + "\\n"));',
        "",
      ].join("\n"),
    );
    const result = spawnSync(
      process.execPath,
      [join(resolverDirectory, "driver.js")],
      { encoding: "utf8", timeout: 10000 },
    );
    assert.equal(result.status, 0, result.stdout + result.stderr);
    assert.equal(result.stderr, "");
    const [failure, settlement] = result.stdout
      .trim()
      .split("\n")
      .map(
        (line) =>
          JSON.parse(line) as {
            error?: string;
            failedMs: number;
            workerAlive: boolean;
            settledMs: number;
          },
      );
    assert.equal(failure?.error, "System name resolution failed");
    assert.equal(failure?.workerAlive, false);
    assert.ok(failure!.failedMs >= 1000, `failed at ${failure!.failedMs} ms`);
    assert.ok(
      settlement!.settledMs < 1600,
      `settled at ${settlement!.settledMs} ms`,
    );
  } finally {
    await rm(resolverDirectory, { recursive: true, force: true });
  }
});
for (const status of [500, 502, 503, 504])
  test(`OAuth ${status} ignores the rate-limit timestamp`, async () => {
    reset();
    fake.respondToken = (_request, response) =>
      fake.tokenAttempt === 1
        ? json(response, {}, status, {
            "x-ratelimit-retryafter": String(Date.now() / 1000 + 3600),
          })
        : json(response, { access_token: "synthetic-s01-token" });
    assertRead(await run());
    assert.ok(
      wire[1]!.time - wire[0]!.time >= 500 &&
        wire[1]!.time - wire[0]!.time <= 1250,
    );
  });
for (const variant of ["backoff", "body"])
  test(`inherited OAuth deadline includes ${variant}`, async () => {
    reset();
    fake.respondToken = (_request, response) => {
      if (variant === "backoff") json(response, {}, 503);
      else {
        response.writeHead(200);
        response.write('{"access_token":"');
      }
    };
    const result = await run([
      "search",
      "status",
      "synthetic-job",
      "--wait",
      "1",
    ]);
    assert.match(result.stdout, /code: WAIT_TIMEOUT/);
    assert.ok(result.elapsed < 1800);
    assert.ok(wire.length > 0 && wire.length <= 2);
    assert.ok(wire.every((entry) => entry.url === "/oauth2/token"));
  });
