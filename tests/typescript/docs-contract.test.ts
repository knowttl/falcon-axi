import assert from "node:assert/strict";
import {
  cpSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { test } from "node:test";
import { DESCRIPTION, commands } from "../../src/metadata.js";
import { linkProblems } from "./docs-links.js";

const read = (path: string): string => readFileSync(resolve(path), "utf8");

test("README groups cover exactly the shipped command groups", () => {
  const readme = read("README.md");
  const coverage = readme
    .split("## What it covers\n")[1]!
    .split("## Safety\n")[0]!;
  const cells = [...coverage.matchAll(/^\| (`[^|]+) \|/gm)].map(
    (match) => match[1]!,
  );
  const groups = new Set(
    [...cells.join("\n").matchAll(/`([^`]+)`/g)].map((match) => match[1]!),
  );
  const shipped = new Set(
    commands.map((command) => command.name.split(" ")[0]),
  );
  assert.deepEqual([...groups].sort(), [...shipped].sort());
});

test("README detection summary example is the recorded offline output", () => {
  const match = /```console\n\$ falcon-axi (detection .*?)\n(.*?)```/s.exec(
    read("README.md"),
  )!;
  const scenario = JSON.parse(
    read("tests/golden/scenarios/detection-summary-empty.json"),
  ) as { argv: string[]; exit_code: number };
  assert.deepEqual(match[1]!.split(" "), scenario.argv);
  assert.equal(scenario.exit_code, 0);
  assert.equal(match[2], read("tests/golden/detection-summary-empty.txt"));
});

test("README fresh install excerpt is contained in the recorded offline output", () => {
  const match = /```console\n\$ falcon-axi\n(.*?)```/s.exec(read("README.md"))!;
  const scenario = JSON.parse(
    read("tests/golden/scenarios/home-view-no-credential.json"),
  ) as { exit_code: number };
  assert.equal(scenario.exit_code, 1);
  assert.ok(
    read("tests/golden/home-view-no-credential.txt").includes(match[1]!),
  );
});

test("README third line is the CLI description", () => {
  assert.equal(read("README.md").split("\n")[2], DESCRIPTION);
});

for (const name of [
  "README.md",
  "CONTRIBUTING.md",
  "SECURITY.md",
  "AGENTS.md",
  "docs/agent-notes.md",
  "docs/configuration.md",
  "docs/agent-integration.md",
  "docs/commands.md",
  "docs/read-only.md",
  "docs/design/README.md",
])
  test(`public document links and anchors resolve in ${name}`, () => {
    assert.deepEqual(linkProblems(resolve(name), read(name)), []);
  });

for (const name of ["AGENTS.md", "docs/agent-notes.md"])
  test(`${name} names no home directory path`, () => {
    const text = read(name);
    for (const fragment of ["/home/", "/Users/", "~/.agents", "~/.claude"])
      assert.equal(text.includes(fragment), false, `${name}: ${fragment}`);
  });

test("link targets must be files, not directories", () => {
  const dir = mkdtempSync(join(tmpdir(), "falcon-links-"));
  try {
    mkdirSync(join(dir, "folder"));
    writeFileSync(join(dir, "real.md"), "# Real\n");
    const source = join(dir, "README.md");
    assert.deepEqual(linkProblems(source, "[a](folder)"), ["folder"]);
    assert.deepEqual(linkProblems(source, "[a](real.md)"), []);
    assert.deepEqual(linkProblems(source, "[a](missing.md)"), ["missing.md"]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

const committedReference = (): string => read("docs/commands.md");

function generatedReference(): string {
  const dir = mkdtempSync(join(tmpdir(), "falcon-reference-"));
  try {
    const out = join(dir, "commands.md");
    const run = spawnSync(
      process.execPath,
      [
        resolve(".typescript-build/scripts/typescript/generate.js"),
        "--reference-out",
        out,
      ],
      { encoding: "utf8" },
    );
    assert.equal(run.status, 0, run.stderr);
    return readFileSync(out, "utf8");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("docs/commands.md equals the generated command reference byte for byte", () => {
  assert.equal(committedReference(), generatedReference());
});

const drifts: Record<string, (text: string) => string> = {
  missing: (text) => text.replace(/^\| `host list` \|.*\n/m, ""),
  extra: (text) =>
    text.replace(
      "<!-- commands:end -->",
      "| `unshipped` | invalid |\n<!-- commands:end -->",
    ),
  stale: (text) =>
    text.replace("counts of detections by severity", "outdated purpose"),
};

for (const [drift, mutate] of Object.entries(drifts))
  test(`a ${drift} command row differs from the generated reference`, () => {
    const mutated = mutate(committedReference());
    assert.notEqual(mutated, committedReference());
    assert.notEqual(mutated, generatedReference());
  });

function withGeneratorScratch(
  fn: (scratch: string, generator: string) => void,
): void {
  const scratch = mkdtempSync(join(tmpdir(), "falcon-generator-"));
  try {
    for (const path of [
      ".typescript-build/src",
      "scripts/typescript",
      "skills/falcon-axi",
      "docs/commands.md",
      "package.json",
      "artium-invocations.json",
      ".typescript-build/scripts/typescript/generate.js",
    ]) {
      mkdirSync(dirname(join(scratch, path)), { recursive: true });
      cpSync(resolve(path), join(scratch, path), { recursive: true });
    }
    fn(
      scratch,
      join(scratch, ".typescript-build/scripts/typescript/generate.js"),
    );
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
}

for (const [drift, mutate] of Object.entries(drifts))
  test(`generate --check rejects a ${drift} command row and leaves the file untouched`, () => {
    withGeneratorScratch((scratch, generator) => {
      const target = join(scratch, "docs/commands.md");
      const original = readFileSync(target, "utf8");
      const drifted = mutate(original);
      assert.notEqual(drifted, original);
      writeFileSync(target, drifted);
      const run = (...args: string[]) =>
        spawnSync(process.execPath, [generator, ...args], { encoding: "utf8" });
      const checked = run("--check");
      assert.equal(checked.status, 1, checked.stdout);
      assert.match(
        checked.stderr,
        /Generated content is stale: docs\/commands\.md/,
      );
      assert.equal(readFileSync(target, "utf8"), drifted);
      assert.equal(run().status, 0);
      assert.equal(readFileSync(target, "utf8"), original);
      assert.equal(run("--check").status, 0);
    });
  });

test("command table rows keep positional arguments in code and omit the internal N4 marker", () => {
  const expectedRows = [
    "| `detection show <id>` | the full detail for one detection |",
    "| `host show <device id>` | the full detail for one host |",
  ];
  const tableOf = (text: string): string =>
    text
      .split("<!-- commands:start -->")[1]!
      .split("<!-- commands:end -->")[0]!;
  for (const table of [
    tableOf(committedReference()),
    tableOf(generatedReference()),
  ]) {
    for (const row of expectedRows)
      assert.ok(table.split("\n").includes(row), row);
    assert.equal(table.includes("(N4)"), false);
  }
});
