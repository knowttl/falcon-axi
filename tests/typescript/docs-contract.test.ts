import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { test } from "node:test";
import { DESCRIPTION, commands } from "../../src/metadata.js";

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
    const source = resolve(name);
    for (const [, link] of read(name).matchAll(/\[[^\]]*\]\(([^)]+)\)/g)) {
      if (link!.includes("://")) continue;
      const [path = "", anchor] = link!.split("#");
      const target = path ? resolve(dirname(source), decodeURI(path)) : source;
      assert.ok(existsSync(target), `${name}: ${link}`);
      if (anchor) {
        const content = readFileSync(target, "utf8");
        const slugs = new Set(
          [...content.matchAll(/^#+ (.+)$/gm)].map((match) =>
            match[1]!
              .toLowerCase()
              .replace(/[^\w\- ]/g, "")
              .replaceAll(" ", "-"),
          ),
        );
        for (const match of content.matchAll(/<a id="([^"]+)"/g))
          slugs.add(match[1]!);
        assert.ok(slugs.has(anchor), `${name}: ${link}`);
      }
    }
  });

for (const name of ["AGENTS.md", "docs/agent-notes.md"])
  test(`${name} names no home directory path`, () => {
    const text = read(name);
    for (const fragment of ["/home/", "/Users/", "~/.agents", "~/.claude"])
      assert.equal(text.includes(fragment), false, `${name}: ${fragment}`);
  });
