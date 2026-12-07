import { spawnSync } from "node:child_process";
import {
  cpSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

interface Proof {
  file: string;
  test: string;
  target: string;
  mutation: string;
  mutate: (text: string) => string;
}

const guard = "tests/typescript/agents-guard.ts";
const agents = "AGENTS.md";
const gen = "scripts/typescript/generate.ts";
const swap = (from: string, to: string) => (text: string) => {
  if (!text.includes(from)) throw new Error(`mutation anchor missing: ${from}`);
  return text.replace(from, to);
};
const append = (extra: string) => (text: string) => text + extra;
const docs = [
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
];

const proofs: Proof[] = [
  {
    file: "agents-guard",
    test: "AGENTS.md is strictly under 4096 bytes and under 25 lines",
    target: agents,
    mutation: "append 7 lines to AGENTS.md",
    mutate: append("x\n".repeat(7)),
  },
  {
    file: "agents-guard",
    test: "budget accepts 4095 bytes and rejects 4096 bytes",
    target: guard,
    mutation: "maxBytes 4095 -> 4096",
    mutate: swap("maxBytes = 4095", "maxBytes = 4096"),
  },
  {
    file: "agents-guard",
    test: "budget accepts 24 lines and rejects 25 lines",
    target: guard,
    mutation: "maxLines 24 -> 25",
    mutate: swap("maxLines = 24", "maxLines = 25"),
  },
  {
    file: "agents-guard",
    test: "budget counts a file padded with trailing blank lines to 25 lines",
    target: guard,
    mutation: "count lines after trimming trailing blank lines",
    mutate: swap(
      'lines: text === "" ? 0 : parts.length,',
      'lines: text.trimEnd().split("\\n").length,',
    ),
  },
  {
    file: "agents-guard",
    test: "budget ignores only one final newline",
    target: guard,
    mutation: "drop the final newline allowance",
    mutate: swap(
      'if (parts.length > 1 && parts[parts.length - 1] === "") parts.pop();',
      "",
    ),
  },
  {
    file: "agents-guard",
    test: "AGENTS.md pastes no bstack text",
    target: agents,
    mutation: "append two Non-negotiable titles to AGENTS.md",
    mutate: append("Audit before editing.\nVerify real behaviour.\n"),
  },
  {
    file: "agents-guard",
    test: "pasted test-quality rules fail without any HTML comment",
    target: guard,
    mutation: "sentence threshold 2 -> 4",
    mutate: swap("sentences.length >= 2", "sentences.length >= 4"),
  },
  {
    file: "agents-guard",
    test: "exactly two pasted test-quality sentences fail and one passes",
    target: guard,
    mutation: "sentence threshold 2 -> 3",
    mutate: swap("sentences.length >= 2", "sentences.length >= 3"),
  },
  {
    file: "agents-guard",
    test: "two pasted Non-negotiable lines fail and one passes",
    target: guard,
    mutation: "title threshold 2 -> 3",
    mutate: swap("titles.length >= 2", "titles.length >= 3"),
  },
  {
    file: "agents-guard",
    test: "the rules marker fails by itself",
    target: guard,
    mutation: "ignore the BEGIN marker",
    mutate: swap("if (text.includes(rulesMarker))", "if (false)"),
  },
  {
    file: "agents-guard",
    test: "the three pointer lines pass",
    target: guard,
    mutation: "marker text becomes a pointer line prefix",
    mutate: swap(
      'rulesMarker = "BEGIN canonical test-quality rules"',
      'rulesMarker = "Read the canonical"',
    ),
  },
  {
    file: "agents-guard",
    test: "AGENTS.md carries the bstack and test-quality pointers",
    target: agents,
    mutation: "remove the bstack pointer line",
    mutate: swap("Follow the bstack Non-negotiables in /bstack-mode.\n", ""),
  },
  {
    file: "agents-guard",
    test: "AGENTS.md links only to files that exist",
    target: agents,
    mutation: "point docs/agent-notes.md at a missing file",
    mutate: swap("docs/agent-notes.md", "docs/agent-note.md"),
  },
  {
    file: "agents-guard",
    test: "AGENTS.md omits the forbidden line: Tests are never required first",
    target: agents,
    mutation: "append TESTS ARE NEVER REQUIRED FIRST",
    mutate: append("TESTS ARE NEVER REQUIRED FIRST\n"),
  },
  {
    file: "agents-guard",
    test: "a forbidden line is caught whatever its case or surrounding words",
    target: guard,
    mutation: "match forbidden lines case-sensitively",
    mutate: swap("l.toLowerCase().includes(needle)", "l.includes(needle)"),
  },
  {
    file: "docs-contract",
    test: "README groups cover exactly the shipped command groups",
    target: "README.md",
    mutation: "drop the iot group from the README table",
    mutate: swap("`iot`, ", ""),
  },
  {
    file: "docs-contract",
    test: "README detection summary example is the recorded offline output",
    target: "README.md",
    mutation: "change the example output to one detection",
    mutate: swap(
      "detections: 0 detections matching critical severity",
      "detections: 1 detections matching critical severity",
    ),
  },
  {
    file: "docs-contract",
    test: "README fresh install excerpt is contained in the recorded offline output",
    target: "README.md",
    mutation: "change the excerpt error code",
    mutate: swap("code: PROFILE_REQUIRED", "code: PROFILE_NEEDED"),
  },
  {
    file: "docs-contract",
    test: "README third line is the CLI description",
    target: "README.md",
    mutation: "reword the README description",
    mutate: swap(
      "Read CrowdStrike Falcon from",
      "Work with CrowdStrike Falcon from",
    ),
  },
  ...docs.map(
    (name): Proof => ({
      file: "docs-contract",
      test: `public document links and anchors resolve in ${name}`,
      target: name,
      mutation: "append a link to a missing file",
      mutate: append("\n[broken](missing-file.md)\n"),
    }),
  ),
  ...["AGENTS.md", "docs/agent-notes.md"].map(
    (name): Proof => ({
      file: "docs-contract",
      test: `${name} names no home directory path`,
      target: name,
      mutation: "append a home directory path",
      mutate: append("\n/home/example/skills\n"),
    }),
  ),
  {
    file: "test-selective",
    test: "verify rejects test-named files outside the discovery pattern and inside helper folders",
    target: "scripts/typescript/check-slice.ts",
    mutation: "inspect only the last dot-separated part",
    mutate: swap(".slice(1, -1)", ".slice(-1)"),
  },
  {
    file: "test-selective",
    test: "discovery flags compound test-shaped suffixes outside the discovery pattern",
    target: "scripts/typescript/check-slice.ts",
    mutation: "inspect only the last dot-separated part",
    mutate: swap(".slice(1, -1)", ".slice(-1)"),
  },
  {
    file: "docs-contract",
    test: "link targets must be files, not directories",
    target: "tests/typescript/docs-links.ts",
    mutation: "accept any existing target, directories included",
    mutate: swap(
      "statSync(target, { throwIfNoEntry: false })?.isFile()",
      "statSync(target, { throwIfNoEntry: false })",
    ),
  },
  {
    file: "docs-contract",
    test: "docs/commands.md equals the generated command reference byte for byte",
    target: "docs/commands.md",
    mutation: "rename the host list row",
    mutate: swap("| `host list` |", "| `host lst` |"),
  },
  {
    file: "docs-contract",
    test: "a missing command row differs from the generated reference",
    target: gen,
    mutation: "generator omits the host list row",
    mutate: swap(
      "...commands.map((command) =>",
      '...commands.filter((command) => command.name !== "host list").map((command) =>',
    ),
  },
  {
    file: "docs-contract",
    test: "a extra command row differs from the generated reference",
    target: gen,
    mutation: "generator emits an unshipped row",
    mutate: swap(
      '    "<!-- commands:end -->",',
      '    "| `unshipped` | invalid |",\n    "<!-- commands:end -->",',
    ),
  },
  {
    file: "docs-contract",
    test: "a stale command row differs from the generated reference",
    target: gen,
    mutation: "generator emits an outdated purpose",
    mutate: swap(
      'description.replace(" (N4)", "")',
      'description.replace(" (N4)", "").replace("counts of detections by severity", "outdated purpose")',
    ),
  },
  ...["missing", "extra", "stale"].map(
    (drift): Proof => ({
      file: "docs-contract",
      test: `generate --check rejects a ${drift} command row and leaves the file untouched`,
      target: gen,
      mutation: "generate --check never reports stale content",
      mutate: swap(
        'if (readFileSync(destination, "utf8") !== content)',
        "if (false)",
      ),
    }),
  ),
  {
    file: "docs-contract",
    test: "command table rows keep positional arguments in code and omit the internal N4 marker",
    target: gen,
    mutation: "generator stops lifting the positional argument into the label",
    mutate: swap("/^(<[^>]+>)\\s+/", "/^(<[^>]+>)\\s+$/"),
  },
  {
    file: "docs-contract",
    test: "command table rows keep positional arguments in code and omit the internal N4 marker",
    target: gen,
    mutation: "generator keeps the internal N4 marker",
    mutate: swap('.replace(" (N4)", "")', ""),
  },
];

const root = resolve(import.meta.dirname, "../..");
const copy = mkdtempSync(join(tmpdir(), "prove-guards-"));
const skip = new Set([".git", "node_modules", ".typescript-build"]);
cpSync(root, copy, {
  recursive: true,
  filter: (source) => !skip.has(source.slice(source.lastIndexOf("/") + 1)),
});
symlinkSync(join(root, "node_modules"), join(copy, "node_modules"));

function build(): void {
  const result = spawnSync(process.execPath, ["scripts/typescript/build.ts"], {
    cwd: copy,
    encoding: "utf8",
  });
  if (result.status !== 0) throw new Error(`build failed\n${result.stdout}`);
}

function runTest(file: string, test: string): { ok: boolean; output: string } {
  const escaped = test.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const result = spawnSync(
    process.execPath,
    [
      "--test",
      `--test-name-pattern=^${escaped}$`,
      `.typescript-build/tests/typescript/${file}.test.js`,
    ],
    { cwd: copy, encoding: "utf8" },
  );
  return { ok: result.status === 0, output: result.stdout + result.stderr };
}

function failure(output: string): string {
  const line = output
    .split("\n")
    .map((l) => l.trim())
    .find((l) => /^(AssertionError|Error)/.test(l));
  return (line ?? "no assertion message").slice(0, 140);
}

const needsBuild = (target: string) => target.endsWith(".ts");
let bad = 0;
try {
  build();
  for (const proof of proofs) {
    const path = join(copy, proof.target);
    const original = readFileSync(path, "utf8");
    writeFileSync(path, proof.mutate(original));
    if (needsBuild(proof.target)) build();
    const mutated = runTest(proof.file, proof.test);
    writeFileSync(path, original);
    if (needsBuild(proof.target)) build();
    const restored = runTest(proof.file, proof.test);
    const good = !mutated.ok && restored.ok;
    if (!good) bad += 1;
    console.log(
      [
        `test: ${proof.test}`,
        `mutation: ${proof.mutation}`,
        `failing assertion: ${mutated.ok ? "NONE (test still passed)" : failure(mutated.output)}`,
        `pass after restore: ${restored.ok ? "yes" : "NO"}`,
        "",
      ].join("\n"),
    );
  }
} finally {
  rmSync(copy, { recursive: true, force: true });
}
console.log(`${proofs.length - bad}/${proofs.length} proofs held`);
process.exitCode = bad === 0 ? 0 : 1;
