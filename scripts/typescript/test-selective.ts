import { spawnSync } from "node:child_process";
import type { SpawnSyncReturns } from "node:child_process";
import { createHash } from "node:crypto";
import {
  existsSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";

export const DOCS_ONLY_FILES = new Set<string>([
  "AGENTS.md",
  "CHANGELOG.md",
  "CLAUDE.md",
  "CONTRIBUTING.md",
  "LICENSE",
  "README.md",
  "SECURITY.md",
]);

export const GENERATED_DOCS_FILES = new Set<string>(["docs/commands.md"]);

export const SHARED_FALLBACK_FILES = new Set<string>([
  "artium-invocations.json",
  "package.json",
  "pnpm-lock.yaml",
  "tsconfig.json",
  "src/auth.ts",
  "src/axi-credential.schema.json",
  "src/bin.ts",
  "src/cli.ts",
  "src/core.ts",
  "src/credentials.ts",
  "src/cursor.ts",
  "src/domain.ts",
  "src/executable.ts",
  "src/help.json",
  "src/inspection-commands.json",
  "src/metadata.ts",
  "src/origin.ts",
  "src/parser.ts",
  "src/render.ts",
  "src/response.ts",
  "src/rtr-policy.ts",
  "src/search-commands.json",
  "src/search-help.json",
  "src/version.ts",
  "src/transport/descriptors.json",
  "src/transport/dns-worker.ts",
  "src/transport/https.ts",
  "src/transport/operations.ts",
  "src/transport/resolver.ts",
  "tests/typescript/netns.test.ts",
  "tests/typescript/s11-artium.test.ts",
  "tests/typescript/s13-artium.test.ts",
]);

export const SHARED_FALLBACK_PREFIXES: readonly string[] = [
  ".github/",
  "native/",
  "scripts/",
  "tests/diagnostics/",
  "tests/fixtures/",
  "tests/golden/",
  "tests/migration/",
  "tests/offline/",
  "tests/packaged/",
  "tests/support/",
];

export const LEAF_SOURCE_FILES = new Set<string>([
  "src/cql.ts",
  "src/exposure.ts",
  "src/hook.ts",
  "src/identity-rule.ts",
  "src/identity-traffic.ts",
  "src/identity.ts",
  "src/inspection.ts",
  "src/inventory.ts",
  "src/investigation.ts",
  "src/malquery.ts",
  "src/raw.ts",
  "src/rtr-filesystem.ts",
  "src/rtr.ts",
  "src/search.ts",
  "src/setup.ts",
  "src/skill.ts",
  "src/transport/documents.json",
  "src/transport/policy-rule.ts",
  "src/transport/raw-authority.ts",
  "src/transport/search-authority.ts",
  "src/transport/traffic-exclusion.ts",
  "src/windows-acl.ts",
]);

export interface HarnessCoverageEntry {
  sha256: string;
  sources: readonly string[];
  inputDirs?: readonly string[];
}

export const HARNESS_TEST_COVERAGE: Readonly<
  Record<string, HarnessCoverageEntry>
> = {
  golden: {
    sha256: "55ae98a5f185b7d9cc562f380c8136d5beac451437c4bd1dd0920bcfb0175ac9",
    inputDirs: ["tests/golden/scenarios"],
    sources: [
      "src/cql.ts",
      "src/exposure.ts",
      "src/identity.ts",
      "src/inspection.ts",
      "src/inventory.ts",
      "src/investigation.ts",
      "src/malquery.ts",
      "src/rtr.ts",
      "src/search.ts",
      "src/setup.ts",
      "src/transport/documents.json",
      "src/transport/search-authority.ts",
    ],
  },
  "identity-rule-create": {
    sha256: "aa686b53b8e2d42beda175a6c6e551531b189ad13c213ee9d0697f458084c131",
    sources: [
      "src/identity-rule.ts",
      "src/raw.ts",
      "src/transport/policy-rule.ts",
    ],
  },
  "identity-rule-delete": {
    sha256: "e91397260bbea3dd6421c8bc7d72ef108c0c3c5fca8aa3a83cc3c4ce9cce91a7",
    sources: [
      "src/identity-rule.ts",
      "src/raw.ts",
      "src/transport/policy-rule.ts",
    ],
  },
  "identity-sensor-aggregate": {
    sha256: "156e4901b6df8dc128afff477227350f52db87ec4356cbb2dcd992854ea2aae5",
    sources: ["src/inventory.ts"],
  },
  "identity-traffic-exclusion-remove": {
    sha256: "da2bbc800585fb6cae6045e9fc89324786053583e80b9cf0bbccc254558e87c3",
    sources: [
      "src/identity-traffic.ts",
      "src/raw.ts",
      "src/transport/traffic-exclusion.ts",
    ],
  },
  netns: {
    sha256: "9a0e9658c0e0be738353b5d2520d386b2592bf26d9f991d9a382793797d597ee",
    sources: [],
  },
  raw: {
    sha256: "b90cee71132d4eb48a09f41c2bd26d4b3d966bd59517b63c27855e73d142b50b",
    sources: [
      "src/raw.ts",
      "src/rtr-filesystem.ts",
      "src/transport/raw-authority.ts",
    ],
  },
  s01: {
    sha256: "66842cc4083407dae9f79c616c821c894bf57f1fbc5720ade1212f7985250d49",
    sources: ["src/windows-acl.ts"],
  },
  "s01-timing": {
    sha256: "8966a4420fd51bf779a596cd9616cc716680ecdc998025cf0499275936f8a7d5",
    sources: [],
  },
  "s02-s03": {
    sha256: "6f428ff929637d102b84662cf31bc10a23dffb61ec797629d5b838ad28ec0cc8",
    sources: ["src/investigation.ts"],
  },
  "s04-s05": {
    sha256: "8c4cade7025721a24b8a35ef1e9234bb69921cef73ad269a7a6af4a82f81fe58",
    sources: ["src/exposure.ts", "src/inventory.ts"],
  },
  "s06-s07": {
    sha256: "a66c9e02575f1f866e564de2f4432639609e2d1cdf1a3284b213c52eccd29485",
    sources: ["src/inspection.ts"],
  },
  "s08-s10": {
    sha256: "54061d4c48ade732b9d04d443cfddd63240ff9760242e5ec588968fd4600a216",
    sources: [
      "src/cql.ts",
      "src/identity.ts",
      "src/malquery.ts",
      "src/search.ts",
      "src/transport/documents.json",
      "src/transport/search-authority.ts",
    ],
  },
  "s08-s10-timing": {
    sha256: "1dff9ceae93190bdcb6cc8da9daae8b14482d55e8814bf25685d699384926ced",
    sources: [
      "src/identity.ts",
      "src/search.ts",
      "src/transport/search-authority.ts",
    ],
  },
  s11: {
    sha256: "bd3041b5bff2ec02e584248d57cc7df57f032e86a2ccc33b97f7efee8172ff63",
    sources: ["src/rtr.ts", "src/rtr-filesystem.ts"],
  },
  "s11-artium": {
    sha256: "94e7a3030692ee784d12f7c39075f29a2f2c44e9b944f845d4c164c46830843c",
    sources: [],
  },
  s12: {
    sha256: "a9879a4f9ac57a8862be6f8ddb4c202e940f2891f751cd078b39b2bb589d89e1",
    sources: ["src/hook.ts", "src/setup.ts"],
  },
  s13: {
    sha256: "01a694857912caedadec7228ee30614d4f5fdcd442138343b2d25f597efb2b67",
    sources: ["src/skill.ts"],
  },
  "s13-artium": {
    sha256: "c94985f0898de2ab2d06273e6ec783ec0db04eb7a548c9de6b4338a15c33a89e",
    sources: [],
  },
  safety: {
    sha256: "97dc98579e9afbb058c3e4f6e1524829e13f43c337ab595a4efd394a88a0a60e",
    sources: ["src/search.ts", "src/windows-acl.ts"],
  },
};

export interface DependencyGraph {
  importsByFile: ReadonlyMap<string, ReadonlySet<string>>;
  importedBy: ReadonlyMap<string, ReadonlySet<string>>;
  testFiles: readonly string[];
  digests: ReadonlyMap<string, string>;
}

export interface SelectivePlan {
  mode: "none" | "docs-only" | "docs-check" | "selective" | "full";
  reasons: string[];
  tests: string[];
  timed: string[];
  runPrimitiveProbe: boolean;
  runArchitectureCheck: boolean;
  runGenerateCheck: boolean;
  runSelfTest: boolean;
}

function normalizePath(filePath: string): string {
  return filePath.replaceAll("\\", "/").replace(/^\.\//, "");
}

function isDocsOnlyPath(filePath: string): boolean {
  if (DOCS_ONLY_FILES.has(filePath)) return true;
  if (filePath.startsWith("docs/") && !GENERATED_DOCS_FILES.has(filePath))
    return true;
  return false;
}

function isGeneratedDocsPath(filePath: string): boolean {
  return (
    GENERATED_DOCS_FILES.has(filePath) ||
    filePath.startsWith("skills/falcon-axi/")
  );
}

function isDirectTestFile(filePath: string): string | undefined {
  const match = /^tests\/typescript\/([^/]+)\.test\.ts$/.exec(filePath);
  return match?.[1];
}

function isTestHelperFile(filePath: string): boolean {
  return (
    filePath.startsWith("tests/typescript/") && !filePath.endsWith(".test.ts")
  );
}

function walkRepoFiles(directory: string, root: string): string[] {
  if (!existsSync(directory)) return [];
  const results: string[] = [];
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    const full = join(directory, entry.name);
    if (entry.isDirectory()) results.push(...walkRepoFiles(full, root));
    else results.push(normalizePath(relative(root, full)));
  }
  return results.sort();
}

function extractRelativeSpecifiers(source: string): string[] {
  const info = ts.preProcessFile(source, true, true);
  return info.importedFiles
    .map((entry) => entry.fileName)
    .filter((specifier) => specifier.startsWith("."));
}

function computeHarnessDigest(
  root: string,
  file: string,
  rawBytes: Buffer,
  inputDirs?: readonly string[],
): string {
  if (!inputDirs || inputDirs.length === 0) {
    return createHash("sha256").update(rawBytes).digest("hex");
  }
  const hash = createHash("sha256");
  hash.update(file);
  hash.update("\0");
  hash.update(String(rawBytes.length));
  hash.update("\0");
  hash.update(rawBytes);
  for (const dir of [...inputDirs].sort()) {
    hash.update("\0dir:");
    hash.update(dir);
    for (const inputFile of walkRepoFiles(join(root, dir), root)) {
      const bytes = readFileSync(join(root, inputFile));
      hash.update("\0file:");
      hash.update(inputFile);
      hash.update("\0");
      hash.update(String(bytes.length));
      hash.update("\0");
      hash.update(bytes);
    }
  }
  return hash.digest("hex");
}

function resolveImportTarget(
  fromFile: string,
  specifier: string,
  root: string,
): string {
  const raw = normalizePath(
    relative(root, resolve(root, dirname(fromFile), specifier)),
  );
  if (raw.endsWith(".js")) {
    const tsCandidate = `${raw.slice(0, -3)}.ts`;
    if (existsSync(join(root, tsCandidate))) return tsCandidate;
  }
  return raw;
}

export function buildDependencyGraph(root: string): DependencyGraph {
  const srcFiles = walkRepoFiles(join(root, "src"), root).filter((file) =>
    file.endsWith(".ts"),
  );
  const tsTestDirFiles = walkRepoFiles(
    join(root, "tests/typescript"),
    root,
  ).filter((file) => file.endsWith(".ts"));
  const allFiles = [...srcFiles, ...tsTestDirFiles];
  const importsByFile = new Map<string, Set<string>>();
  const importedBy = new Map<string, Set<string>>();
  const digests = new Map<string, string>();

  for (const file of allFiles) {
    const rawBytes = readFileSync(join(root, file));
    const testName = isDirectTestFile(file);
    const inputDirs =
      testName && Object.hasOwn(HARNESS_TEST_COVERAGE, testName)
        ? HARNESS_TEST_COVERAGE[testName]!.inputDirs
        : undefined;
    digests.set(file, computeHarnessDigest(root, file, rawBytes, inputDirs));
    const content = rawBytes.toString("utf8");
    const imports = new Set<string>();
    for (const specifier of extractRelativeSpecifiers(content)) {
      const target = resolveImportTarget(file, specifier, root);
      imports.add(target);
      let reverse = importedBy.get(target);
      if (!reverse) {
        reverse = new Set<string>();
        importedBy.set(target, reverse);
      }
      reverse.add(file);
    }
    importsByFile.set(file, imports);
  }

  const testFiles = tsTestDirFiles.filter(
    (file) => isDirectTestFile(file) !== undefined,
  );
  return { importsByFile, importedBy, testFiles, digests };
}

function collectDependentTests(
  sourceFile: string,
  graph: DependencyGraph,
): string[] {
  const tests = new Set<string>();
  const visited = new Set<string>([sourceFile]);
  const queue: string[] = [sourceFile];

  while (queue.length > 0) {
    const current = queue.shift()!;
    for (const harnessTest of collectHarnessTestsForSource(current)) {
      tests.add(harnessTest);
    }
    const dependents = graph.importedBy.get(current);
    if (!dependents) continue;
    for (const dependent of dependents) {
      if (visited.has(dependent)) continue;
      if (dependent === "tests/typescript/harness.ts") continue;
      visited.add(dependent);
      const testName = isDirectTestFile(dependent);
      if (testName) {
        tests.add(testName);
        continue;
      }
      queue.push(dependent);
    }
  }
  return [...tests].sort();
}

function collectHarnessTestsForSource(sourceFile: string): string[] {
  const matched: string[] = [];
  for (const [name, entry] of Object.entries(HARNESS_TEST_COVERAGE)) {
    if (entry.sources.includes(sourceFile)) matched.push(name);
  }
  return matched.sort();
}

function testUsesHarness(testFile: string, graph: DependencyGraph): boolean {
  const visited = new Set<string>([testFile]);
  const queue: string[] = [testFile];
  while (queue.length > 0) {
    const current = queue.shift()!;
    const imports = graph.importsByFile.get(current);
    if (!imports) continue;
    for (const target of imports) {
      if (target === "tests/typescript/harness.ts") return true;
      if (visited.has(target)) continue;
      if (!target.startsWith("tests/typescript/")) continue;
      visited.add(target);
      queue.push(target);
    }
  }
  return false;
}

function findUncertainHarnessTests(graph: DependencyGraph): string[] {
  const problems: string[] = [];
  for (const testFile of graph.testFiles) {
    if (!testUsesHarness(testFile, graph)) continue;
    const name = isDirectTestFile(testFile);
    if (!name || !Object.hasOwn(HARNESS_TEST_COVERAGE, name)) {
      problems.push(`unmapped harness test: ${testFile}`);
      continue;
    }
    const expected = HARNESS_TEST_COVERAGE[name]!.sha256;
    const actual = graph.digests.get(testFile);
    if (actual !== expected) {
      problems.push(
        `modified harness test with unaudited dependencies: ${testFile}`,
      );
    }
  }
  return problems.sort();
}

export function selectPlan(
  changedFiles: readonly string[],
  fileExists: (filePath: string) => boolean = existsSync,
  graph?: DependencyGraph,
): SelectivePlan {
  const unique = [...new Set(changedFiles.map(normalizePath))].filter(Boolean);
  if (unique.length === 0) {
    return {
      mode: "none",
      reasons: ["no changed files against base"],
      tests: [],
      timed: [],
      runPrimitiveProbe: false,
      runArchitectureCheck: false,
      runGenerateCheck: false,
      runSelfTest: false,
    };
  }

  const fallbackReasons: string[] = [];
  const selected = new Set<string>();
  let runPrimitiveProbe = false;
  let runArchitectureCheck = false;
  let runGenerateCheck = false;
  let runSelfTest = false;
  let sawCode = false;
  let sawGeneratedDocs = false;
  let sawLeafSource = false;

  for (const file of unique) {
    if (file === "scripts/typescript/test-selective.ts") {
      runSelfTest = true;
    }

    if (SHARED_FALLBACK_FILES.has(file)) {
      fallbackReasons.push(`shared file: ${file}`);
      continue;
    }

    const prefix = SHARED_FALLBACK_PREFIXES.find((entry) =>
      file.startsWith(entry),
    );
    if (prefix) {
      fallbackReasons.push(`shared path (${prefix}): ${file}`);
      continue;
    }

    if (isTestHelperFile(file)) {
      fallbackReasons.push(`test helper: ${file}`);
      continue;
    }

    if (isDocsOnlyPath(file)) {
      continue;
    }

    if (isGeneratedDocsPath(file)) {
      sawGeneratedDocs = true;
      runGenerateCheck = true;
      continue;
    }

    if (file.startsWith("src/") && !fileExists(file)) {
      fallbackReasons.push(`deleted source file: ${file}`);
      continue;
    }

    if (LEAF_SOURCE_FILES.has(file)) {
      sawCode = true;
      sawLeafSource = true;
      runArchitectureCheck = true;
      if (file === "src/skill.ts") runGenerateCheck = true;
      const matched = new Set<string>(collectHarnessTestsForSource(file));
      if (graph) {
        for (const name of collectDependentTests(file, graph)) {
          matched.add(name);
        }
      }
      if (matched.size === 0) {
        fallbackReasons.push(`no mapped or dependent tests for leaf: ${file}`);
        continue;
      }
      for (const name of matched) {
        if (name === "native-filesystem") runPrimitiveProbe = true;
        else selected.add(name);
      }
      continue;
    }

    const directTest = isDirectTestFile(file);
    if (directTest) {
      if (!fileExists(file)) {
        fallbackReasons.push(`deleted test file: ${file}`);
        continue;
      }
      sawCode = true;
      if (directTest === "native-filesystem") runPrimitiveProbe = true;
      else selected.add(directTest);
      continue;
    }

    fallbackReasons.push(`unclassified file: ${file}`);
  }

  if (sawLeafSource && graph) {
    for (const problem of findUncertainHarnessTests(graph)) {
      fallbackReasons.push(problem);
    }
  }

  if (fallbackReasons.length > 0) {
    return {
      mode: "full",
      reasons: fallbackReasons,
      tests: [],
      timed: [],
      runPrimitiveProbe: false,
      runArchitectureCheck: false,
      runGenerateCheck: false,
      runSelfTest,
    };
  }

  if (!sawCode && !sawGeneratedDocs) {
    return {
      mode: "docs-only",
      reasons: unique.map((file) => `docs: ${file}`),
      tests: [],
      timed: [],
      runPrimitiveProbe: false,
      runArchitectureCheck: false,
      runGenerateCheck: false,
      runSelfTest: false,
    };
  }

  if (!sawCode && sawGeneratedDocs) {
    return {
      mode: "docs-check",
      reasons: unique,
      tests: [],
      timed: [],
      runPrimitiveProbe: false,
      runArchitectureCheck: false,
      runGenerateCheck: true,
      runSelfTest: false,
    };
  }

  const sorted = [...selected].sort();
  return {
    mode: "selective",
    reasons: unique,
    tests: sorted.filter((name) => !name.endsWith("-timing")),
    timed: sorted.filter((name) => name.endsWith("-timing")),
    runPrimitiveProbe,
    runArchitectureCheck,
    runGenerateCheck,
    runSelfTest: false,
  };
}

function runGit(args: string[], cwd: string): SpawnSyncReturns<string> {
  return spawnSync("git", args, { cwd, encoding: "utf8" });
}

export function discoverChangedFiles(
  baseRef: string,
  cwd: string,
): { files: string[]; fallbackReason?: string } {
  const mergeBase = runGit(["merge-base", baseRef, "HEAD"], cwd);
  const base =
    mergeBase.status === 0
      ? mergeBase.stdout.trim()
      : runGit(["rev-parse", "--verify", baseRef], cwd).status === 0
        ? baseRef
        : undefined;
  if (!base) {
    return {
      files: [],
      fallbackReason: `unable to resolve base ref ${baseRef}`,
    };
  }
  const diff = runGit(
    ["diff", "--no-renames", "--name-only", "--diff-filter=ACMRTUXBD", base],
    cwd,
  );
  if (diff.status !== 0) {
    return {
      files: [],
      fallbackReason: `git diff against ${baseRef} failed`,
    };
  }
  const untracked = runGit(["ls-files", "--others", "--exclude-standard"], cwd);
  if (untracked.status !== 0) {
    return {
      files: [],
      fallbackReason: "git ls-files failed",
    };
  }
  const lines = `${diff.stdout}\n${untracked.stdout}`
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);
  return { files: [...new Set(lines)].sort() };
}

function runChecked(command: string, args: string[], cwd: string): void {
  const result = spawnSync(command, args, { cwd, stdio: "inherit" });
  if (result.error) throw result.error;
  if (result.status !== 0) process.exit(result.status ?? 1);
}

function validateTap(label: string, result: SpawnSyncReturns<string>): void {
  process.stdout.write(result.stdout ?? "");
  process.stderr.write(result.stderr ?? "");
  const count = (field: string): number =>
    Number(
      new RegExp(`^# ${field} (\\d+)$`, "m").exec(result.stdout ?? "")?.[1] ??
        0,
    );
  const expected = count("tests");
  const passed = count("pass");
  const failed = count("fail");
  const skipped = count("skipped");
  if (
    result.status !== 0 ||
    expected === 0 ||
    failed !== 0 ||
    passed + skipped !== expected
  ) {
    console.error(`test:selective: ${label} failed`);
    process.exit(result.status || 1);
  }
}

function compileDenyLauncher(root: string, evidence: string): string {
  const deny = join(evidence, "network-deny");
  const compile = spawnSync(
    "/usr/bin/gcc",
    [
      "-B/usr/bin/",
      "-Wall",
      "-Wextra",
      "-Werror",
      "-o",
      deny,
      join(root, "tests/typescript/network-deny.c"),
    ],
    { stdio: "inherit" },
  );
  if (compile.status !== 0) {
    console.error("test:selective: network-deny build failed");
    process.exit(compile.status ?? 1);
  }
  return deny;
}

function runNodeTests(
  root: string,
  deny: string,
  evidence: string,
  names: readonly string[],
  serial: boolean,
): void {
  if (names.length === 0) return;
  const files = names.map((name) =>
    join(root, ".typescript-build/tests/typescript", `${name}.test.js`),
  );
  const result = spawnSync(
    deny,
    [
      process.execPath,
      "--test",
      "--test-reporter=tap",
      ...(serial ? ["--test-concurrency=1"] : []),
      ...files,
    ],
    {
      cwd: root,
      encoding: "utf8",
      env: {
        ...process.env,
        S01_ACTIVE_PATH: "native",
        S01_EVIDENCE_DIR: evidence,
        S11_SOCKET_DELIVERY: "1",
        S11_DENY_LAUNCHER: deny,
      },
    },
  );
  validateTap(names.join(", "), result);
}

function parseArgs(argv: readonly string[]): {
  baseRef: string;
  dryRun: boolean;
} {
  let baseRef = "origin/main";
  let dryRun = false;
  for (let index = 0; index < argv.length; index++) {
    const arg = argv[index]!;
    if (arg === "--dry-run") dryRun = true;
    else if (arg === "--base" && argv[index + 1]) baseRef = argv[++index]!;
    else {
      console.error(`Unknown argument: ${arg}`);
      process.exit(2);
    }
  }
  return { baseRef, dryRun };
}

function main(): void {
  const root = fileURLToPath(new URL("../../", import.meta.url));
  const { baseRef, dryRun } = parseArgs(process.argv.slice(2));
  const discovered = discoverChangedFiles(baseRef, root);
  const graph = discovered.fallbackReason
    ? undefined
    : buildDependencyGraph(root);
  const plan: SelectivePlan = discovered.fallbackReason
    ? {
        mode: "full",
        reasons: [discovered.fallbackReason],
        tests: [],
        timed: [],
        runPrimitiveProbe: false,
        runArchitectureCheck: false,
        runGenerateCheck: false,
        runSelfTest: false,
      }
    : selectPlan(
        discovered.files,
        (file) => existsSync(join(root, file)),
        graph,
      );

  if (plan.mode === "none") {
    console.log(
      "test:selective: no changed files against base; skipping tests",
    );
    return;
  }

  if (plan.mode === "docs-only") {
    console.log(
      `test:selective: docs-only diff (${plan.reasons.length} file(s)); skipping tests`,
    );
    return;
  }

  if (plan.mode === "docs-check") {
    console.log(
      `test:selective: generated docs diff (${plan.reasons.join(", ")}); running lightweight generate --check only`,
    );
    if (dryRun) return;
    const generateJs = join(
      root,
      ".typescript-build/scripts/typescript/generate.js",
    );
    const parserJs = join(root, ".typescript-build/src/parser.js");
    if (!existsSync(generateJs) || !existsSync(parserJs)) {
      runChecked("pnpm", ["run", "build"], root);
    }
    runChecked(process.execPath, [generateJs, "--check"], root);
    return;
  }

  if (plan.mode === "full") {
    console.log(
      `test:selective: falling back to full suite (${plan.reasons.join("; ")})`,
    );
    if (dryRun) return;
    runChecked("pnpm", ["run", "verify"], root);
    if (plan.runSelfTest) {
      const evidence = mkdtempSync(join(tmpdir(), "falcon-selective-"));
      try {
        const deny = compileDenyLauncher(root, evidence);
        runNodeTests(root, deny, evidence, ["test-selective"], false);
      } finally {
        rmSync(evidence, { recursive: true, force: true });
      }
    }
    return;
  }

  const summary = [
    ...plan.tests,
    ...plan.timed,
    ...(plan.runPrimitiveProbe ? ["native-filesystem"] : []),
  ];
  console.log(
    `test:selective: running selective suite [${summary.join(", ")}]`,
  );
  if (dryRun) return;

  runChecked("pnpm", ["run", "build"], root);
  runChecked("pnpm", ["run", "lint"], root);

  if (plan.runArchitectureCheck) {
    runChecked(
      process.execPath,
      [join(root, ".typescript-build/scripts/typescript/architecture.js")],
      root,
    );
  }

  if (plan.runGenerateCheck) {
    runChecked(
      process.execPath,
      [
        join(root, ".typescript-build/scripts/typescript/generate.js"),
        "--check",
      ],
      root,
    );
  }

  if (plan.runPrimitiveProbe) {
    runChecked(
      process.execPath,
      [
        join(root, ".typescript-build/scripts/typescript/primitive-probe.js"),
        "--slice",
        "S01",
        "--paths",
        "native",
        "--offline",
      ],
      root,
    );
  }

  if (plan.tests.length > 0 || plan.timed.length > 0) {
    const evidence = mkdtempSync(join(tmpdir(), "falcon-selective-"));
    try {
      const deny = compileDenyLauncher(root, evidence);
      runNodeTests(root, deny, evidence, plan.tests, false);
      runNodeTests(root, deny, evidence, plan.timed, true);
    } finally {
      rmSync(evidence, { recursive: true, force: true });
    }
  }
}

const isMain =
  process.argv[1] !== undefined &&
  resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMain) main();
