import { spawnSync } from "node:child_process";
import type { SpawnSyncReturns } from "node:child_process";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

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

export const LEAF_SOURCE_TESTS: Readonly<Record<string, readonly string[]>> = {
  "src/cql.ts": ["s08-s10"],
  "src/exposure.ts": ["s04-s05"],
  "src/hook.ts": ["s12"],
  "src/identity-rule.ts": ["identity-rule-create", "identity-rule-delete"],
  "src/identity-traffic.ts": ["identity-traffic-exclusion-remove"],
  "src/identity.ts": ["s08-s10", "s08-s10-timing"],
  "src/inspection.ts": ["s06-s07"],
  "src/inventory.ts": ["s04-s05", "identity-sensor-aggregate"],
  "src/investigation.ts": ["s02-s03"],
  "src/malquery.ts": ["s08-s10"],
  "src/raw.ts": [
    "raw",
    "identity-rule-create",
    "identity-rule-delete",
    "identity-traffic-exclusion-remove",
  ],
  "src/rtr-filesystem.ts": ["native-filesystem", "s11", "raw"],
  "src/rtr.ts": ["s11"],
  "src/search.ts": ["s08-s10", "s08-s10-timing", "safety"],
  "src/setup.ts": ["s12"],
  "src/skill.ts": ["s13"],
  "src/transport/documents.json": ["s08-s10"],
  "src/transport/policy-rule.ts": [
    "identity-rule-create",
    "identity-rule-delete",
  ],
  "src/transport/raw-authority.ts": ["raw"],
  "src/transport/search-authority.ts": ["s08-s10", "s08-s10-timing"],
  "src/transport/traffic-exclusion.ts": ["identity-traffic-exclusion-remove"],
  "src/windows-acl.ts": ["safety", "s01"],
};

export interface SelectivePlan {
  mode: "none" | "docs-only" | "selective" | "full";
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

function isDirectTestFile(filePath: string): string | undefined {
  const match = /^tests\/typescript\/([^/]+)\.test\.ts$/.exec(filePath);
  return match?.[1];
}

function isTestHelperFile(filePath: string): boolean {
  return (
    filePath.startsWith("tests/typescript/") && !filePath.endsWith(".test.ts")
  );
}

export function selectPlan(
  changedFiles: readonly string[],
  fileExists: (filePath: string) => boolean = existsSync,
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
  let sawCodeOrGenerated = false;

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

    sawCodeOrGenerated = true;

    if (
      GENERATED_DOCS_FILES.has(file) ||
      file.startsWith("skills/falcon-axi/")
    ) {
      selected.add("s13");
      runGenerateCheck = true;
      continue;
    }

    const mapped = LEAF_SOURCE_TESTS[file];
    if (mapped) {
      runArchitectureCheck = true;
      if (file === "src/skill.ts") runGenerateCheck = true;
      for (const name of mapped) {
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
      if (directTest === "native-filesystem") runPrimitiveProbe = true;
      else selected.add(directTest);
      continue;
    }

    fallbackReasons.push(`unclassified file: ${file}`);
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

  if (!sawCodeOrGenerated) {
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

function discoverChangedFiles(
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
    ["diff", "--name-only", "--diff-filter=ACMRTUXBD", base],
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
    : selectPlan(discovered.files, (file) => existsSync(join(root, file)));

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
