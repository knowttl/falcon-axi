import { spawnSync } from "node:child_process";
import type { SpawnSyncReturns } from "node:child_process";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join, posix, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const IGNORED_DIRS = new Set<string>([
  ".git",
  ".typescript-build",
  "node_modules",
]);

const SCAN_DIRS = ["tests", "scripts", "src"] as const;

const SELF_EXCLUDED_PATHS = new Set<string>([
  "scripts/typescript/test-selective.ts",
  "tests/typescript/test-selective.test.ts",
]);

const DOCS_REFERENCE_RE = /(?:docs\/|docs\\|["'`]docs["'`])/;
const DOCS_MD_RE = /^docs\/.+\.md$/;

export interface SelectivePlan {
  mode: "none" | "docs-only" | "full";
  files: string[];
  reasons: string[];
}

function normalizePath(filePath: string): string {
  return filePath.replaceAll("\\", "/").replace(/^\.\//, "").replace(/\/$/, "");
}

function hasParentTraversal(filePath: string): boolean {
  return filePath.split("/").includes("..");
}

function collectFilesInDir(
  root: string,
  directory: string,
  out: string[],
): void {
  if (!existsSync(directory)) return;
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (IGNORED_DIRS.has(entry.name)) continue;
      collectFilesInDir(root, join(directory, entry.name), out);
    } else if (entry.isFile()) {
      out.push(normalizePath(relative(root, join(directory, entry.name))));
    }
  }
}

export function findDocsReferences(root: string): string[] {
  const candidates: string[] = [];
  for (const dir of SCAN_DIRS) {
    collectFilesInDir(root, join(root, dir), candidates);
  }
  if (existsSync(root)) {
    for (const entry of readdirSync(root, { withFileTypes: true })) {
      if (!entry.isFile()) continue;
      if (
        entry.name === "pnpm-lock.yaml" ||
        entry.name === "LICENSE" ||
        entry.name.endsWith(".md")
      ) {
        continue;
      }
      candidates.push(normalizePath(entry.name));
    }
  }
  const matches: string[] = [];
  for (const rel of candidates) {
    if (SELF_EXCLUDED_PATHS.has(rel)) continue;
    let text: string;
    try {
      text = readFileSync(join(root, rel), "utf8");
    } catch {
      continue;
    }
    if (DOCS_REFERENCE_RE.test(text)) {
      matches.push(rel);
    }
  }
  return [...new Set(matches)].sort();
}

function checkPackaged(
  root: string,
  filePath: string,
): { packaged: boolean; reason?: string } {
  const pkgPath = join(root, "package.json");
  if (!existsSync(pkgPath)) {
    return { packaged: false };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(pkgPath, "utf8"));
  } catch {
    return { packaged: true, reason: "unable to parse package.json" };
  }
  if (!parsed || typeof parsed !== "object") {
    return { packaged: true, reason: "invalid package.json" };
  }
  const pkg = parsed as { files?: unknown };
  if (!Array.isArray(pkg.files)) {
    return {
      packaged: true,
      reason: "package.json has no files allowlist (default npm packing)",
    };
  }
  for (const rawEntry of pkg.files) {
    if (typeof rawEntry !== "string") continue;
    const trimmed = rawEntry.trim();
    if (!trimmed || trimmed.startsWith("!")) continue;
    const entry = normalizePath(trimmed);
    if (
      filePath === entry ||
      filePath.startsWith(`${entry}/`) ||
      posix.matchesGlob(filePath, entry)
    ) {
      return {
        packaged: true,
        reason: `packaged by package.json files (${entry})`,
      };
    }
  }
  return { packaged: false };
}

export function selectPlan(
  changedFiles: readonly string[],
  root: string,
): SelectivePlan {
  const unique = [
    ...new Set(changedFiles.map(normalizePath).filter(Boolean)),
  ].sort();
  if (unique.length === 0) {
    return {
      mode: "none",
      files: [],
      reasons: ["no changed files"],
    };
  }

  const reasons: string[] = [];
  for (const file of unique) {
    if (hasParentTraversal(file) || !DOCS_MD_RE.test(file)) {
      reasons.push(`non-docs-only path: ${file}`);
      continue;
    }
    const pkgCheck = checkPackaged(root, file);
    if (pkgCheck.packaged) {
      reasons.push(`${pkgCheck.reason}: ${file}`);
    }
  }

  if (reasons.length > 0) {
    return {
      mode: "full",
      files: unique,
      reasons: [...new Set(reasons)],
    };
  }

  const docsRefs = findDocsReferences(root);
  if (docsRefs.length > 0) {
    const preview = docsRefs.slice(0, 5).join(", ");
    const extra = docsRefs.length > 5 ? ` (+${docsRefs.length - 5} more)` : "";
    return {
      mode: "full",
      files: unique,
      reasons: [`docs/ referenced outside docs/: ${preview}${extra}`],
    };
  }

  return {
    mode: "docs-only",
    files: unique,
    reasons: [
      `all ${unique.length} changed file(s) are unreferenced, unpackaged markdown under docs/`,
    ],
  };
}

function runGit(args: string[], cwd: string): SpawnSyncReturns<string> {
  return spawnSync("git", ["-c", "core.quotePath=false", ...args], {
    cwd,
    encoding: "utf8",
  });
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

function parseArgs(argv: readonly string[]): {
  baseRef: string;
  dryRun: boolean;
  root: string;
} {
  let baseRef = "origin/main";
  let dryRun = false;
  let root = fileURLToPath(new URL("../../", import.meta.url));
  for (let index = 0; index < argv.length; index++) {
    const arg = argv[index]!;
    if (arg === "--dry-run") dryRun = true;
    else if (arg === "--base" && argv[index + 1]) baseRef = argv[++index]!;
    else if (arg === "--root" && argv[index + 1])
      root = resolve(argv[++index]!);
    else {
      console.error(`Unknown argument: ${arg}`);
      process.exit(2);
    }
  }
  return { baseRef, dryRun, root };
}

function main(): void {
  const { baseRef, dryRun, root } = parseArgs(process.argv.slice(2));
  const discovered = discoverChangedFiles(baseRef, root);
  const plan: SelectivePlan = discovered.fallbackReason
    ? {
        mode: "full",
        files: [],
        reasons: [discovered.fallbackReason],
      }
    : selectPlan(discovered.files, root);

  if (plan.mode === "none") {
    console.log(
      `test:selective: no changed files against ${baseRef}; skipping tests`,
    );
    return;
  }

  if (plan.mode === "docs-only") {
    console.log(
      `test:selective: docs-only diff (${plan.reasons.join("; ")}); skipping tests`,
    );
    return;
  }

  console.log(
    `test:selective: running full verify (${plan.reasons.join("; ")})`,
  );
  if (dryRun) return;
  runChecked("pnpm", ["run", "verify"], root);
}

const isMain =
  process.argv[1] !== undefined &&
  resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMain) main();
