import { spawnSync } from "node:child_process";
import type { SpawnSyncReturns } from "node:child_process";
import {
  existsSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
} from "node:fs";
import { builtinModules } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";

export const NEVER_DOCS_ONLY_FILES = new Set<string>([
  "CHANGELOG.md",
  "LICENSE",
  "README.md",
]);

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

const IGNORED_DIRS = new Set<string>([
  ".git",
  ".typescript-build",
  "node_modules",
]);

const CODE_FILE_RE = /\.(?:ts|js|mts|cts)$/;
const TEST_FILE_RE = /\.test\.(?:ts|js|mts|cts)$/;
const DIRECT_TS_TEST_RE = /^tests\/typescript\/([^/]+)\.test\.ts$/;
const BUILTIN_SET = new Set<string>(
  builtinModules.flatMap((name) => [name, name.replace(/^node:/, "")]),
);
const BLACK_BOX_BUILTINS = new Set<string>(["child_process", "worker_threads"]);
const BLACK_BOX_MODULES = new Set<string>([
  "tests/typescript/harness.ts",
  "tests/typescript/install-packed.ts",
]);

export interface PackageMeta {
  packageName: string | undefined;
  externalPackages: ReadonlySet<string>;
  packagedFiles: readonly string[];
}

export interface DependencyGraph {
  importsByFile: ReadonlyMap<string, ReadonlySet<string>>;
  importedBy: ReadonlyMap<string, ReadonlySet<string>>;
  builtinsByFile: ReadonlyMap<string, ReadonlySet<string>>;
  unresolvedByFile: ReadonlyMap<string, readonly string[]>;
  testFiles: ReadonlySet<string>;
  unreachableTestFiles: readonly string[];
  blackBoxTests: ReadonlySet<string>;
  referencedDocs: ReadonlySet<string>;
  packagedFiles: readonly string[];
}

export interface SelectivePlan {
  mode: "none" | "docs-only" | "selective" | "full";
  reasons: string[];
  tests: string[];
  timed: string[];
  runPrimitiveProbe: boolean;
  runArchitectureCheck: boolean;
  runGenerateCheck: boolean;
  runPackageContract: boolean;
  runSelfTest: boolean;
}

function normalizePath(filePath: string): string {
  return filePath.replaceAll("\\", "/").replace(/^\.\//, "").replace(/\/$/, "");
}

function isDirectTestFile(filePath: string): string | undefined {
  const match = DIRECT_TS_TEST_RE.exec(filePath);
  return match?.[1];
}

function isTestHelperFile(filePath: string): boolean {
  return (
    filePath.startsWith("tests/typescript/") && !filePath.endsWith(".test.ts")
  );
}

function isSpecialNativeOnlyTest(name: string): boolean {
  return name === "netns" || name.endsWith("-artium");
}

function isPackagedPath(
  filePath: string,
  packagedFiles: readonly string[],
): boolean {
  for (const entry of packagedFiles) {
    if (filePath === entry || filePath.startsWith(`${entry}/`)) return true;
  }
  return false;
}

function readPackageMeta(root: string): PackageMeta {
  const pkgPath = join(root, "package.json");
  if (!existsSync(pkgPath)) {
    return {
      packageName: undefined,
      externalPackages: new Set<string>(),
      packagedFiles: [],
    };
  }
  const raw = JSON.parse(readFileSync(pkgPath, "utf8")) as {
    name?: unknown;
    files?: unknown;
    dependencies?: Record<string, unknown>;
    devDependencies?: Record<string, unknown>;
    optionalDependencies?: Record<string, unknown>;
    peerDependencies?: Record<string, unknown>;
  };
  const externalPackages = new Set<string>();
  for (const group of [
    raw.dependencies,
    raw.devDependencies,
    raw.optionalDependencies,
    raw.peerDependencies,
  ]) {
    if (group && typeof group === "object") {
      for (const name of Object.keys(group)) externalPackages.add(name);
    }
  }
  const packagedFiles = Array.isArray(raw.files)
    ? raw.files
        .filter((entry): entry is string => typeof entry === "string")
        .map(normalizePath)
        .filter(Boolean)
    : [];
  return {
    packageName: typeof raw.name === "string" ? raw.name : undefined,
    externalPackages,
    packagedFiles,
  };
}

function walkRepoFiles(directory: string, root: string): string[] {
  if (!existsSync(directory)) return [];
  const results: string[] = [];
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (IGNORED_DIRS.has(entry.name)) continue;
      results.push(...walkRepoFiles(join(directory, entry.name), root));
    } else {
      results.push(normalizePath(relative(root, join(directory, entry.name))));
    }
  }
  return results.sort();
}

function extractPackageRoot(specifier: string): string {
  const parts = specifier.split("/");
  if (specifier.startsWith("@") && parts.length >= 2) {
    return `${parts[0]}/${parts[1]}`;
  }
  return parts[0] ?? specifier;
}

type ResolvedSpecifier =
  | { kind: "file"; target: string }
  | { kind: "builtin"; name: string }
  | { kind: "external"; name: string }
  | { kind: "unresolved"; reason: string };

function resolveSpecifier(
  fromFile: string,
  specifier: string,
  root: string,
  allRepoFiles: ReadonlySet<string>,
  pkgMeta: PackageMeta,
): ResolvedSpecifier {
  if (specifier.startsWith("#")) {
    return { kind: "unresolved", reason: `package import alias: ${specifier}` };
  }
  if (specifier.includes("?") || specifier.includes("#")) {
    return {
      kind: "unresolved",
      reason: `specifier with query or hash suffix: ${specifier}`,
    };
  }
  if (specifier.startsWith("node:")) {
    const builtin = specifier.slice("node:".length);
    if (BUILTIN_SET.has(builtin)) {
      return { kind: "builtin", name: builtin };
    }
    return { kind: "unresolved", reason: `unknown node builtin: ${specifier}` };
  }
  if (specifier.startsWith("/")) {
    return { kind: "unresolved", reason: `absolute specifier: ${specifier}` };
  }
  if (specifier.startsWith(".")) {
    const rel = normalizePath(
      relative(root, resolve(root, dirname(fromFile), specifier)),
    );
    if (rel === "" || rel === ".." || rel.startsWith("../")) {
      return {
        kind: "unresolved",
        reason: `specifier escapes repo: ${specifier}`,
      };
    }
    const candidates = new Set<string>();
    if (allRepoFiles.has(rel)) candidates.add(rel);
    if (rel.endsWith(".js")) {
      const tsCandidate = `${rel.slice(0, -3)}.ts`;
      if (allRepoFiles.has(tsCandidate)) candidates.add(tsCandidate);
      const tsxCandidate = `${rel.slice(0, -3)}.tsx`;
      if (allRepoFiles.has(tsxCandidate)) candidates.add(tsxCandidate);
    } else if (rel.endsWith(".mjs")) {
      const mtsCandidate = `${rel.slice(0, -4)}.mts`;
      if (allRepoFiles.has(mtsCandidate)) candidates.add(mtsCandidate);
    } else if (rel.endsWith(".cjs")) {
      const ctsCandidate = `${rel.slice(0, -4)}.cts`;
      if (allRepoFiles.has(ctsCandidate)) candidates.add(ctsCandidate);
    } else if (rel.endsWith(".jsx")) {
      const tsxCandidate = `${rel.slice(0, -4)}.tsx`;
      if (allRepoFiles.has(tsxCandidate)) candidates.add(tsxCandidate);
    }
    if (candidates.size === 1) {
      return { kind: "file", target: [...candidates][0]! };
    }
    if (candidates.size > 1) {
      return {
        kind: "unresolved",
        reason: `ambiguous relative specifier: ${specifier}`,
      };
    }
    return {
      kind: "unresolved",
      reason: `unresolvable relative specifier: ${specifier}`,
    };
  }
  if (
    pkgMeta.packageName &&
    (specifier === pkgMeta.packageName ||
      specifier.startsWith(`${pkgMeta.packageName}/`))
  ) {
    return {
      kind: "unresolved",
      reason: `package self-reference: ${specifier}`,
    };
  }
  if (BUILTIN_SET.has(specifier)) {
    return { kind: "builtin", name: specifier };
  }
  const pkgRoot = extractPackageRoot(specifier);
  if (pkgMeta.externalPackages.has(pkgRoot)) {
    return { kind: "external", name: pkgRoot };
  }
  return {
    kind: "unresolved",
    reason: `unresolvable bare specifier: ${specifier}`,
  };
}

interface ParsedFileInfo {
  imports: Set<string>;
  builtins: Set<string>;
  unresolved: string[];
  referencedDocs: Set<string>;
}

function analyzeFile(
  file: string,
  source: string,
  root: string,
  allRepoFiles: ReadonlySet<string>,
  pkgMeta: PackageMeta,
  collectDocs: boolean,
): ParsedFileInfo {
  const imports = new Set<string>();
  const builtins = new Set<string>();
  const unresolved: string[] = [];
  const referencedDocs = new Set<string>();
  const sourceFile = ts.createSourceFile(
    file,
    source,
    ts.ScriptTarget.Latest,
    true,
  );

  const recordSpecifier = (specifier: string): void => {
    const resolved = resolveSpecifier(
      file,
      specifier,
      root,
      allRepoFiles,
      pkgMeta,
    );
    if (resolved.kind === "file") imports.add(resolved.target);
    else if (resolved.kind === "builtin") builtins.add(resolved.name);
    else if (resolved.kind === "unresolved") unresolved.push(resolved.reason);
  };

  const visit = (node: ts.Node): void => {
    if (
      collectDocs &&
      (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node))
    ) {
      const normalized = normalizePath(node.text);
      if (
        normalized.endsWith(".md") &&
        !normalized.startsWith("http://") &&
        !normalized.startsWith("https://")
      ) {
        referencedDocs.add(normalized);
      }
    }

    if (ts.isImportDeclaration(node)) {
      if (ts.isStringLiteralLike(node.moduleSpecifier)) {
        const spec = node.moduleSpecifier.text;
        recordSpecifier(spec);
        if (spec === "node:module" || spec === "module") {
          const bindings = node.importClause?.namedBindings;
          if (bindings && ts.isNamedImports(bindings)) {
            for (const element of bindings.elements) {
              const imported = (element.propertyName ?? element.name).text;
              if (imported === "createRequire") {
                unresolved.push(`createRequire import from ${spec}`);
              }
            }
          }
        }
      } else {
        unresolved.push("non-literal import specifier");
      }
    } else if (ts.isExportDeclaration(node)) {
      if (node.moduleSpecifier) {
        if (ts.isStringLiteralLike(node.moduleSpecifier)) {
          recordSpecifier(node.moduleSpecifier.text);
        } else {
          unresolved.push("non-literal export specifier");
        }
      }
    } else if (ts.isImportEqualsDeclaration(node)) {
      if (ts.isExternalModuleReference(node.moduleReference)) {
        const expr = node.moduleReference.expression;
        if (ts.isStringLiteralLike(expr)) {
          recordSpecifier(expr.text);
        } else {
          unresolved.push("non-literal import equals specifier");
        }
      }
    } else if (ts.isImportTypeNode(node)) {
      if (
        ts.isLiteralTypeNode(node.argument) &&
        ts.isStringLiteral(node.argument.literal)
      ) {
        recordSpecifier(node.argument.literal.text);
      } else {
        unresolved.push("non-literal import type specifier");
      }
    } else if (ts.isCallExpression(node)) {
      const expr = node.expression;
      if (expr.kind === ts.SyntaxKind.ImportKeyword) {
        if (
          node.arguments.length >= 1 &&
          ts.isStringLiteralLike(node.arguments[0]!)
        ) {
          recordSpecifier(node.arguments[0]!.text);
        } else {
          unresolved.push("non-literal dynamic import");
        }
      } else if (ts.isIdentifier(expr) && expr.text === "require") {
        if (
          node.arguments.length >= 1 &&
          ts.isStringLiteralLike(node.arguments[0]!)
        ) {
          recordSpecifier(node.arguments[0]!.text);
        } else {
          unresolved.push("non-literal require");
        }
      } else if (
        ts.isPropertyAccessExpression(expr) &&
        expr.name.text === "resolve" &&
        ts.isIdentifier(expr.expression) &&
        expr.expression.text === "require"
      ) {
        if (
          node.arguments.length >= 1 &&
          ts.isStringLiteralLike(node.arguments[0]!)
        ) {
          recordSpecifier(node.arguments[0]!.text);
        } else {
          unresolved.push("non-literal require.resolve");
        }
      } else if (
        (ts.isIdentifier(expr) && expr.text === "createRequire") ||
        (ts.isPropertyAccessExpression(expr) &&
          expr.name.text === "createRequire") ||
        (ts.isElementAccessExpression(expr) &&
          ts.isStringLiteralLike(expr.argumentExpression) &&
          expr.argumentExpression.text === "createRequire")
      ) {
        unresolved.push("createRequire call");
      }
    } else if (
      ts.isBindingElement(node) &&
      ts.isObjectBindingPattern(node.parent)
    ) {
      const key = node.propertyName ?? node.name;
      if (
        (ts.isIdentifier(key) || ts.isStringLiteralLike(key)) &&
        key.text === "createRequire"
      ) {
        unresolved.push("createRequire destructuring");
      }
    }

    ts.forEachChild(node, visit);
  };

  visit(sourceFile);
  return { imports, builtins, unresolved, referencedDocs };
}

function classifyBlackBoxTests(
  testFiles: ReadonlySet<string>,
  importsByFile: ReadonlyMap<string, ReadonlySet<string>>,
  builtinsByFile: ReadonlyMap<string, ReadonlySet<string>>,
): Set<string> {
  const blackBox = new Set<string>();
  for (const testFile of testFiles) {
    const directName = isDirectTestFile(testFile);
    if (!directName || isSpecialNativeOnlyTest(directName)) continue;
    let reachesSrc = false;
    let usesProcessOrHarness = false;
    const visited = new Set<string>([testFile]);
    const queue = [testFile];
    while (queue.length > 0) {
      const current = queue.shift()!;
      if (current.startsWith("src/")) reachesSrc = true;
      if (BLACK_BOX_MODULES.has(current)) usesProcessOrHarness = true;
      const builtins = builtinsByFile.get(current);
      if (builtins) {
        for (const builtin of builtins) {
          if (BLACK_BOX_BUILTINS.has(builtin)) usesProcessOrHarness = true;
        }
      }
      const deps = importsByFile.get(current);
      if (!deps) continue;
      for (const dep of deps) {
        if (!visited.has(dep)) {
          visited.add(dep);
          queue.push(dep);
        }
      }
    }
    if (usesProcessOrHarness || !reachesSrc) {
      blackBox.add(directName);
    }
  }
  return blackBox;
}

export function buildDependencyGraph(root: string): DependencyGraph {
  const pkgMeta = readPackageMeta(root);
  const allFilesList = walkRepoFiles(root, root);
  const allRepoFiles = new Set<string>(allFilesList);
  const codeFiles = allFilesList.filter((file) => CODE_FILE_RE.test(file));
  const testFiles = new Set<string>(
    allFilesList.filter((file) => TEST_FILE_RE.test(file)),
  );
  const unreachableTestFiles = [...testFiles]
    .filter((file) => !DIRECT_TS_TEST_RE.test(file))
    .sort();

  const importsByFile = new Map<string, Set<string>>();
  const importedBy = new Map<string, Set<string>>();
  const builtinsByFile = new Map<string, Set<string>>();
  const unresolvedByFile = new Map<string, string[]>();
  const referencedDocs = new Set<string>();

  for (const file of codeFiles) {
    const source = readFileSync(join(root, file), "utf8");
    const collectDocs =
      (file.startsWith("scripts/") || file.startsWith("tests/typescript/")) &&
      file !== "scripts/typescript/test-selective.ts" &&
      file !== "tests/typescript/test-selective.test.ts";
    const info = analyzeFile(
      file,
      source,
      root,
      allRepoFiles,
      pkgMeta,
      collectDocs,
    );
    importsByFile.set(file, info.imports);
    builtinsByFile.set(file, info.builtins);
    if (info.unresolved.length > 0) {
      unresolvedByFile.set(file, [...new Set(info.unresolved)].sort());
    }
    for (const doc of info.referencedDocs) referencedDocs.add(doc);
    for (const target of info.imports) {
      let dependents = importedBy.get(target);
      if (!dependents) {
        dependents = new Set<string>();
        importedBy.set(target, dependents);
      }
      dependents.add(file);
    }
  }

  const blackBoxTests = classifyBlackBoxTests(
    testFiles,
    importsByFile,
    builtinsByFile,
  );

  return {
    importsByFile,
    importedBy,
    builtinsByFile,
    unresolvedByFile,
    testFiles,
    unreachableTestFiles,
    blackBoxTests,
    referencedDocs,
    packagedFiles: pkgMeta.packagedFiles,
  };
}

function walkReverseDependents(
  startFile: string,
  graph: DependencyGraph,
): {
  visited: Set<string>;
  tests: Set<string>;
  unresolved: string[];
  specialTests: string[];
} {
  const visited = new Set<string>([startFile]);
  const queue = [startFile];
  const tests = new Set<string>();
  const unresolved: string[] = [];
  const specialTests: string[] = [];

  while (queue.length > 0) {
    const current = queue.shift()!;
    const problems = graph.unresolvedByFile.get(current);
    if (problems) {
      for (const problem of problems) {
        unresolved.push(`${current}: ${problem}`);
      }
    }
    if (graph.testFiles.has(current)) {
      const direct = isDirectTestFile(current);
      if (!direct || isSpecialNativeOnlyTest(direct)) {
        specialTests.push(current);
      } else {
        tests.add(direct);
      }
    }
    const parents = graph.importedBy.get(current);
    if (!parents) continue;
    for (const parent of parents) {
      if (!visited.has(parent)) {
        visited.add(parent);
        queue.push(parent);
      }
    }
  }

  return { visited, tests, unresolved, specialTests };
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
      runPackageContract: false,
      runSelfTest: false,
    };
  }

  const fallbackReasons: string[] = [];
  const selected = new Set<string>();
  let runPrimitiveProbe = false;
  let runArchitectureCheck = false;
  let runGenerateCheck = false;
  let runPackageContract = false;
  let sawCode = false;

  if (graph && graph.unreachableTestFiles.length > 0) {
    for (const file of graph.unreachableTestFiles) {
      fallbackReasons.push(`unreachable test file: ${file}`);
    }
  }

  const addSelectedTest = (name: string): void => {
    if (name === "native-filesystem") runPrimitiveProbe = true;
    else selected.add(name);
  };

  for (const file of unique) {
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

    if (NEVER_DOCS_ONLY_FILES.has(file)) {
      fallbackReasons.push(`protected file: ${file}`);
      continue;
    }

    if (graph && isPackagedPath(file, graph.packagedFiles)) {
      fallbackReasons.push(`packaged file: ${file}`);
      continue;
    }

    if (isTestHelperFile(file)) {
      fallbackReasons.push(`test helper: ${file}`);
      continue;
    }

    if (file.endsWith(".md")) {
      if (
        graph?.referencedDocs.has(file) ||
        (!graph && file === "docs/commands.md")
      ) {
        fallbackReasons.push(`referenced markdown file: ${file}`);
        continue;
      }
      continue;
    }

    if (file.startsWith("docs/")) {
      fallbackReasons.push(`non-markdown file under docs/: ${file}`);
      continue;
    }

    if (file.startsWith("src/")) {
      if (!fileExists(file)) {
        fallbackReasons.push(`deleted source file: ${file}`);
        continue;
      }
      if (!graph) {
        fallbackReasons.push(
          `missing dependency graph for source file: ${file}`,
        );
        continue;
      }
      sawCode = true;
      runArchitectureCheck = true;
      runGenerateCheck = true;
      runPackageContract = true;

      const walk = walkReverseDependents(file, graph);
      for (const reason of walk.unresolved) fallbackReasons.push(reason);
      for (const special of walk.specialTests) {
        fallbackReasons.push(`dependent special test: ${special}`);
      }
      for (const name of walk.tests) addSelectedTest(name);
      for (const name of graph.blackBoxTests) addSelectedTest(name);
      continue;
    }

    const directTest = isDirectTestFile(file);
    if (directTest) {
      if (!fileExists(file)) {
        fallbackReasons.push(`deleted test file: ${file}`);
        continue;
      }
      sawCode = true;
      addSelectedTest(directTest);
      if (graph) {
        const walk = walkReverseDependents(file, graph);
        for (const reason of walk.unresolved) fallbackReasons.push(reason);
        for (const special of walk.specialTests) {
          fallbackReasons.push(`dependent special test: ${special}`);
        }
        for (const name of walk.tests) addSelectedTest(name);
      }
      continue;
    }

    fallbackReasons.push(`unclassified file: ${file}`);
  }

  if (sawCode && graph) {
    for (const testFile of [...graph.testFiles].sort()) {
      const problems = graph.unresolvedByFile.get(testFile);
      if (problems) {
        for (const problem of problems) {
          fallbackReasons.push(`${testFile}: ${problem}`);
        }
      }
    }
  }

  if (fallbackReasons.length > 0) {
    return {
      mode: "full",
      reasons: [...new Set(fallbackReasons)],
      tests: [],
      timed: [],
      runPrimitiveProbe: false,
      runArchitectureCheck: false,
      runGenerateCheck: false,
      runPackageContract: false,
      runSelfTest: true,
    };
  }

  if (!sawCode) {
    return {
      mode: "docs-only",
      reasons: unique.map((file) => `docs: ${file}`),
      tests: [],
      timed: [],
      runPrimitiveProbe: false,
      runArchitectureCheck: false,
      runGenerateCheck: false,
      runPackageContract: false,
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
    runPackageContract,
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
        runPackageContract: false,
        runSelfTest: true,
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

  if (plan.mode === "full") {
    console.log(
      `test:selective: falling back to full suite (${plan.reasons.join("; ")})`,
    );
    if (dryRun) return;
    runChecked("pnpm", ["run", "verify"], root);
    return;
  }

  const summary = [
    ...plan.tests,
    ...plan.timed,
    ...(plan.runPrimitiveProbe ? ["native-filesystem"] : []),
    ...(plan.runPackageContract ? ["package-contract"] : []),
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

  if (plan.runPackageContract) {
    runChecked(
      process.execPath,
      [join(root, ".typescript-build/scripts/typescript/package-contract.js")],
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
