import { spawnSync } from "node:child_process";
import type { SpawnSyncReturns } from "node:child_process";
import { fileURLToPath } from "node:url";
import { resolve } from "node:path";
import { join } from "node:path";
import {
  appendFileSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  writeFileSync,
} from "node:fs";
import { relative } from "node:path";
import { tmpdir } from "node:os";
import ts from "typescript";
import { rtrCoverage } from "./rtr-coverage.js";
import { finalCoverage } from "./final-coverage.js";
import { runNodeInNetns } from "./netns.js";

const ignoredWalkDirs = new Set([".git", ".typescript-build", "node_modules"]);
const plainTestName = /^[a-z0-9._-]+$/;
const testsBuildDir = fileURLToPath(
  new URL("../../tests/typescript", import.meta.url),
);

export function resolveBuiltTestFile(name: string): string {
  return join(testsBuildDir, `${name}.test.js`);
}
const carriers = [
  ["S01", "s01"],
  ["S01", "s01-timing"],
  ["S02", "golden"],
  ["S02", "safety"],
  ["S02", "s02-s03"],
  ["S04", "s04-s05"],
  ["S06", "s06-s07"],
  ["S08", "s08-s10"],
  ["S08", "s08-s10-timing"],
] as const;
const s13NativeBuiltIn = [
  "s13",
  "s12",
  "raw",
  "identity-rule-create",
  "identity-rule-delete",
  "identity-traffic-exclusion-remove",
  "final-coverage",
  "install-packed",
] as const;
export const explicitHostedArtiumTests = new Set<string>([
  "s11-artium",
  "s13-artium",
]);
const alreadyCoveredNative = new Set<string>([
  ...carriers.map(([, name]) => name),
  "netns",
  "s11",
  "native-filesystem",
  ...s13NativeBuiltIn,
]);

const selectedTestFile = /^tests\/typescript\/[^/]+\.test\.ts$/;

const testShapedParts = new Set(["test", "spec", "node"]);

function isTestShaped(name: string): boolean {
  return name
    .split(".")
    .slice(1, -1)
    .some((part) => testShapedParts.has(part));
}

function walkTestFiles(root: string, directory: string): string[] {
  const found: string[] = [];
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (ignoredWalkDirs.has(entry.name)) continue;
      found.push(...walkTestFiles(root, join(directory, entry.name)));
    } else if (isTestShaped(entry.name)) {
      found.push(
        relative(root, join(directory, entry.name)).replaceAll("\\", "/"),
      );
    }
  }
  return found.sort();
}

export function discoverNativeTests(
  root: string,
  mapTestFile: (name: string) => string = (name) => name,
): {
  extra: string[];
  extraTimed: string[];
  unreachable: string[];
  unexpectedArtium: string[];
  invalidNames: string[];
} {
  const all = walkTestFiles(root, root);
  const unreachable = all.filter((file) => !selectedTestFile.test(file));
  const names = all
    .filter((file) => selectedTestFile.test(file))
    .map((file) =>
      file.replace(/^tests\/typescript\//, "").replace(/\.test\.ts$/, ""),
    );
  const invalidNames = names
    .filter((name) => !plainTestName.test(name))
    .map((name) => `tests/typescript/${name}.test.ts`)
    .sort();
  const validNames = names.filter((name) => plainTestName.test(name));
  const unexpectedArtium = validNames
    .filter(
      (name) =>
        name.endsWith("-artium") && !explicitHostedArtiumTests.has(name),
    )
    .map((name) => `tests/typescript/${name}.test.ts`)
    .sort();
  const discovered = validNames
    .filter(
      (name) =>
        !explicitHostedArtiumTests.has(name) &&
        !name.endsWith("-artium") &&
        !alreadyCoveredNative.has(name),
    )
    .sort();
  return {
    extra: discovered
      .filter((name) => !name.endsWith("-timing"))
      .map(mapTestFile),
    extraTimed: discovered
      .filter((name) => name.endsWith("-timing"))
      .map(mapTestFile),
    unreachable,
    unexpectedArtium,
    invalidNames,
  };
}

function moduleSpecifier(node: ts.Node): ts.Node | undefined {
  if (ts.isImportDeclaration(node) || ts.isExportDeclaration(node))
    return node.moduleSpecifier;
  if (
    ts.isCallExpression(node) &&
    (node.expression.kind === ts.SyntaxKind.ImportKeyword ||
      (ts.isIdentifier(node.expression) && node.expression.text === "require"))
  )
    return node.arguments[0];
  return undefined;
}

function isHarnessHookImport(node: ts.Node): boolean {
  if (!ts.isImportDeclaration(node)) return false;
  const clause = node.importClause;
  const bindings = clause?.namedBindings;
  if (!bindings || clause?.name || !ts.isNamedImports(bindings)) return false;
  const hooks = new Set(
    bindings.elements.map(
      ({ name, propertyName }) => (propertyName ?? name).text,
    ),
  );
  return (
    bindings.elements.length === 2 && hooks.has("before") && hooks.has("after")
  );
}

function readsClock(node: ts.Node): boolean {
  const access =
    ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node);
  const key = ts.isPropertyAccessExpression(node)
    ? node.name
    : ts.isElementAccessExpression(node)
      ? node.argumentExpression
      : ts.isBindingElement(node) && ts.isObjectBindingPattern(node.parent)
        ? (node.propertyName ?? node.name)
        : undefined;
  if (!key || (!ts.isIdentifier(key) && !ts.isStringLiteralLike(key)))
    return false;
  if (ts.isElementAccessExpression(node) && ts.isIdentifier(key)) return false;
  return (
    key.text === "elapsed" ||
    key.text === "time" ||
    key.text === "epoch" ||
    (key.text === "now" &&
      access &&
      ts.isIdentifier(node.expression) &&
      node.expression.text === "performance")
  );
}

export function findTestFileProblem(
  file: string,
  concurrent: boolean,
  harnessFile?: string,
): string | undefined {
  const text = readFileSync(file, "utf8");
  const source = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true);
  const timingProblem = "reads wall-clock time outside a serial -timing file";
  let hookImport = false;
  const inspect = (node: ts.Node): string | undefined => {
    const specifier = moduleSpecifier(node);
    if (specifier && ts.isStringLiteralLike(specifier)) {
      if (/(^|\/)[^/]+\.test\.js([?#].*)?$/.test(specifier.text))
        return "imports another test file";
      if (
        harnessFile &&
        file === harnessFile &&
        specifier.text === "node:test"
      ) {
        if (hookImport || !isHarnessHookImport(node))
          return "registers tests from the shared harness";
        hookImport = true;
      }
    }
    if (
      (ts.isPropertyAccessExpression(node) && node.name.text === "only") ||
      (ts.isElementAccessExpression(node) &&
        ts.isStringLiteralLike(node.argumentExpression) &&
        node.argumentExpression.text === "only") ||
      (ts.isPropertyAssignment(node) &&
        (ts.isIdentifier(node.name) || ts.isStringLiteralLike(node.name)) &&
        node.name.text === "only" &&
        node.initializer.kind === ts.SyntaxKind.TrueKeyword)
    )
      return "uses only to focus tests. Remove the only marker";
    if (concurrent && readsClock(node)) return timingProblem;
    return ts.forEachChild(node, inspect);
  };
  return (
    inspect(source) ??
    (harnessFile && file === harnessFile && !hookImport
      ? "registers tests from the shared harness"
      : concurrent &&
          /\.elapsed\b|performance\.now\(|\.time\b|\.epoch\b/.test(text)
        ? timingProblem
        : undefined)
  );
}

export function buildNodeTestArgs(
  files: readonly string[],
  serial: boolean,
  denied: boolean,
): string[] {
  return [
    ...(denied ? [process.execPath] : []),
    "--test",
    "--test-reporter=tap",
    ...(serial ? ["--test-concurrency=1"] : []),
    ...files,
  ];
}

function main(): void {
  const args = process.argv.slice(2);
  const selections = new Map<string, string>();
  for (let index = 0; index < args.length; index++) {
    const key = args[index]!;
    if (key === "--offline") selections.set(key, "true");
    else if (["--slice", "--paths"].includes(key) && args[index + 1])
      selections.set(key, args[++index]!);
    else {
      console.error(`Unknown selector ${key}`);
      process.exit(2);
    }
  }
  const paths = selections.get("--paths");
  const slice = selections.get("--slice") ?? "";
  if (
    ![
      "S01",
      "S02",
      "S03",
      "S04",
      "S05",
      "S06",
      "S07",
      "S08",
      "S09",
      "S10",
      "S11",
      "S12",
      "S13",
    ].includes(slice) ||
    selections.get("--offline") !== "true" ||
    !["native", "artium", "native,artium"].includes(paths ?? "")
  ) {
    console.error(
      "Required selectors: --slice S01|S02|S03|S04|S05|S06|S07|S08|S09|S10|S11|S12|S13 --paths native[,artium] --offline",
    );
    process.exit(2);
  }
  if (paths?.includes("artium") && !process.env.S01_ARTIUM_ROOT) {
    console.error(
      "Real local Artium fixture is required for the requested path",
    );
    process.exit(1);
  }
  const rtr = slice === "S11";
  const complete = slice === "S13";
  if (complete && paths === "artium") {
    console.error(
      "S13 hosted acceptance requires --paths native,artium to include its native prerequisites",
    );
    process.exit(2);
  }
  const evidence =
    process.env.S01_EVIDENCE_DIR ??
    mkdtempSync(join(tmpdir(), "falcon-s01-proof-"));
  mkdirSync(evidence, { recursive: true, mode: 0o700 });
  function reportFailure(
    check: string,
    result: Pick<ReturnType<typeof spawnSync>, "error" | "signal" | "status">,
  ): void {
    const detail =
      result.error?.message ??
      (result.signal ? `signal ${result.signal}` : `exit ${result.status}`);
    console.error(`${slice}: ${check} failed (${detail})`);
  }

  const installation = complete || slice === "S12";
  const netnsTier = !rtr && !installation;
  const testFile = resolveBuiltTestFile;
  const repoRoot = fileURLToPath(new URL("../../../", import.meta.url));
  const discoveredNative = complete
    ? discoverNativeTests(repoRoot, testFile)
    : {
        extra: [],
        extraTimed: [],
        unreachable: [],
        unexpectedArtium: [],
        invalidNames: [],
      };
  if (discoveredNative.unreachable.length > 0) {
    console.error(
      `${slice}: unreachable test file(s) outside tests/typescript/*.test.ts: ${discoveredNative.unreachable.join(", ")}`,
    );
    process.exit(1);
  }
  if (discoveredNative.invalidNames.length > 0) {
    console.error(
      `${slice}: invalid test filename(s) (must match [a-z0-9._-]): ${discoveredNative.invalidNames.join(", ")}`,
    );
    process.exit(1);
  }
  if (discoveredNative.unexpectedArtium.length > 0) {
    console.error(
      `${slice}: unlisted -artium test file(s) not in the explicit hosted list (${[...explicitHostedArtiumTests].join(", ")}): ${discoveredNative.unexpectedArtium.join(", ")}`,
    );
    process.exit(1);
  }
  const deliveries = paths!.split(",").map((path) => {
    const native = path === "native";
    const serialPrimary = rtr && !native;
    const suite = complete
      ? [
          "s13",
          "s12",
          ...(native
            ? [
                "raw",
                "identity-rule-create",
                "identity-rule-delete",
                "identity-traffic-exclusion-remove",
              ]
            : []),
          "final-coverage",
          "install-packed",
        ]
      : installation
        ? ["s12"]
        : rtr
          ? [native ? "s11" : "s11-artium"]
          : carriers
              .filter(
                ([from, name]) =>
                  from <= slice && (native || name !== "golden"),
              )
              .map(([, name]) => name);
    return {
      path,
      serialPrimary,
      tests: suite.filter((name) => !name.endsWith("-timing")).map(testFile),
      timed: [
        ...suite.filter((name) => name.endsWith("-timing")).map(testFile),
        ...(complete && !native ? [testFile("s13-artium")] : []),
      ],
      extra: complete && native ? discoveredNative.extra : [],
      extraTimed: complete && native ? discoveredNative.extraTimed : [],
      netns: netnsTier && native ? testFile("netns") : undefined,
      primitive: rtr && native ? testFile("native-filesystem") : undefined,
    };
  });
  const harness = fileURLToPath(
    new URL("../../tests/typescript/harness.js", import.meta.url),
  );
  function checkTestFile(file: string, concurrent: boolean): void {
    const problem = findTestFileProblem(file, concurrent, harness);
    if (problem) {
      console.error(`${slice}: ${file} ${problem}`);
      process.exit(1);
    }
  }
  checkTestFile(harness, false);
  for (const {
    tests,
    timed,
    extra,
    extraTimed,
    serialPrimary,
    netns,
    primitive,
  } of deliveries) {
    for (const file of tests) checkTestFile(file, !serialPrimary);
    for (const file of timed) checkTestFile(file, false);
    for (const file of extra) checkTestFile(file, true);
    for (const file of extraTimed) checkTestFile(file, false);
    if (netns) checkTestFile(netns, false);
    if (primitive) checkTestFile(primitive, true);
  }
  if (complete) {
    for (const [script, ...arguments_] of [
      ["generate.js", "--check"],
      ["architecture.js"],
      ["coverage.js", "--strict"],
    ] as const) {
      const result = spawnSync(
        process.execPath,
        [fileURLToPath(new URL(`./${script}`, import.meta.url)), ...arguments_],
        { stdio: "inherit" },
      );
      if (result.status !== 0) {
        reportFailure(script, result);
        process.exit(result.status ?? 1);
      }
    }
    for (const prerequisite of ["S10", "S11"]) {
      const result = spawnSync(
        process.execPath,
        [
          fileURLToPath(import.meta.url),
          "--slice",
          prerequisite,
          "--paths",
          paths!,
          "--offline",
        ],
        {
          stdio: "inherit",
          env: {
            ...process.env,
            S01_EVIDENCE_DIR: join(evidence, prerequisite),
          },
        },
      );
      if (result.status !== 0) {
        reportFailure(`${prerequisite} prerequisite`, result);
        process.exit(result.status ?? 1);
      }
    }
  }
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
      fileURLToPath(
        new URL("../../../tests/typescript/network-deny.c", import.meta.url),
      ),
    ],
    { stdio: "inherit" },
  );
  if (compile.status !== 0) {
    reportFailure("/usr/bin/gcc network-deny build", compile);
    process.exit(1);
  }
  const results: Record<string, unknown>[] = [];
  function recordTap(
    name: string,
    result: SpawnSyncReturns<string>,
    strict = true,
  ): boolean {
    process.stdout.write(result.stdout ?? "");
    process.stderr.write(result.stderr ?? "");
    const count = (field: string): number =>
      Number(
        new RegExp(`^# ${field} (\\d+)$`, "m").exec(result.stdout ?? "")?.[1] ??
          0,
      );
    const expected = count("tests");
    results.push({
      path: name,
      expected,
      executed: count("pass") + count("fail"),
      passed: count("pass"),
      failed: count("fail"),
      skipped: count("skipped"),
      pending: count("todo") + count("cancelled"),
      exit: result.status,
    });
    writeFileSync(join(evidence, `${name}.tap`), result.stdout ?? "", {
      mode: 0o600,
    });
    const focused = result.stdout?.includes(
      "'only' and 'runOnly' require the --test-only",
    );
    if (
      !focused &&
      result.status === 0 &&
      expected !== 0 &&
      count("fail") === 0 &&
      count("todo") === 0 &&
      count("cancelled") === 0 &&
      count("pass") + count("skipped") === expected &&
      (!strict || count("skipped") === 0)
    )
      return true;
    if (focused) console.error(`${slice}: ${name} remove only or runOnly`);
    else if (result.status === 0)
      console.error(`${slice}: ${name} TAP validation failed (invalid totals)`);
    else reportFailure(`${name} TAP tests`, result);
    process.exitCode = result.status || 1;
    return false;
  }
  for (const { path, tests, timed, extra, extraTimed, netns } of deliveries) {
    const denied = path === "native";
    let primitives = "";
    if (denied && rtr) {
      const probe = spawnSync(
        process.execPath,
        [
          fileURLToPath(new URL("./primitive-probe.js", import.meta.url)),
          "--slice",
          "S01",
          "--paths",
          "native",
          "--offline",
        ],
        { encoding: "utf8" },
      );
      if (!recordTap("native-primitives", probe)) break;
      primitives = probe.stdout;
    }
    const nodeTest = (
      files: string[],
      serial: boolean,
    ): SpawnSyncReturns<string> =>
      spawnSync(
        denied ? deny : process.execPath,
        buildNodeTestArgs(files, serial, denied),
        {
          cwd: resolve("."),
          encoding: "utf8",
          env: {
            ...process.env,
            S01_ACTIVE_PATH: path,
            S01_EVIDENCE_DIR: evidence,
            S11_SOCKET_DELIVERY: "1",
            S11_DENY_LAUNCHER: deny,
          },
        },
      );
    const result = nodeTest(tests, false);
    if (!recordTap(path, result, path === "native")) break;
    if (timed.length) {
      const timing = nodeTest(timed, true);
      appendFileSync(join(evidence, `${path}.tap`), timing.stdout ?? "");
      if (!recordTap(`${path}-timing`, timing, path === "native")) break;
    }
    if (extra.length) {
      const extraResult = nodeTest(extra, false);
      if (!recordTap(`${path}-discovered`, extraResult)) break;
    }
    if (extraTimed.length) {
      const extraTiming = nodeTest(extraTimed, true);
      if (!recordTap(`${path}-discovered-timing`, extraTiming)) break;
    }
    if (netns) {
      const tier = runNodeInNetns(["--test", "--test-reporter=tap", netns], {
        S01_ACTIVE_PATH: path,
      });
      if ("unavailable" in tier) {
        if (process.env.FALCON_NETNS_REQUIRED === "1") {
          console.error(
            `${slice}: netns tier failed (required but unavailable: ${tier.unavailable})`,
          );
          process.exitCode = 1;
          break;
        }
        console.error(
          `${slice}: netns tier skipped (no loopback-only network namespace: ${tier.unavailable})`,
        );
        results.push({ path: `${path}-netns`, skipped: tier.unavailable });
      } else {
        console.error(`${slice}: netns tier running under ${tier.mechanism}`);
        if (!recordTap(`${path}-netns`, tier.result)) break;
      }
    }
    if (rtr) {
      writeFileSync(
        join(evidence, `${path}-coverage.json`),
        JSON.stringify(
          rtrCoverage(path, result.stdout ?? "", primitives),
          null,
          2,
        ) + "\n",
        { mode: 0o600 },
      );
    } else if (complete) {
      writeFileSync(
        join(evidence, `${path}-coverage.json`),
        JSON.stringify(finalCoverage(path, evidence), null, 2) + "\n",
        { mode: 0o600 },
      );
    } else if (!installation && slice !== "S01") {
      const coverage = spawnSync(
        process.execPath,
        [
          fileURLToPath(new URL("./coverage.js", import.meta.url)),
          "--strict",
          "--evidence",
          evidence,
          "--path",
          path,
          "--slice",
          slice,
        ],
        { cwd: resolve("."), encoding: "utf8" },
      );
      process.stdout.write(coverage.stdout ?? "");
      process.stderr.write(coverage.stderr ?? "");
      if (coverage.status !== 0) {
        reportFailure(`${path} coverage.js`, coverage);
        process.exitCode = coverage.status ?? 1;
        break;
      }
    }
  }
  writeFileSync(
    join(evidence, "result.json"),
    JSON.stringify(
      {
        slice,
        command: process.argv,
        results,
        nativeWindows: "pending",
        primitiveProof: rtr
          ? "compiled gate repeated with native S11 lifecycle"
          : "separate compiled gate: npm run probe:primitive",
      },
      null,
      2,
    ) + "\n",
    { mode: 0o600 },
  );
  console.log(`evidence: ${evidence}`);
}

const isMain =
  process.argv[1] !== undefined &&
  resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMain) main();
