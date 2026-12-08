import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

interface Step {
  name: string;
  env: Record<string, string>;
  command: string[];
}

const isolated = ["node", "scripts/isolated-home.mjs", "corepack", "pnpm"];
const formatPathspec = [
  "package.json",
  "tsconfig.json",
  ":(glob)src/**/*.ts",
  "src/axi-credential.schema.json",
  "src/help.json",
  ":(glob)scripts/typescript/*.ts",
  ":(glob)tests/typescript/*.ts",
  ":(exclude)scripts/typescript/build-native.ts",
];

const plan: Step[] = [
  {
    name: "format",
    env: {},
    command: [...isolated, "exec", "prettier", "--write", "--"],
  },
  {
    name: "generate-if-formatted",
    env: {},
    command: [...isolated, "run", "generate"],
  },
  {
    name: "verify",
    env: { FALCON_NETNS_REQUIRED: "1" },
    command: [...isolated, "run", "verify"],
  },
];

function git(args: string[]): string[] {
  const result = spawnSync("git", args, { encoding: "utf8" });
  if (result.status !== 0) throw new Error(`git ${args.join(" ")} failed`);
  return result.stdout.split("\0").filter(Boolean);
}

function run(step: Step, extra: string[] = []): number {
  const [command, ...args] = [...step.command, ...extra];
  const result = spawnSync(command as string, args, {
    stdio: "inherit",
    env: { ...process.env, ...step.env },
  });
  return result.status ?? 1;
}

function digest(files: string[]): string {
  return createHash("sha256")
    .update(files.map((file) => readFileSync(file)).join("\0"))
    .digest("hex");
}

if (process.argv.includes("--dry-run")) {
  process.stdout.write(`${JSON.stringify(plan)}\n`);
} else {
  const [format, generate, verify] = plan as [Step, Step, Step];
  const base = (
    git(["merge-base", "HEAD", "refs/remotes/origin/main"])[0] ?? ""
  ).trim();
  const changed = [
    ...git([
      "diff",
      "--name-only",
      "-z",
      "--diff-filter=ACMR",
      base,
      "--",
      ...formatPathspec,
    ]),
    ...git([
      "ls-files",
      "--others",
      "--exclude-standard",
      "-z",
      "--",
      ...formatPathspec,
    ]),
  ];
  let status = 0;
  if (changed.length > 0) {
    const before = digest(changed);
    status = run(format, changed);
    if (status === 0 && digest(changed) !== before) status = run(generate);
  }
  if (status === 0) status = run(verify);
  process.exitCode = status;
}
