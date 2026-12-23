import {
  readFileSync,
  readdirSync,
  mkdirSync,
  writeFileSync,
  unlinkSync,
} from "node:fs";
import { createHash } from "node:crypto";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import {
  commands,
  valueFlags,
  boolFlags,
  DESCRIPTION,
} from "../../src/metadata.js";
import { HOME_GUIDANCE } from "../../src/skill.js";
import { commandEffectsDocument } from "../../src/command-effects.js";
import {
  operation,
  RTR_COMMAND_SCOPES,
} from "../../src/transport/operations.js";
import documents from "../../src/transport/documents.json" with { type: "json" };
import help from "../../src/help.json" with { type: "json" };
import searchHelp from "../../src/search-help.json" with { type: "json" };

const root = fileURLToPath(new URL("../../../", import.meta.url));
const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8")) as {
  description: string;
};
if (pkg.description !== DESCRIPTION)
  throw new Error("Package description differs from the CLI description");
const args = process.argv.slice(2);
const referenceOut =
  args[0] === "--reference-out" && args.length === 2 ? args[1] : undefined;
const check = referenceOut ? [] : args;
if (check.length > 1 || (check.length === 1 && check[0] !== "--check"))
  throw new Error("Expected --check, --reference-out <file> or no arguments");
const npmCommand = "npx -y @knowttl/falcon-axi";
const npmExamples = (text: string): string =>
  text.replaceAll("uvx falcon-axi", npmCommand);
const main = npmExamples(
  readFileSync(
    join(root, "scripts/typescript/skill-template.md"),
    "utf8",
  ).replace(
    "{{home_guidance}}",
    HOME_GUIDANCE.map(
      (line) => `- ${line.replaceAll("`falcon-axi", "`uvx falcon-axi")}`,
    ).join("\n"),
  ),
);
const expected = new Map<string, string>([
  ["skills/falcon-axi/SKILL.md", main],
  [
    "skills/falcon-axi/references/agent-guide.md",
    npmExamples(
      readFileSync(join(root, "scripts/typescript/agent-guide.md"), "utf8"),
    ),
  ],
]);
const commandHelp: Record<string, string> = { ...help, ...searchHelp };
for (const command of commands) {
  const text = commandHelp[command.name];
  if (!text) throw new Error(`No command help for ${command.name}`);
  expected.set(
    `skills/falcon-axi/references/${command.name.replaceAll(" ", "-")}.md`,
    `# ${command.name}\n\n${command.summary.trim()}\n\n\`\`\`text\n${text.replaceAll("falcon-axi", npmCommand)}\n\`\`\`\n`,
  );
}
const referencePath = "docs/commands.md";
const commandRow = (name: string, summary: string): string => {
  let description = summary.trim().slice(name.length).trim();
  let label = name;
  const argument = /^(<[^>]+>)\s+/.exec(description);
  if (argument) {
    label += ` ${argument[1]}`;
    description = description.slice(argument[0].length);
  }
  return `| \`${label}\` | ${description.replace(" (N4)", "").replaceAll("|", "\\|")} |`;
};
const scopeGroups = new Map<string, string[]>();
for (const spec of commands)
  for (const scope of new Set([
    ...spec.operations.flatMap((id) => operation(id).scopes),
    ...([
      "identity list",
      "identity show",
      "identity timeline",
      "identity assessment",
    ].includes(spec.name)
      ? documents[
          (spec.name === "identity list"
            ? "identity_list"
            : spec.name.replace(" ", "_")) as keyof typeof documents
        ].readScopes
      : []),
  ])) {
    const names = scopeGroups.get(scope) ?? [];
    names.push(spec.name);
    scopeGroups.set(scope, names);
  }
const scopeRow = ([scope, names]: [string, string[]]): string =>
  `| \`${scope}\` | ${names.join(", ")} | ${names.every((name) => /^(policy|exclusion) /.test(name)) ? "selected --type" : RTR_COMMAND_SCOPES.has(scope) ? "selected --command" : "yes"} |`;
const reference =
  [
    "# Command reference",
    "",
    "[Commands](#commands) • [API client permissions](#api-client-permissions) • [Pagination and walks](#pagination-and-walks) • [Per-command help](#detection-summary)",
    "",
    "Seeded from the Python command reference and updated by `pnpm run generate`.",
    "Run `falcon-axi --help` for global flags; run a command with `--help` for its reference.",
    "Run `falcon-axi` without arguments for recent detections and severity counts.",
    "",
    "## Commands",
    "",
    "This generated table is the authoritative list of shipped commands.",
    "Names omit the `falcon-axi` prefix; positional arguments stay inside code spans.",
    "",
    "<!-- commands:start -->",
    "| Command | Purpose |",
    "| --- | --- |",
    ...commands.map((command) => commandRow(command.name, command.summary)),
    "<!-- commands:end -->",
    "",
    "## API client permissions",
    "",
    "Create a client under **Support and resources > API clients and keys** in Falcon.",
    "Grant only the scopes needed for the commands you use and the policy or exclusion type you select.",
    "Product licensing also controls availability.",
    "Missing permissions produce `SCOPE_DENIED`; leaving unused scopes ungranted is supported.",
    "Run `falcon-axi scopes` to inspect the matrix offline.",
    "",
    "<!-- permissions:start -->",
    "| Scope | Commands | Requirement |",
    "| --- | --- | --- |",
    ...[...scopeGroups].map(scopeRow),
    "<!-- permissions:end -->",
    "",
    "## Pagination and walks",
    "",
    "One invocation reads one page by default.",
    "Use `--limit N` where supported, then pass the emitted `continuation_cursor` as `--cursor <token>`.",
    "Preserve the query and credential context; cursors cannot move between queries or tenants.",
    "",
    "Detection, host, account, and vulnerability lists support `--all --max-rows N` with a default cap of 1000.",
    "An incomplete walk keeps its rows, exits successfully, and prints `partial: true` with a `stop_reason`.",
    "Detection walks stop at 10000 query rows; host walks stop at 9999.",
    "Narrow the filter at these boundaries; a cursor is emitted only if the next page is reachable.",
    "Run the selected list with `--help` for its limits.",
    "",
    "NG-SIEM jobs have no `--cursor` or `--limit` flags.",
    "Bound results in CQL, for example with `head(200)`, then poll with `search status <id>`.",
    "Cancel unfinished jobs with `search stop <id>`.",
    "For validation failures and HTTP 400 rejections, follow the diagnostic fix hints.",
    "Review completed-job warnings and `parsed_query` before relying on results.",
    "`search start --wait` advises when the normalized filter differs from the submitted query.",
    ...commands.flatMap((command) => [
      "",
      `## ${command.name}`,
      "",
      "```text",
      commandHelp[command.name]!,
      "```",
    ]),
  ].join("\n") + "\n";
if (referenceOut) {
  writeFileSync(referenceOut, reference);
  process.exit(0);
}
expected.set(referencePath, reference);
const hash = (text: string | Buffer): string =>
  createHash("sha256").update(text).digest("hex");
const catalog = {
  version: 1,
  executable: ".typescript-build/src/bin.js",
  hook: ".typescript-build/src/hook.js",
  schema: {
    path: ".typescript-build/src/axi-credential.schema.json",
    sha256: hash(
      readFileSync(
        join(root, ".typescript-build/src/axi-credential.schema.json"),
      ),
    ),
  },
  parser: {
    path: ".typescript-build/src/parser.js",
    sha256: hash(readFileSync(join(root, ".typescript-build/src/parser.js"))),
  },
  skill: { path: "skills/falcon-axi/SKILL.md", sha256: hash(main) },
  globalFlags: [...boolFlags, ...valueFlags].map((flag) => flag.slice(2)),
  commands: commands.map((command) => ({
    command: command.name,
    flags: Object.fromEntries([
      ...boolFlags.map((flag) => [flag.slice(2), "boolean"]),
      ...valueFlags.map((flag) => [flag.slice(2), "value"]),
      ...command.booleans.map((flag) => [flag, "boolean"]),
      ...command.values.map((flag) => [flag, "value"]),
    ]),
  })),
};
expected.set(
  "artium-invocations.json",
  JSON.stringify(catalog, null, 2) + "\n",
);
expected.set(
  "command-effects.json",
  JSON.stringify(commandEffectsDocument(), null, 2) + "\n",
);
const references = readdirSync(join(root, "skills/falcon-axi/references"));
for (const name of references)
  if (!expected.has(`skills/falcon-axi/references/${name}`)) {
    if (check.length) throw new Error(`Extra skill reference: ${name}`);
    unlinkSync(join(root, "skills/falcon-axi/references", name));
  }
for (const [path, content] of expected) {
  const destination = join(root, path);
  if (check.length) {
    if (readFileSync(destination, "utf8") !== content)
      throw new Error(`Generated content is stale: ${path}`);
  } else {
    mkdirSync(dirname(destination), { recursive: true });
    writeFileSync(destination, content);
  }
}
console.log(
  `Generated skill and command catalog ${check.length ? "are current" : "updated"}`,
);
