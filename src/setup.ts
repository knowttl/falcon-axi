import { readFile, writeFile, mkdir } from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { isDeepStrictEqual } from "node:util";
import { CliError, object } from "./core.js";
import {
  durableInstallation,
  executableCommand,
  shellArgument,
} from "./executable.js";

const marker = "falcon-axi-session";
const pluginMarker = `// Managed by ${marker}\n`;
const invalid = (): CliError =>
  new CliError(
    "CONFIG_INVALID",
    "cannot install hooks; check agent configuration syntax and file permissions",
    ["Repair the local agent configuration, then run `falcon-axi setup hooks`"],
  );

async function text(path: string): Promise<string | undefined> {
  try {
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(
      await readFile(path),
    );
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return undefined;
    throw error;
  }
}

function jsonHook(previous: string, command: string): string {
  const document: unknown = previous ? JSON.parse(previous) : {};
  if (!object(document)) throw invalid();
  const hooks = Object.hasOwn(document, "hooks") ? document.hooks : {};
  if (!object(hooks)) throw invalid();
  const sessions = Object.hasOwn(hooks, "SessionStart")
    ? hooks.SessionStart
    : [];
  if (!Array.isArray(sessions)) throw invalid();
  const wanted = { type: "command", command, timeout: 10 };
  let managed = false;
  const result: Record<string, unknown>[] = [];
  for (const entry of sessions) {
    if (!object(entry) || !Array.isArray(entry.hooks)) throw invalid();
    const remaining: Record<string, unknown>[] = [];
    for (const hook of entry.hooks) {
      if (!object(hook)) throw invalid();
      if (String(hook.command ?? "").includes(marker)) {
        if (!managed) remaining.push(wanted);
        managed = true;
      } else remaining.push(hook);
    }
    if (remaining.length) result.push({ ...entry, hooks: remaining });
  }
  if (!managed) result.push({ matcher: "", hooks: [wanted] });
  hooks.SessionStart = result;
  document.hooks = hooks;
  return previous && isDeepStrictEqual(JSON.parse(previous), document)
    ? previous
    : JSON.stringify(document, null, 2) + "\n";
}

function plugin(command: string[]): string {
  return (
    pluginMarker +
    `import { execFile } from "node:child_process";
export const FalconAxi = async ({ directory }) => ({
  "experimental.chat.system.transform": async (_input, output) => {
    const text = await new Promise((resolve) => {
      execFile(${JSON.stringify(command[0])}, ${JSON.stringify(command.slice(1))}, { cwd: directory, timeout: 10000 }, (error, stdout) => {
        resolve(error ? "falcon-axi: local status unavailable; run falcon-axi setup" : stdout.trim());
      });
    });
    if (text) output.system.push(text);
  },
});
`
  );
}

export async function installHooks(): Promise<Record<string, unknown>> {
  try {
    const binary = executableCommand(true);
    durableInstallation();
    const command = `${binary.map(shellArgument).join(" ")} # ${marker}`;
    const home = process.env.HOME || homedir();
    const paths = [
      join(home, ".claude/settings.json"),
      join(home, ".codex/hooks.json"),
      join(home, ".config/opencode/plugins/axi-falcon-axi.js"),
    ];
    const old = await Promise.all(paths.map(text));
    if (old[2] !== undefined && !old[2].startsWith(pluginMarker))
      throw invalid();
    // Prepare all three documents before writing any configuration.
    const updates = [
      jsonHook(old[0] ?? "", command),
      jsonHook(old[1] ?? "", command),
      plugin(binary),
    ];
    const changed = updates.map((content, index) => content !== old[index]);
    for (const [index, path] of paths.entries()) {
      if (!changed[index]) continue;
      await mkdir(dirname(path), { recursive: true });
      await writeFile(path, updates[index]!);
    }
    return {
      hooks: {
        status: changed.some(Boolean) ? "installed" : "unchanged",
        claude: changed[0] ? "updated" : "unchanged",
        codex: changed[1] ? "updated" : "unchanged",
        opencode: changed[2] ? "updated" : "unchanged",
      },
    };
  } catch (error) {
    if (error instanceof CliError) throw error;
    throw invalid();
  }
}
