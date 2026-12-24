import { CliError, object } from "./core.js";

export const RTR_COMMANDS = Object.freeze([
  "cat",
  "cd",
  "csrutil",
  "env",
  "eventlog",
  "filehash",
  "getsid",
  "ifconfig",
  "ipconfig",
  "ls",
  "mount",
  "netstat",
  "ps",
  "reg query",
  "users",
]);
export const RTR_HOST_FILE_COMMANDS = Object.freeze([
  "eventlog backup",
  "eventlog export",
]);
export const RTR_RESPONDER_COMMANDS = Object.freeze([
  "cp",
  "encrypt",
  "get",
  "kill",
  "map",
  "memdump",
  "mkdir",
  "mv",
  "reg delete",
  "reg load",
  "reg set",
  "reg unload",
  "restart",
  "rm",
  "runscript",
  "shutdown",
  "tar",
  "umount",
  "unmap",
  "update history",
  "update install",
  "update list",
  "update query",
  "xmemdump",
  "zip",
]);
export const RTR_ADMIN_COMMANDS = Object.freeze([
  "cswindiag",
  "falconscript",
  "put",
  "put-and-run",
  "run",
]);
export const RTR_ALL_COMMANDS = Object.freeze([
  ...RTR_COMMANDS,
  ...RTR_HOST_FILE_COMMANDS,
  ...RTR_RESPONDER_COMMANDS,
  ...RTR_ADMIN_COMMANDS,
]);
export type RtrTier = "read" | "responder" | "admin";
export interface RtrCommand {
  readonly name: string;
  readonly base: string;
  readonly tier: RtrTier;
  readonly effect: "read" | "write";
  readonly execute: string;
  readonly status: string;
}
const TIERS: Readonly<
  Record<RtrTier, { readonly execute: string; readonly status: string }>
> = Object.freeze({
  read: { execute: "RTR_ExecuteCommand", status: "RTR_CheckCommandStatus" },
  responder: {
    execute: "RTR_ExecuteActiveResponderCommand",
    status: "RTR_CheckActiveResponderCommandStatus",
  },
  admin: {
    execute: "RTR_ExecuteAdminCommand",
    status: "RTR_CheckAdminCommandStatus",
  },
});
const SUBCOMMAND_FAMILIES = Object.freeze(["eventlog", "reg", "update"]);
export function rtrCommand(name: string): RtrCommand {
  const tier: RtrTier =
    RTR_COMMANDS.includes(name) || RTR_HOST_FILE_COMMANDS.includes(name)
      ? "read"
      : RTR_RESPONDER_COMMANDS.includes(name)
        ? "responder"
        : "admin";
  return {
    name,
    base: name.split(" ", 1)[0]!,
    tier,
    effect: RTR_COMMANDS.includes(name) ? "read" : "write",
    ...TIERS[tier],
  };
}
export interface RtrPolicy {
  readonly enabled: boolean;
  readonly commands: readonly string[];
  /** rtr.enabled true without rtr.commands allows only the read commands. */
  readonly readsOnly?: boolean;
}
// A hosted run accepts only the commands of release 1.4.0.
const acceptedCommands = (): readonly string[] =>
  hosted() ? RTR_COMMANDS : RTR_ALL_COMMANDS;
// No rtr setting lets the API client's RTR scopes decide. A hosted run keeps execution off until the profile enables it.
// rtr.enabled true without rtr.commands keeps the read commands it allowed before, so existing profiles keep their meaning.
export function rtrPolicy(value: unknown): RtrPolicy {
  const accepted = acceptedCommands();
  if (value === undefined) return { enabled: !hosted(), commands: accepted };
  if (
    !object(value) ||
    (value.enabled !== undefined && typeof value.enabled !== "boolean") ||
    Object.keys(value).some((key) => !["enabled", "commands"].includes(key)) ||
    (value.commands !== undefined &&
      (!Array.isArray(value.commands) ||
        value.commands.some(
          (item: unknown) =>
            typeof item !== "string" || !accepted.includes(item),
        )))
  )
    throw new CliError(
      "CONFIG_INVALID",
      "rtr accepts an optional boolean enabled and an optional commands subset",
    );
  return {
    enabled: (value.enabled as boolean | undefined) ?? !hosted(),
    readsOnly: value.commands === undefined && value.enabled === true,
    commands:
      value.commands !== undefined
        ? [...new Set(value.commands as string[])]
        : value.enabled === true
          ? RTR_COMMANDS
          : accepted,
  };
}
// Artium sets FALCON_AXI_HOSTED=1 on every start path. A hosted run keeps the opt-in rules of release 1.4.0.
export function hosted(): boolean {
  const value = process.env.FALCON_AXI_HOSTED || "false";
  if (!/^(true|false|1|0)$/i.test(value))
    throw new CliError(
      "CONFIG_INVALID",
      "FALCON_AXI_HOSTED must be 1, true, 0 or false",
    );
  return /^(true|1)$/i.test(value);
}
export interface WriteSettings {
  readonly channel?: "environment" | "file";
  readonly writes?: {
    readonly allowWrites?: boolean;
    readonly operations?: readonly string[];
  };
}
/** Why the selected profile refuses a write operation, or undefined when the API client's scopes decide. */
export function writeRefusal(
  credential: WriteSettings,
  operation: string,
  passthrough = false,
): string | undefined {
  const writes = credential.writes;
  if (hosted()) {
    if (passthrough) return undefined;
    return credential.channel === "file" &&
      writes?.allowWrites === true &&
      writes.operations?.includes(operation)
      ? undefined
      : `A hosted run needs writes.allowWrites true and "${operation}" in writes.operations on the selected file profile`;
  }
  if (writes?.allowWrites === false)
    return `writes.allowWrites is false on the selected profile and refuses "${operation}". Remove it or set it to true`;
  if (writes?.operations && !writes.operations.includes(operation))
    return `writes.operations restricts the selected profile. Add "${operation}" to it or remove the list`;
  return undefined;
}
export function gateWrite(
  credential: WriteSettings,
  operation: string,
  subject: string,
  passthrough = false,
): void {
  const refusal = writeRefusal(credential, operation, passthrough);
  if (refusal)
    throw new CliError(
      "READ_ONLY_VIOLATION",
      `the selected profile refuses ${subject}`,
      [refusal],
    );
}
export function readOnly(): boolean {
  const value = process.env.FALCON_AXI_READ_ONLY ?? "false";
  if (!/^(true|false|1|0)$/i.test(value))
    throw new CliError(
      "CONFIG_INVALID",
      "FALCON_AXI_READ_ONLY must be 1, true, 0 or false",
    );
  return /^(true|1)$/i.test(value);
}
export function commandTokens(command: string): string[] {
  const tokens: string[] = [];
  let index = 0;
  while (index < command.length) {
    if (command[index] === " ") {
      index++;
      continue;
    }
    const start = index;
    if (["'", '"'].includes(command[index]!)) {
      const quote = command[index++]!;
      while (index < command.length && command[index] !== quote) index++;
      if (index === command.length)
        throw new CliError(
          "VALIDATION_ERROR",
          "RTR command has unmatched quotes",
        );
      index++;
    } else while (index < command.length && command[index] !== " ") index++;
    tokens.push(command.slice(start, index));
  }
  return tokens;
}
function refuseShellSyntax(command: string, tokens: readonly string[]): void {
  if (/[;|&<>`$]/.test(command))
    throw new CliError(
      "VALIDATION_ERROR",
      "RTR requires one command without shell syntax or control characters",
    );
  if (
    tokens.some(
      (token) =>
        /[()]/.test(token) &&
        !(["'", '"'].includes(token[0]!) && token.at(-1) === token[0]),
    )
  )
    throw new CliError(
      "VALIDATION_ERROR",
      "RTR parentheses require a quoted data argument",
    );
}
/** Parses the command of an invocation, and again of the grant that is sent. */
export function parseRtr(
  command: string,
  allowed: readonly string[],
  readsOnly = false,
): RtrCommand {
  const accepted = acceptedCommands();
  if (allowed.some((name) => !accepted.includes(name)))
    throw new CliError(
      "CONFIG_INVALID",
      "RTR command restriction cannot widen the standard set",
    );
  if (
    !command ||
    Buffer.byteLength(command) > 4096 ||
    /[\x00-\x1f\x7f\u0085\u2028\u2029]/.test(command)
  )
    throw new CliError(
      "VALIDATION_ERROR",
      "RTR requires one command without control characters",
    );
  const tokens = commandTokens(command);
  if (!tokens.length)
    throw new CliError("VALIDATION_ERROR", "RTR command is empty");
  if (hosted()) refuseShellSyntax(command, tokens);
  const name =
    SUBCOMMAND_FAMILIES.includes(tokens[0]!) &&
    RTR_ALL_COMMANDS.includes(`${tokens[0]} ${tokens[1] ?? ""}`)
      ? `${tokens[0]} ${tokens[1]}`
      : tokens[0] === "eventlog" && ["view", "list"].includes(tokens[1] ?? "")
        ? "eventlog"
        : tokens[0]!;
  if (!RTR_ALL_COMMANDS.includes(name) && /[;|&<>`$()]/.test(tokens[0]!))
    throw new CliError(
      "VALIDATION_ERROR",
      "RTR requires one command without shell syntax or control characters",
    );
  if (
    !RTR_ALL_COMMANDS.includes(name) ||
    (SUBCOMMAND_FAMILIES.includes(name) && name !== "eventlog") ||
    (name === "eventlog" && !["view", "list"].includes(tokens[1] ?? ""))
  )
    throw new CliError(
      "READ_ONLY_VIOLATION",
      "RTR command is outside the commands Falcon's command API accepts",
      [
        "Run `falcon-axi rtr run --help` for the accepted commands and their subcommands",
      ],
    );
  const parsed = rtrCommand(name);
  if (parsed.effect === "read") refuseShellSyntax(command, tokens);
  if (!allowed.includes(name) && hosted())
    throw new CliError(
      "READ_ONLY_VIOLATION",
      "RTR command is outside the effective read-only command set",
    );
  if (!allowed.includes(name) && readsOnly)
    throw new CliError(
      "READ_ONLY_VIOLATION",
      "RTR command is not a read command, and rtr.enabled true without rtr.commands allows only the read commands",
      [
        "Add an rtr.commands list that names the command to the selected profile, or remove the rtr setting so Falcon decides from the API client's scopes",
      ],
    );
  if (!allowed.includes(name))
    throw new CliError(
      "READ_ONLY_VIOLATION",
      "RTR command is outside the profile's rtr.commands restriction",
      [
        "Add the command to the selected profile's rtr.commands, or remove rtr.commands so Falcon decides from the API client's scopes",
      ],
    );
  return parsed;
}
export function validateRtrHost(host: string): void {
  if (host.length !== 32 || !/^[a-fA-F0-9]{32}$/.test(host))
    throw new CliError(
      "VALIDATION_ERROR",
      "RTR requires one 32-character device id",
    );
}
export function catListing(
  command: string,
  allowed: readonly string[],
): string | undefined {
  const tokens = commandTokens(command);
  if (tokens.length !== 2 || tokens[0] !== "cat" || !allowed.includes("ls"))
    return;
  const path = tokens[1]!.replace(/^["']|["']$/g, "");
  if (!path || path.startsWith("-") || /[*?\[\]]/.test(path)) return;
  const listing = `ls ${tokens[1]}`;
  parseRtr(listing, allowed);
  return listing;
}
