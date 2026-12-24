import { commands } from "./metadata.js";
import type { Command } from "./metadata.js";
import { operation } from "./transport/operations.js";

export type CommandEffect = "read" | "write" | "local" | "dynamic";
export interface CommandEffectRow {
  readonly command: string;
  readonly effect: CommandEffect;
  readonly note?: string;
}

const LOCAL: Readonly<Record<string, string>> = Object.freeze({
  setup: "prints offline installation and credential guidance",
  "setup hooks": "writes local agent hook settings",
  "profile list": "reads the local credential file",
  "config path": "prints the local configuration path",
  scopes: "prints the offline scope matrix",
});
const DYNAMIC: Readonly<Record<string, string>> = Object.freeze({
  "identity graphql":
    "resolved per call: a query document is a read, and a mutation or any document that cannot be classified is a write",
  "rtr run":
    "resolved per command: read commands open and delete a session on the host, and responder, admin and eventlog backup or export commands are writes. The preview shows effect",
});
const FIXED_READ_DOCUMENTS = Object.freeze([
  "identity list",
  "identity show",
  "identity timeline",
  "identity assessment",
]);
const NOTES: Readonly<Record<string, string>> = Object.freeze({
  "raw get": "sends one GET to a validated route. Falcon decides access",
  "raw write":
    "sends one caller-chosen write, refused when the profile turns writes off",
  "auth status": "mints a token to check the credential",
  "host usb": "starts and stops an NG-SIEM search job",
  "identity activity": "starts and stops an NG-SIEM search job",
  "search start": "creates an NG-SIEM search job",
  "search stop": "cancels an NG-SIEM search job",
  "malquery search": "creates a MalQuery search job",
  "identity traffic-exclusion remove":
    "sends one fixed Identity Protection GraphQL mutation",
});

// raw get sends only GET, and raw write sends one of the other methods.
export const RAW_METHODS: Readonly<Record<string, CommandEffect>> =
  Object.freeze({
    GET: "read",
    POST: "write",
    PUT: "write",
    PATCH: "write",
    DELETE: "write",
  });

export function commandEffect(command: Command): CommandEffectRow {
  const local = LOCAL[command.name];
  if (local !== undefined)
    return { command: command.name, effect: "local", note: local };
  const dynamic = DYNAMIC[command.name];
  if (dynamic !== undefined)
    return { command: command.name, effect: "dynamic", note: dynamic };
  const effects = new Set(command.operations.map((id) => operation(id).effect));
  const fixedRead =
    FIXED_READ_DOCUMENTS.includes(command.name) &&
    [...effects].every((effect) => effect === "graphql-query");
  const read =
    command.name === "raw get" ||
    command.name === "auth status" ||
    fixedRead ||
    (effects.size > 0 && [...effects].every((effect) => effect === "read"));
  const note =
    NOTES[command.name] ??
    (fixedRead
      ? "sends fixed Identity Protection GraphQL query documents"
      : undefined);
  return {
    command: command.name,
    effect: read ? "read" : "write",
    ...(note ? { note } : {}),
  };
}

export function commandEffectsDocument(): Record<string, unknown> {
  return {
    generatedBy: "pnpm run generate",
    tool: "falcon-axi",
    effects: {
      read: "reads Falcon data and changes nothing in the tenant or on a host",
      write: "changes the tenant, a host, or Falcon state",
      local: "touches only the local machine and sends nothing to Falcon",
      dynamic: "read or write depending on the call. The note says how",
    },
    commands: commands.map(commandEffect),
    rawMethods: RAW_METHODS,
    unknown: "write",
  };
}
