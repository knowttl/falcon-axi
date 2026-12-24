import assert from "node:assert/strict";
import { beforeEach, test } from "node:test";
import { mkdtemp, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { parseRtr, RTR_ALL_COMMANDS } from "../../src/rtr-policy.js";
import {
  directory,
  dynamicResponse,
  recordedResponse,
  reset,
  run,
  scoped,
  value,
} from "./harness.js";
import recorded from "../fixtures/migration/hosted-access/release-1.4.0.json" with { type: "json" };

// The recorded results are those of release 1.4.0 for exactly these runs. A hosted run must give the same exit code,
// error code, preview and requests, so a new command or setting cannot reach a hosted user unnoticed.
const host = "a".repeat(32);
const writeNames = [
  "raw-write",
  "identity-graphql",
  "identity-rule-create",
  "identity-rule-delete",
  "identity-traffic-exclusion-remove",
];
const profiles: Record<string, unknown> = {
  "no setting": {},
  "rtr {}": { rtr: {} },
  "rtr null": { rtr: null },
  "rtr on": { rtr: { enabled: true } },
  "rtr off": { rtr: { enabled: false } },
  "rtr ps only": { rtr: { commands: ["ps"] } },
  "rtr on, ps": { rtr: { enabled: true, commands: ["ps"] } },
  "rtr on, none": { rtr: { enabled: true, commands: [] } },
  "rtr on, ps and writes": {
    rtr: { enabled: true, commands: ["ps", "rm", "runscript", "run"] },
  },
  "rtr off, rm": { rtr: { enabled: false, commands: ["rm"] } },
  "writes {}": { writes: {} },
  "writes off, no list": { writes: { allowWrites: false } },
  "writes on, no list": { writes: { allowWrites: true } },
  "writes list only": { writes: { operations: writeNames } },
  "writes on, empty list": { writes: { allowWrites: true, operations: [] } },
  "writes off, full list": {
    writes: { allowWrites: false, operations: writeNames },
  },
  "writes on, full list": {
    writes: { allowWrites: true, operations: writeNames },
  },
  "all on": {
    rtr: { enabled: true },
    writes: { allowWrites: true, operations: writeNames },
  },
};
const profile = (settings: unknown): Record<string, unknown> => ({
  clientId: "synthetic-s01-client",
  clientSecret: { env: "ARTIUM_SECRET_0" },
  ...(settings as object),
});
const environment = {
  FALCON_AXI_PROFILE: undefined,
  FALCON_AXI_CLIENT_ID: "synthetic-env-client",
  FALCON_AXI_CLIENT_SECRET: "synthetic-env-secret-value",
};
const readCommands = [
  "cat C:\\x",
  "cd C:\\x",
  "csrutil status",
  "env",
  "eventlog view Application 5",
  "eventlog list",
  "filehash C:\\x",
  "getsid",
  "ifconfig",
  "ipconfig",
  "ls C:\\x",
  "mount",
  "netstat",
  "ps",
  "reg query HKLM\\x",
  "users",
];
const writeCommands = [
  "eventlog backup App C:\\a",
  "eventlog export App C:\\a",
  "cp a b",
  "encrypt a",
  "get C:\\x",
  "kill 4242",
  "map z: \\\\h\\s u p",
  "memdump 4 a",
  "mkdir a",
  "mv a b",
  "reg delete HKLM\\x",
  "reg load a HKLM\\x",
  "reg set HKLM\\x -Value=1",
  "reg unload HKLM\\x",
  "restart -Confirm",
  "rm C:\\x",
  "runscript -Raw=whoami",
  "runscript -Raw=```whoami```",
  "shutdown -Confirm",
  "tar a b",
  "umount /m",
  "unmap z:",
  "update history",
  "update install KB1",
  "update list",
  "update query KB1",
  "xmemdump kernel a",
  "zip a b",
  "cswindiag",
  "falconscript -Name=x",
  "put a",
  "put-and-run a",
  "run C:\\x.exe",
];
const refusedCommands = [
  "",
  "help",
  "history",
  "eventlog",
  "eventlog clear",
  "reg",
  "reg x",
  "update",
  "ps | grep x",
  "ps `whoami`",
  "foo;bar",
  "ps (x)",
  'cat "C:\\Program Files (x86)\\x"',
  "ps 'x",
];
const mutation =
  'mutation { removeFromTrafficInspectionExclusionList(input: { ipList: ["192.0.2.10"] }) { __typename } }';
const rtr = (command: string): string[] => [
  "rtr",
  "run",
  host,
  "--command",
  command,
];
const writeRuns: Record<string, string[]> = {
  "raw write": ["raw", "write", "--method", "DELETE", "--path", "/a/b/v1"],
  "raw get": ["raw", "get", "--path", "/a/b/v1"],
  "graphql mutation": ["identity", "graphql", "--query", mutation],
  "graphql query": ["identity", "graphql", "--query", "query { a }"],
  "rule create": ["identity", "rule", "create", "--body-file", "rule.json"],
  "rule delete": ["identity", "rule", "delete", "synthetic-rule"],
  "traffic remove": ["identity", "traffic-exclusion", "remove", "192.0.2.10"],
};
const dedicated = ["rule create", "rule delete", "traffic remove"];

let state: string;
const config = (name: string): string =>
  join(state, `${name.replaceAll(/\W/g, "-")}.json`);
beforeEach(async () => {
  if (state) return;
  state = await mkdtemp(join(directory, "hosted-access-"));
  for (const [name, settings] of Object.entries(profiles))
    await writeFile(
      config(name),
      JSON.stringify({ version: 1, profiles: { selected: profile(settings) } }),
      { mode: 0o600 },
    );
  await writeFile(
    join(directory, "rule.json"),
    JSON.stringify({
      trigger: "access",
      simulationMode: false,
      name: "synthetic-rule-name",
      enabled: true,
      action: "BLOCK",
    }),
  );
});
const results: Record<string, string> = {};
const confirms: Record<string, string> = {};
function record(
  name: string,
  result: { code: number | null; stdout: string },
): void {
  let output: Record<string, unknown> = {};
  try {
    output = value(result.stdout);
  } catch {
    // An executed command prints a preview and a result, which the requests describe.
  }
  const preview = output.preview as
    | { enabled?: boolean; allowed_commands?: string[]; confirm?: string }
    | undefined;
  if (preview?.confirm) confirms[name] = preview.confirm;
  results[name] = [
    result.code,
    ...(output.code ? [output.code] : []),
    ...(preview?.allowed_commands
      ? [
          `enabled=${preview.enabled} commands=${preview.allowed_commands.length}`,
        ]
      : []),
    ...scoped().map(({ method, url, body }) => {
      const sent = body ? (JSON.parse(body) as Record<string, unknown>) : {};
      const what = String(sent.command_string ?? sent.query ?? "");
      return `${method} ${url.split("?")[0]}${what && ` ${/^\s*(?:query|mutation)/.exec(what)?.[0] ?? what}`}`;
    }),
  ].join(" ");
}
function replies(): void {
  reset();
  const once = (op: string, status: number, body: unknown): void =>
    recordedResponse(op, status, body, true);
  once("RTR_InitSession", 201, { resources: [{ session_id: "synthetic" }] });
  for (const tier of ["", "ActiveResponder", "Admin"]) {
    once(`RTR_Execute${tier}Command`, 201, {
      resources: [{ cloud_request_id: "synthetic-request" }],
    });
    for (const stdout of ["synthetic output\n", ""])
      once(`RTR_Check${tier}CommandStatus`, 200, {
        resources: [{ complete: true, stdout, stderr: "", sequence_id: 3 }],
      });
  }
  once("RTR_DeleteSession", 204, undefined);
  recordedResponse("post_policy_rules", 200, { resources: [] });
  recordedResponse("delete_policy_rules", 200, { resources: [] });
  recordedResponse("DELETE /a/b/v1", 200, { resources: [] });
  recordedResponse("GET /a/b/v1", 200, { resources: [] });
  dynamicResponse("api_preempt_proxy_post_graphql", (_query, body) => ({
    status: 200,
    body: {
      data: /^\s*mutation/.test(String(body.query))
        ? {
            removeFromTrafficInspectionExclusionList: {
              __typename: "Synthetic",
            },
          }
        : { a: 1, trafficInspectionExclusionListStatus: [] },
    },
  }));
}
interface Case {
  readonly name: string;
  readonly args: string[];
  readonly profile?: string;
  readonly env?: NodeJS.ProcessEnv;
}
async function invoke({ args, profile, env }: Case) {
  return run(
    [
      ...args,
      ...(profile
        ? ["--config", config(profile), "--profile", "selected"]
        : []),
    ],
    {
      FALCON_AXI_HOSTED: "1",
      XDG_STATE_HOME: state,
      FALCON_AXI_WRITE_LOG: join(state, "writes.log"),
      ...(profile ? {} : environment),
      ...env,
    },
  );
}
const expected = recorded.results as Record<string, string>;
const silent = ({ name }: Case): boolean =>
  /^\d(?: [A-Z_]+)?(?: enabled=\w+ commands=\d+)?$/.test(expected[name] ?? "-");
/** Runs that must send nothing go side by side, where any request shows up in a result. */
async function check(cases: readonly Case[]): Promise<void> {
  replies();
  const queue = cases.filter(silent);
  await Promise.all(
    Array.from({ length: 4 }, async () => {
      for (let next; (next = queue.shift()); )
        record(next.name, await invoke(next));
    }),
  );
  for (const entry of cases.filter((entry) => !silent(entry))) {
    replies();
    record(entry.name, await invoke(entry));
  }
  const pick = (
    from: Record<string, string>,
  ): Record<string, string | undefined> =>
    Object.fromEntries(cases.map(({ name }) => [name, from[name]]));
  assert.deepEqual(pick(results), pick(expected));
}
const everyProfile = [...Object.keys(profiles), undefined];
const label = (name: string | undefined): string => name ?? "environment";

test("a hosted run previews exactly the RTR commands of release 1.4.0", async () => {
  const cases = [
    ...["rtr on", "no setting"].flatMap((name) =>
      [...readCommands, ...writeCommands, ...refusedCommands].map(
        (command) => ({ profile: name, command }),
      ),
    ),
    ...everyProfile.flatMap((name) =>
      ["ps", "rm C:\\x"].map((command) => ({ profile: name, command })),
    ),
  ].map(({ profile, command }) => ({
    name: `${label(profile)}: preview ${command}`,
    args: rtr(command),
    ...(profile ? { profile } : {}),
  }));
  await check(cases);
});

test("a hosted run executes exactly the RTR commands of release 1.4.0", async () => {
  const cases = everyProfile
    .filter((name) => !name?.startsWith("writes"))
    .flatMap((profile) =>
      [
        "ps",
        "rm C:\\x",
        "run C:\\x.exe",
        "runscript -Raw=whoami",
        "eventlog backup App C:\\a",
      ].map((command) => ({
        name: `${label(profile)}: execute ${command}`,
        args: [...rtr(command), "--execute", "--confirm", `${host}:${command}`],
        ...(profile ? { profile } : {}),
      })),
    );
  await check(cases);
});

test("a hosted run sends exactly the writes of release 1.4.0", async () => {
  const cases = [
    ...everyProfile
      .filter((name) => !name?.startsWith("rtr on"))
      .map((profile) => ({ profile, env: {}, suffix: "" })),
    {
      profile: "all on",
      env: { FALCON_AXI_READ_ONLY: "1" },
      suffix: ", read-only",
    },
  ].flatMap(({ profile, env, suffix }) =>
    Object.entries(writeRuns).map(([command, args]) => ({
      name: `${label(profile)}${suffix}: ${command}`,
      args,
      env,
      ...(profile ? { profile } : {}),
    })),
  );
  await check(cases);
  await check(
    cases
      .filter(({ name }) => dedicated.some((command) => name.endsWith(command)))
      .map((entry) => ({
        ...entry,
        name: `${entry.name}, executed`,
        args: [
          ...entry.args,
          "--execute",
          "--confirm",
          confirms[entry.name] ?? "synthetic",
        ],
      })),
  );
});

test("a hosted run refuses a file in which another profile has a partial setting, as release 1.4.0 did", async () => {
  const path = join(state, "two-profiles.json");
  const list = async (other: unknown) => {
    await writeFile(
      path,
      JSON.stringify({
        version: 1,
        profiles: { selected: profile({}), other: profile(other) },
      }),
      { mode: 0o600 },
    );
    return run(["profile", "list", "--config", path], {
      FALCON_AXI_HOSTED: "1",
    });
  };
  assert.equal((await list({ rtr: {} })).code, 2);
  assert.equal((await list({ writes: { allowWrites: false } })).code, 2);
  // showSecrets is newer than release 1.4.0 and stays a valid setting.
  assert.equal((await list({ showSecrets: true })).code, 0);
});

test("the check of the grant that is sent refuses a newer RTR command in a hosted run", () => {
  assert.equal(parseRtr("rm x", RTR_ALL_COMMANDS).name, "rm");
  process.env.FALCON_AXI_HOSTED = "1";
  try {
    assert.throws(() => parseRtr("rm x", RTR_ALL_COMMANDS), {
      code: "CONFIG_INVALID",
    });
  } finally {
    delete process.env.FALCON_AXI_HOSTED;
  }
});
