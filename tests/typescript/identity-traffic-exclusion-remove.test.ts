import assert from "node:assert/strict";
import { test, beforeEach } from "node:test";
import { readFile, writeFile, mkdtemp } from "node:fs/promises";
import { join } from "node:path";
import { decode } from "@toon-format/toon";
import { directory, run, reset, wire, dynamicResponse } from "./s01.test.js";

let config: string;
beforeEach(async () => {
  reset();
  config = join(directory, "identity-traffic-exclusion-profiles.json");
  const profile = (writes?: unknown): Record<string, unknown> => ({
    clientId: "synthetic-s01-client",
    clientSecret: { env: "ARTIUM_SECRET_0" },
    ...(writes ? { writes } : {}),
  });
  await writeFile(
    config,
    JSON.stringify({
      version: 1,
      profiles: {
        reader: profile(),
        ops: profile({
          allowWrites: true,
          operations: ["identity-traffic-exclusion-remove"],
        }),
        ruleOnly: profile({
          allowWrites: true,
          operations: ["identity-rule-delete"],
        }),
      },
    }),
    { mode: 0o600 },
  );
});
const value = (stdout: string): Record<string, unknown> =>
  decode(stdout) as Record<string, unknown>;
const requests = (): typeof wire =>
  wire.filter((request) => request.url !== "/oauth2/token");
const route = "/identity-protection/combined/graphql/v1";
const ips = "192.0.2.10,2001:db8::1";
function args(profile: string, list: string, ...rest: string[]): string[] {
  return [
    "identity",
    "traffic-exclusion",
    "remove",
    list,
    "--config",
    config,
    "--profile",
    profile,
    ...rest,
  ];
}
async function state(): Promise<NodeJS.ProcessEnv> {
  const path = await mkdtemp(join(directory, "identity-traffic-state-"));
  return { FALCON_AXI_WRITE_LOG: join(path, "writes.log") };
}
async function journal(
  env: NodeJS.ProcessEnv,
): Promise<Record<string, unknown>[]> {
  return (await readFile(env.FALCON_AXI_WRITE_LOG!, "utf8"))
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line) as Record<string, unknown>);
}
async function confirmValue(list = ips): Promise<string> {
  const preview = await run(args("ops", list));
  assert.equal(preview.code, 0, preview.stdout);
  return (value(preview.stdout).preview as { confirm: string }).confirm;
}
const mutating = (body: Record<string, unknown>): boolean =>
  typeof body.query === "string" && body.query.startsWith("mutation");
function tenant(
  before: { ip: string; status: string }[],
  after: { ip: string; status: string }[],
  mutation: { status: number; body: unknown } = {
    status: 200,
    body: {
      data: {
        removeFromTrafficInspectionExclusionList: {
          __typename: "TrafficInspectionExclusionListResult",
        },
      },
    },
  },
): void {
  let reads = 0;
  dynamicResponse("api_preempt_proxy_post_graphql", (_query, body) => {
    if (mutating(body)) return mutation;
    const rows = (reads++ === 0 ? before : after).map((row) => ({
      ...row,
      protocol: null,
      port: null,
    }));
    return {
      status: 200,
      body: { data: { trafficInspectionExclusionListStatus: rows } },
    };
  });
}

test("identity traffic-exclusion remove previews the fixed mutation without reaching the transport", async () => {
  const result = await run(args("ops", ips));
  assert.equal(result.code, 0, result.stdout);
  const preview = value(result.stdout).preview as Record<string, unknown>;
  assert.equal(preview.method, "POST");
  assert.equal(preview.path, route);
  const body = preview.body as {
    query: string;
    variables: { input: { ipList: string[] } };
  };
  assert.match(
    body.query,
    /^mutation RemoveTrafficInspectionExclusions\(\$input: IpList!\) \{\s+removeFromTrafficInspectionExclusionList\(input: \$input\)/,
  );
  assert.deepEqual(body.variables, {
    input: { ipList: ["192.0.2.10", "2001:db8::1"] },
  });
  assert.equal(wire.length, 0);
});

test("identity traffic-exclusion remove sends nothing for a missing or wrong confirm", async () => {
  const missing = await run(args("ops", ips, "--execute"));
  assert.equal(missing.code, 2, missing.stdout);
  assert.equal(value(missing.stdout).code, "VALIDATION_ERROR");
  const other = await run(
    args(
      "ops",
      ips,
      "--execute",
      "--confirm",
      await confirmValue("192.0.2.10"),
    ),
  );
  assert.equal(other.code, 2, other.stdout);
  assert.equal(value(other.stdout).code, "VALIDATION_ERROR");
  assert.equal(wire.length, 0);
});

test("identity traffic-exclusion remove rejects confirm without execute before any request", async () => {
  const result = await run(args("ops", ips, "--confirm", "previewed"));
  assert.equal(result.code, 2, result.stdout);
  assert.equal(value(result.stdout).code, "VALIDATION_ERROR");
  assert.equal(wire.length, 0);
});

test("identity traffic-exclusion remove never executes under FALCON_AXI_READ_ONLY but still previews", async () => {
  const confirm = await confirmValue();
  const refused = await run(
    args("ops", ips, "--execute", "--confirm", confirm),
    {
      FALCON_AXI_READ_ONLY: "1",
    },
  );
  assert.equal(refused.code, 1, refused.stdout);
  assert.equal(value(refused.stdout).code, "READ_ONLY_VIOLATION");
  reset();
  const preview = await run(args("ops", ips), { FALCON_AXI_READ_ONLY: "1" });
  assert.equal(preview.code, 0, preview.stdout);
  assert.equal(wire.length, 0);
});

test("identity traffic-exclusion remove reads, sends one mutation, re-reads and journals the write", async () => {
  const env = await state();
  const confirm = await confirmValue();
  tenant(
    [
      { ip: "192.0.2.10", status: "ACTIVE" },
      { ip: "192.0.2.99", status: "ACTIVE" },
    ],
    [
      { ip: "192.0.2.10", status: "PENDING_REMOVE" },
      { ip: "192.0.2.99", status: "ACTIVE" },
    ],
  );
  const result = await run(
    args("ops", ips, "--execute", "--confirm", confirm),
    env,
  );
  assert.equal(result.code, 0, result.stdout);
  const sent = requests().map(
    (request) => JSON.parse(request.body) as Record<string, unknown>,
  );
  assert.deepEqual(sent.map(mutating), [false, true, false]);
  assert.ok(requests().every((request) => request.url === route));
  assert.deepEqual(sent[1]!.variables, {
    input: { ipList: ["192.0.2.10", "2001:db8::1"] },
  });
  const output = value(result.stdout);
  assert.equal(output.status, 200);
  assert.deepEqual(output.before, [
    { ip: "192.0.2.10", status: "ACTIVE", protocol: null, port: null },
  ]);
  assert.deepEqual(output.after, [
    { ip: "192.0.2.10", status: "PENDING_REMOVE", protocol: null, port: null },
  ]);
  const help = (output.help as string[]).join("\n");
  assert.match(help, /before the removal: 2001:db8::1/);
  assert.match(help, /PENDING_REMOVE means Falcon accepted the removal/);
  const records = await journal(env);
  assert.deepEqual(
    records.map((record) => [record.phase, record.outcome]),
    [
      ["intent", "not_sent"],
      ["outcome", "responded"],
    ],
  );
});

test("identity traffic-exclusion remove reports a GraphQL error answer as a failed write", async () => {
  const env = await state();
  const confirm = await confirmValue();
  tenant([{ ip: "192.0.2.10", status: "ACTIVE" }], [], {
    status: 200,
    body: { errors: [{ message: "synthetic failure" }] },
  });
  const result = await run(
    args("ops", ips, "--execute", "--confirm", confirm),
    env,
  );
  assert.equal(result.code, 1, result.stdout);
  assert.equal(value(result.stdout).code, "UPSTREAM_ERROR");
  assert.equal(requests().length, 2);
  const records = await journal(env);
  assert.equal(records[1]!.outcome, "responded");
});

test("identity traffic-exclusion remove sends no mutation when the first read is refused", async () => {
  const env = await state();
  const confirm = await confirmValue();
  dynamicResponse("api_preempt_proxy_post_graphql", () => ({
    status: 403,
    body: { errors: [{ code: 403, message: "access denied" }] },
  }));
  const result = await run(
    args("ops", ips, "--execute", "--confirm", confirm),
    env,
  );
  assert.equal(result.code, 1, result.stdout);
  assert.equal(value(result.stdout).code, "SCOPE_DENIED");
  assert.ok(
    requests().every(
      (request) =>
        !mutating(JSON.parse(request.body) as Record<string, unknown>),
    ),
  );
  const records = await journal(env);
  assert.deepEqual(
    records.map((record) => record.outcome),
    ["not_sent", "not_sent"],
  );
});

for (const list of [
  "",
  "192.0.2.256",
  "192.0.2.10/32",
  "192.0.2.10:443",
  "192.0.2.010",
  " 192.0.2.10",
  "192.0.2.10,192.0.2.10",
  "192.0.2.10,",
  "fe80::1%eth0",
  "example.com",
  Array.from({ length: 101 }, (_, index) => `192.0.2.${index}`).join(","),
])
  test(`identity traffic-exclusion remove refuses the address list ${JSON.stringify(list.slice(0, 40))} before any request`, async () => {
    const preview = await run(args("ops", list));
    assert.equal(preview.code, 2, preview.stdout);
    assert.equal(value(preview.stdout).code, "VALIDATION_ERROR");
    assert.equal(wire.length, 0);
  });

test("identity traffic-exclusion remove sends nothing for a profile that did not opt in", async () => {
  for (const profile of ["reader", "ruleOnly"]) {
    const result = await run(args(profile, ips));
    assert.equal(result.code, 1, result.stdout);
    assert.equal(value(result.stdout).code, "READ_ONLY_VIOLATION");
  }
  assert.equal(wire.length, 0);
});

test("identity graphql still refuses the traffic inspection exclusion mutation", async () => {
  const result = await run([
    "identity",
    "graphql",
    "--query",
    'mutation { removeFromTrafficInspectionExclusionList(input: { ipList: ["192.0.2.10"] }) { __typename } }',
  ]);
  assert.equal(result.code, 1, result.stdout);
  assert.equal(value(result.stdout).code, "READ_ONLY_VIOLATION");
  assert.equal(requests().length, 0);
});
