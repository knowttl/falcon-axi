import assert from "node:assert/strict";
import { test, beforeEach } from "node:test";
import { mkdtemp, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import type { Socket } from "node:net";
import { join } from "node:path";
import { decode } from "@toon-format/toon";
import {
  connectFake,
  directory,
  dynamicResponse,
  recordedResponse,
  reset,
  run,
  wire,
} from "./harness.js";

// A loopback HTTP proxy refuses one tunnel, so that request fails before it is handed
// to the network. Synthetic routes cite docs/design/v1.md section 2.2: delete_policy_rules,
// api_preempt_proxy_post_graphql, the RTR session routes and the raw route of raw.test.ts.
const host = "a".repeat(32);
let config: string;
beforeEach(async () => {
  reset();
  config = join(directory, "not-sent-profiles.json");
  await writeFile(
    config,
    JSON.stringify({
      version: 1,
      profiles: {
        ops: {
          clientId: "synthetic-s01-client",
          clientSecret: { env: "ARTIUM_SECRET_0" },
          rtr: {},
        },
      },
    }),
    { mode: 0o600 },
  );
});
const profile = (): string[] => ["--config", config, "--profile", "ops"];
const value = (stdout: string): Record<string, unknown> =>
  decode(stdout) as Record<string, unknown>;

async function throughProxy(
  args: string[],
  refuse: number,
): Promise<{ code: number | null; stdout: string }> {
  let connects = 0;
  const proxy = createServer((_request, response) => {
    response.writeHead(500);
    response.end();
  });
  proxy.on("connect", (_request, socket: Socket) => {
    connects++;
    if (connects === refuse) {
      socket.end("HTTP/1.1 403 Forbidden\r\n\r\n");
      return;
    }
    const upstream = connectFake();
    upstream.once("connect", () => {
      socket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      socket.pipe(upstream);
      upstream.pipe(socket);
    });
    socket.on("error", () => upstream.destroy());
    upstream.on("error", () => socket.destroy());
    socket.once("close", () => upstream.destroy());
    upstream.once("close", () => socket.destroy());
  });
  const state = await mkdtemp(join(directory, "not-sent-state-"));
  const socket = join(state, "proxy.sock");
  await new Promise<void>((resolve) => proxy.listen(socket, resolve));
  try {
    return await run(args, {
      FALCON_AXI_PROXY_URL: "http://127.0.0.1:3128",
      S01_PROXY_SOCKET: socket,
      XDG_STATE_HOME: state,
      FALCON_AXI_WRITE_LOG: join(state, "writes.log"),
    });
  } finally {
    await new Promise<void>((resolve) => proxy.close(() => resolve()));
  }
}

const rawPath = "/example/entities/things/v1";
const rulePath = "/identity-protection/entities/policy-rules/v1";
async function ruleConfirm(): Promise<string> {
  const preview = await run([
    "identity",
    "rule",
    "delete",
    "synthetic-rule",
    ...profile(),
  ]);
  assert.equal(preview.code, 0, preview.stdout);
  return (value(preview.stdout).preview as { confirm: string }).confirm;
}
const cases: {
  name: string;
  args: () => Promise<string[]>;
  write: (url: string) => boolean;
  operation: string;
  setup: () => void;
  // A read RTR command says the command, not a write, was not sent.
  unsent?: string;
}[] = [
  {
    name: "raw write",
    args: async () => [
      "raw",
      "write",
      "--method",
      "PATCH",
      "--path",
      rawPath,
      ...profile(),
    ],
    write: (url) => url.startsWith(rawPath),
    operation: `PATCH ${rawPath}`,
    setup: () => undefined,
  },
  {
    name: "an identity graphql mutation",
    args: async () => [
      "identity",
      "graphql",
      "--query",
      'mutation { removeFromTrafficInspectionExclusionList(input: { ipList: ["192.0.2.10"] }) { __typename } }',
      ...profile(),
    ],
    write: (url) => url.startsWith("/identity-protection/combined/graphql"),
    operation: "api_preempt_proxy_post_graphql",
    setup: () => undefined,
  },
  {
    name: "a gated write",
    args: async () => [
      "identity",
      "rule",
      "delete",
      "synthetic-rule",
      ...profile(),
      "--execute",
      "--confirm",
      await ruleConfirm(),
    ],
    write: (url) => url.startsWith(rulePath),
    operation: "delete_policy_rules",
    setup: () => undefined,
  },
  {
    name: "rtr run",
    args: async () => [
      "rtr",
      "run",
      host,
      "--command",
      "ps",
      "--execute",
      "--confirm",
      `${host}:ps`,
      ...profile(),
    ],
    write: (url) => url.startsWith("/real-time-response/entities/command/v1"),
    operation: "RTR_ExecuteCommand",
    unsent: "The command",
    setup: () => {
      recordedResponse("RTR_InitSession", 201, {
        resources: [{ session_id: "synthetic-session" }],
      });
      recordedResponse("RTR_DeleteSession", 204, undefined);
    },
  },
  {
    name: "rtr run kill",
    args: async () => [
      "rtr",
      "run",
      host,
      "--command",
      "kill 42",
      "--execute",
      "--confirm",
      `${host}:kill 42`,
      ...profile(),
    ],
    write: (url) =>
      url.startsWith(
        "/real-time-response/entities/active-responder-command/v1",
      ),
    operation: "RTR_ExecuteActiveResponderCommand",
    setup: () => {
      recordedResponse("RTR_InitSession", 201, {
        resources: [{ session_id: "synthetic-session" }],
      });
      recordedResponse("RTR_DeleteSession", 204, undefined);
    },
  },
];
for (const entry of cases) {
  test(`${entry.name} that fails before its request leaves the machine says the write was not sent`, async () => {
    const args = await entry.args();
    entry.setup();
    dynamicResponse(entry.operation, () => ({
      status: 200,
      body: {},
      disconnect: true,
    }));
    const baseline = await throughProxy(args, 0);
    assert.notEqual(baseline.code, 0, baseline.stdout);
    const index = wire.findIndex((request) => entry.write(request.url));
    assert.ok(index >= 0, JSON.stringify(wire.map((request) => request.url)));
    assert.doesNotMatch(baseline.stdout, /was not sent/);

    wire.length = 0;
    const refused = await throughProxy(args, index + 1);
    assert.notEqual(refused.code, 0, refused.stdout);
    assert.equal(wire.filter((request) => entry.write(request.url)).length, 0);
    assert.match(
      refused.stdout,
      new RegExp(
        `the proxy refused the Falcon tunnel\\. ${entry.unsent ?? "The write"} was not sent`,
      ),
    );
  });
}
