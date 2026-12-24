import assert from "node:assert/strict";
import { before, after } from "node:test";
import { createServer } from "node:https";
import { connect } from "node:net";
import type { Socket } from "node:net";
import { execFileSync, spawn } from "node:child_process";
import type { ChildProcess } from "node:child_process";
import {
  mkdtemp,
  readFile,
  writeFile,
  mkdir,
  rm,
  copyFile,
  rename,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { createHash } from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";
import type { Duplex } from "node:stream";
import { decode } from "@toon-format/toon";
import { operation } from "../../src/transport/operations.js";
import { spawnSync } from "node:child_process";
import { installPacked } from "./install-packed.js";

export let directory: string;
export let executable: string;
let ca: string;
export let config: string;
export let port: number;
let socketPath: string | undefined;
export function connectFake(): Socket {
  return socketPath ? connect(socketPath) : connect(port, "127.0.0.1");
}
const sockets = new Set<Duplex>();
export const wire: {
  method: string;
  url: string;
  host: string;
  body: string;
  time: number;
  epoch: number;
  authorization: string;
}[] = [];
export const value = (stdout: string): Record<string, unknown> =>
  decode(stdout) as Record<string, unknown>;
export const scoped = (): typeof wire =>
  wire.filter((request) => request.url !== "/oauth2/token");
export const fake: {
  tokenAttempt: number;
  respondToken: (request: IncomingMessage, response: ServerResponse) => void;
  queryVariant: string;
  alerts: Record<string, unknown>[];
} = {
  tokenAttempt: 0,
  respondToken: () => undefined,
  queryVariant: "normal",
  alerts: [],
};
let goldenMode = false;
type Reply = {
  status: number;
  disconnect?: boolean;
  headers?: Record<string, string>;
  body: unknown;
  fault?: "drop" | "truncate" | "stream";
};
export interface Scenario {
  name: string;
  argv: string[];
  exit_code: number;
  env?: string;
  envExtra?: NodeJS.ProcessEnv;
  responders?: {
    op: string;
    fixture?: string;
    response?: Reply;
    generate?: Record<string, unknown>;
  }[];
  oauth?: { fixture?: string; response?: Reply }[];
  cursor?: { position: number };
}
let generated = new Map<string, Record<string, unknown>>();
let customReplies = new Map<
  string,
  (
    query: URLSearchParams,
    body: Record<string, unknown>,
  ) => Reply | Promise<Reply>
>();
export function dynamicResponse(
  operation: string,
  reply: (
    query: URLSearchParams,
    body: Record<string, unknown>,
  ) => Reply | Promise<Reply>,
): void {
  customReplies.set(operation, reply);
}
export async function prepareScenario(scenario: Scenario): Promise<void> {
  reset();
  goldenMode = true;
  for (const responder of scenario.responders ?? []) {
    if (responder.generate) generated.set(responder.op, responder.generate);
    else if (responder.response)
      recorded.push({ operation: responder.op, response: responder.response });
    else {
      const fixture = JSON.parse(
        await readFile(resolve("tests/fixtures", responder.fixture!), "utf8"),
      ) as { response: Reply };
      recorded.push({ operation: responder.op, response: fixture.response });
    }
  }
  const tokens = await Promise.all(
    (scenario.oauth ?? [{ fixture: "oauth2/token-success.json" }]).map(
      async (entry) =>
        entry.response ??
        (
          JSON.parse(
            await readFile(resolve("tests/fixtures", entry.fixture!), "utf8"),
          ) as { response: Reply }
        ).response,
    ),
  );
  fake.respondToken = (_request, response) => {
    const reply = tokens.length > 1 ? tokens.shift()! : tokens[0]!;
    json(response, reply.body, reply.status, reply.headers);
  };
}
const D1 = "ldt:synthetic-agent-01:1001";
const D2 = "ldt:synthetic-agent-02:1002";
export const D3 = "ldt:synthetic-agent-03:1003";
let host: ChildProcess | undefined;
export let hosted:
  | {
      url: string;
      headers: Record<string, string>;
      environment: NodeJS.ProcessEnv;
      otherHeaders?: Record<string, string>;
      state?: string;
    }
  | undefined;
// The *-artium suites model a hosted run. Artium sends FALCON_AXI_HOSTED=1 on
// every start path, so their native runs send it too.
let hostedMarker = false;
export function markHostedRuns(): void {
  hostedMarker = true;
}
export function hostedConnection(): NonNullable<typeof hosted> {
  assert.ok(hosted);
  return hosted;
}
function setHostedDelivery(nextPort: string | number): Promise<void> {
  return new Promise((resolve, reject) => {
    const ready = (message: unknown): void => {
      if (
        message &&
        typeof message === "object" &&
        "deliveryReady" in message &&
        message.deliveryReady === true
      ) {
        host!.removeListener("message", ready);
        resolve();
      }
    };
    host!.on("message", ready);
    host!.send({ port: nextPort }, (error) => {
      if (error) {
        host!.removeListener("message", ready);
        reject(error);
      }
    });
  });
}
export function nextHostedTerminal(
  action: "read" | "write" | "any" = "write",
  outcome?: string,
): Promise<Record<string, unknown>> {
  assert.ok(host);
  return new Promise((resolve) => {
    const listener = (message: unknown): void => {
      if (
        message &&
        typeof message === "object" &&
        "terminal" in message &&
        message.terminal &&
        typeof message.terminal === "object" &&
        "action" in message.terminal &&
        (action === "any" || message.terminal.action === action) &&
        (outcome === undefined ||
          ("outcome" in message.terminal &&
            message.terminal.outcome === outcome))
      ) {
        host!.removeListener("message", listener);
        resolve(message.terminal as Record<string, unknown>);
      }
    };
    host!.on("message", listener);
  });
}
export function nextHostedChild(): Promise<number> {
  assert.ok(host);
  return new Promise((resolve) => {
    const listener = (message: unknown): void => {
      if (
        message &&
        typeof message === "object" &&
        "falconChild" in message &&
        typeof message.falconChild === "number"
      ) {
        host!.removeListener("message", listener);
        resolve(message.falconChild);
      }
    };
    host!.on("message", listener);
  });
}
const server = createServer();
export async function managedAudit(
  requestId?: string,
): Promise<Record<string, unknown>[]> {
  if (!hosted) throw new Error("Managed audit requires Artium");
  const response = await fetch(
    `${hosted.url}/v1/admin/audit?tool=falcon-axi&event=run-terminal&limit=100${requestId ? `&requestId=${encodeURIComponent(requestId)}` : ""}`,
    { headers: hosted.headers },
  );
  assert.equal(response.status, 200);
  const body = (await response.json()) as {
    records: Record<string, unknown>[];
  };
  return body.records;
}
function matchesRoute(id: string, method: string, path: string): boolean {
  if (id.includes(" ")) return id === `${method} ${path}`;
  const descriptor = operation(id);
  const pattern = descriptor.path
    .replace("{vertex_type}", "processes")
    .split(/\{[^}]+\}/)
    .map((part) => part.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"))
    .join("[^/]+");
  return descriptor.method === method && new RegExp(`^${pattern}$`).test(path);
}
const delivery = fileURLToPath(new URL("./delivery.js", import.meta.url));
export function json(
  response: ServerResponse,
  body: unknown,
  status = 200,
  headers: Record<string, string> = {},
): void {
  response.writeHead(status, {
    "content-type": "application/json",
    ...headers,
  });
  response.end(Buffer.isBuffer(body) ? body : JSON.stringify(body));
}
let recorded: {
  operation: string;
  response: { status: number; headers?: Record<string, string>; body: unknown };
  once?: boolean;
}[] = [];
export function tokenResponse(
  status: number,
  body: unknown,
  headers: Record<string, string> = {},
  onRequest?: () => void,
): void {
  fake.respondToken = (_request, response) => {
    onRequest?.();
    json(response, body, status, headers);
  };
}
export function recordedResponse(
  operation: string,
  status: number,
  body: unknown,
  once = false,
): void {
  recorded.push({ operation, response: { status, body }, once });
}
export async function recordings(fixtures: string[]): Promise<void> {
  recorded = await Promise.all(
    fixtures.map(async (fixture) => {
      const data = JSON.parse(
        await readFile(resolve("tests/fixtures", fixture), "utf8"),
      ) as {
        provenance: { operation: string };
        response: {
          status: number;
          headers?: Record<string, string>;
          body: unknown;
        };
      };
      return { operation: data.provenance.operation, response: data.response };
    }),
  );
}
export function reset(): void {
  goldenMode = false;
  generated = new Map();
  customReplies = new Map();
  recorded = [];
  wire.length = 0;
  fake.tokenAttempt = 0;
  fake.queryVariant = "normal";
  fake.respondToken = (_request, response) =>
    json(response, { access_token: "synthetic-s01-token", expires_in: 1800 });
}
interface RunResult {
  code: number | null;
  signal: NodeJS.Signals | null;
  stdout: string;
  stderr: string;
  elapsed: number;
}
export async function run(
  args: string[] = [],
  extra: NodeJS.ProcessEnv = {},
  cancelOnToken = false,
  closeInput = false,
  shellInvocation?: string,
  rawManagedArgs = false,
  childStarted?: (child: ChildProcess) => void,
): Promise<RunResult> {
  let start = performance.now();
  let command = executable;
  let invocation = args.length ? args : ["detection", "list", "--limit", "2"];
  if (goldenMode && !hosted) {
    command = process.execPath;
    invocation = [
      fileURLToPath(new URL("./golden-launcher.js", import.meta.url)),
      executable,
      ...args,
    ];
  }
  if (shellInvocation) {
    command = "/bin/sh";
    invocation = ["-c", shellInvocation];
  }
  let hostedEnvironment: NodeJS.ProcessEnv = {};
  if (hosted) {
    await setHostedDelivery(port);
    const regionIndex = rawManagedArgs ? -1 : invocation.indexOf("--region");
    const memberIndex = rawManagedArgs
      ? -1
      : invocation.indexOf("--member-cid");
    const current = await fetch(
      `${hosted.url}/v1/admin/tools/falcon-axi/credential`,
      { headers: hosted.headers },
    );
    const data = (await current.json()) as { revision: number };
    const tool = (await (
      await fetch(`${hosted.url}/v1/admin/tools/falcon-axi`, {
        headers: hosted.headers,
      })
    ).json()) as { revision: number };
    const tokenResponse = fake.respondToken;
    const requestedVariant = fake.queryVariant;
    fake.respondToken = (_request, response) =>
      json(response, { access_token: "synthetic-s01-token", expires_in: 1800 });
    fake.queryVariant = "normal";
    const credential = await fetch(
      `${hosted.url}/v1/admin/tools/falcon-axi/credential`,
      {
        method: "PUT",
        headers: { ...hosted.headers, "content-type": "application/json" },
        body: JSON.stringify({
          expectedRevision: data.revision,
          expectedToolRevision: tool.revision,
          value: {
            clientId: "synthetic-s01-client",
            clientSecret: "synthetic-s01-secret",
            ...((invocation[0] === "search" && invocation[1] !== "status") ||
            (invocation[0] === "identity" && invocation[1] === "activity") ||
            (invocation[0] === "host" && invocation[1] === "usb") ||
            (invocation[0] === "malquery" && invocation[1] === "search")
              ? {
                  writes: {
                    allowWrites: !/^(1|true)$/i.test(
                      extra.FALCON_AXI_READ_ONLY ?? "false",
                    ),
                    operations: extra.S08_HOST_OPERATIONS?.split(",") ?? [
                      "rtr run",
                      "malquery search",
                    ],
                  },
                }
              : {}),
            region: regionIndex >= 0 ? invocation[regionIndex + 1] : "us-1",
            ...(["1", "malquery-only"].includes(extra.S11_HOST_RTR ?? "")
              ? {
                  rtr: { enabled: true },
                  writes: {
                    allowWrites: true,
                    operations: [
                      extra.S11_HOST_RTR === "malquery-only"
                        ? "malquery search"
                        : "rtr run",
                    ],
                  },
                }
              : {}),
            ...(memberIndex >= 0
              ? { memberCid: invocation[memberIndex + 1] }
              : {}),
          },
        }),
      },
    );
    assert.equal(credential.status, 200, await credential.text());
    wire.length = 0;
    fake.tokenAttempt = 0;
    fake.respondToken = tokenResponse;
    fake.queryVariant = requestedVariant;
    if (extra.S01_DELIVERY_PORT)
      await setHostedDelivery(extra.S01_DELIVERY_PORT);
    invocation = invocation.filter(
      (_arg, index) =>
        ![
          regionIndex,
          regionIndex < 0 ? -1 : regionIndex + 1,
          memberIndex,
          memberIndex < 0 ? -1 : memberIndex + 1,
        ].includes(index),
    );
    command = process.execPath;
    invocation = [
      join(process.env.S01_ARTIUM_ROOT!, "dist/cli/artium-axi.mjs"),
      "falcon-axi",
      ...invocation,
    ];
    hostedEnvironment = hosted.environment;
  }
  if (shellInvocation) {
    command = "/bin/sh";
    invocation = ["-c", shellInvocation];
  }
  start = performance.now();
  const child = spawn(command, invocation, {
    cwd: directory,
    env: {
      HOME: directory,
      NODE_OPTIONS: `--import=${delivery}`,
      NODE_EXTRA_CA_CERTS: ca,
      FALCON_AXI_CONFIG: config,
      FALCON_AXI_PROFILE: "artium",
      ARTIUM_SECRET_0: "synthetic-s01-secret",
      FALCON_AXI_CLIENT_ID: "synthetic-wrong-server-id",
      FALCON_AXI_CLIENT_SECRET: "synthetic-wrong-server-secret",
      S01_DELIVERY_PORT: String(port),
      ...(socketPath ? { S01_DELIVERY_SOCKET: socketPath } : {}),
      ...(hostedMarker ? { FALCON_AXI_HOSTED: "1" } : {}),
      ...extra,
      ...hostedEnvironment,
      PATH: `${join(directory, "managed-bin")}:${dirname(executable)}:${hostedEnvironment.PATH ?? process.env.PATH ?? ""}`,
    },
  });
  if (closeInput) child.stdin.end();
  childStarted?.(child);
  let stdout = "";
  let stderr = "";
  child.stdout.on("data", (chunk: Buffer) => {
    stdout += chunk.toString();
  });
  child.stderr.on("data", (chunk: Buffer) => {
    stderr += chunk.toString();
  });
  let cancel: (() => void) | undefined;
  if (cancelOnToken) {
    cancel = () => child.kill("SIGTERM");
    server.once("token-sent", cancel);
  }
  let signal: NodeJS.Signals | null = null;
  const code = await new Promise<number | null>((resolve, reject) => {
    child.on("error", reject);
    child.on("exit", (code, termination) => {
      signal = termination;
      resolve(code);
    });
  });
  if (cancel) server.removeListener("token-sent", cancel);
  for (const canary of [
    "synthetic-s01-secret",
    "synthetic-s01-client",
    "synthetic-s01-token",
    "synthetic-wrong-server",
  ])
    assert.ok(
      !(stdout + stderr).includes(canary),
      "credential canary escaped output",
    );
  return { code, signal, stdout, stderr, elapsed: performance.now() - start };
}
export function assertRead(result: RunResult): void {
  assert.equal(result.code, 0, result.stdout + result.stderr);
  assert.match(result.stdout, /^count: 2 of 3 total\n/);
  assert.match(
    result.stdout,
    /detections\[2\]\{id,severity,tactic,hostname\}:\n  "ldt:synthetic-agent-02:1002",Critical,Execution,WIN-WS-42\n  "ldt:synthetic-agent-01:1001",High,Defense Evasion,WIN-DC-01\n/,
  );
  assert.ok(result.stdout.endsWith("\n"));
  assert.equal(result.stderr, "");
  assert.equal(wire.at(-2)?.url, "/alerts/queries/alerts/v2?limit=2&offset=0");
  assert.equal(wire.at(-1)?.method, "POST");
  assert.deepEqual(JSON.parse(wire.at(-1)!.body), { composite_ids: [D2, D1] });
  for (const token of wire.filter((entry) => entry.url === "/oauth2/token")) {
    assert.equal(token.method, "POST");
    const form = new URLSearchParams(token.body);
    assert.equal(form.get("client_id"), "synthetic-s01-client");
    assert.equal(form.get("client_secret"), "synthetic-s01-secret");
  }
}

before(async () => {
  directory = await mkdtemp(
    join(
      process.platform === "win32" ? tmpdir() : "/var/tmp",
      "falcon-s01-installed ",
    ),
  );
  ca = join(directory, "ca.pem");
  const key = join(directory, "key.pem");
  execFileSync(
    "openssl",
    [
      "req",
      "-x509",
      "-newkey",
      "rsa:2048",
      "-nodes",
      "-keyout",
      key,
      "-out",
      ca,
      "-days",
      "1",
      "-subj",
      "/CN=Synthetic Falcon S01",
      "-addext",
      "subjectAltName=DNS:api.crowdstrike.com,DNS:api.us-2.crowdstrike.com,DNS:api.eu-1.crowdstrike.com,DNS:synthetic-cloud.example,DNS:synthetic.invalid",
    ],
    { stdio: "ignore" },
  );
  server.setSecureContext({
    key: await readFile(key),
    cert: await readFile(ca),
  });
  server.on("connection", (socket) => {
    sockets.add(socket);
    socket.once("close", () => sockets.delete(socket));
  });
  server.on("request", (request, response) => {
    let body = "";
    request.on("data", (chunk: Buffer) => {
      body += chunk.toString();
    });
    request.on("end", async () => {
      wire.push({
        method: request.method!,
        url: request.url!,
        host: request.headers.host!,
        body,
        time: performance.now(),
        epoch: Date.now(),
        authorization: request.headers.authorization ?? "",
      });
      if (request.url === "/oauth2/token") {
        fake.tokenAttempt++;
        fake.respondToken(request, response);
        server.emit("token-sent");
        return;
      }
      const path = request.url!.split("?")[0]!;
      const custom = [...customReplies].find(([id]) =>
        matchesRoute(id, request.method!, path),
      )?.[1];
      if (custom) {
        const reply = await custom(
          new URL(request.url!, "https://api.crowdstrike.com").searchParams,
          body ? (JSON.parse(body) as Record<string, unknown>) : {},
        );
        if (reply.disconnect || reply.fault === "drop") response.destroy();
        else if (reply.fault === "stream") {
          response.writeHead(200, { "content-type": "application/json" });
          response.write('{"events":[');
          const timer = setInterval(() => response.write(" "), 10);
          response.once("close", () => clearInterval(timer));
        } else if (reply.fault === "truncate") {
          response.writeHead(200, {
            "content-type": "application/json",
            "content-length": "1000",
            connection: "close",
          });
          response.end('{"id":');
        } else json(response, reply.body, reply.status, reply.headers);
        return;
      }
      const generator = [...generated].find(
        ([id]) => operation(id).path === path,
      )?.[1];
      if (generator) {
        const query = new URL(request.url!, "https://api.crowdstrike.com")
          .searchParams;
        const payload = body
          ? (JSON.parse(body) as Record<string, unknown>)
          : {};
        let resources: unknown[];
        if (generator.kind === "host-ids") {
          const offset = Number(query.get("offset"));
          resources = Array.from(
            {
              length: Math.max(
                0,
                Math.min(
                  Number(generator.total) - offset,
                  Number(query.get("limit")),
                ),
              ),
            },
            (_, index) => `synthetic-device-${offset + index}`,
          );
        } else if (generator.kind === "ids")
          resources = Array.from(
            { length: Number(generator.count) },
            (_, index) => `ldt:synthetic-agent-${index}:${index}`,
          );
        else if (generator.kind === "host-hydrate")
          resources = [...(payload.ids as string[])]
            .reverse()
            .map((device_id) => ({
              device_id,
              hostname: "synthetic-host",
              platform_name: "Windows",
              last_seen: "unknown",
            }));
        else {
          const ids = payload.composite_ids as string[];
          const taken =
            generator.take === undefined
              ? [...ids]
              : ids.slice(0, Number(generator.take));
          resources = (generator.reverse ? taken.reverse() : taken).map(
            (composite_id) => ({
              composite_id,
              severity_name: generator.severity_name,
              tactic: generator.tactic,
              device: { hostname: generator.hostname },
            }),
          );
        }
        json(response, {
          ...(generator.total !== undefined
            ? { meta: { pagination: { total: generator.total } } }
            : {}),
          resources,
        });
        return;
      }
      const matched = recorded.find((entry) =>
        matchesRoute(entry.operation, request.method!, path),
      );
      if (matched) {
        if (matched.once) recorded.splice(recorded.indexOf(matched), 1);
        let payload = matched.response.body;
        const query = new URL(request.url!, "https://api.crowdstrike.com")
          .searchParams;
        const requested: unknown = body
          ? ((JSON.parse(body) as Record<string, unknown>).ids ??
            (JSON.parse(body) as Record<string, unknown>).composite_ids)
          : query.getAll("ids");
        if (
          matched.operation === "combined_summary_get" &&
          payload &&
          typeof payload === "object" &&
          "resources" in payload &&
          Array.isArray(payload.resources)
        )
          payload = {
            ...payload,
            resources: payload.resources.filter(
              (row: { id: string }) =>
                Array.isArray(requested) && requested.includes(row.id),
            ),
          };
        json(response, payload, matched.response.status, {
          "content-type": "",
          ...matched.response.headers,
        });
        return;
      }
      if (request.url?.startsWith("/alerts/queries/alerts/v2?")) {
        if (fake.queryVariant === "denied") {
          json(response, { errors: [{ message: "synthetic refusal" }] }, 403);
          return;
        }
        if (fake.queryVariant === "malformed") {
          json(response, { resources: "invalid" });
          return;
        }
        const offset = new URL(
          request.url,
          "https://api.crowdstrike.com",
        ).searchParams.get("offset");
        json(response, {
          meta: {
            pagination: { total: fake.queryVariant === "empty" ? 0 : 3 },
          },
          errors: [],
          resources:
            fake.queryVariant === "member"
              ? fake.alerts.map((alert) => alert.composite_id)
              : fake.queryVariant === "empty"
                ? []
                : offset === "0"
                  ? [D2, D1]
                  : [D3],
        });
        return;
      }
      if (
        request.url === "/alerts/entities/alerts/v2" &&
        request.method === "POST"
      ) {
        const ids = (JSON.parse(body) as { composite_ids: string[] })
          .composite_ids;
        json(response, {
          resources: fake.alerts
            .filter((alert) => ids.includes(alert.composite_id as string))
            .reverse(),
          errors: [],
        });
        return;
      }
      json(response, { errors: [] }, 418);
    });
  });
  if (process.env.S11_SOCKET_DELIVERY === "1") {
    socketPath = join(directory, "falcon.sock");
    await new Promise<void>((resolve) => server.listen(socketPath, resolve));
  } else
    await new Promise<void>((resolve) =>
      server.listen(0, "127.0.0.1", resolve),
    );
  const address = server.address();
  assert.ok(address);
  port = typeof address === "object" ? address.port : 0;
  const seed = await readFile(
    resolve("tests/fixtures/alerts/hydrate-page.json"),
  );
  assert.equal(
    createHash("sha256").update(seed).digest("hex"),
    "4be21331b0cde649c8c3913594cef92df922588b38a3a9d607f75b6edb8436b3",
  );
  const parsed = JSON.parse(seed.toString()) as {
    response: { body: { resources: Record<string, unknown>[] } };
  };
  fake.alerts = [
    ...parsed.response.body.resources,
    {
      composite_id: D3,
      severity_name: "Low",
      tactic: "Discovery",
      device: { hostname: "WIN-WS-43" },
    },
  ];
  config = join(directory, "config.json");
  await writeFile(
    config,
    JSON.stringify({
      version: 1,
      defaultProfile: "artium",
      profiles: {
        artium: {
          clientId: "synthetic-s01-client",
          clientSecret: { env: "ARTIUM_SECRET_0" },
          region: "us-1",
        },
      },
    }),
    { mode: 0o600 },
  );
  const pack = JSON.parse(
    execFileSync(
      "npm",
      ["pack", "--json", "--ignore-scripts", "--pack-destination", directory],
      { encoding: "utf8" },
    ),
  ) as { filename: string; files: { path: string }[] }[];
  assert.equal(pack.length, 1);
  for (const file of pack[0]!.files)
    assert.ok(
      [
        "package.json",
        "LICENSE",
        "README.md",
        "artium-invocations.json",
        "command-effects.json",
      ].includes(file.path) ||
        (file.path.startsWith("skills/falcon-axi/") &&
          file.path.endsWith(".md")) ||
        file.path.startsWith(".typescript-build/src/") ||
        [
          ".typescript-build/native/checksums.json",
          "native/prebuilds/linux-x64.node",
          "native/prebuilds/win32-x64.node",
        ].includes(file.path),
      `unpackaged authority: ${file.path}`,
    );
  const prefix = join(directory, "clean install");
  await mkdir(prefix);
  installPacked(
    resolve(dirname(fileURLToPath(import.meta.url)), "../../.."),
    join(directory, pack[0]!.filename),
    prefix,
  );
  executable = join(prefix, "node_modules", ".bin", "falcon-axi");
  if (process.env.S01_EVIDENCE_DIR) {
    const evidence = process.env.S01_EVIDENCE_DIR;
    const path = process.env.S01_ACTIVE_PATH ?? "native";
    const artifact = await readFile(join(directory, pack[0]!.filename));
    const hash = (data: Buffer): string =>
      createHash("sha256").update(data).digest("hex");
    const staged = (name: string): string =>
      join(evidence, `${name}.${process.pid}`);
    await copyFile(
      join(directory, pack[0]!.filename),
      staged(`${path}-package.tgz`),
    );
    await rename(
      staged(`${path}-package.tgz`),
      join(evidence, `${path}-package.tgz`),
    );
    await writeFile(
      staged(`${path}-inputs.json`),
      JSON.stringify(
        {
          sourceSha: execFileSync("git", ["rev-parse", "HEAD"], {
            encoding: "utf8",
          }).trim(),
          sourceDirty: Boolean(
            execFileSync("git", ["status", "--porcelain"], {
              encoding: "utf8",
            }).trim(),
          ),
          artifactSha256: hash(artifact),
          integrity: `sha512-${createHash("sha512").update(artifact).digest("base64")}`,
          schemaSha256: hash(
            await readFile(
              join(
                prefix,
                "node_modules/@knowttl/falcon-axi/.typescript-build/src/axi-credential.schema.json",
              ),
            ),
          ),
          runtime: process.version,
          runtimeSha256: hash(await readFile(process.execPath)),
          fixtureSha256: hash(seed),
          fixture: "tests/fixtures/alerts/hydrate-page.json",
          ...(process.env.S01_ARTIUM_ROOT
            ? {
                artiumSha: execFileSync(
                  "git",
                  ["-C", process.env.S01_ARTIUM_ROOT, "rev-parse", "HEAD"],
                  { encoding: "utf8" },
                ).trim(),
                artiumDirty: Boolean(
                  execFileSync(
                    "git",
                    [
                      "-C",
                      process.env.S01_ARTIUM_ROOT,
                      "status",
                      "--porcelain",
                    ],
                    { encoding: "utf8" },
                  ).trim(),
                ),
              }
            : {}),
        },
        null,
        2,
      ) + "\n",
      { mode: 0o600 },
    );
    await rename(
      staged(`${path}-inputs.json`),
      join(evidence, `${path}-inputs.json`),
    );
  }
  if (process.env.S01_ACTIVE_PATH === "artium") {
    const fixture = process.env.S01_ARTIUM_ROOT!;
    await mkdir(join(directory, "managed-bin"));
    await writeFile(
      join(directory, "managed-bin/artium-axi"),
      `#!/bin/sh\nexec '${process.execPath}' '${join(fixture, "dist/cli/artium-axi.mjs")}' "$@"\n`,
      { mode: 0o700 },
    );
    host = spawn(
      process.execPath,
      [join(fixture, "dist/test/falcon-s01-host.js")],
      {
        cwd: fixture,
        stdio: ["ignore", "pipe", "pipe", "ipc"],
        env: {
          ...process.env,
          S01_HOST_STATE: join(directory, "host"),
          S01_INSTALLED_EXECUTABLE: executable,
          S01_INSTALLED_SCHEMA: join(
            prefix,
            "node_modules/@knowttl/falcon-axi/.typescript-build/src/axi-credential.schema.json",
          ),
          S01_DELIVERY_PRELOAD: delivery,
          S01_DELIVERY_PORT: String(port),
          S01_CA: ca,
          ...(socketPath
            ? {
                S01_DELIVERY_SOCKET: socketPath,
                S11_DENY_LAUNCHER: process.env.S11_DENY_LAUNCHER,
              }
            : {}),
        },
      },
    );
    let diagnostics = "";
    host.stderr!.on("data", (chunk: Buffer) => {
      diagnostics += chunk.toString();
      if (process.env.S11_MUTATION) process.stderr.write(chunk);
    });
    hosted = await new Promise<NonNullable<typeof hosted>>(
      (resolve, reject) => {
        const ready = (message: unknown): void => {
          if (
            message &&
            typeof message === "object" &&
            "url" in message &&
            typeof message.url === "string"
          ) {
            host!.removeListener("message", ready);
            resolve(message as NonNullable<typeof hosted>);
          }
        };
        host!.on("message", ready);
        host!.once("error", reject);
        host!.once("exit", (code) =>
          reject(
            new Error(`Local Artium setup failed (${code}): ${diagnostics}`),
          ),
        );
      },
    );
  }
  reset();
});
after(async () => {
  if (host?.connected) {
    host.send("close");
    await new Promise<void>((resolve) => host!.once("exit", () => resolve()));
  }
  for (const socket of sockets) socket.destroy();
  await new Promise<void>((resolve) => server.close(() => resolve()));
  await rm(directory, { recursive: true, force: true });
});
export async function outboundErrors(): Promise<string[]> {
  const script = [
    "const report = (outcome) => { process.stdout.write(outcome); process.exit(); };",
    'require("node:net").connect({ host: "192.0.2.1", port: 443, timeout: 5000 })',
    '  .once("connect", () => report("connected"))',
    '  .once("timeout", () => report("timeout"))',
    '  .once("error", (error) => report(error.code ?? error.message));',
  ].join("\n");
  const inProcess = await new Promise<string>((resolve) => {
    const socket = connect({ host: "192.0.2.1", port: 443, timeout: 5000 });
    socket.once("connect", () => {
      socket.destroy();
      resolve("connected");
    });
    socket.once("timeout", () => {
      socket.destroy();
      resolve("timeout");
    });
    socket.once("error", (error: Error & { code?: string }) =>
      resolve(error.code ?? error.message),
    );
  });
  const child = spawnSync(process.execPath, ["-e", script], {
    env: {},
    encoding: "utf8",
    timeout: 10000,
  });
  return [inProcess, child.stdout];
}
