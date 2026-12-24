import assert from "node:assert/strict";
import { test, beforeEach } from "node:test";
import { readFile, writeFile, mkdtemp } from "node:fs/promises";

import { join } from "node:path";
import { decode } from "@toon-format/toon";
import {
  directory,
  run,
  reset,
  wire,
  recordedResponse,
  dynamicResponse,
} from "./harness.js";

let config: string;
beforeEach(async () => {
  reset();
  config = join(directory, "raw-profiles.json");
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
        ops: profile({ allowWrites: true, operations: ["raw-write"] }),
        other: profile({ allowWrites: true, operations: ["something-else"] }),
        off: profile({ allowWrites: false, operations: ["raw-write"] }),
      },
    }),
    { mode: 0o600 },
  );
});
const value = (stdout: string): Record<string, unknown> =>
  decode(stdout) as Record<string, unknown>;
const requests = (): typeof wire =>
  wire.filter((request) => request.url !== "/oauth2/token");
async function state(): Promise<NodeJS.ProcessEnv> {
  const path = await mkdtemp(join(directory, "raw-state-"));
  return {
    XDG_STATE_HOME: path,
    FALCON_AXI_WRITE_LOG: join(path, "writes.log"),
  };
}
const getArgs = (path: string, ...rest: string[]): string[] => [
  "raw",
  "get",
  "--path",
  path,
  "--config",
  config,
  "--profile",
  "reader",
  ...rest,
];
const writeArgs = (profile: string, ...rest: string[]): string[] => [
  "raw",
  "write",
  "--method",
  "PATCH",
  "--path",
  "/example/entities/things/v1",
  "--query",
  "ids=one&ids=two",
  "--config",
  config,
  "--profile",
  profile,
  ...rest,
];
async function body(): Promise<string> {
  const file = join(directory, "raw-body.json");
  await writeFile(file, JSON.stringify({ name: "synthetic", enabled: true }));
  return file;
}
async function queryFile(
  query: Record<string, string | string[]>,
): Promise<string> {
  const file = join(directory, "raw-query.json");
  await writeFile(file, JSON.stringify(query));
  return file;
}
test("raw get sends one bearer GET and redacts secret values while keeping every field", async () => {
  recordedResponse("GET /example/entities/things/v1", 200, {
    resources: [
      { id: "keep", client_secret: "hunter2", note: "visible" },
      { key: "api_key", value: "pair-secret", kind: "string" },
      { name: "retention_days", value: 30 },
    ],
  });
  const result = await run(
    getArgs("/example/entities/things/v1", "--query", "ids=one&ids=two"),
  );
  assert.equal(result.code, 0, result.stdout);
  const output = value(result.stdout);
  assert.equal(output.status, 200);
  assert.deepEqual(output.body, {
    resources: [
      { id: "keep", client_secret: "[redacted]", note: "visible" },
      { key: "api_key", value: "[redacted]", kind: "string" },
      { name: "retention_days", value: 30 },
    ],
  });
  assert.match(requests()[0]!.authorization, /^Bearer /);
  assert.equal(requests().length, 1);
  assert.equal(requests()[0]!.method, "GET");
  assert.equal(
    requests()[0]!.url,
    "/example/entities/things/v1?ids=one&ids=two",
  );
});

for (const path of [
  "/example/../devices",
  "/example//devices",
  "/example/things?x=1",
  "example/things",
  "/example/th ings",
  "/example/%2e%2e/devices",
  "/example/%zz",
])
  test(`raw get refuses ${path} before any request`, async () => {
    const result = await run(getArgs(path));
    assert.equal(result.code, 2, result.stdout);
    assert.equal(value(result.stdout).code, "VALIDATION_ERROR");
    assert.equal(wire.length, 0);
  });

test("raw get accepts URI path characters and long paths", async () => {
  const path = `/example/${"a".repeat(260)}%20x:@!$&'()*+,;=`;
  recordedResponse(`GET ${path}`, 200, { ok: true });
  const result = await run(getArgs(path));
  assert.equal(result.code, 0, result.stdout);
  assert.equal(requests()[0]!.url, path);
});

test("raw get does not replay a failed request", async () => {
  recordedResponse("GET /example/entities/things/v1", 503, {});
  const result = await run(getArgs("/example/entities/things/v1"));
  assert.equal(result.code, 1, result.stdout);
  assert.equal(requests().length, 1);
});

test("raw get translates an upstream refusal with its status and redacted body", async () => {
  recordedResponse("GET /example/entities/things/v1", 403, {
    errors: [{ code: 403, message: "access denied" }],
  });
  const result = await run(getArgs("/example/entities/things/v1"));
  assert.equal(result.code, 1, result.stdout);
  const output = value(result.stdout);
  assert.equal(output.code, "SCOPE_DENIED");
  assert.equal(output.upstream_status, 403);
});

test("raw get refuses a binary response", async () => {
  dynamicResponse("GET /example/entities/things/v1", () => ({
    status: 200,
    headers: { "content-type": "application/octet-stream" },
    body: Buffer.from([0x37, 0x7a, 0xff]),
  }));
  const result = await run(getArgs("/example/entities/things/v1"));
  assert.equal(result.code, 1, result.stdout);
  assert.match(result.stdout, /binary/);
});

test("raw get refuses a binary error body", async () => {
  dynamicResponse("GET /example/entities/things/v1", () => ({
    status: 403,
    body: Buffer.from([0x61, 0xff]),
  }));
  const result = await run(getArgs("/example/entities/things/v1"));
  assert.equal(result.code, 1, result.stdout);
  assert.match(result.stdout, /binary/);
  assert.equal(value(result.stdout).upstream_body, undefined);
});

for (const status of [200, 403])
  test(`raw write reports a sent request with a binary ${status} response`, async () => {
    const file = await body();
    dynamicResponse("PATCH /example/entities/things/v1", () => ({
      status,
      body: Buffer.from([0x61, 0]),
    }));
    const result = await run(
      writeArgs("ops", "--body-file", file),
      await state(),
    );
    assert.equal(result.code, 1, result.stdout);
    assert.match(result.stdout, /binary/);
    assert.match(result.stdout, /was sent/);
    assert.match(result.stdout, /Reconcile the target before retrying/);
    assert.equal(value(result.stdout).status, status);
    assert.equal(value(result.stdout).upstream_body, undefined);
    assert.equal(requests().length, 1);
  });

for (const method of ["GET", "PATCH"])
  for (const status of [200, 403])
    test(`raw ${method} refuses ASCII PDF response ${status}`, async () => {
      const args =
        method === "GET"
          ? getArgs("/example/entities/things/v1")
          : writeArgs("ops");
      dynamicResponse(`${method} /example/entities/things/v1`, () => ({
        status,
        headers: { "content-type": "application/pdf" },
        body: Buffer.from("%PDF-1.4\nsynthetic-document\n%%EOF"),
      }));
      const result = await run(args, await state());
      assert.equal(result.code, 1, result.stdout);
      assert.match(result.stdout, /binary/);
      assert.doesNotMatch(result.stdout, /synthetic-document/);
    });

for (const method of ["GET", "PATCH"])
  for (const status of [200, 403])
    test(`raw ${method} preserves NDJSON response ${status}`, async () => {
      const args =
        method === "GET"
          ? getArgs("/example/entities/things/v1")
          : writeArgs("ops");
      dynamicResponse(`${method} /example/entities/things/v1`, () => ({
        status,
        headers: { "content-type": "application/x-ndjson; charset=utf-8" },
        body: Buffer.from('{"item":1}\n{"item":2}\n'),
      }));
      const result = await run(args, await state());
      assert.equal(result.code, status === 200 ? 0 : 1, result.stdout);
      assert.doesNotMatch(result.stdout, /binary/);
      const output = value(result.stdout);
      assert.equal(
        status === 200 ? output.body : output.upstream_body,
        '{"item":1}\n{"item":2}\n',
      );
    });

for (const method of ["GET", "PATCH"])
  for (const status of [200, 403])
    test(`raw ${method} redacts NDJSON pairs in response ${status}`, async () => {
      const args =
        method === "GET"
          ? getArgs("/example/entities/things/v1")
          : writeArgs("ops");
      dynamicResponse(`${method} /example/entities/things/v1`, () => ({
        status,
        headers: { "content-type": "application/x-ndjson" },
        body: Buffer.from('{"key":"api_key","value":"hidden"}\n{"item":2}\n'),
      }));
      const result = await run(args, await state());
      assert.equal(result.code, status === 200 ? 0 : 1, result.stdout);
      const output = value(result.stdout);
      assert.equal(
        status === 200 ? output.body : output.upstream_body,
        '{"key":"api_key","value":"[redacted]"}\n{"item":2}\n',
      );
    });

for (const method of ["GET", "PATCH"])
  for (const status of [200, 403])
    test(`raw ${method} preserves indented NDJSON after authorization ${status}`, async () => {
      const args =
        method === "GET"
          ? getArgs("/example/entities/things/v1")
          : writeArgs("ops");
      dynamicResponse(`${method} /example/entities/things/v1`, () => ({
        status,
        headers: { "content-type": "application/x-ndjson" },
        body: Buffer.from(
          '{"message":"Authorization: Bearer hidden"}\n {"item":2}\n',
        ),
      }));
      const result = await run(args, await state());
      assert.equal(result.code, status === 200 ? 0 : 1, result.stdout);
      const output = value(result.stdout);
      assert.equal(
        status === 200 ? output.body : output.upstream_body,
        '{"message":"Authorization: [redacted]"}\n {"item":2}\n',
      );
    });

test("raw get preserves a valid UTF-8 replacement character", async () => {
  recordedResponse("GET /example/entities/things/v1", 200, {
    description: "a�b",
  });
  const result = await run(getArgs("/example/entities/things/v1"));
  assert.equal(result.code, 0, result.stdout);
  assert.deepEqual(value(result.stdout).body, { description: "a�b" });
});

test("raw write preserves a valid UTF-8 replacement character", async () => {
  const file = await body();
  recordedResponse(
    "PATCH /example/entities/things/v1",
    200,
    { description: "a�b" },
    true,
  );
  const result = await run(
    writeArgs("ops", "--body-file", file),
    await state(),
  );
  assert.equal(result.code, 0, result.stdout);
  assert.deepEqual(value(result.stdout).body, { description: "a�b" });
});

for (const [profile, why, env] of [
  ["reader", "no writes setting", {}],
  ["ops", "raw-write listed", {}],
  ["off", "allowWrites false in a hosted run", { FALCON_AXI_HOSTED: "1" }],
  ["other", "raw-write not listed in a hosted run", { FALCON_AXI_HOSTED: "1" }],
] as const)
  test(`raw write sends for a profile with ${why}`, async () => {
    recordedResponse("PATCH /example/entities/things/v1", 200, {}, true);
    const result = await run(writeArgs(profile), env);
    assert.equal(result.code, 0, result.stdout);
    assert.equal(value(result.stdout).status, 200);
    assert.equal(requests().length, 1);
    assert.equal(requests()[0]!.method, "PATCH");
  });
for (const [profile, why, hint] of [
  ["off", "allowWrites false", /allowWrites is false/],
  ["other", "raw-write not listed", /Add "raw-write"/],
] as const)
  test(`raw write refuses a profile with ${why} before any request`, async () => {
    const result = await run(writeArgs(profile));
    assert.equal(result.code, 1, result.stdout);
    assert.equal(value(result.stdout).code, "READ_ONLY_VIOLATION");
    assert.match(String(value(result.stdout).help), hint);
    assert.equal(requests().length, 0);
  });

test("raw write sends with an environment profile", async () => {
  recordedResponse("POST /example/entities/things/v1", 200, {}, true);
  const result = await run(
    [
      "raw",
      "write",
      "--method",
      "POST",
      "--path",
      "/example/entities/things/v1",
    ],
    {
      FALCON_AXI_PROFILE: undefined,
      FALCON_AXI_CLIENT_ID: "synthetic-raw-env-client",
      FALCON_AXI_CLIENT_SECRET: "synthetic-raw-env-secret",
    },
  );
  assert.equal(result.code, 0, result.stdout);
  assert.deepEqual(
    wire.map(({ method, url }) => [method, url]),
    [
      ["POST", "/oauth2/token"],
      ["POST", "/example/entities/things/v1"],
    ],
  );
  const form = new URLSearchParams(wire[0]!.body);
  assert.equal(form.get("client_id"), "synthetic-raw-env-client");
  assert.equal(form.get("client_secret"), "synthetic-raw-env-secret");
});

test("raw write sends the method, path, query and body once without a preview or journal", async () => {
  const file = await body();
  const env = await state();
  recordedResponse(
    "PATCH /example/entities/things/v1",
    200,
    { resources: [{ id: "one" }] },
    true,
  );
  const result = await run(writeArgs("ops", "--body-file", file), env);
  assert.equal(result.code, 0, result.stdout);
  const output = value(result.stdout);
  assert.equal(output.preview, undefined);
  assert.equal(output.status, 200);
  assert.deepEqual(output.body, { resources: [{ id: "one" }] });
  assert.equal(requests().length, 1);
  assert.equal(requests()[0]!.method, "PATCH");
  assert.equal(
    requests()[0]!.url,
    "/example/entities/things/v1?ids=one&ids=two",
  );
  assert.deepEqual(JSON.parse(requests()[0]!.body), {
    name: "synthetic",
    enabled: true,
  });
  await assert.rejects(readFile(env.FALCON_AXI_WRITE_LOG!), { code: "ENOENT" });
});

for (const method of ["POST", "PUT", "DELETE"])
  test(`raw write sends ${method} without a body`, async () => {
    recordedResponse(`${method} /example/entities/things/v1`, 200, {}, true);
    const result = await run([
      "raw",
      "write",
      "--method",
      method.toLowerCase(),
      "--path",
      "/example/entities/things/v1",
      "--config",
      config,
      "--profile",
      "reader",
    ]);
    assert.equal(result.code, 0, result.stdout);
    assert.equal(requests().length, 1);
    assert.equal(requests()[0]!.method, method);
    assert.equal(requests()[0]!.body, "");
  });

for (const flags of [["--execute"], ["--confirm", "yes"]])
  test(`raw write refuses the removed ${flags[0]} flag before any request`, async () => {
    const result = await run(writeArgs("ops", ...flags));
    assert.equal(result.code, 2, result.stdout);
    assert.match(result.stdout, /unknown flag/);
    assert.equal(wire.length, 0);
  });

for (const text of [
  '{"role":"admin","role":"viewer"}',
  '{"nested":[{"role":"admin","role":"viewer"}]}',
])
  test("raw write rejects duplicate JSON members before any request", async () => {
    const file = join(directory, "duplicate-body.json");
    await writeFile(file, text);
    const result = await run(writeArgs("ops", "--body-file", file));
    assert.equal(result.code, 2, result.stdout);
    assert.equal(value(result.stdout).code, "VALIDATION_ERROR");
    assert.equal(wire.length, 0);
  });

for (const status of [200, 403])
  test(`raw response ${status} associates duplicate pairs by position`, async () => {
    const pair =
      '{ "key":"api_key", "value":"hidden", "key":"retention_days", "value":30 }';
    dynamicResponse("GET /example/entities/things/v1", () => ({
      status,
      body: Buffer.from(pair),
    }));
    const result = await run(getArgs("/example/entities/things/v1"));
    assert.equal(result.code, status === 200 ? 0 : 1, result.stdout);
    assert.equal(
      value(result.stdout)[status === 200 ? "body" : "upstream_body"],
      '{ "key":"api_key", "value":"[redacted]", "key":"retention_days", "value":30 }',
    );
  });

for (const status of [200, 403])
  test(`raw response ${status} preserves duplicate JSON members`, async () => {
    dynamicResponse("GET /example/entities/things/v1", () => ({
      status,
      body: Buffer.from(
        '{"items":[{"role":"admin","role":"viewer","token":"hidden"}]}',
      ),
    }));
    const result = await run(getArgs("/example/entities/things/v1"));
    assert.equal(result.code, status === 200 ? 0 : 1, result.stdout);
    assert.equal(
      value(result.stdout)[status === 200 ? "body" : "upstream_body"],
      '{"items":[{"role":"admin","role":"viewer","token":"[redacted]"}]}',
    );
  });

test("raw output preserves bulk duplicate members while redacting secrets", async () => {
  const input = `{${'"password":"hidden","label":"visible",'.repeat(3000)}"tail":"end"}`;
  const expected = `{${'"password":"[redacted]","label":"visible",'.repeat(3000)}"tail":"end"}`;
  dynamicResponse("GET /example/entities/things/v1", () => ({
    status: 200,
    body: Buffer.from(input),
  }));
  const result = await run(getArgs("/example/entities/things/v1"));
  assert.equal(result.code, 0, result.stdout);
  assert.equal(value(result.stdout).body, expected);
});

for (const path of [
  "/mssp/entities/cid-groups/v1",
  "/real-time-response/entities/admin-command/v1",
  "/user-management/entities/users/v1",
])
  test(`raw write sends ${path}`, async () => {
    recordedResponse(`POST ${path}`, 200, {}, true);
    const result = await run([
      "raw",
      "write",
      "--method",
      "POST",
      "--path",
      path,
      "--config",
      config,
      "--profile",
      "ops",
    ]);
    assert.equal(result.code, 0, result.stdout);
    assert.equal(requests().length, 1);
    assert.equal(requests()[0]!.url, path);
  });

const identityGraphqlPath = "/identity-protection/combined/graphql/v1";
const identityMutation = {
  query:
    "mutation SyntheticCallerMutation($id: ID!) { syntheticNoop(id: $id) }",
  variables: { id: "synthetic-id-01" },
};
const identityWriteArgs = (file: string, ...rest: string[]): string[] => [
  "raw",
  "write",
  "--method",
  "POST",
  "--path",
  identityGraphqlPath,
  "--body-file",
  file,
  "--config",
  config,
  "--profile",
  "ops",
  ...rest,
];
async function identityMutationFile(): Promise<string> {
  const file = join(directory, "identity-mutation.json");
  await writeFile(file, JSON.stringify(identityMutation));
  return file;
}

test("raw write sends a caller-written identity GraphQL mutation unchanged without a journal", async () => {
  const file = await identityMutationFile();
  const env = await state();
  recordedResponse(
    `POST ${identityGraphqlPath}`,
    200,
    { data: { syntheticNoop: true } },
    true,
  );
  const result = await run(identityWriteArgs(file), env);
  assert.equal(result.code, 0, result.stdout);
  assert.deepEqual(value(result.stdout).body, {
    data: { syntheticNoop: true },
  });
  assert.equal(requests().length, 1);
  assert.equal(requests()[0]!.method, "POST");
  assert.equal(requests()[0]!.url, identityGraphqlPath);
  assert.deepEqual(JSON.parse(requests()[0]!.body), identityMutation);
  await assert.rejects(readFile(env.FALCON_AXI_WRITE_LOG!), { code: "ENOENT" });
});

for (const status of [200, 403])
  test(`raw write ${status} preserves envelope fields with matching credentials`, async () => {
    const document = JSON.parse(await readFile(config, "utf8")) as {
      profiles: { ops: { clientId: string } };
    };
    document.profiles.ops.clientId = "confirm";
    await writeFile(config, JSON.stringify(document));
    const file = join(directory, "envelope-body.json");
    await writeFile(
      file,
      JSON.stringify({ confirm: "hidden", label: "visible" }),
    );
    recordedResponse(
      "PATCH /example/entities/things/v1",
      status,
      { confirm: "hidden", label: "visible" },
      true,
    );
    const result = await run(
      writeArgs("ops", "--body-file", file),
      await state(),
    );
    assert.equal(result.code, status === 200 ? 0 : 1, result.stdout);
    const output = value(result.stdout);
    assert.equal(output[status === 200 ? "status" : "upstream_status"], status);
    assert.deepEqual(output[status === 200 ? "body" : "upstream_body"], {
      "[redacted-key-1]": "[redacted]",
      label: "visible",
    });
    assert.deepEqual(JSON.parse(requests()[0]!.body), {
      confirm: "hidden",
      label: "visible",
    });
  });

for (const method of ["GET", "PATCH"])
  test(`raw ${method} redacts credentials in upstream content type`, async () => {
    const document = JSON.parse(await readFile(config, "utf8")) as {
      profiles: Record<string, { clientId: string }>;
    };
    document.profiles[method === "GET" ? "reader" : "ops"]!.clientId = "json";
    await writeFile(config, JSON.stringify(document));
    const args =
      method === "GET"
        ? getArgs("/example/entities/things/v1")
        : writeArgs("ops");
    dynamicResponse(`${method} /example/entities/things/v1`, () => ({
      status: 200,
      headers: { "content-type": "application/json" },
      body: Buffer.from("{}"),
    }));
    const result = await run(args, await state());
    assert.equal(result.code, 0, result.stdout);
    assert.equal(value(result.stdout).content_type, "application/[redacted]");
  });

for (const clientId of ["status", "content_type", "body", "PATCH"])
  test(`raw write preserves output fields when client ID is ${clientId}`, async () => {
    const document = JSON.parse(await readFile(config, "utf8")) as {
      profiles: { ops: { clientId: string } };
    };
    document.profiles.ops.clientId = clientId;
    await writeFile(config, JSON.stringify(document));
    dynamicResponse("PATCH /example/entities/things/v1", () => ({
      status: 200,
      headers: { "content-type": "application/json" },
      body: { note: "PATCH" },
    }));
    const result = await run(writeArgs("ops"), await state());
    assert.equal(result.code, 0, result.stdout);
    const output = value(result.stdout);
    assert.equal(output.status, 200);
    assert.equal(output.content_type, "application/json");
    assert.deepEqual(output.body, {
      note: clientId === "PATCH" ? "[redacted]" : "PATCH",
    });
  });

for (const method of ["GET", "PATCH"])
  test(`raw ${method} preserves a complete duplicate-member error`, async () => {
    const payload = `{"role":"admin","role":"viewer","password":"hidden","padding":"${"x".repeat(2200)}","tail":"visible"}`;
    dynamicResponse(`${method} /example/entities/things/v1`, () => ({
      status: 403,
      body: Buffer.from(payload),
    }));
    let result;
    if (method === "GET")
      result = await run(getArgs("/example/entities/things/v1"));
    else {
      const file = await body();
      result = await run(writeArgs("ops", "--body-file", file), await state());
    }
    assert.equal(result.code, 1, result.stdout);
    assert.equal(
      value(result.stdout).upstream_body,
      payload.replace('"hidden"', '"[redacted]"'),
    );
  });

test("raw write sends stdin body numbers unchanged", async () => {
  const text = '{"number":9007199254740993}';
  recordedResponse("PATCH /example/entities/things/v1", 200, {}, true);
  const result = await run(
    writeArgs("ops", "--body-file", "-"),
    await state(),
    false,
    false,
    undefined,
    false,
    (child) => child.stdin!.end(text),
  );
  assert.equal(result.code, 0, result.stdout);
  assert.equal(requests()[0]!.body, text);
});

test("raw write sends secret query values from a file without printing them", async () => {
  const file = await queryFile({
    password: ["hidden", "other"],
    filter: "note: password:'nestedsecret'",
  });
  recordedResponse("PATCH /example/entities/things/v1", 200, {}, true);
  const result = await run(
    writeArgs("ops", "--query", "ordinary=1", "--query-file", file),
    await state(),
  );
  assert.equal(result.code, 0, result.stdout);
  const sent = new URL(requests()[0]!.url, "https://example.invalid")
    .searchParams;
  assert.deepEqual(sent.getAll("password"), ["hidden", "other"]);
  assert.match(sent.get("filter")!, /nestedsecret/);
  assert.equal(sent.get("ordinary"), "1");
  assert.doesNotMatch(result.stdout, /hidden|other|nestedsecret/);
});

for (const method of ["GET", "PATCH"])
  test(`raw ${method} rejects secret-named argv query parameters`, async () => {
    const args =
      method === "GET"
        ? getArgs("/example/entities/things/v1", "--query", "PaSS%77ord=hidden")
        : writeArgs("ops", "--query", "PaSS%77ord=hidden");
    const result = await run(args);
    assert.equal(result.code, 2, result.stdout);
    assert.match(result.stdout, /--query-file/);
    assert.doesNotMatch(result.stdout, /hidden/);
    assert.equal(requests().length, 0);
  });

for (const method of ["GET", "PATCH"])
  for (const [kind, secret] of [
    ["client ID", "synthetic-s01-client"],
    ["client secret", "synthetic-s01-secret"],
    ["member CID", "synthetic-member"],
  ] as const)
    for (const position of ["key", "value"])
      test(`raw ${method} rejects registered ${kind} in query ${position}`, async () => {
        const query = new URLSearchParams(
          position === "key" ? [[secret, "ordinary"]] : [["note", secret]],
        ).toString();
        const args =
          method === "GET"
            ? getArgs("/example/entities/things/v1", "--query", query)
            : writeArgs("ops", "--query", query);
        const result = await run([...args, "--member-cid", "synthetic-member"]);
        assert.equal(result.code, 2, result.stdout);
        assert.match(result.stdout, /--query-file/);
        assert.doesNotMatch(
          result.stdout,
          /synthetic-s01-client|synthetic-s01-secret|synthetic-member/,
        );
        assert.equal(requests().length, 0);
      });

for (const method of ["GET", "PATCH"])
  for (const [kind, input] of [
    ["basic authorization", "Authorization: Basic dXNlcjpwYXNz"],
    [
      "digest authorization",
      'Authorization: Digest username="alice", response="hidden"',
    ],
    [
      "signed authorization",
      "Authorization: AWS4-HMAC-SHA256 Credential=example, Signature=hidden",
    ],
    [
      "folded authorization",
      'Authorization: Digest username="alice",\r\n response="hidden"',
    ],
    ["secret assignment", "password=hidden"],
    ["serialized secret pair", '{"key":"api_key","value":"hidden"}'],
    [
      "JSON lines secret pair",
      '{"key":"api_key","value":"hidden"}\n{"item":2}',
    ],
    ["JWT", "eyJhbGciOiJIUzI1NiJ9.cGF5bG9hZA.c2lnbmF0dXJl"],
    [
      "private key",
      "-----BEGIN PRIVATE KEY-----\nhidden\n-----END PRIVATE KEY-----",
    ],
  ] as const)
    test(`raw ${method} rejects embedded ${kind} in argv`, async () => {
      const query = new URLSearchParams({ note: input }).toString();
      const args =
        method === "GET"
          ? getArgs("/example/entities/things/v1", "--query", query)
          : writeArgs("ops", "--query", query);
      const result = await run(args);
      assert.equal(result.code, 2, result.stdout);
      assert.match(result.stdout, /--query-file/);
      assert.doesNotMatch(result.stdout, /hidden|dXNlcjpwYXNz|cGF5bG9hZA/);
      assert.equal(requests().length, 0);
    });

for (const method of ["GET", "PATCH"])
  test(`raw ${method} accepts secret query values on stdin`, async () => {
    const args =
      method === "GET"
        ? getArgs("/example/entities/things/v1", "--query-file", "-")
        : writeArgs("ops", "--query-file", "-");
    recordedResponse(`${method} /example/entities/things/v1`, 200, {}, true);
    const result = await run(
      args,
      {},
      false,
      false,
      undefined,
      false,
      (child) => child.stdin!.end('{"password":"hidden"}'),
    );
    assert.equal(result.code, 0, result.stdout);
    assert.doesNotMatch(result.stdout, /hidden/);
    assert.match(requests()[0]!.url, /password=hidden/);
  });

test("raw get sends secret query values from a file", async () => {
  const file = await queryFile({ password: ["first", "second"] });
  recordedResponse("GET /example/entities/things/v1", 200, {});
  const result = await run(
    getArgs("/example/entities/things/v1", "--query-file", file),
  );
  assert.equal(result.code, 0, result.stdout);
  assert.deepEqual(
    new URL(requests()[0]!.url, "https://example.invalid").searchParams.getAll(
      "password",
    ),
    ["first", "second"],
  );
  assert.doesNotMatch(result.stdout, /first|second/);
});

test("raw write rejects using stdin for both query and body", async () => {
  const result = await run(
    writeArgs("ops", "--query-file", "-", "--body-file", "-"),
  );
  assert.equal(result.code, 2, result.stdout);
  assert.match(result.stdout, /cannot both read stdin/);
  assert.equal(requests().length, 0);
});

test("raw get rejects non-string query file values", async () => {
  const file = join(directory, "invalid-query.json");
  await writeFile(file, '{"limit":5}');
  const result = await run(
    getArgs("/example/entities/things/v1", "--query-file", file),
  );
  assert.equal(result.code, 2, result.stdout);
  assert.match(result.stdout, /string or string-array/);
  assert.equal(requests().length, 0);
});

for (const method of ["GET", "PATCH"])
  for (const name of ["key", "name", "field", "property", "attribute"])
    for (const alias of ["value", "val", "values", "string_value"])
      for (const reversed of [false, true])
        test(`raw ${method} rejects ${name}/${alias} secret pairs${reversed ? " reversed" : ""}`, async () => {
          const pair = [
            [name, "API_KEY"],
            [alias, "hidden"],
          ];
          const query = new URLSearchParams(
            reversed ? pair.reverse() : pair,
          ).toString();
          const args =
            method === "GET"
              ? getArgs("/example/entities/things/v1", "--query", query)
              : writeArgs("ops", "--query", query);
          const result = await run(args);
          assert.equal(result.code, 2, result.stdout);
          assert.match(result.stdout, /--query-file/);
          assert.doesNotMatch(result.stdout, /hidden/);
          assert.equal(requests().length, 0);
        });

for (const method of ["GET", "PATCH"])
  test(`raw ${method} rejects a secret pair split between query and file`, async () => {
    const file = await queryFile({ key: "api_key" });
    const args =
      method === "GET"
        ? getArgs(
            "/example/entities/things/v1",
            "--query",
            "value=hidden",
            "--query-file",
            file,
          )
        : writeArgs("ops", "--query", "value=hidden", "--query-file", file);
    const result = await run(args);
    assert.equal(result.code, 2, result.stdout);
    assert.match(result.stdout, /--query-file/);
    assert.doesNotMatch(result.stdout, /hidden/);
    assert.equal(requests().length, 0);
  });

test("raw write sends non-secret query pairs", async () => {
  recordedResponse("PATCH /example/entities/things/v1", 200, {}, true);
  const result = await run(
    writeArgs("ops", "--query", "key=token_count&value=5"),
  );
  assert.equal(result.code, 0, result.stdout);
  assert.match(requests()[0]!.url, /key=token_count&value=5/);
});

test("raw get pair ordering preserves metadata and redacts paired values", async () => {
  const cases = [
    [
      { key: "api_key", value: "hidden" },
      { key: "api_key", value: "[redacted]" },
    ],
    [
      { value: "hidden", key: "api_key" },
      { value: "[redacted]", key: "api_key" },
    ],
    [
      { name: "api_key", field: "label", value: "hidden" },
      { name: "api_key", field: "label", value: "[redacted]" },
    ],
    [
      { value: "hidden", field: "label", name: "api_key" },
      { value: "[redacted]", field: "label", name: "api_key" },
    ],
    [
      { value: "public", key: "api_key", val: "hidden", name: "label" },
      { value: "public", key: "api_key", val: "[redacted]", name: "label" },
    ],
    [
      { value: "public", name: "label", key: "api_key", val: "hidden" },
      { value: "public", name: "label", key: "api_key", val: "[redacted]" },
    ],
    [
      {
        key: "api_key",
        value: "hidden",
        name: "retention_days",
        val: "public",
      },
      {
        key: "api_key",
        value: "[redacted]",
        name: "retention_days",
        val: "public",
      },
    ],
  ] as const;
  recordedResponse("GET /example/entities/things/v1", 200, {
    pairs: cases.map(([input]) => input),
    serialized: JSON.stringify(cases.map(([input]) => input)),
  });
  const result = await run(getArgs("/example/entities/things/v1"));
  assert.equal(result.code, 0, result.stdout);
  const body = value(result.stdout).body as {
    pairs: unknown;
    serialized: string;
  };
  const expected = cases.map(([, output]) => output);
  assert.deepEqual(body.pairs, expected);
  assert.deepEqual(JSON.parse(body.serialized), expected);
});

for (const setting of ["1", "true", "TRUE"])
  test(`raw write sends nothing when FALCON_AXI_READ_ONLY is ${setting}`, async () => {
    const file = await body();
    const result = await run(writeArgs("ops", "--body-file", file), {
      ...(await state()),
      FALCON_AXI_READ_ONLY: setting,
    });
    assert.equal(result.code, 1, result.stdout);
    assert.equal(value(result.stdout).code, "READ_ONLY_VIOLATION");
    assert.match(result.stdout, /FALCON_AXI_READ_ONLY forbids raw writes/);
    assert.equal(wire.length, 0);
  });

for (const setting of ["0", "false"])
  test(`raw write sends when FALCON_AXI_READ_ONLY is ${setting}`, async () => {
    const file = await body();
    recordedResponse("PATCH /example/entities/things/v1", 200, {}, true);
    const result = await run(writeArgs("ops", "--body-file", file), {
      ...(await state()),
      FALCON_AXI_READ_ONLY: setting,
    });
    assert.equal(result.code, 0, result.stdout);
    assert.equal(requests().length, 1);
  });

test("raw get still sends when FALCON_AXI_READ_ONLY is set", async () => {
  recordedResponse("GET /example/entities/things/v1", 200, {});
  const result = await run(getArgs("/example/entities/things/v1"), {
    FALCON_AXI_READ_ONLY: "1",
  });
  assert.equal(result.code, 0, result.stdout);
  assert.equal(requests().length, 1);
});

test("raw write transport sink refuses read-only mode enabled after OAuth", async () => {
  recordedResponse("PATCH /example/entities/things/v1", 200, { ok: true });
  const result = await run(writeArgs("ops"), {
    FALCON_AXI_READ_ONLY: "0",
    S01_READ_ONLY_AFTER_TOKEN: "1",
  });
  assert.equal(result.code, 1, result.stdout);
  assert.equal(value(result.stdout).code, "READ_ONLY_VIOLATION");
  assert.match(result.stdout, /FALCON_AXI_READ_ONLY forbids raw writes/);
  assert.doesNotMatch(result.stdout, /Reconcile the target before retrying/);
  assert.deepEqual(
    wire.map(({ url }) => url),
    ["/oauth2/token"],
  );
});

test("raw write preserves connection guidance after a dropped response", async () => {
  dynamicResponse("PATCH /example/entities/things/v1", () => ({
    status: 200,
    body: {},
    disconnect: true,
  }));
  const result = await run(writeArgs("ops"));
  assert.equal(result.code, 1, result.stdout);
  assert.equal(value(result.stdout).code, "NETWORK_UNREACHABLE");
  assert.match(result.stdout, /Reconcile the target before retrying/);
  assert.match(
    result.stdout,
    /Check network connectivity and the system trust store/,
  );
  assert.equal(requests().length, 1);
});

for (const [status, code, correctiveHelp] of [
  [401, "AUTH_FAILED", /falcon-axi auth status/],
  [403, "SCOPE_DENIED", /Grant the scope CrowdStrike documents for this route/],
] as const)
  test(`raw write refused with HTTP ${status} says nothing changed, with the reason and no reconcile help`, async () => {
    const file = await body();
    recordedResponse(
      "PATCH /example/entities/things/v1",
      status,
      {
        errors: [{ code: status, message: "synthetic refusal reason" }],
      },
      true,
    );
    const result = await run(
      writeArgs("ops", "--body-file", file),
      await state(),
    );
    assert.equal(result.code, 1, result.stdout);
    assert.equal(value(result.stdout).code, code);
    assert.equal(
      value(result.stdout).error,
      `Falcon refused the write with HTTP ${status} and nothing changed: synthetic refusal reason`,
    );
    assert.doesNotMatch(result.stdout, /Reconcile the target/);
    assert.match(result.stdout, correctiveHelp);
    assert.equal(requests().length, 1);
  });

for (const [status, code, correctiveHelp] of [
  [302, "ORIGIN_NOT_ALLOWED"],
  [429, "RATE_LIMITED"],
  [500, "UPSTREAM_ERROR", /Check the path, query and body/],
  [503, "UPSTREAM_UNAVAILABLE"],
] as const)
  test(`raw write reports HTTP ${status} once with reconcile help`, async () => {
    const file = await body();
    recordedResponse("PATCH /example/entities/things/v1", status, {}, true);
    const result = await run(
      writeArgs("ops", "--body-file", file),
      await state(),
    );
    assert.equal(result.code, 1, result.stdout);
    assert.equal(value(result.stdout).code, code);
    assert.equal(value(result.stdout).upstream_status, status);
    assert.match(result.stdout, /Reconcile the target before retrying/);
    if (correctiveHelp) assert.match(result.stdout, correctiveHelp);
    assert.doesNotMatch(
      result.stdout,
      /Retry shortly|wait for the rate limit window to reset and retry/i,
    );
    assert.equal(requests().length, 1);
  });

for (const status of [200, 403])
  test(`raw get redacts secret assignments in text response ${status}`, async () => {
    dynamicResponse("GET /example/entities/things/v1", () => ({
      status,
      headers: { "content-type": "text/plain" },
      body: Buffer.from(
        "password=alpha login failed, and password='two words' remains\ntoken_count=5",
      ),
    }));
    const result = await run(getArgs("/example/entities/things/v1"));
    assert.equal(result.code, status === 200 ? 0 : 1, result.stdout);
    assert.doesNotMatch(result.stdout, /alpha|two words/);
    assert.match(
      result.stdout,
      /login failed, and password=\[redacted\] remains/,
    );
    assert.match(result.stdout, /token_count=5/);
    assert.match(result.stdout, /\[redacted\]/);
  });

const authorizationCases = [
  {
    scheme: "basic and custom",
    input:
      "Authorization: Basic dXNlcjpwYXNz, authorization=Custom anothercredential; password=alpha remains",
    hidden: /dXNlcjpwYXNz|anothercredential|alpha/,
    shown:
      /Authorization: \[redacted\], authorization=\[redacted\]; password=\[redacted\] remains/,
  },
  {
    scheme: "Digest",
    input: 'Authorization: Digest username="alice", response="secret"',
    hidden: /alice|secret/,
    shown: /Authorization: \[redacted\]/,
  },
  {
    scheme: "signed",
    input:
      "Authorization: AWS4-HMAC-SHA256 Credential=example, SignedHeaders=host, Signature=hidden",
    hidden: /Credential|SignedHeaders|Signature|hidden/,
    shown: /Authorization: \[redacted\]/,
  },
  {
    scheme: "folded",
    input:
      'Authorization: Digest username="alice",\r\n response="hidden"\r\nNext: visible',
    hidden: /alice|hidden/,
    shown: /Next: visible/,
  },
] as const;

for (const status of [200, 403])
  for (const { scheme, input, hidden, shown } of authorizationCases)
    test(`raw get redacts ${scheme} authorization in text response ${status}`, async () => {
      dynamicResponse("GET /example/entities/things/v1", () => ({
        status,
        headers: { "content-type": "text/plain" },
        body: Buffer.from(input),
      }));
      const result = await run(getArgs("/example/entities/things/v1"));
      assert.equal(result.code, status === 200 ? 0 : 1, result.stdout);
      assert.doesNotMatch(result.stdout, hidden);
      assert.match(result.stdout, shown);
    });

test("raw output redacts nested secrets and preserves metadata", async () => {
  recordedResponse("GET /example/entities/things/v1", 200, {
    message: "note: password=hunter2",
    serialized: '{"password":"quotedsecret","label":"kept"}',
    metadata: "design=blue token_count=5",
    sas: "https://example.invalid/?sig=syntheticsignature&x=1",
    account: "AccountKey=accountsecret;name=visible",
  });
  const result = await run(getArgs("/example/entities/things/v1"));
  assert.equal(result.code, 0, result.stdout);
  assert.doesNotMatch(
    result.stdout,
    /hunter2|syntheticsignature|quotedsecret|accountsecret/,
  );
  assert.match(result.stdout, /design=blue token_count=5/);
  const body = value(result.stdout).body as Record<string, string>;
  assert.equal(body.sas, "https://example.invalid/?sig=[redacted]&x=1");
  assert.equal(body.account, "AccountKey=[redacted];name=visible");
  assert.match(body.serialized!, /password/);
  assert.match(body.serialized!, /label/);
});

for (const status of [200, 403])
  test(`raw response ${status} preserves serialized metadata bytes`, async () => {
    const untouched =
      ' { "label" : "visible", "label": "again", "count": 1e+02 } ';
    const pair =
      '{ "key" : "api_key", "value" : "secret-value", "label": 1, "label": 2 }';
    recordedResponse("GET /example/entities/things/v1", status, {
      untouched,
      pair,
    });
    const result = await run(getArgs("/example/entities/things/v1"));
    assert.equal(result.code, status === 200 ? 0 : 1, result.stdout);
    const body = value(result.stdout)[
      status === 200 ? "body" : "upstream_body"
    ] as Record<string, string>;
    assert.equal(body.untouched, untouched);
    assert.equal(
      body.pair,
      '{ "key" : "api_key", "value" : "[redacted]", "label": 1, "label": 2 }',
    );
  });

for (const status of [200, 403])
  test(`raw response ${status} replaces credential keys without collisions`, async () => {
    recordedResponse("GET /example/entities/things/v1", status, {
      pair: {
        "prefix-synthetic-s01-secret": "hidden",
        "[redacted-key-1]": "visible",
        "[redacted]": "other",
      },
      payload:
        '{ "prefix-synthetic-s01-secret" : "hidden", "[redacted-key-1]": "visible", "[redacted]": "other" }',
    });
    const result = await run(getArgs("/example/entities/things/v1"));
    assert.equal(result.code, status === 200 ? 0 : 1, result.stdout);
    const body = value(result.stdout)[
      status === 200 ? "body" : "upstream_body"
    ] as { pair: unknown; payload: string };
    assert.deepEqual(body.pair, {
      "[redacted-key-2]": "[redacted]",
      "[redacted-key-1]": "visible",
      "[redacted]": "other",
    });
    assert.equal(
      body.payload,
      '{ "[redacted-key-2]" : "[redacted]", "[redacted-key-1]": "visible", "[redacted]": "other" }',
    );
    assert.doesNotMatch(result.stdout, /synthetic-s01-secret/);
  });

for (const status of [200, 403])
  test(`raw response ${status} replaces patterned secret keys without collisions`, async () => {
    const pair = {
      "password=hidden": "private",
      "[redacted-key-1]": "visible",
    };
    recordedResponse("GET /example/entities/things/v1", status, {
      pair,
      payload: JSON.stringify(pair),
    });
    const result = await run(getArgs("/example/entities/things/v1"));
    assert.equal(result.code, status === 200 ? 0 : 1, result.stdout);
    const body = value(result.stdout)[
      status === 200 ? "body" : "upstream_body"
    ] as {
      pair: unknown;
      payload: string;
    };
    const expected = {
      "[redacted-key-2]": "[redacted]",
      "[redacted-key-1]": "visible",
    };
    assert.deepEqual(body.pair, expected);
    assert.deepEqual(JSON.parse(body.payload), expected);
    assert.doesNotMatch(result.stdout, /hidden|private/);
  });

for (const status of [200, 403])
  test(`raw write ${status} redacts embedded credentials and intervening aliases`, async () => {
    const pair = {
      name: "api_key",
      key: "display label",
      value: "hidden-pair",
      "prefix-synthetic-s01-secret": "hidden-key",
      "[redacted-key-1]": "visible",
    };
    const expected = {
      name: "api_key",
      key: "display label",
      value: "[redacted]",
      "[redacted-key-2]": "[redacted]",
      "[redacted-key-1]": "visible",
    };
    const reversed = {
      value: "hidden-reverse",
      name: "display",
      key: "api_key",
    };
    const expectedReversed = { ...reversed, value: "[redacted]" };
    const file = join(directory, "intervening-pair.json");
    await writeFile(
      file,
      JSON.stringify({ pair, reversed, serialized: JSON.stringify(reversed) }),
    );
    recordedResponse(
      "PATCH /example/entities/things/v1",
      status,
      { pair, reversed, serialized: JSON.stringify(reversed) },
      true,
    );
    const result = await run(
      writeArgs("ops", "--body-file", file),
      await state(),
    );
    assert.equal(result.code, status === 200 ? 0 : 1, result.stdout);
    const body = value(result.stdout)[
      status === 200 ? "body" : "upstream_body"
    ] as { pair: unknown; reversed: unknown; serialized: string };
    assert.deepEqual(body.pair, expected);
    assert.deepEqual(body.reversed, expectedReversed);
    assert.deepEqual(JSON.parse(body.serialized), expectedReversed);
    assert.doesNotMatch(
      result.stdout,
      /synthetic-s01-secret|hidden-pair|hidden-key/,
    );
  });

test("scopes distinguishes raw routes from registered commands", async () => {
  const result = await run(["scopes"]);
  assert.equal(result.code, 0, result.stdout);
  assert.match(result.stdout, /raw routes require the scopes Falcon documents/);
  assert.match(
    result.stdout,
    /raw writes under N5 can also send caller-supplied GraphQL/,
  );
});

for (const status of [200, 403])
  test(`raw get preserves JSON null in response ${status}`, async () => {
    recordedResponse("GET /example/entities/things/v1", status, null);
    const result = await run(getArgs("/example/entities/things/v1"));
    assert.equal(result.code, status === 200 ? 0 : 1, result.stdout);
    assert.equal(
      value(result.stdout)[status === 200 ? "body" : "upstream_body"],
      null,
    );
  });

test("raw output redacts exact secret pairs and preserves metadata", async () => {
  recordedResponse("GET /user-management/entities/users/v1", 200, {
    resources: [
      { key: "CID", value: "hidden", kind: "tenant" },
      { attribute: "customer_id", value: "hidden" },
      { name: "token_count", value: 5 },
      { field: "access_token", value: ["hidden"] },
      { key: "api_key", value: "hidden", name: "retention_days", data: 30 },
    ],
  });
  const result = await run(getArgs("/user-management/entities/users/v1"));
  assert.equal(result.code, 0, result.stdout);
  assert.deepEqual(value(result.stdout).body, {
    resources: [
      { key: "CID", value: "[redacted]", kind: "tenant" },
      { attribute: "customer_id", value: "[redacted]" },
      { name: "token_count", value: 5 },
      { field: "access_token", value: ["[redacted]"] },
      { key: "api_key", value: "[redacted]", name: "retention_days", data: 30 },
    ],
  });
});

for (const status of [200, 403])
  test(`raw response ${status} preserves structured secret metadata`, async () => {
    const structured = {
      password: {
        value: "hidden",
        expires: { value: "tomorrow" },
        nested: { val: "visible", label: "keep", token: "hidden" },
        tags: ["visible"],
      },
      key: "api_key",
      value: { value: "hidden", expires: "later" },
      token: ["hidden", { value: "hidden", expires: "soon" }],
    };
    const expected = {
      password: {
        value: "[redacted]",
        expires: { value: "tomorrow" },
        nested: { val: "visible", label: "keep", token: "[redacted]" },
        tags: ["visible"],
      },
      key: "api_key",
      value: { value: "[redacted]", expires: "later" },
      token: ["[redacted]", { value: "[redacted]", expires: "soon" }],
    };
    recordedResponse("GET /example/entities/things/v1", status, {
      structured,
      serialized: JSON.stringify(structured),
    });
    const result = await run(getArgs("/example/entities/things/v1"));
    assert.equal(result.code, status === 200 ? 0 : 1, result.stdout);
    const body = value(result.stdout)[
      status === 200 ? "body" : "upstream_body"
    ] as { structured: unknown; serialized: string };
    assert.deepEqual(body.structured, expected);
    assert.deepEqual(JSON.parse(body.serialized), expected);
  });

for (const status of [200, 403])
  test(`raw response ${status} redacts reversed pairs and nested arrays`, async () => {
    const structured = {
      value: "hidden-pair",
      key: "api_key",
      token: [
        ["hidden-array"],
        [{ value: "hidden-object", expires: "tomorrow" }],
      ],
    };
    const serialized =
      '{"value":"public","key":"api_key","value":"hidden-pair","key":"retention_days","token":[["hidden-array"]]}';
    recordedResponse("GET /example/entities/things/v1", status, {
      structured,
      serialized,
    });
    const result = await run(getArgs("/example/entities/things/v1"));
    assert.equal(result.code, status === 200 ? 0 : 1, result.stdout);
    const body = value(result.stdout)[
      status === 200 ? "body" : "upstream_body"
    ] as { structured: unknown; serialized: string };
    assert.deepEqual(body.structured, {
      value: "[redacted]",
      key: "api_key",
      token: [["[redacted]"], [{ value: "[redacted]", expires: "tomorrow" }]],
    });
    assert.equal(
      body.serialized,
      '{"value":"public","key":"api_key","value":"[redacted]","key":"retention_days","token":[["[redacted]"]]}',
    );
  });

for (const status of [200, 403])
  test(`raw response ${status} redacts registered numeric credentials`, async () => {
    const serialized = '{"reference":1.23456789e8,"count":1.0}';
    dynamicResponse("GET /example/entities/things/v1", () => ({
      status,
      body: Buffer.from(
        `{"reference":1.23456789e8,"serialized":${JSON.stringify(serialized)},"distinct":1.2345678900000001e8}`,
      ),
    }));
    const result = await run(getArgs("/example/entities/things/v1"), {
      ARTIUM_SECRET_0: "123456789",
    });
    assert.equal(result.code, status === 200 ? 0 : 1, result.stdout);
    assert.doesNotMatch(result.stdout, /123456789/);
    const body = value(result.stdout)[
      status === 200 ? "body" : "upstream_body"
    ] as { reference: string; serialized: string };
    assert.equal(body.reference, "[redacted]");
    assert.equal(body.serialized, '{"reference":"[redacted]","count":1.0}');
    assert.match(result.stdout, /1\.2345678900000001e8/);
  });

for (const status of [200, 403])
  test(`raw response ${status} preserves numeric credential substrings`, async () => {
    const serialized = '{"number":91234567890,"match":1.23456789e8}';
    dynamicResponse("GET /example/entities/things/v1", () => ({
      status,
      body: Buffer.from(
        `{"number":91234567890,"match":1.23456789e8,"serialized":${JSON.stringify(serialized)}}`,
      ),
    }));
    const result = await run(getArgs("/example/entities/things/v1"), {
      ARTIUM_SECRET_0: "123456789",
    });
    assert.equal(result.code, status === 200 ? 0 : 1, result.stdout);
    const body = value(result.stdout)[
      status === 200 ? "body" : "upstream_body"
    ] as { number: number; match: string; serialized: string };
    assert.equal(body.number, 91234567890);
    assert.equal(body.match, "[redacted]");
    assert.equal(
      body.serialized,
      '{"number":91234567890,"match":"[redacted]"}',
    );
    assert.match(result.stdout, /91234567890/);
  });

for (const status of [200, 403])
  test(`raw write ${status} preserves numeric credential substrings`, async () => {
    const text = '{"number":91234567890,"match":1.23456789e8}';
    const file = join(directory, "numeric-substring.json");
    await writeFile(file, text);
    dynamicResponse("PATCH /example/entities/things/v1", () => ({
      status,
      body: Buffer.from(text),
    }));
    const result = await run(writeArgs("ops", "--body-file", file), {
      ...(await state()),
      ARTIUM_SECRET_0: "123456789",
    });
    assert.equal(result.code, status === 200 ? 0 : 1, result.stdout);
    const response = value(result.stdout)[
      status === 200 ? "body" : "upstream_body"
    ] as Record<string, unknown>;
    assert.equal(response.number, 91234567890);
    assert.equal(response.match, "[redacted]");
    assert.match(result.stdout, /91234567890/);
  });

for (const status of [200, 403])
  test(`raw response ${status} preserves non-pair aliases and decimal text`, async () => {
    const text =
      '{"data":"visible","key":"api_key","value":"hidden","threshold":0.10000000000000001,"count":1.0}';
    dynamicResponse("GET /example/entities/things/v1", () => ({
      status,
      body: Buffer.from(text),
    }));
    const result = await run(getArgs("/example/entities/things/v1"));
    assert.equal(result.code, status === 200 ? 0 : 1, result.stdout);
    const body = value(result.stdout)[
      status === 200 ? "body" : "upstream_body"
    ] as Record<string, unknown>;
    assert.equal(body.data, "visible");
    assert.equal(body.value, "[redacted]");
    assert.equal(body.threshold, 0.1);
    assert.equal(body.count, 1);
    assert.match(result.stdout, /threshold: 0\.10000000000000001/);
    assert.match(result.stdout, /count: 1\.0/);
  });

for (const status of [200, 403])
  test(`raw write preserves decimal text in response ${status}`, async () => {
    const text =
      '{"data":"visible","key":"api_key","value":"hidden","threshold":0.10000000000000001,"count":1.0}';
    const file = join(directory, "decimal-body.json");
    await writeFile(file, text);
    dynamicResponse("PATCH /example/entities/things/v1", () => ({
      status,
      body: Buffer.from(text),
    }));
    const result = await run(
      writeArgs("ops", "--body-file", file),
      await state(),
    );
    assert.equal(result.code, status === 200 ? 0 : 1, result.stdout);
    assert.equal(requests()[0]!.body, text);
    const responseBody = value(result.stdout)[
      status === 200 ? "body" : "upstream_body"
    ] as Record<string, unknown>;
    assert.equal(responseBody.value, "[redacted]");
    assert.equal(responseBody.threshold, 0.1);
    assert.equal(responseBody.count, 1);
    assert.match(result.stdout, /threshold: 0\.10000000000000001/);
    assert.match(result.stdout, /count: 1\.0/);
  });

for (const alias of ["value", "val", "values", "string_value"])
  test(`raw output redacts ${alias} pairs in either order`, async () => {
    const pairs = [
      { data: "visible", key: "api_key", [alias]: "hidden-forward" },
      { [alias]: "hidden-reverse", key: "api_key", data: "visible" },
    ];
    recordedResponse("GET /example/entities/things/v1", 200, {
      pairs,
      serialized: JSON.stringify(pairs),
    });
    const result = await run(getArgs("/example/entities/things/v1"));
    assert.equal(result.code, 0, result.stdout);
    assert.doesNotMatch(result.stdout, /hidden-forward|hidden-reverse/);
    const body = value(result.stdout).body as {
      pairs: Record<string, string>[];
      serialized: string;
    };
    assert.deepEqual(
      body.pairs.map((pair) => [pair.data, pair[alias]]),
      [
        ["visible", "[redacted]"],
        ["visible", "[redacted]"],
      ],
    );
    assert.deepEqual(JSON.parse(body.serialized), body.pairs);
  });
