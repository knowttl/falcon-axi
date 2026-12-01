import assert from "node:assert/strict";
import { test, beforeEach } from "node:test";
import { readFile, writeFile, mkdtemp } from "node:fs/promises";
import { join } from "node:path";
import { execFileSync } from "node:child_process";
import { decode } from "@toon-format/toon";
import {
  directory,
  run,
  reset,
  wire,
  recordedResponse,
  dynamicResponse,
} from "./s01.test.js";

let config: string;
beforeEach(async () => {
  reset();
  config = join(directory, "identity-rule-profiles.json");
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
          operations: ["identity-rule-create"],
        }),
        rawOnly: profile({ allowWrites: true, operations: ["raw-write"] }),
      },
    }),
    { mode: 0o600 },
  );
});
const value = (stdout: string): Record<string, unknown> =>
  decode(stdout) as Record<string, unknown>;
const requests = (): typeof wire =>
  wire.filter((request) => request.url !== "/oauth2/token");
const rule = {
  trigger: "access",
  simulationMode: false,
  name: "synthetic-rule-name",
  enabled: true,
  action: "BLOCK",
};
const canonical = JSON.stringify({
  action: "BLOCK",
  enabled: true,
  name: "synthetic-rule-name",
  simulationMode: false,
  trigger: "access",
});
async function bodyFile(body: unknown = rule): Promise<string> {
  const file = join(directory, "identity-rule-body.json");
  await writeFile(file, JSON.stringify(body));
  return file;
}
function args(profile: string, ...rest: string[]): string[] {
  return [
    "identity",
    "rule",
    "create",
    "--config",
    config,
    "--profile",
    profile,
    ...rest,
  ];
}
async function state(): Promise<NodeJS.ProcessEnv> {
  const path = await mkdtemp(join(directory, "identity-rule-state-"));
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
async function confirmValue(file: string): Promise<string> {
  const preview = await run(args("ops", "--body-file", file));
  assert.equal(preview.code, 0, preview.stdout);
  return (value(preview.stdout).preview as { confirm: string }).confirm;
}

test("identity rule create previews without reaching the transport", async () => {
  const file = await bodyFile();
  const result = await run(args("ops", "--body-file", file));
  assert.equal(result.code, 0, result.stdout);
  const preview = value(result.stdout).preview as Record<string, unknown>;
  assert.equal(preview.method, "POST");
  assert.equal(preview.path, "/identity-protection/entities/policy-rules/v1");
  assert.deepEqual(preview.body, JSON.parse(canonical));
  assert.equal(wire.length, 0);
});

test("identity rule create sends nothing for a missing or wrong confirm", async () => {
  const file = await bodyFile();
  const missing = await run(args("ops", "--body-file", file, "--execute"));
  assert.equal(missing.code, 2, missing.stdout);
  assert.equal(value(missing.stdout).code, "VALIDATION_ERROR");
  const wrong = await run(
    args("ops", "--body-file", file, "--execute", "--confirm", "nope"),
  );
  assert.equal(wrong.code, 2, wrong.stdout);
  assert.equal(value(wrong.stdout).code, "VALIDATION_ERROR");
  assert.equal(wire.length, 0);
});

test("identity rule create rejects confirm without execute before any request", async () => {
  const file = await bodyFile();
  const result = await run(
    args("ops", "--body-file", file, "--confirm", "previewed"),
  );
  assert.equal(result.code, 2, result.stdout);
  assert.equal(value(result.stdout).code, "VALIDATION_ERROR");
  assert.equal(wire.length, 0);
});

test("identity rule create never executes under FALCON_AXI_READ_ONLY but still previews", async () => {
  const file = await bodyFile();
  const confirm = await confirmValue(file);
  const refused = await run(
    args("ops", "--body-file", file, "--execute", "--confirm", confirm),
    { FALCON_AXI_READ_ONLY: "1" },
  );
  assert.equal(refused.code, 1, refused.stdout);
  assert.equal(value(refused.stdout).code, "READ_ONLY_VIOLATION");
  reset();
  const preview = await run(args("ops", "--body-file", file), {
    FALCON_AXI_READ_ONLY: "1",
  });
  assert.equal(preview.code, 0, preview.stdout);
  assert.equal(wire.length, 0);
});

test("identity rule create journals an executed write and sends the canonical body once", async () => {
  const file = await bodyFile();
  const env = await state();
  const confirm = await confirmValue(file);
  recordedResponse("post_policy_rules", 200, {
    resources: [{ id: "synthetic-rule" }],
  });
  const result = await run(
    args("ops", "--body-file", file, "--execute", "--confirm", confirm),
    env,
  );
  assert.equal(result.code, 0, result.stdout);
  assert.equal(requests().length, 1);
  assert.equal(requests()[0]!.method, "POST");
  assert.equal(
    requests()[0]!.url,
    "/identity-protection/entities/policy-rules/v1",
  );
  assert.equal(requests()[0]!.body, canonical);
  const output = value(result.stdout);
  assert.equal(output.status, 200);
  const records = await journal(env);
  assert.deepEqual(
    records.map((record) => record.phase),
    ["intent", "outcome"],
  );
  assert.equal(records[0]!.outcome, "not_sent");
  assert.equal(records[1]!.outcome, "responded");
  assert.equal(records[1]!.status, 200);
  assert.equal(JSON.stringify(records).includes("synthetic-rule-name"), false);
});

for (const status of [200, 403])
  for (const body of ["plain response", '{"role":"admin","role":"viewer"}'])
    test(`identity rule create preserves ${status} response ${body}`, async () => {
      const file = await bodyFile();
      const confirm = await confirmValue(file);
      dynamicResponse("post_policy_rules", () => ({
        status,
        headers: { "content-type": "text/plain" },
        body: Buffer.from(body),
      }));
      const result = await run(
        args("ops", "--body-file", file, "--execute", "--confirm", confirm),
        await state(),
      );
      assert.equal(result.code, status === 200 ? 0 : 1, result.stdout);
      const output = value(result.stdout);
      assert.equal(output[status === 200 ? "body" : "upstream_body"], body);
      if (status === 200) {
        assert.equal(output.status, status);
        assert.equal(output.content_type, "text/plain");
      }
    });

for (const status of [200, 403])
  test(`identity rule create refuses a binary ${status} response`, async () => {
    const file = await bodyFile();
    const confirm = await confirmValue(file);
    dynamicResponse("post_policy_rules", () => ({
      status,
      body: Buffer.from([0x61, 0]),
    }));
    const result = await run(
      args("ops", "--body-file", file, "--execute", "--confirm", confirm),
      await state(),
    );
    assert.equal(result.code, 1, result.stdout);
    assert.match(result.stdout, /binary/);
    assert.equal(value(result.stdout).status, status);
    assert.equal(value(result.stdout).upstream_body, undefined);
  });

test("identity rule create sends nothing for a malformed body or a profile that did not opt in", async () => {
  const malformed = await bodyFile({ ...rule, extra: true });
  const refused = await run(args("ops", "--body-file", malformed));
  assert.equal(refused.code, 2, refused.stdout);
  assert.equal(value(refused.stdout).code, "VALIDATION_ERROR");
  const file = await bodyFile();
  const optedOut = await run(args("rawOnly", "--body-file", file));
  assert.equal(optedOut.code, 1, optedOut.stdout);
  assert.equal(value(optedOut.stdout).code, "READ_ONLY_VIOLATION");
  assert.equal(wire.length, 0);
});

test("identity rule create reports a missing scope from the upstream refusal", async () => {
  const file = await bodyFile();
  const env = await state();
  const confirm = await confirmValue(file);
  recordedResponse("post_policy_rules", 403, {
    errors: [{ code: 403, message: "access denied" }],
  });
  const result = await run(
    args("ops", "--body-file", file, "--execute", "--confirm", confirm),
    env,
  );
  assert.equal(result.code, 1, result.stdout);
  assert.equal(value(result.stdout).code, "SCOPE_DENIED");
  assert.equal(requests().length, 1);
});

const bindingA = { FALCON_AXI_CREDENTIAL_REVISION: "credential-a:1" };
const bindingB = { FALCON_AXI_CREDENTIAL_REVISION: "credential-a:2" };
test("identity rule create rejects confirmation after the API client changes", async () => {
  const env = { ...(await state()), ...bindingA };
  const invocation = args("ops", "--body-file", await bodyFile());
  const preview = await run(invocation, env);
  assert.equal(preview.code, 0, preview.stdout);
  const { confirm } = value(preview.stdout).preview as { confirm: string };
  const document = JSON.parse(await readFile(config, "utf8")) as {
    profiles: { ops: { clientId: string } };
  };
  document.profiles.ops.clientId = "synthetic-different-client";
  await writeFile(config, JSON.stringify(document));
  const result = await run(
    [...invocation, "--execute", "--confirm", confirm],
    env,
  );
  assert.equal(result.code, 2, result.stdout);
  assert.equal(value(result.stdout).code, "VALIDATION_ERROR");
  assert.match(result.stdout, /--confirm must match/);
  assert.doesNotMatch(result.stdout, /synthetic-different-client/);
  assert.equal(wire.length, 0);
});

async function boundConfirm(env: NodeJS.ProcessEnv): Promise<string> {
  const preview = await run(args("ops", "--body-file", await bodyFile()), env);
  assert.equal(preview.code, 0, preview.stdout);
  return (value(preview.stdout).preview as { confirm: string }).confirm;
}

test("identity rule create rejects a confirmation previewed under a different credential binding before any request", async () => {
  const confirm = await boundConfirm(bindingA);
  const result = await run(
    args(
      "ops",
      "--body-file",
      await bodyFile(),
      "--execute",
      "--confirm",
      confirm,
    ),
    { ...(await state()), ...bindingB },
  );
  assert.equal(result.code, 1, result.stdout);
  assert.match(result.stdout, /CREDENTIAL_CHANGED/);
  assert.equal(wire.length, 0);
});

test("identity rule create executes once under the credential binding it was previewed with", async () => {
  const env = { ...(await state()), ...bindingA };
  const confirm = await boundConfirm(env);
  assert.match(confirm, / credential:[a-f0-9]{64}$/);
  recordedResponse("post_policy_rules", 200, {
    resources: [{ id: "synthetic-rule" }],
  });
  const result = await run(
    args(
      "ops",
      "--body-file",
      await bodyFile(),
      "--execute",
      "--confirm",
      confirm,
    ),
    env,
  );
  assert.equal(result.code, 0, result.stdout);
  assert.equal(requests().length, 1);
});

test("identity rule create confirmation has no credential segment when no binding is set", async () => {
  const confirm = await boundConfirm({});
  assert.match(confirm, /^ops:POST sha256:[a-f0-9]{64}$/);
});

test("identity rule create rejects a tampered confirmation under a credential binding", async () => {
  const confirm = await boundConfirm(bindingA);
  const tampered = confirm.replace(/sha256:./, (match) =>
    match.endsWith("0") ? "sha256:1" : "sha256:0",
  );
  const result = await run(
    args(
      "ops",
      "--body-file",
      await bodyFile(),
      "--execute",
      "--confirm",
      tampered,
    ),
    { ...(await state()), ...bindingA },
  );
  assert.equal(result.code, 2, result.stdout);
  assert.match(result.stdout, /VALIDATION_ERROR/);
  assert.equal(wire.length, 0);
});

test("identity rule create reports a failed outcome journal after sending", async () => {
  const shim = join(process.cwd(), ".typescript-build", "rule-fault.so");
  execFileSync("/usr/bin/gcc", [
    "-B/usr/bin/",
    "-shared",
    "-fPIC",
    "-Wall",
    "-Wextra",
    "-Werror",
    "-o",
    shim,
    "tests/typescript/native-fault.c",
    "-ldl",
  ]);
  const file = await bodyFile();
  const confirm = await confirmValue(file);
  const env = await state();
  recordedResponse("post_policy_rules", 200, {
    resources: [{ id: "synthetic-rule" }],
  });
  const result = await run(
    args("ops", "--body-file", file, "--execute", "--confirm", confirm),
    {
      ...env,
      LD_PRELOAD: shim,
      FALCON_TEST_FILE: env.FALCON_AXI_WRITE_LOG,
      FALCON_TEST_FLUSH_NUMBER: "3",
    },
  );
  assert.equal(result.code, 1, result.stdout);
  assert.equal(requests().length, 1);
  assert.match(result.stdout, /was sent/);
  assert.match(result.stdout, /Reconcile the target before retrying/);
  assert.equal(value(result.stdout).upstream_status, 200);
});
