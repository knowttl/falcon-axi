import assert from "node:assert/strict";
import { test, beforeEach } from "node:test";
import { mkdtemp, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { decode } from "@toon-format/toon";
import { directory, recordedResponse, reset, run, wire } from "./harness.js";

// Synthetic responses only. Routes cite docs/design/v1.md section 2.2: delete_policy_rules,
// api_preempt_proxy_post_graphql and the raw route used by tests/typescript/raw.test.ts.
let config: string;
// A hosted run refuses a file that holds a partial setting, so those profiles have their own file.
let partial: string;
const partialProfiles = ["all", "off", "listed", "rtrBare", "rtrListed"];
const select = (profile: string): string[] => [
  "--config",
  partialProfiles.includes(profile) ? partial : config,
  "--profile",
  profile,
];
const host = "a".repeat(32);
beforeEach(async () => {
  reset();
  config = join(directory, "access-contract-profiles.json");
  const profile = (extra: Record<string, unknown> = {}) => ({
    clientId: "synthetic-s01-client",
    clientSecret: { env: "ARTIUM_SECRET_0" },
    ...extra,
  });
  partial = join(directory, "access-contract-partial.json");
  await writeFile(
    partial,
    JSON.stringify({
      version: 1,
      profiles: {
        all: profile({ writes: { allowWrites: true } }),
        off: profile({ writes: { allowWrites: false } }),
        listed: profile({ writes: { operations: ["identity-rule-create"] } }),
        rtrBare: profile({ rtr: {} }),
        rtrListed: profile({ rtr: { commands: ["ps"] } }),
      },
    }),
    { mode: 0o600 },
  );
  await writeFile(
    config,
    JSON.stringify({
      version: 1,
      profiles: {
        open: profile(),
        offEmpty: profile({ writes: { allowWrites: false, operations: [] } }),
        empty: profile({ writes: { allowWrites: true, operations: [] } }),
        shown: profile({ showSecrets: true }),
        writer: profile({
          writes: {
            allowWrites: true,
            operations: [
              "identity-rule-delete",
              "identity-graphql",
              "raw-write",
            ],
          },
        }),
        rtrOn: profile({ rtr: { enabled: true } }),
        rtrOff: profile({ rtr: { enabled: false } }),
      },
    }),
    { mode: 0o600 },
  );
});
const value = (stdout: string): Record<string, unknown> =>
  decode(stdout) as Record<string, unknown>;
const sent = (): typeof wire =>
  wire.filter((request) => request.url !== "/oauth2/token");
const env = {
  FALCON_AXI_PROFILE: undefined,
  FALCON_AXI_CLIENT_ID: "synthetic-env-client",
  FALCON_AXI_CLIENT_SECRET: "synthetic-env-secret-value",
};
const hosted = { FALCON_AXI_HOSTED: "1" };
const rule = (profile?: string, ...rest: string[]): string[] => [
  "identity",
  "rule",
  "delete",
  "synthetic-rule",
  ...(profile ? select(profile) : []),
  ...rest,
];
for (const [name, profile, extra] of [
  ["a file profile with no setting", "open", {}],
  ["allowWrites true without a list", "all", {}],
  ["an environment profile", undefined, env],
  ["a list that names the operation", "listed", {}],
] as const)
  test(`a dedicated write previews for ${name}`, async () => {
    const args =
      profile === "listed"
        ? [
            "identity",
            "rule",
            "create",
            ...select("listed"),
            "--body-file",
            await ruleBody(),
          ]
        : rule(profile);
    const result = await run(args, { ...extra });
    assert.equal(result.code, 0, result.stdout);
    assert.ok((value(result.stdout).preview as { confirm?: string }).confirm);
    assert.equal(wire.length, 0);
  });

for (const [name, profile, extra, hint] of [
  ["allowWrites false", "off", {}, /allowWrites is false/],
  ["a list without the operation", "listed", {}, /Add "identity-rule-delete"/],
  ["an empty list", "empty", {}, /Add "identity-rule-delete"/],
  ["read-only", "open", { FALCON_AXI_READ_ONLY: "1" }, undefined],
  [
    "a hosted run without opt-in",
    "open",
    hosted,
    /^Set "writes": \{"allowWrites": true, "operations": \["identity-rule-delete"\]\} on the selected file profile$/,
  ],
  [
    "a hosted environment profile",
    undefined,
    { ...env, ...hosted },
    /^Set "writes": \{"allowWrites": true, "operations": \["identity-rule-delete"\]\} on the selected file profile$/,
  ],
] as const)
  test(`a dedicated write is refused before any request for ${name}`, async () => {
    const result = await run(
      rule(profile, ...(hint ? [] : ["--execute", "--confirm", "x"])),
      { ...extra },
    );
    assert.equal(result.code, 1, result.stdout);
    assert.equal(value(result.stdout).code, "READ_ONLY_VIOLATION");
    if (hint) assert.match(String(value(result.stdout).help), hint);
    // A hosted run refuses with the exact text of release 1.4.0.
    if ("FALCON_AXI_HOSTED" in extra)
      assert.equal(
        value(result.stdout).error,
        "identity rule delete requires explicit profile opt-in",
      );
    assert.equal(wire.length, 0);
  });

async function ruleBody(): Promise<string> {
  const file = join(directory, "access-contract-rule.json");
  await writeFile(
    file,
    JSON.stringify({
      trigger: "access",
      simulationMode: false,
      name: "synthetic-rule-name",
      enabled: true,
      action: "BLOCK",
    }),
  );
  return file;
}

const mutation =
  'mutation { removeFromTrafficInspectionExclusionList(input: { ipList: ["192.0.2.10"] }) { __typename } }';
const graphql = (profile: string): string[] => [
  "identity",
  "graphql",
  "--query",
  mutation,
  ...select(profile),
];
test("an identity graphql mutation obeys the profile's write setting outside a hosted run", async () => {
  const refused = await run(graphql("off"));
  assert.equal(refused.code, 1, refused.stdout);
  assert.equal(value(refused.stdout).code, "READ_ONLY_VIOLATION");
  assert.match(String(value(refused.stdout).help), /"identity-graphql"/);
  assert.equal(sent().length, 0);
  recordedResponse("api_preempt_proxy_post_graphql", 200, {
    data: {
      removeFromTrafficInspectionExclusionList: {
        __typename: "SyntheticResult",
      },
    },
  });
  const hostedRun = await run(graphql("offEmpty"), hosted);
  assert.equal(hostedRun.code, 0, hostedRun.stdout);
  assert.equal(sent().length, 1);
});

const rtr = (profile: string | undefined, ...rest: string[]): string[] => [
  "rtr",
  "run",
  host,
  "--command",
  "ps",
  ...(profile ? select(profile) : []),
  ...rest,
];
const preview = (stdout: string) =>
  value(stdout).preview as { enabled: boolean; allowed_commands: string[] };
for (const [name, profile, extra, enabled, commands] of [
  ["no rtr setting", "open", {}, true, 47],
  ["an environment profile", undefined, env, true, 47],
  ["rtr with neither field", "rtrBare", {}, true, 47],
  [
    "rtr.enabled true and no list, which keeps the read commands",
    "rtrOn",
    {},
    true,
    15,
  ],
  ["an rtr.commands list", "rtrListed", {}, true, 1],
  ["rtr.enabled false", "rtrOff", {}, false, 47],
  ["a hosted run without rtr", "open", hosted, false, 15],
  ["a hosted run with rtr.enabled true and no list", "rtrOn", hosted, true, 15],
] as const)
  test(`rtr run previews ${name}`, async () => {
    const result = await run(rtr(profile), { ...extra });
    assert.equal(result.code, 0, result.stdout);
    assert.equal(preview(result.stdout).enabled, enabled);
    assert.equal(preview(result.stdout).allowed_commands.length, commands);
    assert.equal(wire.length, 0);
  });
for (const [name, profile, extra, hint] of [
  ["rtr.enabled false", "rtrOff", {}, /rtr.enabled is false/],
  [
    "a hosted run without rtr",
    "open",
    hosted,
    /^Set "rtr": \{"enabled": true\} on the selected file profile$/,
  ],
  [
    "a hosted environment profile",
    undefined,
    { ...env, ...hosted },
    /^Set "rtr": \{"enabled": true\} on the selected file profile$/,
  ],
] as const)
  test(`rtr execution is refused before any request for ${name}`, async () => {
    const result = await run(
      rtr(profile, "--execute", "--confirm", `${host}:ps`),
      { ...extra },
    );
    assert.equal(result.code, 1, result.stdout);
    assert.equal(value(result.stdout).code, "READ_ONLY_VIOLATION");
    assert.match(String(value(result.stdout).help), hint);
    assert.equal(wire.length, 0);
  });

const vendor = {
  resources: [
    {
      id: "synthetic-id",
      password: "synthetic-vendor-password",
      api_key: 4242424242,
      private_key: { value: "synthetic-vendor-key" },
      secret: ["synthetic-vendor-secret"],
      passphrase: null,
      client_secret: "synthetic-vendor-client-secret",
      note: "password=synthetic-inline-password",
    },
  ],
};
const get = (profile: string | undefined): string[] => [
  "raw",
  "get",
  "--path",
  "/example/entities/things/v1",
  ...(profile ? select(profile) : []),
];
const notice = /showSecrets: true/;
test("vendor secrets of every type are replaced by default and the output says once how to show them", async () => {
  recordedResponse("GET /example/entities/things/v1", 200, vendor);
  const result = await run(get("open"));
  assert.equal(result.code, 0, result.stdout);
  assert.doesNotMatch(
    result.stdout,
    /synthetic-vendor|4242424242|synthetic-inline-password/,
  );
  assert.equal(result.stdout.match(/showSecrets: true/g)?.length, 1);
});
for (const [name, profile, extra] of [
  ["a file profile with showSecrets true", "shown", {}],
  [
    "an environment profile with FALCON_AXI_SHOW_SECRETS",
    undefined,
    { ...env, FALCON_AXI_SHOW_SECRETS: "true" },
  ],
] as const)
  test(`${name} shows vendor secrets but never the tool's own credential fields`, async () => {
    recordedResponse("GET /example/entities/things/v1", 200, {
      ...vendor,
      echo: profile ? "synthetic-s01-secret" : "synthetic-env-secret-value",
    });
    const result = await run(get(profile), { ...extra });
    assert.equal(result.code, 0, result.stdout);
    for (const shown of [
      "synthetic-vendor-password",
      "4242424242",
      "synthetic-vendor-key",
      "synthetic-vendor-secret",
      "synthetic-inline-password",
    ])
      assert.match(result.stdout, new RegExp(shown));
    assert.doesNotMatch(
      result.stdout,
      /synthetic-vendor-client-secret|synthetic-env-secret-value|synthetic-s01-secret|synthetic-s01-token/,
    );
    assert.doesNotMatch(result.stdout, notice);
  });
test("a response without a secret field carries no notice, and a hosted run hides by default", async () => {
  recordedResponse("GET /example/entities/things/v1", 200, {
    resources: [{ id: "synthetic-id" }],
  });
  assert.doesNotMatch((await run(get("open"))).stdout, notice);
  reset();
  recordedResponse("GET /example/entities/things/v1", 200, vendor);
  assert.doesNotMatch(
    (await run(get("open"), hosted)).stdout,
    /synthetic-vendor-password/,
  );
});
test("a write preview keeps hiding secrets with showSecrets on", async () => {
  const result = await run([
    "rtr",
    "run",
    host,
    "--command",
    "ls password=synthetic-preview-secret",
    ...select("shown"),
  ]);
  assert.equal(result.code, 0, result.stdout);
  assert.doesNotMatch(result.stdout, /synthetic-preview-secret/);
});
test("base64 and base64url forms of the tool's own secret and token are redacted, also inside longer text", async () => {
  const forms = ["synthetic-env-secret-value", "synthetic-s01-token"].flatMap(
    (secret) =>
      [0, 1, 2].flatMap((pad) => {
        const encoded = Buffer.from(`${"x".repeat(pad)}${secret}tail`).toString(
          "base64",
        );
        return [
          encoded,
          encoded.replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, ""),
        ];
      }),
  );
  recordedResponse("GET /example/entities/things/v1", 200, {
    resources: [{ id: "synthetic-id", blob: forms.join(" ") }],
  });
  const result = await run(get(undefined), env);
  assert.equal(result.code, 0, result.stdout);
  for (const secret of ["synthetic-env-secret-value", "synthetic-s01-token"])
    for (const offset of [0, 1, 2]) {
      const core = Buffer.concat([Buffer.alloc(offset), Buffer.from(secret)])
        .toString("base64")
        .slice(
          Math.ceil((offset * 8) / 6),
          Math.floor(((offset + secret.length) * 8) / 6),
        );
      assert.ok(!result.stdout.includes(core), core);
      assert.ok(
        !result.stdout.includes(core.replaceAll("+", "-").replaceAll("/", "_")),
        core,
      );
    }
});
test("a hosted run without showSecrets prints as release 1.4.0 did, without the notice", async () => {
  recordedResponse("GET /example/entities/things/v1", 200, vendor);
  const file = await run(get("open"), hosted);
  assert.equal(file.code, 0, file.stdout);
  assert.doesNotMatch(file.stdout, /synthetic-vendor-password/);
  assert.doesNotMatch(file.stdout, notice);
  reset();
  recordedResponse("GET /example/entities/things/v1", 200, vendor);
  const environment = await run(get(undefined), { ...env, ...hosted });
  assert.doesNotMatch(environment.stdout, /synthetic-vendor-password/);
  assert.doesNotMatch(environment.stdout, notice);
});
test("a hosted run follows an explicit showSecrets false or true", async () => {
  await writeFile(
    config,
    JSON.stringify({
      version: 1,
      profiles: {
        hidden: {
          clientId: "synthetic-s01-client",
          clientSecret: { env: "ARTIUM_SECRET_0" },
          showSecrets: false,
        },
        shown: {
          clientId: "synthetic-s01-client",
          clientSecret: { env: "ARTIUM_SECRET_0" },
          showSecrets: true,
        },
      },
    }),
    { mode: 0o600 },
  );
  recordedResponse("GET /example/entities/things/v1", 200, vendor);
  const hidden = await run(get("hidden"), hosted);
  assert.doesNotMatch(hidden.stdout, /synthetic-vendor-password/);
  assert.equal(hidden.stdout.match(notice)?.length, 1);
  reset();
  recordedResponse("GET /example/entities/things/v1", 200, vendor);
  const shown = await run(get("shown"), hosted);
  assert.match(shown.stdout, /synthetic-vendor-password/);
});
test("a write preview hides the caller's secrets with showSecrets on and adds no notice", async () => {
  const body = join(directory, "preview-rule.json");
  await writeFile(
    body,
    JSON.stringify({
      trigger: "access",
      simulationMode: false,
      name: "rule password=synthetic-preview-password",
      enabled: true,
      action: "BLOCK",
    }),
  );
  const result = await run([
    "identity",
    "rule",
    "create",
    ...select("shown"),
    "--body-file",
    body,
  ]);
  assert.equal(result.code, 0, result.stdout);
  assert.match(result.stdout, /preview:/);
  assert.doesNotMatch(result.stdout, /synthetic-preview-password/);
  assert.doesNotMatch(result.stdout, notice);
  assert.equal(sent().length, 0);
});

const refusal =
  /^Falcon refused the write with HTTP 40[13] and nothing changed: synthetic refusal reason$/;
for (const [name, operation, args] of [
  [
    "raw write",
    "PATCH /example/entities/things/v1",
    async () => [
      "raw",
      "write",
      "--method",
      "PATCH",
      "--path",
      "/example/entities/things/v1",
    ],
  ],
  [
    "an identity graphql mutation",
    "api_preempt_proxy_post_graphql",
    async () => ["identity", "graphql", "--query", mutation],
  ],
  [
    "identity rule delete",
    "delete_policy_rules",
    async () => {
      const preview = await run(rule("writer"));
      assert.equal(preview.code, 0, preview.stdout);
      const confirm = (value(preview.stdout).preview as { confirm: string })
        .confirm;
      return [
        "identity",
        "rule",
        "delete",
        "synthetic-rule",
        "--execute",
        "--confirm",
        confirm,
      ];
    },
  ],
] as const)
  for (const status of [401, 403]) {
    const argv = async (): Promise<string[]> => [
      ...(await args()),
      ...select("writer"),
    ];
    test(`${name} refused by Falcon with HTTP ${status} says nothing changed, with the reason and no reconcile help`, async () => {
      const command = await argv();
      wire.length = 0;
      recordedResponse(operation, status, {
        errors: [{ code: status, message: "synthetic refusal reason" }],
      });
      const result = await run(command);
      assert.equal(result.code, 1, result.stdout);
      assert.match(String(value(result.stdout).error), refusal);
      assert.doesNotMatch(
        result.stdout,
        /Reconcile|outcome is unknown|was not sent/,
      );
      assert.equal(sent().length, 1);
    });
    test(`${name} answered ${status} by a page that is not Falcon's claims nothing and keeps the reconcile help`, async () => {
      const command = await argv();
      wire.length = 0;
      recordedResponse(operation, status, "<html>proxy denied</html>");
      const result = await run(command);
      assert.equal(result.code, 1, result.stdout);
      assert.doesNotMatch(result.stdout, /Falcon refused|nothing changed/);
      assert.match(result.stdout, /Reconcile/);
      if (name === "raw write")
        assert.equal(
          value(result.stdout).error,
          `the write was refused with HTTP ${status}`,
        );
      assert.equal(sent().length, 1);
    });
    test(`${name} answered ${status} in a hosted run keeps the text of release 1.4.0`, async () => {
      const command = await argv();
      wire.length = 0;
      recordedResponse(operation, status, {
        errors: [{ code: status, message: "synthetic refusal reason" }],
      });
      const result = await run(command, { ...hosted });
      assert.equal(result.code, 1, result.stdout);
      assert.doesNotMatch(result.stdout, /Falcon refused|nothing changed/);
      if (name === "identity rule delete")
        assert.match(
          String(value(result.stdout).error),
          status === 401
            ? /^the Falcon credential was rejected$/
            : /^this API client is not permitted to call that route$/,
        );
      else assert.match(result.stdout, /Reconcile/);
      if (status === 403 && name === "an identity graphql mutation")
        assert.deepEqual(value(result.stdout).required_scopes, [
          "Identity Protection GraphQL:write",
        ]);
      assert.equal(sent().length, 1);
    });
  }

const named = {
  resources: [
    {
      id: "synthetic-id",
      uninstall_token: "synthetic-uninstall-value",
      maintenance_token: "synthetic-maintenance-value",
      install_token: "synthetic-install-value",
      provisioning_token: "synthetic-provisioning-value",
      webhook_secret: "synthetic-webhook-value",
      notification_secret: "synthetic-notification-value",
      connection_string: "synthetic-connection-value",
      link: "https://synthetic-user:synthetic-userinfo-value@synthetic.invalid/path",
      headers:
        "x-api-key: synthetic-header-value\nclient-secret: synthetic-client-header-value",
      command_line:
        "cmd /c set DB_PASSWORD=synthetic-db-value && set AWS_SECRET_ACCESS_KEY=synthetic-aws-value && run.exe --keep",
      detection: "Credential token theft",
      next_token: "synthetic-next-page",
      token_count: 3,
      token_type: "bearer",
      has_password: true,
      session_id: "synthetic-session-kept",
      sha256: "a".repeat(64),
      cmdline: "powershell -File synthetic.ps1",
      secret_name: "synthetic-name-kept",
    },
  ],
};
const namedSecrets =
  /synthetic-(?:uninstall|maintenance|install|provisioning|webhook|notification|connection|userinfo|header|client-header|db|aws)-value/;
test("secret fields and text Falcon returns are hidden by default, and only their values", async () => {
  recordedResponse("GET /example/entities/things/v1", 200, named);
  const result = await run(get("open"));
  assert.equal(result.code, 0, result.stdout);
  assert.doesNotMatch(result.stdout, namedSecrets);
  const row = (
    (value(result.stdout).body as Record<string, unknown>).resources as Record<
      string,
      unknown
    >[]
  )[0]!;
  assert.equal(row.token_count, 3);
  assert.equal(row.has_password, true);
  assert.equal(row.uninstall_token, "[redacted]");
  const text = JSON.stringify(row);
  for (const kept of [
    "Credential token theft",
    "synthetic-next-page",
    "bearer",
    "synthetic-session-kept",
    "a".repeat(64),
    "powershell -File synthetic.ps1",
    "synthetic-name-kept",
    "https://synthetic-user:[redacted]@synthetic.invalid/path",
    "cmd /c set DB_PASSWORD=[redacted] && set AWS_SECRET_ACCESS_KEY=[redacted] && run.exe --keep",
  ])
    assert.ok(text.includes(kept), `${kept} in ${text}`);
  assert.equal(result.stdout.match(notice)?.length, 1);
  reset();
  recordedResponse("GET /example/entities/things/v1", 200, named);
  const shown = await run(get("shown"));
  assert.match(shown.stdout, /synthetic-uninstall-value/);
  assert.match(shown.stdout, /synthetic-db-value/);
  reset();
  recordedResponse("GET /example/entities/things/v1", 200, named);
  const legacy = await run(get("open"), hosted);
  assert.match(legacy.stdout, /synthetic-uninstall-value/);
  assert.doesNotMatch(legacy.stdout, notice);
});
test("the installation token API hides the token in its value field, and only on that route", async () => {
  const tokens = {
    resources: [
      {
        id: "synthetic-token-id",
        label: "synthetic",
        value: "synthetic-installation-value",
      },
    ],
  };
  recordedResponse("GET /installation-tokens/entities/tokens/v1", 200, tokens);
  const result = await run([
    ...get("open").slice(0, 2),
    "--path",
    "/installation-tokens/entities/tokens/v1",
    ...get("open").slice(4),
  ]);
  assert.equal(result.code, 0, result.stdout);
  assert.doesNotMatch(result.stdout, /synthetic-installation-value/);
  assert.match(result.stdout, /synthetic-token-id/);
  assert.match(result.stdout, notice);
  reset();
  recordedResponse("GET /example/entities/things/v1", 200, tokens);
  assert.match((await run(get("open"))).stdout, /synthetic-installation-value/);
});
test("the notice appears only when a real value was hidden", async () => {
  recordedResponse("GET /example/entities/things/v1", 200, {
    resources: [
      {
        id: "synthetic-id",
        password: "",
        secret: [],
        private_key: {},
        passphrase: null,
        api_key: "[redacted]",
        uninstall_token: "",
        note: "password=[redacted] and token=",
      },
    ],
  });
  const result = await run(get("open"));
  assert.equal(result.code, 0, result.stdout);
  assert.doesNotMatch(result.stdout, notice);
});
test("percent escapes in any case and exact base64 forms of the tool's own secret are hidden, hosted too", async () => {
  const secret = "synthetic/env+secret=value?x";
  const escaped = encodeURIComponent(secret);
  const exact = Buffer.from(secret).toString("base64");
  const url = exact.replaceAll("+", "-").replaceAll("/", "_");
  const forms = [
    escaped.toLowerCase(),
    escaped.replace(
      /%([0-9A-F])([0-9A-F])/g,
      (_escape, high: string, low: string) => `%${high}${low.toLowerCase()}`,
    ),
    exact,
    exact.replace(/=+$/, ""),
    url,
    url.replace(/=+$/, ""),
  ];
  for (const extra of [{}, hosted]) {
    reset();
    recordedResponse("GET /example/entities/things/v1", 200, {
      resources: [{ id: "synthetic-id", blob: forms.join(" ") }],
    });
    const result = await run(get(undefined), {
      ...env,
      FALCON_AXI_CLIENT_SECRET: secret,
      ...extra,
    });
    assert.equal(result.code, 0, result.stdout);
    const blob = String(
      (
        (value(result.stdout).body as Record<string, unknown>)
          .resources as Record<string, unknown>[]
      )[0]!.blob,
    );
    assert.equal(blob.replace(/\[redacted\]=*/g, "").trim(), "", blob);
  }
});

for (const name of ["FALCON_AXI_HOSTED", "FALCON_AXI_SHOW_SECRETS"]) {
  test(`an empty ${name} counts as unset`, async () => {
    recordedResponse("GET /example/entities/things/v1", 200, vendor);
    const empty = await run(
      ["raw", "get", "--path", "/example/entities/things/v1"],
      { ...env, [name]: "" },
    );
    assert.equal(empty.code, 0, empty.stdout);
    assert.doesNotMatch(empty.stdout, /synthetic-vendor-password/);
    assert.match(empty.stdout, notice);
  });
  test(`an invalid ${name} still fails closed`, async () => {
    const result = await run(
      ["raw", "get", "--path", "/example/entities/things/v1"],
      { ...env, [name]: "maybe" },
    );
    assert.equal(result.code, 2, result.stdout);
    assert.equal(value(result.stdout).code, "CONFIG_INVALID");
    assert.equal(sent().length, 0);
  });
}
test("an empty FALCON_AXI_READ_ONLY keeps failing closed, as on main", async () => {
  const result = await run(rule("open", "--execute", "--confirm", "x"), {
    FALCON_AXI_READ_ONLY: "",
  });
  assert.equal(result.code, 2, result.stdout);
  assert.equal(value(result.stdout).code, "CONFIG_INVALID");
  assert.equal(sent().length, 0);
});

function lifecycle(output: string): void {
  recordedResponse("RTR_InitSession", 201, {
    resources: [{ session_id: "synthetic-session" }],
  });
  recordedResponse("RTR_ExecuteCommand", 201, {
    resources: [{ cloud_request_id: "synthetic-request" }],
  });
  recordedResponse(
    "RTR_CheckCommandStatus",
    200,
    {
      resources: [
        { complete: true, stdout: output, stderr: "", sequence_id: 0 },
      ],
    },
    true,
  );
  recordedResponse("RTR_CheckCommandStatus", 200, {
    resources: [{ complete: true, stdout: "", stderr: "", sequence_id: 1 }],
  });
  recordedResponse("RTR_DeleteSession", 204, undefined);
}
test("rtr run says once how to show a secret it hid in the command output", async () => {
  const state = await mkdtemp(join(directory, "access-rtr-"));
  lifecycle("DB_PASSWORD=synthetic-rtr-output-password\n");
  const result = await run(
    rtr("rtrOn", "--execute", "--confirm", `${host}:ps`),
    { XDG_STATE_HOME: state, FALCON_AXI_WRITE_LOG: join(state, "writes.log") },
  );
  assert.equal(result.code, 0, result.stdout);
  assert.doesNotMatch(result.stdout, /synthetic-rtr-output-password/);
  assert.match(result.stdout, notice);
});
test("a write command refused under rtr.enabled true without rtr.commands names what is set", async () => {
  const result = await run([
    "rtr",
    "run",
    host,
    "--command",
    "kill 42",
    ...select("rtrOn"),
  ]);
  assert.equal(result.code, 1, result.stdout);
  assert.match(
    String(value(result.stdout).error),
    /rtr\.enabled true without rtr\.commands allows only the read commands/,
  );
  assert.doesNotMatch(result.stdout, /outside the profile's rtr\.commands/);
});
