import assert from "node:assert/strict";
import { test } from "node:test";
import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { render, Raw, truncate, registerMemberCid } from "../../src/render.js";
import { parseResponse } from "../../src/core.js";
import {
  operation,
  operationIds,
  secondCitationAdmitted,
} from "../../src/transport/operations.js";
import { requestRead, requestToken } from "../../src/transport/https.js";
import { decode } from "@toon-format/toon";
import { spawnSync } from "node:child_process";
import { VERSION } from "../../src/version.js";
import {
  D3,
  assertRead,
  config,
  directory,
  fake,
  hosted,
  json,
  reset,
  run,
  wire,
} from "./harness.js";
test("H06 installed package preserves query order, columns, total and returned continuation", async () => {
  reset();
  const first = await run();
  assertRead(first);
  const cursor = /^continuation_cursor: (.+)$/m.exec(first.stdout)?.[1];
  assert.ok(cursor);
  const second = await run([
    "detection",
    "list",
    "--limit",
    "2",
    "--cursor",
    cursor,
  ]);
  assert.equal(second.code, 0);
  assert.equal(
    second.stdout,
    `count: 1 of 3 total\ndetections[1]{id,severity,tactic,hostname}:\n  "${D3}",Low,Discovery,WIN-WS-43\nhelp[1]: "Run \`${hosted ? "artium-axi falcon-axi" : "falcon-axi"} detection show <id>\` for the full detection"\n`,
  );
});
if (process.env.S01_ACTIVE_PATH !== "artium") {
  for (const selection of [
    ["--member-cid", ""],
    ["--member-cid="],
    ["--member-cid", "   "],
    ["--member-cid", "synthetic-member", "--no-member-cid"],
  ])
    test(`tenant selector ${JSON.stringify(selection)} fails before credentials`, async () => {
      reset();
      const result = await run(["detection", "list", ...selection], {
        FALCON_AXI_CONFIG: join(directory, "missing.json"),
      });
      assert.equal(result.code, 2);
      assert.match(result.stdout, /VALIDATION_ERROR/);
      assert.equal(result.stderr, "");
      assert.equal(wire.length, 0);
    });

  for (const source of ["flag", "environment", "profile"])
    test(`composite IDs survive ${source} member selection without exposing secrets`, async () => {
      reset();
      fake.queryVariant = "member";
      const member = "synthetic-member";
      const ids = [
        `${member}:ind:agent:alert`,
        `${member}:automated-lead:alert`,
      ];
      const original = fake.alerts;
      fake.alerts = ids.map((composite_id) => ({
        composite_id,
        severity_name: "High",
        tactic: "synthetic-s01-secret synthetic-s01-client synthetic-s01-token",
        hostname: member,
      }));
      const extra: NodeJS.ProcessEnv = {};
      const args = ["detection", "list", "--limit", "2"];
      if (source === "flag") args.push("--member-cid", member);
      if (source === "environment") {
        extra.FALCON_AXI_PROFILE = undefined;
        extra.FALCON_AXI_CLIENT_ID = "synthetic-s01-client";
        extra.FALCON_AXI_CLIENT_SECRET = "synthetic-s01-secret";
        extra.FALCON_AXI_MEMBER_CID = member;
      }
      if (source === "profile") {
        const profile = JSON.parse(await readFile(config, "utf8"));
        profile.profiles.artium.memberCid = member;
        extra.FALCON_AXI_CONFIG = join(directory, "member-config.json");
        await writeFile(extra.FALCON_AXI_CONFIG, JSON.stringify(profile), {
          mode: 0o600,
        });
      }
      try {
        const result = await run(args, extra);
        assert.equal(result.code, 0, result.stdout);
        const data = decode(result.stdout) as {
          detections: { id: string; hostname: string; tactic: string }[];
        };
        assert.deepEqual(
          data.detections.map((row) => row.id),
          ids,
        );
        for (const row of data.detections) {
          assert.equal(row.hostname, "[redacted]");
          assert.equal(row.tactic, "[redacted] [redacted] [redacted]");
        }
        assert.equal(result.stderr, "");
        assert.equal(
          new URLSearchParams(wire[0]!.body).get("member_cid"),
          member,
        );
      } finally {
        fake.alerts = original;
      }
    });
}

test("OAuth refuses an explicitly empty member selection before sending", () => {
  reset();
  assert.throws(
    () =>
      requestToken(
        "https://api.crowdstrike.com",
        {
          clientId: "synthetic-client",
          clientSecret: "synthetic-secret",
          memberCid: "",
        },
        false,
        new AbortController().signal,
      ),
    { code: "VALIDATION_ERROR" },
  );
  assert.equal(wire.length, 0);
});

test("CID redaction preserves composite IDs across structured, raw and help output", () => {
  const cid = "synthetic-render-member";
  const id = `${cid}:ind:agent:alert`;
  registerMemberCid(cid);
  const output = render(
    {
      detections: [{ id, cid, hostname: cid }],
      note: new Raw(`${id} ${cid}`),
    },
    [`Run detection show ${id}; tenant ${cid}; https://example.test/${cid}`],
  );
  const data = decode(output) as {
    detections: { id: string; cid: string; hostname: string }[];
    note: string;
    help: string[];
  };
  assert.deepEqual(data.detections, [
    { id, cid: "[redacted]", hostname: "[redacted]" },
  ]);
  assert.equal(data.note, `${id} [redacted]`);
  assert.deepEqual(data.help, [
    `Run detection show ${id}; tenant [redacted]; https://example.test/[redacted]`,
  ]);
});

for (const field of [
  "cid",
  "member_cid",
  "device.cid",
  "tenant.member_cid",
  "CID",
])
  test(`continuation conceals the ${field} filter while sending it unchanged`, async () => {
    reset();
    const filter = `${field}:'synthetic-unregistered-tenant'`;
    const result = await run([
      "detection",
      "list",
      "--limit",
      "2",
      "--filter",
      filter,
    ]);
    assert.equal(result.code, 0, result.stdout);
    assert.match(result.stdout, /--filter '<original-filter>'/);
    assert.match(
      result.stdout,
      /Replace <original-filter> with your original --filter/,
    );
    assert.ok(!result.stdout.includes("synthetic-unregistered-tenant"));
    assert.equal(
      new URL(wire[1]!.url, "https://api.crowdstrike.com").searchParams.get(
        "filter",
      ),
      filter,
    );
    assert.equal(result.stderr, "");
  });

for (const variant of ["empty", "malformed", "denied"])
  test(`H07 installed ${variant} response is distinct`, async () => {
    reset();
    fake.queryVariant = variant;
    const result = await run();
    if (variant === "empty")
      assert.equal(
        result.stdout,
        `detections: 0 detections in this tenant\nhelp[1]: "Run \`${hosted ? "artium-axi falcon-axi" : "falcon-axi"} detection list\` without filters to see what is firing"\n`,
      );
    else
      assert.match(
        result.stdout,
        new RegExp(
          `code: ${variant === "malformed" ? "UPSTREAM_ERROR" : "SCOPE_DENIED"}`,
        ),
      );
    assert.equal(result.code, variant === "empty" ? 0 : 1);
    if (variant === "malformed")
      assert.deepEqual(decode(result.stdout), {
        error: "Falcon returned a malformed resources array",
        code: "UPSTREAM_ERROR",
        status: 200,
        contentType: "application/json",
        shape: [
          { path: "$", type: "object" },
          { path: '$["resources"]', type: "string" },
        ],
        shapeTruncated: false,
      });
    assert.equal(wire.length, 2);
  });
for (const status of [400, 401, 403, 404])
  test(`OAuth ${status} is terminal without replay`, async () => {
    reset();
    fake.respondToken = (_request, response) => json(response, {}, status);
    const result = await run();
    assert.equal(result.code, 1);
    assert.equal(wire.length, 1);
    assert.match(
      result.stdout,
      new RegExp(
        `code: ${[401, 403].includes(status) ? "AUTH_FAILED" : "UPSTREAM_ERROR"}`,
      ),
    );
  });
test("token 403 under a member is TENANT_DENIED", async () => {
  reset();
  fake.respondToken = (_request, response) => json(response, {}, 403);
  const result = await run([
    "detection",
    "list",
    "--member-cid",
    "synthetic-member",
  ]);
  assert.match(result.stdout, /code: TENANT_DENIED/);
  assert.equal(wire.length, 1);
});
for (const status of [301, 302, 303, 307, 308])
  test(`OAuth ${status} never follows Location`, async () => {
    reset();
    fake.respondToken = (_request, response) =>
      json(response, {}, status, {
        location: "https://hostile.invalid/secret-trap",
      });
    const result = await run();
    assert.match(result.stdout, /code: ORIGIN_NOT_ALLOWED/);
    assert.equal(wire.length, 1);
  });
test("verified-region re-mint has an independent retry ceiling and no third mint", async () => {
  reset();
  fake.respondToken = (request, response) => {
    if (fake.tokenAttempt === 1) json(response, {}, 503);
    else if (fake.tokenAttempt === 2)
      json(response, {}, 308, {
        "x-cs-region": "us-2",
        location: "https://hostile.invalid",
      });
    else if (fake.tokenAttempt === 3) json(response, {}, 502);
    else {
      assert.equal(request.headers.host, "api.us-2.crowdstrike.com");
      json(response, { access_token: "synthetic-s01-token" });
    }
  };
  assertRead(await run());
  assert.equal(fake.tokenAttempt, 4);
});
for (const region of [
  "https://api.crowdstrike.com:443",
  "https://api.crowdstrike.com/../",
  "https://api.crowdstrike.com/%2e%2e",
  "https://api.crowdstrike.com\\hostile.invalid",
  "https://api.crowdstrike.com?secret=trap",
  "https://api.crowdstrike.com#fragment",
  "https://user@api.crowdstrike.com",
  "https://api.crowdstrike.com.evil.invalid",
])
  test(`lexical origin refusal ${region}`, async () => {
    reset();
    const result = await run(["detection", "list", "--region", region]);
    assert.match(result.stdout, /code: ORIGIN_NOT_ALLOWED/);
    assert.equal(wire.length, 0);
    assert.ok(!result.stdout.includes("trap"));
  });
test("unknown flag fails before credentials or traffic", async () => {
  reset();
  const result = await run(["detection", "list", "-x"], {
    FALCON_AXI_CONFIG: "/missing",
  });
  assert.equal(result.code, 2);
  assert.match(result.stdout, /unknown flag -x/);
  assert.equal(wire.length, 0);
});
test("sealed registry rejects inherited keys, mutation and unimplemented exception operations", async () => {
  assert.equal(operationIds.length, 117);
  for (const id of ["__proto__", "constructor", "toString", "DeleteHosts"])
    assert.throws(() => operation(id), /outside the sealed/);
  assert.throws(
    () => Object.assign(operation("GetQueriesAlertsV2"), { method: "DELETE" }),
    TypeError,
  );
  await assert.rejects(
    async () =>
      requestRead(
        "RTR_InitSession",
        "https://api.crowdstrike.com",
        "synthetic",
        {},
        undefined,
        false,
        new AbortController().signal,
      ),
    /not available/,
  );
});
for (const [name, citation, admitted] of [
  [
    "falconpy table plus another official SDK",
    "falcon-mcp has no tool for ExampleOp. falconpy/_endpoint/_example.py maps ExampleOp to GET /example/v1. gofalcon wraps ExampleOp.",
    true,
  ],
  [
    "falconpy table plus PSFalcon",
    "falcon-mcp has no tool for ExampleOp. falconpy/_endpoint/_example.py maps ExampleOp to GET /example/v1. PSFalcon wraps ExampleOp.",
    true,
  ],
  [
    "falcon-mcp scope mapping",
    "falcon_mcp/common/api_scopes.py maps ExampleOp to Example:read.",
    true,
  ],
  [
    "neighbouring falcon-mcp operation",
    "falcon_mcp/common/api_scopes.py maps NeighbourOp to Example:read.",
    false,
  ],
  [
    "longer route",
    "falcon-mcp has no tool for ExampleOp. falconpy/_endpoint/_example.py maps ExampleOp to GET /example/v1-extra. gofalcon wraps ExampleOp.",
    false,
  ],
  [
    "unrelated SDK mention",
    "falcon-mcp has no tool for ExampleOp. falconpy/_endpoint/_example.py maps ExampleOp to GET /example/v1. A community blog wraps ExampleOp and mentions gofalcon.",
    false,
  ],
  [
    "SDK wrapping a longer operation name",
    "falcon-mcp has no tool for ExampleOp. falconpy/_endpoint/_example.py maps ExampleOp to GET /example/v1. gofalcon wraps ExampleOpExtra.",
    false,
  ],
  [
    "mapping separate from endpoint file",
    "falcon-mcp has no tool for ExampleOp. falconpy/_endpoint/_example.py is a file. Another table maps ExampleOp to GET /example/v1. gofalcon wraps ExampleOp.",
    false,
  ],
  [
    "falconpy table plus a community source",
    "falcon-mcp has no tool for ExampleOp. falconpy/_endpoint/_example.py maps ExampleOp to GET /example/v1. A community blog wraps it.",
    false,
  ],
  [
    "falconpy table alone",
    "falcon-mcp has no tool for ExampleOp. falconpy/_endpoint/_example.py maps ExampleOp to GET /example/v1.",
    false,
  ],
  [
    "falconpy table mapping another route",
    "falcon-mcp has no tool for ExampleOp. falconpy/_endpoint/_example.py maps ExampleOp to GET /other/v1. gofalcon wraps ExampleOp.",
    false,
  ],
  [
    "neighbouring operation's mapping",
    "falcon-mcp has no tool for ExampleOp. falconpy/_endpoint/_example.py maps NeighbourOp to GET /example/v1. gofalcon wraps ExampleOp.",
    false,
  ],
] as const)
  test(`second citation ${name} is ${admitted ? "admitted" : "refused"}`, () => {
    assert.equal(
      secondCitationAdmitted({
        id: "ExampleOp",
        method: "GET",
        path: "/example/v1",
        evidence: {
          doc_url: "https://example.invalid",
          doc_scope: "Example: READ",
          falcon_mcp: citation,
        },
      }),
      admitted,
    );
  });
test("TOON boundaries preserve raw lines, omission, help quoting, Unicode lengths and exact integers", () => {
  assert.equal(
    render(
      {
        omitted: null,
        count: new Raw("2 of 3 total"),
        text: "a: b",
        integer: parseResponse("9007199254740993"),
      },
      ['a "quote",\nnext'],
    ),
    'count: 2 of 3 total\ntext: "a: b"\ninteger: "9007199254740993"\nhelp[1]: "a \\"quote\\",\\nnext"\n',
  );
  assert.equal(truncate("😀😀😀", 2), "😀😀… (truncated, 3 chars total)");
});
for (const [input, expected] of [
  ["9007199254740993", 'value: "9007199254740993"\n'],
  ["9007199254740993.1", 'value: "9007199254740993.1"\n'],
  ["1e100", 'value: "1e100"\n'],
  ["-9007199254740993", 'value: "-9007199254740993"\n'],
  // Rounds onto the safe-integer boundary, so the fraction would be lost.
  ["9007199254740991.1", 'value: "9007199254740991.1"\n'],
  ["-9007199254740991.1", 'value: "-9007199254740991.1"\n'],
  ["9.0071992547409911e15", 'value: "9.0071992547409911e15"\n'],
  ["-9.0071992547409911E15", 'value: "-9.0071992547409911E15"\n'],
  ["9007199254740992.0", 'value: "9007199254740992.0"\n'],
  ["-9007199254740992.0", 'value: "-9007199254740992.0"\n'],
  ["9.007199254740992e15", 'value: "9.007199254740992e15"\n'],
  ["-9.007199254740992e15", 'value: "-9.007199254740992e15"\n'],
  // Exact in Number, so it stays a plain number.
  ["9007199254740991", "value: 9007199254740991\n"],
  ["-9007199254740991", "value: -9007199254740991\n"],
  ["9007199254740991.0", "value: 9007199254740991\n"],
  ["-9007199254740991.0", "value: -9007199254740991\n"],
  ["9.007199254740991e15", "value: 9007199254740991\n"],
  ["-9.007199254740991e15", "value: -9007199254740991\n"],
  ["90071992547409910e-1", "value: 9007199254740991\n"],
  ["0.090071992547409910e+17", "value: 9007199254740991\n"],
  ["9007199254740990.9", "value: 9007199254740991\n"],
  ["0e999999999999999999999", "value: 0\n"],
  ["1e-999999999999999999999", "value: 0\n"],
  ["1.5", "value: 1.5\n"],
])
  test(`numeric response lexeme ${input} is preserved exactly`, () => {
    assert.equal(render({ value: parseResponse(input!) }), expected);
  });
test("slice selectors reject unknown, empty and missing requested paths", () => {
  const runner = fileURLToPath(
    new URL("../../scripts/typescript/check-slice.js", import.meta.url),
  );
  for (const args of [
    [],
    ["--slice", "S99", "--paths", "native", "--offline"],
    ["--slice", "S01", "--paths", "absent", "--offline"],
  ]) {
    assert.equal(
      spawnSync(process.execPath, [runner, ...args], { encoding: "utf8" })
        .status,
      2,
    );
  }
  assert.equal(
    spawnSync(
      process.execPath,
      [runner, "--slice", "S01", "--paths", "artium", "--offline"],
      { encoding: "utf8", env: { ...process.env, S01_ARTIUM_ROOT: undefined } },
    ).status,
    1,
  );
});
test("public fast-version aliases answer from the clean installed artifact", async () => {
  for (const flag of ["-v", "-V", "--version"])
    assert.equal((await run([flag])).stdout, `${VERSION}\n`);
});
test("TLS hostname rejection remains active at the synthetic connection boundary", async () => {
  reset();
  const result = await run([
    "detection",
    "list",
    "--region",
    "https://other.crowdstrike.com",
  ]);
  assert.match(result.stdout, /code: TLS_UNTRUSTED/);
  assert.equal(wire.length, 0);
});
async function ipSocketOutcomes(): Promise<string[]> {
  const { createSocket } = await import("node:dgram");
  return Promise.all(
    (
      [
        ["udp4", "127.0.0.1"],
        ["udp6", "::1"],
      ] as const
    ).map(
      ([type, address]) =>
        new Promise<string>((resolve) => {
          const socket = createSocket(type);
          socket.once("error", (error: NodeJS.ErrnoException) => {
            socket.close();
            resolve(error.code ?? error.message);
          });
          socket.bind(0, address, () => {
            socket.close();
            resolve("bound");
          });
        }),
    ),
  );
}
if (process.env.S01_ACTIVE_PATH !== "artium")
  test("IP socket creation is denied by the inherited seccomp filter, including env-stripped children", async () => {
    const child = spawnSync(
      process.execPath,
      [
        "-e",
        `(${ipSocketOutcomes.toString()})().then((outcomes) => console.log(JSON.stringify(outcomes)));`,
      ],
      { env: {}, encoding: "utf8", timeout: 10000 },
    );
    assert.equal(child.status, 0, child.stderr);
    assert.deepEqual(await ipSocketOutcomes(), ["EPERM", "EPERM"]);
    assert.deepEqual(JSON.parse(child.stdout), ["EPERM", "EPERM"]);
  });
for (const hint of ["us-1", "unverified-cloud"])
  test(`OAuth refuses a redirect hint ${hint} without re-mint`, async () => {
    reset();
    fake.respondToken = (_request, response) =>
      json(response, {}, 308, {
        "x-cs-region": hint,
        location: "https://hostile.invalid/",
      });
    const result = await run();
    assert.match(
      result.stdout,
      new RegExp(
        `code: ${hint === "us-1" ? "ORIGIN_NOT_ALLOWED" : "REGION_MISMATCH"}`,
      ),
    );
    assert.equal(wire.length, 1);
  });
test("a second region redirect cannot mint a third time", async () => {
  reset();
  fake.respondToken = (_request, response) =>
    json(response, {}, 308, {
      "x-cs-region": fake.tokenAttempt === 1 ? "us-2" : "us-1",
    });
  assert.match((await run()).stdout, /code: ORIGIN_NOT_ALLOWED/);
  assert.equal(wire.length, 2);
});
for (const afterRetry of [false, true])
  test(`a raised transport failure${afterRetry ? " after a retry" : ""} is not replayed`, async () => {
    reset();
    fake.respondToken = (_request, response) =>
      afterRetry && fake.tokenAttempt === 1
        ? json(response, {}, 503)
        : response.destroy();
    assert.match((await run()).stdout, /code: NETWORK_UNREACHABLE/);
    assert.equal(wire.length, afterRetry ? 2 : 1);
  });
test("a truncated token response is a raised failure without replay", async () => {
  reset();
  fake.respondToken = (_request, response) => {
    response.writeHead(200, { "content-length": "100" });
    response.end('{"access_token":');
  };
  assert.match((await run()).stdout, /code: NETWORK_UNREACHABLE/);
  assert.equal(wire.length, 1);
});
test("cancellation during retry backoff cannot send again", async () => {
  reset();
  fake.respondToken = (_request, response) => json(response, {}, 503);
  const result = await run([], {}, true);
  if (!hosted) assert.match(result.stdout, /code: WAIT_TIMEOUT/);
  assert.equal(wire.length, 1);
});
