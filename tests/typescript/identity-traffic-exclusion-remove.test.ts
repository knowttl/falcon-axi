import assert from "node:assert/strict";
import { describe, test, beforeEach } from "node:test";
import { readFile, writeFile, mkdtemp } from "node:fs/promises";
import { join } from "node:path";
import { decode } from "@toon-format/toon";
import { Kind, parse, print } from "graphql";
import { directory, run, reset, wire, dynamicResponse } from "./harness.js";

if (process.env.S01_ACTIVE_PATH !== "artium")
  describe("S13 traffic exclusion removal", () => {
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
    async function confirmValue(
      list = ips,
      ...rest: string[]
    ): Promise<string> {
      const preview = await run(args("ops", list, ...rest));
      assert.equal(preview.code, 0, preview.stdout);
      return (value(preview.stdout).preview as { confirm: string }).confirm;
    }
    const readDocument = print(
      parse(
        "query { trafficInspectionExclusionListStatus { ip status protocol port } }",
      ),
    );
    const removeDocument = print(
      parse(
        "mutation ($input: IpList!) { removeFromTrafficInspectionExclusionList(input: $input) { __typename } }",
      ),
    );
    function documentOf(body: Record<string, unknown>): string {
      assert.equal(typeof body.query, "string");
      const document = parse(body.query as string);
      const definition = document.definitions[0];
      assert.equal(document.definitions.length, 1);
      assert.ok(definition?.kind === Kind.OPERATION_DEFINITION);
      const { name: _, ...operation } = definition;
      return print({ ...document, definitions: [operation] });
    }
    const documentsSent = (): string[] =>
      requests().map((request) => documentOf(JSON.parse(request.body)));

    type Reply = { status: number; body: unknown };
    const snapshot = (...rows: unknown[]): Reply => ({
      status: 200,
      body: { data: { trafficInspectionExclusionListStatus: rows } },
    });
    const accepted: Reply = {
      status: 200,
      body: {
        data: {
          removeFromTrafficInspectionExclusionList: {
            __typename: "TrafficInspectionExclusionListResult",
          },
        },
      },
    };
    const acceptedEmptyList: Reply = {
      status: 200,
      body: {
        data: {
          removeFromTrafficInspectionExclusionList: [],
        },
      },
    };
    function tenant(before: Reply, after: Reply, mutation = accepted): void {
      const replies = [before, mutation, after];
      dynamicResponse("api_preempt_proxy_post_graphql", () => {
        return replies.shift() ?? { status: 400, body: {} };
      });
    }
    const region = ["--region", "us-1", "--allow-unknown-origin"];
    const member = "synthetic-traffic-exclusion-member";
    function assertScopedRecovery(output: Record<string, unknown>): void {
      const help = (output.help as string[]).join("\n");
      const suggestion = (output.help as string[]).find((line) =>
        line.includes("`falcon-axi identity graphql --query "),
      );
      assert.ok(suggestion, help);
      const query = suggestion.match(/--query '([^']+)'/)?.[1];
      assert.equal(documentOf({ query }), readDocument);
      assert.match(suggestion, /--region '?us-1'?/);
      assert.ok(suggestion.includes(`--config '${config}'`), suggestion);
      assert.match(suggestion, /--profile '?ops'?/);
      assert.match(suggestion, /--allow-unknown-origin/);
      assert.match(suggestion, /--member-cid '<child-cid>'/);
      assert.match(help, /Supply the same tenant selection/);
      assert.ok(!JSON.stringify(output).includes(member));
    }

    test("S13 identity traffic-exclusion remove previews the fixed mutation without reaching the transport", async () => {
      const result = await run(args("ops", ips));
      assert.equal(result.code, 0, result.stdout);
      const preview = value(result.stdout).preview as Record<string, unknown>;
      assert.equal(preview.method, "POST");
      assert.equal(preview.path, route);
      const body = preview.body as {
        query: string;
        variables: { input: { ipList: string[] } };
      };
      assert.equal(documentOf(body), removeDocument);
      assert.deepEqual(body.variables, {
        input: { ipList: ["192.0.2.10", "2001:db8::1"] },
      });
      assert.equal(wire.length, 0);
    });

    test("S13 identity traffic-exclusion remove sends nothing for a missing or wrong confirm", async () => {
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

    test("S13 identity traffic-exclusion remove points to its help when the address argument count is wrong", async () => {
      for (const addresses of [[], ["192.0.2.10", "192.0.2.11"]]) {
        const result = await run([
          "identity",
          "traffic-exclusion",
          "remove",
          ...addresses,
        ]);
        assert.equal(result.code, 2, result.stdout);
        const output = value(result.stdout);
        assert.equal(output.code, "VALIDATION_ERROR");
        assert.deepEqual(output.help, [
          "Run `falcon-axi identity traffic-exclusion remove --help` for the IP address list format",
        ]);
      }
      assert.equal(wire.length, 0);
    });

    test("S13 identity traffic-exclusion remove rejects confirm without execute before any request", async () => {
      const result = await run(args("ops", ips, "--confirm", "previewed"));
      assert.equal(result.code, 2, result.stdout);
      assert.equal(value(result.stdout).code, "VALIDATION_ERROR");
      assert.equal(wire.length, 0);
    });

    test("S13 identity traffic-exclusion remove never executes under FALCON_AXI_READ_ONLY but still previews", async () => {
      const confirm = await confirmValue();
      const refused = await run(
        args("ops", ips, "--execute", "--confirm", confirm),
        {
          FALCON_AXI_READ_ONLY: "1",
        },
      );
      assert.equal(refused.code, 1, refused.stdout);
      assert.equal(value(refused.stdout).code, "READ_ONLY_VIOLATION");
      assert.equal(wire.length, 0);
      const preview = await run(args("ops", ips), {
        FALCON_AXI_READ_ONLY: "1",
      });
      assert.equal(preview.code, 0, preview.stdout);
      assert.equal(wire.length, 0);
    });

    test("S13 identity traffic-exclusion remove reads, sends one mutation, re-reads and journals the write", async () => {
      const env = await state();
      const list = "192.0.2.10,2001:0DB8:0:0:0:0:0:1,192.0.2.11";
      const confirm = await confirmValue(
        list,
        ...region,
        "--member-cid",
        member,
      );
      const before = {
        ip: "192.0.2.10",
        status: "ACTIVE",
        protocol: "TCP",
        port: 443,
      };
      const ipv6 = {
        ip: "2001:db8::1",
        status: "ACTIVE",
        protocol: null,
        port: null,
      };
      const unrelated = { ...before, ip: "192.0.2.99" };
      tenant(
        snapshot(before, ipv6, unrelated),
        snapshot({ ...ipv6, status: "PENDING_REMOVE" }, unrelated),
      );
      const result = await run(
        args(
          "ops",
          list,
          ...region,
          "--member-cid",
          member,
          "--execute",
          "--confirm",
          confirm,
        ),
        env,
      );
      assert.equal(result.code, 0, result.stdout);
      const sent = requests().map(
        (request) => JSON.parse(request.body) as Record<string, unknown>,
      );
      assert.deepEqual(documentsSent(), [
        readDocument,
        removeDocument,
        readDocument,
      ]);
      assert.ok(
        requests().every(
          (request) => request.method === "POST" && request.url === route,
        ),
      );
      assert.deepEqual(
        sent.map((body) => body.variables),
        [{}, { input: { ipList: list.split(",") } }, {}],
      );
      const output = value(result.stdout);
      assert.equal(output.status, 200);
      assert.deepEqual(output.removed, ["192.0.2.10", "192.0.2.11"]);
      assert.deepEqual(output.pending, ["2001:0DB8:0:0:0:0:0:1"]);
      assert.deepEqual(output.not_removed, []);
      assert.deepEqual(output.before, [before, ipv6]);
      assert.deepEqual(output.after, [{ ...ipv6, status: "PENDING_REMOVE" }]);
      const help = (output.help as string[]).join("\n");
      assert.match(help, /before the removal: 192\.0\.2\.11$/m);
      assert.match(help, /PENDING_REMOVE means Falcon accepted the removal/);
      assertScopedRecovery(output);
      const records = await journal(env);
      assert.deepEqual(
        records.map((record) => [record.phase, record.outcome]),
        [
          ["intent", "not_sent"],
          ["outcome", "responded"],
        ],
      );
      assert.ok(records.every((record) => record.path === route));
    });

    test("S13 identity traffic-exclusion remove accepts an empty list acknowledgement when the re-read confirms removal", async () => {
      const env = await state();
      const list = "192.0.2.10,192.0.2.11";
      const confirm = await confirmValue(list);
      const first = {
        ip: "192.0.2.10",
        status: "ACTIVE",
        protocol: null,
        port: null,
      };
      const second = {
        ip: "192.0.2.11",
        status: "ACTIVE",
        protocol: "TCP",
        port: 443,
      };
      tenant(snapshot(first, second), snapshot(), acceptedEmptyList);
      const result = await run(
        args("ops", list, "--execute", "--confirm", confirm),
        env,
      );
      assert.equal(result.code, 0, result.stdout);
      assert.deepEqual(documentsSent(), [
        readDocument,
        removeDocument,
        readDocument,
      ]);
      const output = value(result.stdout);
      assert.equal(output.status, 200);
      assert.deepEqual(output.removed, ["192.0.2.10", "192.0.2.11"]);
      assert.deepEqual(output.pending, []);
      assert.deepEqual(output.not_removed, []);
      assert.deepEqual(output.before, [first, second]);
      assert.deepEqual(output.after, []);
    });

    test("S13 identity traffic-exclusion remove does not take an empty list acknowledgement as confirmation when the re-read fails", async () => {
      const env = await state();
      const confirm = await confirmValue();
      tenant(snapshot(), { status: 500, body: {} }, acceptedEmptyList);
      const result = await run(
        args("ops", ips, "--execute", "--confirm", confirm),
        env,
      );
      assert.equal(result.code, 1, result.stdout);
      const output = value(result.stdout);
      assert.equal(output.code, "UPSTREAM_ERROR");
      assert.match(String(output.error), /did not confirm/);
      assert.match(
        (output.help as string[]).join("\n"),
        /could not be re-read/,
      );
      assert.deepEqual(output.before, []);
      assert.equal((await journal(env))[1]!.outcome, "responded");
    });

    test("S13 identity traffic-exclusion remove accepts a typed list acknowledgement", async () => {
      const env = await state();
      const confirm = await confirmValue();
      const first = {
        ip: "192.0.2.10",
        status: "ACTIVE",
        protocol: null,
        port: null,
      };
      const second = {
        ip: "2001:db8::1",
        status: "ACTIVE",
        protocol: null,
        port: null,
      };
      tenant(
        snapshot(first, second),
        snapshot({ ...second, status: "PENDING_REMOVE" }),
        {
          status: 200,
          body: {
            data: {
              removeFromTrafficInspectionExclusionList: [
                { __typename: "TrafficInspectionExclusionListEntry" },
              ],
            },
          },
        },
      );
      const result = await run(
        args("ops", ips, "--execute", "--confirm", confirm),
        env,
      );
      assert.equal(result.code, 0, result.stdout);
      const output = value(result.stdout);
      assert.equal(output.status, 200);
      assert.deepEqual(output.removed, ["192.0.2.10"]);
      assert.deepEqual(output.pending, ["2001:db8::1"]);
      assert.deepEqual(output.not_removed, []);
      assert.deepEqual(output.before, [first, second]);
      assert.deepEqual(output.after, [{ ...second, status: "PENDING_REMOVE" }]);
    });

    test("S13 identity traffic-exclusion remove reports did not confirm with before and after when re-read still shows ACTIVE", async () => {
      const env = await state();
      const list = "192.0.2.10,2001:db8::1,192.0.2.11";
      const selectors = [...region, "--member-cid", member];
      const confirm = await confirmValue(list, ...selectors);
      const removedEntry = {
        ip: "192.0.2.10",
        status: "ACTIVE",
        protocol: "TCP",
        port: 443,
      };
      const pendingEntry = {
        ip: "2001:db8::1",
        status: "ACTIVE",
        protocol: null,
        port: null,
      };
      const activeEntry = {
        ip: "192.0.2.11",
        status: "ACTIVE",
        protocol: null,
        port: null,
      };
      tenant(
        snapshot(removedEntry, pendingEntry, activeEntry),
        snapshot({ ...pendingEntry, status: "PENDING_REMOVE" }, activeEntry),
        acceptedEmptyList,
      );
      const result = await run(
        args("ops", list, ...selectors, "--execute", "--confirm", confirm),
        env,
      );
      assert.equal(result.code, 1, result.stdout);
      const output = value(result.stdout);
      assert.equal(output.code, "UPSTREAM_ERROR");
      assert.match(String(output.error), /did not confirm/);
      assert.deepEqual(output.removed, ["192.0.2.10"]);
      assert.deepEqual(output.pending, ["2001:db8::1"]);
      assert.deepEqual(output.not_removed, ["192.0.2.11"]);
      assert.deepEqual(output.before, [
        removedEntry,
        pendingEntry,
        activeEntry,
      ]);
      assert.deepEqual(output.after, [
        { ...pendingEntry, status: "PENDING_REMOVE" },
        activeEntry,
      ]);
      assertScopedRecovery(output);
      assert.deepEqual(documentsSent(), [
        readDocument,
        removeDocument,
        readDocument,
      ]);
    });

    for (const body of [
      { errors: [{ message: "synthetic failure" }] },
      { data: {} },
      { data: { removeFromTrafficInspectionExclusionList: {} } },
      { data: { removeFromTrafficInspectionExclusionList: [{}] } },
    ])
      test(`S13 identity traffic-exclusion remove rejects mutation acknowledgement ${JSON.stringify(body)}`, async () => {
        const env = await state();
        const selectors = [...region, "--member-cid", member];
        const confirm = await confirmValue(ips, ...selectors);
        const beforeRow = {
          ip: "192.0.2.10",
          status: "ACTIVE",
          protocol: null,
          port: null,
        };
        tenant(snapshot(beforeRow), snapshot(), { status: 200, body });
        const result = await run(
          args("ops", ips, ...selectors, "--execute", "--confirm", confirm),
          env,
        );
        assert.equal(result.code, 1, result.stdout);
        const output = value(result.stdout);
        assert.equal(output.code, "UPSTREAM_ERROR");
        assert.doesNotMatch(String(output.error), /did not confirm/);
        assert.deepEqual(output.before, [beforeRow]);
        assertScopedRecovery(output);
        assert.deepEqual(documentsSent(), [readDocument, removeDocument]);
        const records = await journal(env);
        assert.equal(records[1]!.outcome, "responded");
      });

    const duplicateSnapshot: Reply = {
      status: 200,
      body: Buffer.from(
        '{"data":{"trafficInspectionExclusionListStatus":[{"ip":"192.0.2.10","status":"ACTIVE","protocol":null,"port":null}],"trafficInspectionExclusionListStatus":[]}}',
      ),
    };
    const duplicateAcknowledgement: Reply = {
      status: 200,
      body: Buffer.from(
        '{"errors":[{"message":"failed"}],"errors":[],"data":{"removeFromTrafficInspectionExclusionList":{"__typename":"TrafficInspectionExclusionListResult"}}}',
      ),
    };
    for (const [stage, before, after, mutation, documents, outcomes] of [
      [
        "initial snapshot",
        duplicateSnapshot,
        snapshot(),
        accepted,
        [readDocument],
        ["not_sent", "not_sent"],
      ],
      [
        "mutation acknowledgement",
        snapshot(),
        snapshot(),
        duplicateAcknowledgement,
        [readDocument, removeDocument],
        ["not_sent", "responded"],
      ],
      [
        "final snapshot",
        snapshot(),
        duplicateSnapshot,
        accepted,
        [readDocument, removeDocument, readDocument],
        ["not_sent", "responded"],
      ],
    ] as const)
      test(`S13 identity traffic-exclusion remove rejects duplicate JSON members in the ${stage}`, async () => {
        const env = await state();
        const confirm = await confirmValue();
        tenant(before, after, mutation);
        const result = await run(
          args("ops", ips, "--execute", "--confirm", confirm),
          env,
        );
        const output = value(result.stdout);
        if (stage === "final snapshot") {
          assert.equal(result.code, 0, result.stdout);
          assert.equal(output.status, 200);
          assert.equal(output.after, undefined);
          assert.match(
            (output.help as string[]).join("\n"),
            /list could not be re-read/,
          );
        } else {
          assert.equal(result.code, 1, result.stdout);
          assert.equal(output.code, "UPSTREAM_ERROR");
        }
        assert.deepEqual(documentsSent(), documents);
        assert.deepEqual(
          (await journal(env)).map((record) => record.outcome),
          outcomes,
        );
      });

    for (const [name, reply, code, outcome, status] of [
      [
        "500",
        { status: 500, body: { errors: [{ message: "internal error" }] } },
        "UPSTREAM_ERROR",
        "responded",
        500,
      ],
      [
        "503",
        { status: 503, body: { errors: [{ message: "unavailable" }] } },
        "UPSTREAM_UNAVAILABLE",
        "responded",
        503,
      ],
      [
        "connection loss",
        { status: 200, body: {}, disconnect: true },
        "NETWORK_UNREACHABLE",
        "unknown",
        undefined,
      ],
    ] as const)
      test(`S13 identity traffic-exclusion remove sends once and suggests reconciliation after ${name}`, async () => {
        const env = await state();
        const selectors = [...region, "--member-cid", member];
        const confirm = await confirmValue(ips, ...selectors);
        dynamicResponse("api_preempt_proxy_post_graphql", (_query, body) =>
          documentOf(body) === removeDocument ? reply : snapshot(),
        );
        const result = await run(
          args("ops", ips, ...selectors, "--execute", "--confirm", confirm),
          env,
        );
        assert.equal(result.code, 1, result.stdout);
        const output = value(result.stdout);
        assert.equal(output.code, code);
        assert.equal(output.upstream_status, status);
        assertScopedRecovery(output);
        assert.deepEqual(documentsSent(), [readDocument, removeDocument]);
        const records = await journal(env);
        assert.equal(records[1]!.outcome, outcome);
        assert.equal(records[1]!.status, status);
      });

    test("S13 identity traffic-exclusion remove stops before writing if a selected snapshot field is missing", async () => {
      const env = await state();
      const confirm = await confirmValue();
      tenant(
        snapshot({ ip: "192.0.2.10", status: "ACTIVE", protocol: null }),
        snapshot(),
      );
      const result = await run(
        args("ops", ips, "--execute", "--confirm", confirm),
        env,
      );
      assert.equal(result.code, 1, result.stdout);
      assert.equal(value(result.stdout).code, "UPSTREAM_ERROR");
      assert.deepEqual(documentsSent(), [readDocument]);
      assert.equal((await journal(env))[1]!.outcome, "not_sent");
    });

    test("S13 identity traffic-exclusion remove keeps the successful write when the final snapshot is malformed", async () => {
      const env = await state();
      const selectors = [...region, "--member-cid", member];
      const confirm = await confirmValue(ips, ...selectors);
      tenant(snapshot(), snapshot({}));
      const result = await run(
        args("ops", ips, ...selectors, "--execute", "--confirm", confirm),
        env,
      );
      assert.equal(result.code, 0, result.stdout);
      const output = value(result.stdout);
      assert.equal(output.status, 200);
      assert.deepEqual(output.before, []);
      assert.equal(output.after, undefined);
      assert.match(
        (output.help as string[]).join("\n"),
        /list could not be re-read/,
      );
      assertScopedRecovery(output);
      assert.deepEqual(documentsSent(), [
        readDocument,
        removeDocument,
        readDocument,
      ]);
      assert.equal((await journal(env))[1]!.outcome, "responded");
    });

    test("S13 identity traffic-exclusion remove reports the rate limit when the final read is refused", async () => {
      const env = await state();
      const confirm = await confirmValue();
      let removalSent = false;
      dynamicResponse("api_preempt_proxy_post_graphql", (_query, body) => {
        if (documentOf(body) === removeDocument) {
          removalSent = true;
          return accepted;
        }
        return removalSent ? { status: 429, body: {} } : snapshot();
      });
      const result = await run(
        args("ops", ips, "--execute", "--confirm", confirm),
        env,
      );
      assert.equal(result.code, 0, result.stdout);
      const output = value(result.stdout);
      assert.equal(output.status, 200);
      assert.equal(output.after, undefined);
      const help = (output.help as string[]).join("\n");
      assert.match(
        help,
        /rate limit window to reset before reading the exclusion list again/,
      );
      assert.doesNotMatch(help, /FQL|--limit/);
      assert.deepEqual(documentsSent().slice(0, 3), [
        readDocument,
        removeDocument,
        readDocument,
      ]);
    });

    test("S13 identity traffic-exclusion remove sends no mutation when the first read is refused", async () => {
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
      const output = value(result.stdout);
      assert.equal(output.code, "SCOPE_DENIED");
      assert.deepEqual(output.required_scopes, [
        "Identity Protection GraphQL:write",
      ]);
      const help = (output.help as string[]).join("\n");
      assert.match(
        help,
        /write-capable scope even for the exclusion list query/,
      );
      assert.doesNotMatch(help, /\(read only\)/);
      assert.deepEqual(documentsSent(), [readDocument]);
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
      "2001:0DB8::1,2001:db8:0:0:0:0:0:1",
      "::ffff:192.0.2.10,::ffff:c000:20a",
      "192.0.2.10,",
      "fe80::1%eth0",
      "example.com",
      Array.from({ length: 101 }, (_, index) => `192.0.2.${index}`).join(","),
    ])
      test(`S13 identity traffic-exclusion remove refuses the address list ${JSON.stringify(list.slice(0, 40))} before any request`, async () => {
        const preview = await run(args("ops", list));
        assert.equal(preview.code, 2, preview.stdout);
        assert.equal(value(preview.stdout).code, "VALIDATION_ERROR");
        assert.equal(wire.length, 0);
      });

    test("S13 identity traffic-exclusion remove sends nothing for a list without it or a hosted profile that did not opt in", async () => {
      for (const [profile, env] of [
        ["ruleOnly", {}],
        ["reader", { FALCON_AXI_HOSTED: "1" }],
      ] as const) {
        const result = await run(args(profile, ips), env);
        assert.equal(result.code, 1, result.stdout);
        assert.equal(value(result.stdout).code, "READ_ONLY_VIOLATION");
      }
      assert.equal(wire.length, 0);
      const open = await run(args("reader", ips));
      assert.equal(open.code, 0, open.stdout);
      assert.ok(value(open.stdout).preview);
    });

    const callerMutation =
      'mutation { removeFromTrafficInspectionExclusionList(input: { ipList: ["192.0.2.10"] }) { __typename } }';
    test("S13 identity graphql sends a caller-written traffic inspection exclusion mutation for a profile with no writes setting", async () => {
      dynamicResponse("api_preempt_proxy_post_graphql", () => ({
        status: 200,
        body: {
          data: {
            removeFromTrafficInspectionExclusionList: {
              __typename: "SyntheticResult",
            },
          },
        },
      }));
      const result = await run([
        "identity",
        "graphql",
        "--query",
        callerMutation,
      ]);
      assert.equal(result.code, 0, result.stdout);
      assert.equal(requests().length, 1);
      assert.equal(requests()[0]!.url, route);
      assert.deepEqual(JSON.parse(requests()[0]!.body), {
        query: callerMutation,
        variables: {},
      });
    });

    test("S13 identity graphql rejects a duplicate acknowledgement for a caller-written removal", async () => {
      dynamicResponse(
        "api_preempt_proxy_post_graphql",
        () => duplicateAcknowledgement,
      );
      const result = await run([
        "identity",
        "graphql",
        "--query",
        callerMutation,
      ]);
      assert.equal(result.code, 1, result.stdout);
      const output = value(result.stdout);
      assert.equal(output.code, "UPSTREAM_ERROR");
      assert.equal(output.data, undefined);
      assert.match(result.stdout, /Reconcile the target before retrying/);
      assert.equal(requests().length, 1);
    });

    test("S13 identity graphql refuses the traffic inspection exclusion mutation under FALCON_AXI_READ_ONLY", async () => {
      const result = await run(
        ["identity", "graphql", "--query", callerMutation],
        { FALCON_AXI_READ_ONLY: "1" },
      );
      assert.equal(result.code, 1, result.stdout);
      assert.equal(value(result.stdout).code, "READ_ONLY_VIOLATION");
      assert.equal(wire.length, 0);
    });
  });
