import { observeRate, responseFailure } from "./auth.js";
import type { Session } from "./auth.js";
import { CliError, object } from "./core.js";
import type { Credential } from "./credentials.js";
import type { Invocation } from "./parser.js";
import { runGatedWrite } from "./raw.js";
import { malformed } from "./response.js";
import { readOnly } from "./rtr-policy.js";
import { requestException } from "./transport/https.js";
import type { Response } from "./transport/https.js";
import {
  TRAFFIC_EXCLUSION_STATUS,
  trafficExclusionIps,
  trafficExclusionRemoveBody,
} from "./transport/traffic-exclusion.js";

const operationId = "api_preempt_proxy_post_graphql";
const route = "/identity-protection/combined/graphql/v1";
const reread =
  "Re-read the list with `falcon-axi identity graphql --query 'query { trafficInspectionExclusionListStatus { ip status protocol port } }'`";

type Entry = {
  ip: unknown;
  status: unknown;
  protocol: unknown;
  port: unknown;
};

const errors = (body: Record<string, unknown>): boolean =>
  Object.hasOwn(body, "errors") &&
  (!Array.isArray(body.errors) || body.errors.length > 0);

export async function identityTrafficExclusionRemove(
  invocation: Invocation,
  credential: Credential,
  base: string,
  allowUnknown: boolean,
  signal: AbortSignal,
): Promise<void> {
  const executing = invocation.flags.has("--execute");
  if (invocation.flags.has("--confirm") && !executing)
    throw new CliError("VALIDATION_ERROR", "--confirm requires --execute");
  if (executing && readOnly())
    throw new CliError(
      "READ_ONLY_VIOLATION",
      "FALCON_AXI_READ_ONLY forbids traffic inspection exclusion changes",
    );
  const ips = trafficExclusionIps(invocation.id);
  const requested = new Set(ips);
  const read = async (session: Session): Promise<Entry[]> => {
    const response = await requestException(
      operationId,
      session.base,
      session.token,
      { query: TRAFFIC_EXCLUSION_STATUS, variables: {} },
      allowUnknown,
      signal,
    );
    observeRate(session, response);
    const subject = "the traffic inspection exclusion list";
    if (response.status !== 200)
      responseFailure(response, subject, false, false, operationId);
    const body = object(response.body) ? response.body : {};
    const rows =
      object(body.data) && !errors(body)
        ? body.data.trafficInspectionExclusionListStatus
        : undefined;
    if (!Array.isArray(rows) || !rows.every(object))
      malformed(response, `Falcon did not return ${subject}`, [
        "Retry shortly",
        "Quote the trace_id when opening a CrowdStrike support case",
      ]);
    return (rows as Record<string, unknown>[])
      .filter((row) => typeof row.ip === "string" && requested.has(row.ip))
      .map((row) => ({
        ip: row.ip,
        status: row.status,
        protocol: row.protocol,
        port: row.port,
      }));
  };
  await runGatedWrite({
    operationName: "identity-traffic-exclusion-remove",
    method: "POST",
    path: route,
    query: "",
    body: JSON.stringify(trafficExclusionRemoveBody(ips)),
    executing,
    confirm: invocation.flags.get("--confirm"),
    credential,
    base,
    allowUnknown,
    signal,
    refusal: [
      "identity traffic-exclusion remove requires explicit profile opt-in",
      'Set "writes": {"allowWrites": true, "operations": ["identity-traffic-exclusion-remove"]} on the selected file profile',
    ],
    label: "identity traffic-exclusion remove",
    pendingHelp: [
      "Add --execute --confirm '<confirm>' to send this request once; it is never replayed automatically",
      "Execution reads the exclusion list before and after the removal and reports the requested addresses",
    ],
    before: read,
    send: (session) =>
      requestException(
        operationId,
        session.base,
        session.token,
        { ipList: ips },
        allowUnknown,
        signal,
      ),
    after: async (session: Session, response: Response, snapshot) => {
      const body = response.body;
      if (!object(body) || errors(body) || !object(body.data))
        throw new CliError(
          "UPSTREAM_ERROR",
          "Falcon did not confirm the traffic inspection exclusion removal",
          ["Reconcile the exclusion list before retrying", reread],
          {
            upstream_status: response.status,
            ...(body === undefined ? {} : { upstream_body: body }),
          },
        );
      const before = snapshot as Entry[];
      const help: string[] = [];
      const absent = ips.filter(
        (ip) => !before.some((entry) => entry.ip === ip),
      );
      if (absent.length)
        help.push(
          `Not on the exclusion list before the removal: ${absent.join(", ")}`,
        );
      let after: Entry[];
      try {
        after = await read(session);
      } catch (error) {
        return {
          fields: { before },
          help: [
            ...help,
            `The removal was answered, but the list could not be re-read: ${error instanceof Error ? error.message : "unknown error"}`,
            reread,
          ],
        };
      }
      if (after.some((entry) => entry.status === "PENDING_REMOVE"))
        help.push(
          "PENDING_REMOVE means Falcon accepted the removal but has not applied it yet",
          reread,
        );
      return { fields: { before, after }, help };
    },
  });
}
