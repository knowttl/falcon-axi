import { observeRate, responseFailure } from "./auth.js";
import type { Session } from "./auth.js";
import { CliError, object } from "./core.js";
import type { Credential } from "./credentials.js";
import { quote } from "./domain.js";
import type { Invocation } from "./parser.js";
import { runGatedWrite } from "./raw.js";
import { malformed } from "./response.js";
import { readOnly } from "./rtr-policy.js";
import { requestException } from "./transport/https.js";
import type { Response } from "./transport/https.js";
import { operation } from "./transport/operations.js";
import {
  TRAFFIC_EXCLUSION_STATUS,
  trafficExclusionIpKey,
  trafficExclusionIps,
  trafficExclusionRemoveBody,
} from "./transport/traffic-exclusion.js";

const operationId = "api_preempt_proxy_post_graphql";

type Entry = {
  ip: string;
  status: string;
  protocol: string | null;
  port: number | null;
};

const statuses = ["ACTIVE", "PENDING_ADD", "PENDING_REMOVE", "FAILED_ADD"];

function entry(row: unknown): row is Entry {
  return (
    object(row) &&
    typeof row.ip === "string" &&
    trafficExclusionIpKey(row.ip) !== undefined &&
    typeof row.status === "string" &&
    statuses.includes(row.status) &&
    (row.protocol === null || typeof row.protocol === "string") &&
    (row.port === null ||
      (typeof row.port === "number" && Number.isInteger(row.port)))
  );
}

const errors = (body: Record<string, unknown>): boolean =>
  Object.hasOwn(body, "errors") &&
  (!Array.isArray(body.errors) || body.errors.length > 0);

export async function identityTrafficExclusionRemove(
  invocation: Invocation,
  credential: Credential,
  base: string,
  allowUnknown: boolean,
  signal: AbortSignal,
  contextualHelp: (help: readonly string[]) => string[],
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
  const childSelector = invocation.flags.has("--member-cid")
    ? " --member-cid '<child-cid>'"
    : "";
  const reread = `Re-read the list with \`falcon-axi identity graphql --query ${quote(TRAFFIC_EXCLUSION_STATUS)}${childSelector}\``;
  const requested = new Set(ips.map(trafficExclusionIpKey));
  const descriptor = operation(operationId);
  const read = async (session: Session): Promise<Entry[]> => {
    const response = await requestException(
      operationId,
      session.base,
      session.token,
      { query: TRAFFIC_EXCLUSION_STATUS, variables: {} },
      allowUnknown,
      signal,
      { uniqueJsonMembers: true },
    );
    observeRate(session, response);
    const subject = "the traffic inspection exclusion list";
    if (response.status === 403)
      throw new CliError(
        "SCOPE_DENIED",
        `this API client is not permitted to read ${subject}`,
        [
          `Check that the API client has ${descriptor.scopes.join(" and ")} in the Falcon console under Support and resources > API clients and keys`,
          "Falcon requires this write-capable scope even for the exclusion list query",
        ],
        { required_scopes: [...descriptor.scopes] },
      );
    if (response.status === 429)
      throw new CliError(
        "RATE_LIMITED",
        "Falcon rate limited this API client",
        [
          "Wait for the rate limit window to reset before reading the exclusion list again",
        ],
      );
    if (response.status !== 200)
      responseFailure(response, subject, false, false, operationId);
    const body = object(response.body) ? response.body : {};
    const rows =
      object(body.data) && !errors(body)
        ? body.data.trafficInspectionExclusionListStatus
        : undefined;
    if (!Array.isArray(rows) || !rows.every(entry))
      malformed(response, `Falcon did not return ${subject}`, [
        "Retry shortly",
        "Quote the trace_id when opening a CrowdStrike support case",
      ]);
    return rows
      .filter((row) => requested.has(trafficExclusionIpKey(row.ip)))
      .map((row) => ({
        ip: row.ip,
        status: row.status,
        protocol: row.protocol,
        port: row.port,
      }));
  };
  await runGatedWrite({
    operationName: "identity-traffic-exclusion-remove",
    method: descriptor.method,
    path: descriptor.path,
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
    reconcileSuggestion: reread,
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
      const acknowledgement =
        object(body) && !errors(body) && object(body.data)
          ? body.data.removeFromTrafficInspectionExclusionList
          : undefined;
      if (
        !object(acknowledgement) ||
        typeof acknowledgement.__typename !== "string" ||
        !acknowledgement.__typename
      )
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
      const present = new Set(
        before.map((row) => trafficExclusionIpKey(row.ip)),
      );
      const absent = ips.filter(
        (ip) => !present.has(trafficExclusionIpKey(ip)),
      );
      if (absent.length)
        help.push(
          `Not on the exclusion list before the removal: ${absent.join(", ")}`,
        );
      let after: Entry[];
      try {
        after = await read(session);
      } catch (error) {
        const readHelp =
          error instanceof CliError &&
          ["SCOPE_DENIED", "RATE_LIMITED"].includes(error.code)
            ? error.help
            : [];
        return {
          fields: { before },
          help: contextualHelp([
            ...help,
            `The removal was answered, but the list could not be re-read: ${error instanceof Error ? error.message : "unknown error"}`,
            ...readHelp,
            reread,
          ]),
        };
      }
      if (after.some((entry) => entry.status === "PENDING_REMOVE"))
        help.push(
          "PENDING_REMOVE means Falcon accepted the removal but has not applied it yet",
          reread,
        );
      return { fields: { before, after }, help: contextualHelp(help) };
    },
  });
}
