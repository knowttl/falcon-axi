import https from "node:https";
import http from "node:http";
import tls from "node:tls";
import { Duplex } from "node:stream";
import { setTimeout as delay } from "node:timers/promises";
import { CliError, object, parseRawResponse, parseResponse } from "../core.js";
import { origin } from "../origin.js";
import { hasDuplicateJsonMembers } from "../render.js";
import { operation, RTR_EXECUTION_EFFECTS } from "./operations.js";
import { VERSION } from "../version.js";
import { createLookup } from "./resolver.js";
import {
  acceptedGraphqlBody,
  graphqlBody,
  graphqlQueryBody,
  pathValue,
  validateSearchBody,
} from "./search-authority.js";
import { inspectRtrGrant, consumeRtrGrant } from "../rtr.js";
import { RAW_RESPONSE_LIMIT, routeProblem } from "./raw-authority.js";
import { policyRuleCreateBody, policyRuleDeleteTarget } from "./policy-rule.js";
import {
  trafficExclusionRemoveAccepted,
  trafficExclusionRemoveBody,
} from "./traffic-exclusion.js";

export interface Response {
  status: number;
  headers: Readonly<Record<string, string>>;
  body: unknown;
  text?: string;
  binary?: boolean;
}
type Query = Readonly<Record<string, string | number | readonly string[]>>;
interface Prepared {
  origin: string;
  method: string;
  path: string;
  headers: Readonly<Record<string, string>>;
  body: string;
  exception?:
    | "graphql-query"
    | "malquery-search"
    | "identity-policy-write"
    | "identity-graphql-write";
  rtr?: object;
  raw?: true;
  operationId?: string;
  uniqueJsonMembers?: boolean;
  mutation?: true;
}
const permits = new WeakSet<Prepared>();
const readOnly = (): boolean =>
  /^(true|1)$/i.test(process.env.FALCON_AXI_READ_ONLY ?? "false");
const utf8Decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
function isUtf8(bytes: Uint8Array): boolean {
  try {
    utf8Decoder.decode(bytes);
    return true;
  } catch {
    return false;
  }
}
const timeout = (): CliError =>
  new CliError("WAIT_TIMEOUT", "the Falcon request exceeded its time budget", [
    "Retry shortly",
  ]);
function failure(error: unknown): CliError {
  if (error instanceof CliError) return error;
  const code =
    object(error) && typeof error.code === "string" ? error.code : "";
  return new CliError(
    [
      "CERT_HAS_EXPIRED",
      "DEPTH_ZERO_SELF_SIGNED_CERT",
      "SELF_SIGNED_CERT_IN_CHAIN",
      "UNABLE_TO_VERIFY_LEAF_SIGNATURE",
      "UNABLE_TO_GET_ISSUER_CERT_LOCALLY",
      "ERR_TLS_CERT_ALTNAME_INVALID",
    ].includes(code)
      ? "TLS_UNTRUSTED"
      : "NETWORK_UNREACHABLE",
    "the Falcon connection could not be completed",
    ["Check network connectivity and the system trust store"],
  );
}

// Counts requests handed to the network. A write that fails before its request is counted was not sent.
let handoffs = 0;
export function handoffCount(): number {
  return handoffs;
}

// The sole network sink. Only frozen requests registered in this module carry authority.
async function send(
  prepared: Prepared,
  inherited: AbortSignal,
): Promise<Response> {
  if (!permits.has(prepared) || !Object.isFrozen(prepared))
    throw new CliError("READ_ONLY_VIOLATION", "request authority was refused");
  if (prepared.exception) {
    const deleting =
      prepared.exception === "identity-policy-write" &&
      prepared.method === "DELETE";
    const body: unknown = deleting ? undefined : JSON.parse(prepared.body);
    const graphql =
      prepared.exception === "graphql-query"
        ? acceptedGraphqlBody(body)
        : undefined;
    const accepted = deleting
      ? prepared.body === "" &&
        policyRuleDeleteTarget(prepared.path.split("?ids=")[1]) ===
          prepared.path
      : prepared.exception === "graphql-query"
        ? graphql !== undefined &&
          (graphql === "mutation") === (prepared.mutation === true)
        : prepared.exception === "identity-graphql-write"
          ? trafficExclusionRemoveAccepted(body, prepared.body)
          : prepared.exception === "malquery-search"
            ? JSON.stringify(validateSearchBody(body)) === prepared.body
            : JSON.stringify(policyRuleCreateBody(body)) === prepared.body;
    if (!accepted)
      throw new CliError(
        "READ_ONLY_VIOLATION",
        "request body authority was refused",
      );
    if (graphql === "mutation" && readOnly())
      throw new CliError(
        "READ_ONLY_VIOLATION",
        "FALCON_AXI_READ_ONLY forbids GraphQL mutations",
      );
  }
  if (
    prepared.operationId &&
    RTR_EXECUTION_EFFECTS.has(operation(prepared.operationId).effect) &&
    !prepared.rtr
  )
    throw new CliError("READ_ONLY_VIOLATION", "RTR grant is missing");
  if (prepared.rtr) consumeRtrGrant(prepared.rtr, prepared);
  if (prepared.raw) {
    if (
      routeProblem(prepared.method, prepared.path.split("?", 1)[0]!) ||
      (prepared.method === "GET" && prepared.body)
    )
      throw new CliError(
        "READ_ONLY_VIOLATION",
        "raw route authority was refused",
      );
    if (prepared.method !== "GET" && readOnly())
      throw new CliError(
        "READ_ONLY_VIOLATION",
        "FALCON_AXI_READ_ONLY forbids raw writes",
      );
  }
  const rawResponse =
    !!prepared.raw ||
    prepared.exception === "identity-policy-write" ||
    prepared.exception === "identity-graphql-write";
  const signal = AbortSignal.any([inherited, AbortSignal.timeout(30_000)]);
  signal.throwIfAborted();
  const resolver = createLookup(inherited, signal);
  let tunnel: Duplex | undefined;
  let proxyRequest: http.ClientRequest | undefined;
  let request: http.ClientRequest | undefined;
  let tunnelAgent: https.Agent | undefined;
  const abort = (): void => {
    proxyRequest?.destroy(timeout());
    request?.destroy(timeout());
    tunnel?.destroy();
  };
  signal.addEventListener("abort", abort, { once: true });
  try {
    const target = new URL(prepared.origin);
    const proxyValue = process.env.FALCON_AXI_PROXY_URL;
    if (proxyValue) {
      const proxy = new URL(proxyValue);
      if (
        !["http:", "https:"].includes(proxy.protocol) ||
        proxy.pathname !== "/" ||
        proxy.search ||
        proxy.hash
      )
        throw new CliError("CONFIG_INVALID", "invalid proxy URL");
      tunnel = await new Promise<Duplex>((resolve, reject) => {
        proxyRequest = (proxy.protocol === "https:" ? https : http).request(
          proxy,
          {
            method: "CONNECT",
            lookup: resolver.lookup,
            path: `${target.hostname}:443`,
            agent: false,
            headers: {
              host: `${target.hostname}:443`,
              ...(proxy.username
                ? {
                    "proxy-authorization": `Basic ${Buffer.from(`${decodeURIComponent(proxy.username)}:${decodeURIComponent(proxy.password)}`).toString("base64")}`,
                  }
                : {}),
            },
          },
        );
        proxyRequest.on("error", reject);
        proxyRequest.on("connect", (response, socket, head) => {
          if (response.statusCode !== 200 || head.length) {
            socket.destroy();
            reject(
              new CliError(
                "NETWORK_UNREACHABLE",
                "the proxy refused the Falcon tunnel",
              ),
            );
            return;
          }
          resolve(socket);
        });
        proxyRequest.end();
      });
    }
    if (signal.aborted) throw timeout();
    return await new Promise<Response>((resolve, reject) => {
      let responding = false;
      const fail = (error?: Error): void =>
        reject(
          responding && !(error instanceof CliError)
            ? new CliError(
                "NETWORK_UNREACHABLE",
                "the Falcon response was interrupted",
              )
            : error,
        );
      const socket = tunnel
        ? tls.connect({
            // Node 22.24 and 24.24 refuse a socket whose handle has unread bytes
            // when a request takes it, and the proxy can answer before that.
            socket: Duplex.from({ readable: tunnel, writable: tunnel }),
            servername: target.hostname,
            rejectUnauthorized: true,
          })
        : undefined;
      socket?.on("error", fail);
      if (socket) {
        tunnelAgent = new https.Agent({ keepAlive: false });
        tunnelAgent.createConnection = () => socket;
      }
      handoffs++;
      request = https.request(
        {
          hostname: target.hostname,
          lookup: resolver.lookup,
          port: 443,
          method: prepared.method,
          path: prepared.path,
          headers: prepared.headers,
          agent: tunnelAgent ?? false,
        },
        (response) => {
          responding = true;
          const chunks: Buffer[] = [];
          let bytes = 0;
          response.on("error", fail);
          response.on("aborted", fail);
          response.on("data", (chunk: Buffer) => {
            bytes += chunk.length;
            if (
              bytes >
              (prepared.rtr
                ? 1024 * 1024
                : rawResponse
                  ? RAW_RESPONSE_LIMIT
                  : 16 * 1024 * 1024)
            ) {
              request!.destroy(
                new CliError(
                  "UPSTREAM_ERROR",
                  "the Falcon response exceeded the acquisition limit",
                ),
              );
              return;
            }
            chunks.push(chunk);
          });
          response.on("end", () => {
            if (signal.aborted) {
              reject(timeout());
              return;
            }
            const headers: Record<string, string> = {};
            for (const [key, value] of Object.entries(response.headers))
              if (value !== undefined && key !== "location")
                headers[key] = Array.isArray(value) ? value.join(",") : value;
            let body: unknown = undefined;
            const bytes = Buffer.concat(chunks);
            const text = bytes.toString("utf8");
            const mediaType = headers["content-type"]
              ?.split(";", 1)[0]
              ?.trim()
              .toLowerCase();
            if (text) {
              try {
                const parsed = rawResponse
                  ? parseRawResponse(text)
                  : parseResponse(text);
                if (
                  !prepared.uniqueJsonMembers ||
                  !(object(parsed) || Array.isArray(parsed)) ||
                  !hasDuplicateJsonMembers(text)
                )
                  body = parsed;
              } catch {
                /* Non-JSON errors retain status, never raw upstream text. */
              }
            }
            resolve({
              status: response.statusCode ?? 500,
              headers: Object.freeze(headers),
              body,
              ...(rawResponse
                ? {
                    text,
                    binary:
                      !isUtf8(bytes) ||
                      bytes.includes(0) ||
                      (bytes.length > 0 &&
                        !!mediaType &&
                        /^(?:image|audio|video|font)\/|^application\/(?:octet-stream|pdf|zip|gzip|x-gzip|x-7z-compressed|x-rar-compressed|vnd\.rar|x-tar|wasm)$/.test(
                          mediaType,
                        )) ||
                      text.startsWith("%PDF-"),
                  }
                : {}),
            });
          });
        },
      );
      request.on("error", fail);
      request.end(prepared.body);
    });
  } catch (error) {
    if (signal.aborted) throw timeout();
    throw failure(error);
  } finally {
    signal.removeEventListener("abort", abort);
    request?.destroy();
    proxyRequest?.destroy();
    tunnelAgent?.destroy();
    tunnel?.destroy();
    await resolver.close();
  }
}

export async function requestRtr(
  grant: object,
  signal: AbortSignal,
): Promise<Response> {
  const claim = inspectRtrGrant(grant);
  const prepared: Prepared = Object.freeze({
    origin: claim.origin,
    method: claim.method,
    path: claim.path,
    body: claim.body,
    headers: Object.freeze({
      authorization: `Bearer ${claim.token}`,
      "user-agent": `falcon-axi/${VERSION}`,
      ...(claim.body
        ? {
            "content-type": "application/json",
            "content-length": String(Buffer.byteLength(claim.body)),
          }
        : {}),
    }),
    rtr: grant,
    operationId: claim.id,
  });
  permits.add(prepared);
  try {
    return await send(prepared, signal);
  } finally {
    permits.delete(prepared);
  }
}

async function acquire(
  prepared: Prepared,
  signal: AbortSignal,
  replay = true,
): Promise<Response> {
  Object.freeze(prepared.headers);
  Object.freeze(prepared);
  permits.add(prepared);
  try {
    for (let attempt = 1; ; attempt++) {
      if (signal.aborted) throw timeout();
      const response = await send(prepared, signal);
      if (
        !replay ||
        prepared.mutation ||
        attempt >= 3 ||
        ![429, 500, 502, 503, 504].includes(response.status)
      )
        return response;
      const hint = Number(response.headers["x-ratelimit-retryafter"]);
      const retryAt = Math.ceil(hint * 1000);
      const wait =
        response.status === 429 && Number.isFinite(hint) && retryAt > Date.now()
          ? retryAt - Date.now()
          : Math.round(500 * 2 ** (attempt - 1) * (1 + Math.random()));
      try {
        await delay(wait, undefined, { signal });
        // Timers can wake before the wall-clock epoch supplied by Falcon.
        while (
          response.status === 429 &&
          Number.isFinite(retryAt) &&
          Date.now() < retryAt
        )
          await delay(Math.max(1, retryAt - Date.now()), undefined, { signal });
      } catch {
        throw timeout();
      }
    }
  } finally {
    permits.delete(prepared);
  }
}

export function requestToken(
  base: string,
  credential: { clientId: string; clientSecret: string; memberCid?: string },
  allowUnknown: boolean,
  signal: AbortSignal,
): Promise<Response> {
  if (credential.memberCid !== undefined && !credential.memberCid.trim())
    throw new CliError("VALIDATION_ERROR", "member CID must not be empty");
  const destination = origin(base, allowUnknown);
  const form = new URLSearchParams({
    client_id: credential.clientId,
    client_secret: credential.clientSecret,
  });
  if (credential.memberCid !== undefined)
    form.set("member_cid", credential.memberCid);
  const body = form.toString();
  return acquire(
    {
      origin: destination,
      method: "POST",
      path: "/oauth2/token",
      body,
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        "content-length": String(Buffer.byteLength(body)),
        "user-agent": `falcon-axi/${VERSION}`,
      },
    },
    signal,
  );
}
// Lifecycle operations retain their separate, undelivered authority gates.
const enabledReadOperations = new Set([
  "GetQueriesAlertsV2",
  "PostEntitiesAlertsV2",
  "PostAggregatesAlertsV2",
  "QueryDevicesByFilter",
  "PostDeviceDetailsV2",
  "QueryDeviceLoginHistoryV2",
  "QueryGetNetworkAddressHistoryV1",
  "highVolumeQueryChanges",
  "getChanges",
  "combined_summary_get",
  "combined_edges_get",
  "RTR_ListAllSessions",
  "RTR_ListSessions",
  "RTRAuditSessions",
  "indicator_search_v1",
  "indicator_get_v1",
  "DevicesRanOn",
  "ProcessesRanOn",
  "entities_processes",
  "query_iot_hostsV2",
  "get_iot_hosts",
  "GetSensorUsageWeekly",
  "queryCombinedHostGroups",
  "queryCombinedGroupMembers",
  "combined_hosts",
  "combined_applications",
  "get_hosts",
  "query_logins",
  "get_logins",
  "QuerySensorsByFilter",
  "GetSensorDetails",
  "GetSensorAggregates",
  "query_accounts",
  "get_accounts",
  "GetCombinedVulnerabilitiesSARIF",
  "ReadContainerCombined",
  "ReadCombinedVulnerabilities",
  "GetSecurityChecksV3",
  "GetCombinedImages",
  "QueryVulnerabilities",
  "getVulnerabilities",
  "cloud_security_assets_queries",
  "cloud_security_assets_entities_get",
  "cspm_evaluations_iom_queries",
  "cspm_evaluations_iom_entities",
  "combined_cloud_risks",
  "combinedQueryVulnerabilities",
  "GetVulnerabilities",
  "QueryMalwareEntities",
  "QueryReports",
  "GetSummaryReports",
  "GetMalwareEntities",
  "QueryRulesV1",
  "GetRulesV1",
  "QueryNotificationsV1",
  "GetNotificationsDetailedV1",
  "QueryNotificationsExposedDataRecordsV1",
  "GetNotificationsExposedDataRecordsV1",
  "QueryIntelActorEntities",
  "GetIntelActorEntities",
  "QueryIntelReportEntities",
  "GetIntelReportEntities",
  "GetMitreReport",
  "QueryIntelIndicatorEntities",
  "GetIntelIndicatorEntities",
  "get_policy_rules_query",
  "get_policy_rules",
  "query_rules",
  "get_rules",
  "query_rule_groups",
  "get_rule_groups",
  "query_rule_groups_full",
  "combined_rules_get_v2",
  "queries_cases_get_v1",
  "entities_cases_post_v2",
  "exclusions_search_v2",
  "exclusions_get_v2",
  "ss_ioa_exclusions_search_v2",
  "ss_ioa_exclusions_get_v2",
  "querySensorVisibilityExclusionsV1",
  "getSensorVisibilityExclusionsV1",
  "cb_exclusions_query_v1",
  "cb_exclusions_get_v1",
  "QueryQuarantineFiles",
  "GetQuarantineFiles",
  "queries_classification_get_v2",
  "entities_classification_get_v2",
  "queries_policy_get_v2",
  "entities_policy_get_v2",
  "queryCombinedPreventionPolicies",
  "queryCombinedPreventionPolicyMembers",
  "queryCombinedSensorUpdatePoliciesV2",
  "queryCombinedSensorUpdatePolicyMembers",
  "queryCombinedFirewallPolicies",
  "queryCombinedFirewallPolicyMembers",
  "queryDeviceControlPolicies",
  "getDeviceControlPoliciesV2",
  "queryCombinedDeviceControlPolicyMembers",
  "queryCombinedRTResponsePolicies",
  "queryCombinedRTResponsePolicyMembers",
  "queryCombinedContentUpdatePolicies",
  "queryCombinedContentUpdatePolicyMembers",
  "GetMalQueryMetadataV1",
  "GetMalQueryRequestV1",
  "GetMalQueryQuotasV1",
]);

export function requestRead(
  id: string,
  base: string,
  token: string,
  query: Query,
  body: unknown,
  allowUnknown: boolean,
  signal: AbortSignal,
): Promise<Response> {
  const descriptor = operation(id);
  if (!enabledReadOperations.has(descriptor.id) || descriptor.effect !== "read")
    throw new CliError(
      "READ_ONLY_VIOLATION",
      "this operation is not available in the current slice",
    );
  const destination = origin(base, allowUnknown);
  if (descriptor.method === "GET" && body !== undefined)
    throw new CliError("READ_ONLY_VIOLATION", "read body is not allowed");
  if (
    [
      "PostDeviceDetailsV2",
      "QueryDeviceLoginHistoryV2",
      "QueryGetNetworkAddressHistoryV1",
      "RTR_ListSessions",
      "GetSensorDetails",
      "GetVulnerabilities",
      "GetIntelIndicatorEntities",
      "entities_cases_post_v2",
      "GetQuarantineFiles",
    ].includes(id)
  ) {
    const maximum =
      id === "PostDeviceDetailsV2"
        ? 5000
        : id === "GetSensorDetails"
          ? 200
          : [
                "RTR_ListSessions",
                "GetVulnerabilities",
                "GetIntelIndicatorEntities",
                "entities_cases_post_v2",
                "GetQuarantineFiles",
              ].includes(id)
            ? 100
            : 1;
    if (
      !object(body) ||
      Object.keys(body).join() !== "ids" ||
      !Array.isArray(body.ids) ||
      !body.ids.length ||
      body.ids.length > maximum ||
      body.ids.some((value) => typeof value !== "string" || !value)
    )
      throw new CliError("READ_ONLY_VIOLATION", "invalid hydration authority");
  }
  if (
    id === "PostAggregatesAlertsV2" &&
    (!Array.isArray(body) ||
      body.length !== 1 ||
      !object(body[0]) ||
      body[0].name !== "severity" ||
      body[0].type !== "terms" ||
      body[0].field !== "severity_name" ||
      body[0].size !== 100 ||
      body[0].missing !== "unknown" ||
      Object.keys(body[0]).some(
        (key) =>
          !["name", "type", "field", "size", "missing", "filter"].includes(key),
      ))
  )
    throw new CliError("READ_ONLY_VIOLATION", "invalid aggregate authority");
  if (
    id === "GetQueriesAlertsV2" &&
    (body !== undefined ||
      Object.keys(query).some(
        (key) => !["filter", "limit", "offset"].includes(key),
      ))
  )
    throw new CliError("READ_ONLY_VIOLATION", "invalid query authority");
  if (
    id === "PostEntitiesAlertsV2" &&
    (Object.keys(query).length ||
      !object(body) ||
      Object.keys(body).join() !== "composite_ids" ||
      !Array.isArray(body.composite_ids) ||
      !body.composite_ids.length ||
      body.composite_ids.length > 1000 ||
      body.composite_ids.some((value) => typeof value !== "string" || !value))
  )
    throw new CliError("READ_ONLY_VIOLATION", "invalid hydration authority");
  if (
    id === "GetSensorAggregates" &&
    (Object.keys(query).length ||
      !object(body) ||
      Object.keys(body).some(
        (key) => !["name", "type", "field", "filter", "size"].includes(key),
      ) ||
      ["name", "type", "field"].some(
        (key) => typeof body[key] !== "string" || !body[key],
      ) ||
      (body.filter !== undefined && typeof body.filter !== "string") ||
      (body.size !== undefined && !Number.isSafeInteger(body.size)))
  )
    throw new CliError("READ_ONLY_VIOLATION", "invalid aggregate authority");
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(query))
    for (const item of Array.isArray(value) ? value : [value])
      params.append(key, String(item));
  const serialized = body === undefined ? "" : JSON.stringify(body);
  return acquire(
    {
      origin: destination,
      method: descriptor.method,
      path:
        descriptor.path.replace("{vertex_type}", "processes") +
        (params.size ? `?${params}` : ""),
      body: serialized,
      headers: {
        authorization: `Bearer ${token}`,
        "user-agent": `falcon-axi/${VERSION}`,
        ...(serialized
          ? {
              "content-type": "application/json",
              "content-length": String(Buffer.byteLength(serialized)),
            }
          : {}),
      },
    },
    signal,
  );
}

export function requestException(
  id: string,
  base: string,
  token: string,
  authority: Readonly<{
    repository?: string;
    id?: string;
    document?: string;
    query?: string;
    variables?: unknown;
    body?: unknown;
    ids?: string;
    ipList?: readonly string[];
  }>,
  allowUnknown: boolean,
  signal: AbortSignal,
  responseOptions?: { uniqueJsonMembers: true },
): Promise<Response> {
  const descriptor = operation(id);
  const invalid = (): never => {
    throw new CliError("READ_ONLY_VIOLATION", "request authority was refused");
  };
  let path = descriptor.path;
  let body: unknown;
  let exception: Prepared["exception"];
  let mutation = false;
  if (["StartSearchV1", "GetSearchStatusV1", "StopSearchV1"].includes(id)) {
    const keys =
      id === "StartSearchV1" ? ["repository", "body"] : ["repository", "id"];
    if (
      Object.keys(authority).some((key) => !keys.includes(key)) ||
      typeof authority.repository !== "string"
    )
      invalid();
    path = path.replace(
      "{repository}",
      pathValue("repository", authority.repository!),
    );
    if (id === "StartSearchV1") {
      const supplied = authority.body;
      if (
        !object(supplied) ||
        Object.keys(supplied).sort().join() !== "end,queryString,start" ||
        typeof supplied.queryString !== "string" ||
        !supplied.queryString.trim() ||
        !Number.isSafeInteger(supplied.start) ||
        !Number.isSafeInteger(supplied.end) ||
        (supplied.start as number) > (supplied.end as number)
      )
        return invalid();
      body = {
        queryString: supplied.queryString,
        start: supplied.start,
        end: supplied.end,
      };
    } else {
      if (typeof authority.id !== "string") invalid();
      path = path.replace("{id}", pathValue("id", authority.id!));
    }
  } else if (descriptor.effect === "graphql-query") {
    const keys = Object.keys(authority);
    if (keys.join() === "ipList") {
      body = trafficExclusionRemoveBody(authority.ipList);
      exception = "identity-graphql-write";
    } else if (keys.includes("query")) {
      if (
        keys.some((key) => !["query", "variables"].includes(key)) ||
        typeof authority.query !== "string"
      )
        invalid();
      ({ body, mutation } = graphqlQueryBody(
        authority.query!,
        authority.variables ?? {},
      ));
    } else {
      if (
        keys.some((key) => !["document", "variables"].includes(key)) ||
        typeof authority.document !== "string"
      )
        invalid();
      body = graphqlBody(authority.document!, authority.variables);
    }
    exception ??= "graphql-query";
  } else if (descriptor.effect === "malquery-search") {
    if (Object.keys(authority).join() !== "body") invalid();
    body = validateSearchBody(authority.body);
    exception = "malquery-search";
  } else if (descriptor.effect === "identity-policy-write") {
    if (id === "delete_policy_rules") {
      if (Object.keys(authority).join() !== "ids") invalid();
      path = policyRuleDeleteTarget(authority.ids);
    } else {
      if (Object.keys(authority).join() !== "body") invalid();
      body = policyRuleCreateBody(authority.body);
    }
    exception = "identity-policy-write";
  } else invalid();
  if (
    readOnly() &&
    (descriptor.effect === "search-lifecycle" ||
      descriptor.effect === "malquery-search" ||
      descriptor.effect === "identity-policy-write" ||
      exception === "identity-graphql-write")
  )
    throw new CliError(
      "READ_ONLY_VIOLATION",
      descriptor.effect === "identity-policy-write"
        ? "FALCON_AXI_READ_ONLY forbids identity policy rule writes"
        : exception === "identity-graphql-write"
          ? "FALCON_AXI_READ_ONLY forbids traffic inspection exclusion changes"
          : "FALCON_AXI_READ_ONLY forbids search lifecycle changes",
    );
  const serialized = body === undefined ? "" : JSON.stringify(body);
  return acquire(
    {
      origin: origin(base, allowUnknown),
      method: descriptor.method,
      path,
      body: serialized,
      ...(exception ? { exception } : {}),
      ...(mutation ? { mutation: true as const } : {}),
      uniqueJsonMembers:
        responseOptions?.uniqueJsonMembers === true ||
        mutation ||
        exception === "identity-graphql-write",
      headers: {
        authorization: `Bearer ${token}`,
        "user-agent": `falcon-axi/${VERSION}`,
        ...(serialized
          ? {
              "content-type": "application/json",
              "content-length": String(Buffer.byteLength(serialized)),
            }
          : {}),
      },
    },
    signal,
    id !== "StartSearchV1" &&
      descriptor.effect !== "malquery-search" &&
      descriptor.effect !== "identity-policy-write" &&
      exception !== "identity-graphql-write",
  );
}

export function requestRaw(
  method: string,
  path: string,
  query: string,
  body: string,
  base: string,
  token: string,
  allowUnknown: boolean,
  signal: AbortSignal,
): Promise<Response> {
  return acquire(
    {
      origin: origin(base, allowUnknown),
      method,
      path: path + (query ? `?${query}` : ""),
      body,
      raw: true,
      headers: {
        authorization: `Bearer ${token}`,
        "user-agent": `falcon-axi/${VERSION}`,
        ...(body
          ? {
              "content-type": "application/json",
              "content-length": String(Buffer.byteLength(body)),
            }
          : {}),
      },
    },
    signal,
    false,
  );
}
