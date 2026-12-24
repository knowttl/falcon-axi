import { readFileSync } from "node:fs";
import {
  CliError,
  normalizeJsonNumber,
  object,
  refusals,
  refusedWrite,
} from "./core.js";
import { pythonJson } from "./cursor.js";
import { Domain, text } from "./domain.js";
import type { Output, RecordValue } from "./domain.js";
import type { Invocation } from "./parser.js";
import { errorText, hasDuplicateJsonMembers, Raw } from "./render.js";
import { seconds } from "./search.js";
import { handoffCount, requestException } from "./transport/https.js";
import {
  document,
  graphqlConnections,
  parseGraphqlDocument,
} from "./transport/search-authority.js";
import { readOnly, gateWrite, hosted } from "./rtr-policy.js";
import { observeRate, responseFailure } from "./auth.js";
import { malformed } from "./response.js";

const mapping = (value: unknown): RecordValue => (object(value) ? value : {});
const objects = (value: unknown): RecordValue[] =>
  Array.isArray(value) ? value.filter(object) : [];
const nodes = (value: unknown): RecordValue[] => objects(mapping(value).nodes);
const cell = (value: unknown): string => text(value) ?? "unknown";
const categories = [
  "activity",
  "notification",
  "threat",
  "entity",
  "audit",
  "policy",
  "system",
];
export function parseCategories(value: string): string[] {
  const names = value.split(",").map((name) => name.trim().toLowerCase());
  const unknown = names.filter((name) => !categories.includes(name));
  if (unknown.length)
    throw new CliError(
      "VALIDATION_ERROR",
      `unknown --category ${unknown.map((name) => name || "(empty)").join(", ")}`,
      [`valid values for --category: ${categories.join(", ")}`],
    );
  return [...new Set(names)];
}
export function entityId(value: string): string {
  const candidate = value.trim();
  const compact = candidate
    .replace(/^urn:uuid:/, "")
    .replaceAll("{", "")
    .replaceAll("}", "")
    .replaceAll("-", "");
  if (!/^[a-fA-F0-9]{32}$/.test(compact))
    throw new CliError(
      "VALIDATION_ERROR",
      "an identity id must be an entity GUID",
      [
        "Run `falcon-axi identity list --name '<name>'` to find an identity id",
        "For an Active Directory user the id may be the account object GUID, as in an identity detection's `source_account_object_guid`, which is unverified",
      ],
    );
  return candidate;
}
export function loadGraphqlQuery(value: string | undefined): string {
  if (value === undefined)
    throw new CliError("VALIDATION_ERROR", "identity graphql requires --query");
  let text: string;
  if (value.startsWith("@")) {
    const path = value.slice(1);
    if (!path)
      throw new CliError(
        "VALIDATION_ERROR",
        "--query requires a file path after @",
      );
    let bytes: Buffer;
    try {
      bytes = readFileSync(path);
    } catch {
      throw new CliError("VALIDATION_ERROR", "--query file could not be read");
    }
    try {
      text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(
        bytes,
      );
    } catch {
      throw new CliError("VALIDATION_ERROR", "--query file must be UTF-8");
    }
  } else {
    text = value;
  }
  return text;
}
export function loadGraphqlVariables(
  value: string | undefined,
  mutation: boolean,
): Record<string, unknown> {
  if (value === undefined) return {};
  let parsed: unknown;
  let changedNumber = false;
  try {
    parsed = JSON.parse(
      value,
      mutation
        ? (_key: string, entry: unknown, context?: { source?: string }) => {
            if (
              typeof entry === "number" &&
              (!context?.source ||
                !Number.isFinite(entry) ||
                Object.is(entry, -0) ||
                normalizeJsonNumber(context.source) !==
                  normalizeJsonNumber(JSON.stringify(entry)))
            )
              changedNumber = true;
            return entry;
          }
        : undefined,
    );
    if (mutation && object(parsed) && hasDuplicateJsonMembers(value))
      throw new CliError(
        "VALIDATION_ERROR",
        "--variables must have unique member names in every object",
      );
  } catch (error) {
    if (error instanceof CliError) throw error;
    throw new CliError("VALIDATION_ERROR", "--variables must be a JSON object");
  }
  if (!object(parsed))
    throw new CliError("VALIDATION_ERROR", "--variables must be a JSON object");
  if (changedNumber)
    throw new CliError(
      "VALIDATION_ERROR",
      "--variables contains a number that would change when sent",
      ["Use `falcon-axi raw write --body-file` to send exact JSON numbers"],
    );
  return parsed;
}
const pageError = (
  count: number,
  alias?: string,
  directive?: string,
  duplicate?: string,
): never => {
  throw new CliError(
    "VALIDATION_ERROR",
    "--limit, --cursor, and --all require exactly one top-level connection whose first and after arguments are variables and whose pageInfo selects hasNextPage and endCursor",
    [
      alias
        ? `The selection uses the alias ${alias}, so those flags are refused and nothing is sent`
        : directive
          ? `The selection uses the directive @${directive}, so those flags are refused and nothing is sent`
          : duplicate
            ? `The connection selects ${duplicate}${duplicate === "both nodes and edges" ? "" : " more than once"}, so those flags are refused and nothing is sent`
            : count === 0
              ? "This document has no such connection, so those flags are refused and nothing is sent"
              : `This document has ${count} such connections, so those flags are refused and nothing is sent`,
    ],
  );
};
export function validateIdentity(invocation: Invocation): void {
  const { command, flags, id } = invocation;
  if (command.name === "identity graphql") {
    const parsed = parseGraphqlDocument(loadGraphqlQuery(flags.get("--query")));
    const { source, mutation } = parsed;
    const variables = loadGraphqlVariables(flags.get("--variables"), mutation);
    invocation.graphqlDocument = { ...parsed, variables };
    const paging =
      flags.has("--limit") || flags.has("--cursor") || flags.has("--all");
    if (mutation && paging)
      throw new CliError(
        "VALIDATION_ERROR",
        "--limit, --cursor, and --all apply only to query operations",
        ["A mutation is sent once and is never paged or replayed"],
      );
    if (mutation && readOnly())
      throw new CliError(
        "READ_ONLY_VIOLATION",
        "FALCON_AXI_READ_ONLY forbids GraphQL mutations",
      );
    if (paging) {
      const { connections, alias, directive, duplicate } =
        graphqlConnections(source);
      if (connections.length !== 1 || alias || directive || duplicate)
        pageError(connections.length, alias, directive, duplicate);
    }
  }
  if (["identity list", "identity assessment"].includes(command.name)) {
    const type = flags.get("--type");
    if (
      type !== undefined &&
      !["user", "endpoint"].includes(type.toLowerCase())
    )
      throw new CliError("VALIDATION_ERROR", `unknown type ${type}`, [
        "valid values for --type: user, endpoint",
      ]);
    for (const flag of ["name", "email"])
      if (
        flags.has(`--${flag}`) &&
        !flags.get(`--${flag}`)!.replaceAll("*", "").trim()
      )
        throw new CliError(
          "VALIDATION_ERROR",
          `--${flag} requires a value, and a bare wildcard matches every identity`,
          [`Pass a more specific pattern, for example \`--${flag} 'Admin*'\``],
        );
    if (flags.has("--domain") && !flags.get("--domain")!.trim())
      throw new CliError("VALIDATION_ERROR", "--domain requires a value");
  }
  if (["identity show", "identity timeline"].includes(command.name))
    entityId(id!);
  if (command.name === "identity timeline") {
    if (flags.has("--category")) parseCategories(flags.get("--category")!);
    seconds(flags.get("--since") ?? "7d");
  }
}
const risk = (node: RecordValue): string =>
  `${cell(node.riskScoreSeverity)}${typeof node.riskScore === "number" ? ` (${node.riskScore})` : ""}`;
const summary = (node: RecordValue): RecordValue => ({
  id: cell(node.entityId),
  name: cell(node.primaryDisplayName),
  secondary: cell(node.secondaryDisplayName),
  type: cell(node.type),
  risk: risk(node),
});

export async function identity(domain: Domain): Promise<Output> {
  const { command, flags, id, limit } = domain.invocation;
  if (command.name === "identity graphql") {
    const {
      source: query,
      mutation,
      variables,
    } = domain.invocation.graphqlDocument!;
    const sendDocument = async (
      sent: Record<string, unknown>,
    ): Promise<RecordValue> => {
      const response = await requestException(
        "api_preempt_proxy_post_graphql",
        domain.session.base,
        domain.session.token,
        { query, variables: sent },
        domain.allowUnknown,
        domain.signal,
      );
      observeRate(domain.session, response);
      const subject = mutation
        ? "the Identity Protection mutation"
        : "the Identity Protection query";
      const scopes = ["Identity Protection GraphQL:write"];
      const refused =
        mutation &&
        (response.status === 401 || response.status === 403) &&
        !hosted()
          ? refusedWrite(
              response.status === 401 ? "AUTH_FAILED" : "SCOPE_DENIED",
              response.status,
              response.body,
              response.status === 401
                ? ["Run `falcon-axi auth status` after updating the credential"]
                : [
                    `Grant ${scopes[0]} to the API client in the Falcon console under Support and resources > API clients and keys`,
                  ],
              { upstream_status: response.status },
              errorText,
            )
          : undefined;
      if (refused) throw refused;
      if (response.status === 403)
        throw new CliError(
          "SCOPE_DENIED",
          `this API client is not permitted to ${mutation ? "run" : "read"} ${subject}`,
          [
            `Grant ${scopes[0]} to the API client in the Falcon console under Support and resources > API clients and keys`,
            "Falcon requires the GraphQL write scope for queries as well as mutations",
            "The selected fields may also require Identity Protection Entities:read, Identity Protection Timeline:read, Identity Protection Assessment:read, or Identity Protection Detections:read",
            "The Identity Protection scopes appear in the console only for tenants licensed for Falcon Identity Protection",
            "Run `falcon-axi scopes` for the matrix",
          ],
          { required_scopes: scopes },
        );
      const rejectedMutation = mutation && response.status === 400;
      if (response.status !== 200 && !rejectedMutation)
        responseFailure(
          response,
          subject,
          false,
          false,
          "api_preempt_proxy_post_graphql",
          !mutation,
        );
      const body = mapping(response.body);
      if (
        rejectedMutation ||
        (Object.hasOwn(body, "errors") &&
          (!Array.isArray(body.errors) || body.errors.length > 0)) ||
        !object(body.data)
      ) {
        try {
          malformed(
            response,
            rejectedMutation
              ? `Falcon rejected the supplied GraphQL document for ${subject}`
              : `Falcon reported an error while answering ${subject}`,
            [
              ...(rejectedMutation
                ? [
                    "Check the supplied document and variables against the tenant's GraphQL schema",
                  ]
                : mutation
                  ? []
                  : ["Retry shortly"]),
              "Quote the trace_id when opening a CrowdStrike support case",
            ],
          );
        } catch (error) {
          if (
            error instanceof CliError &&
            object(body.meta) &&
            typeof body.meta.trace_id === "string"
          )
            throw new CliError(error.code, error.message, error.help, {
              ...error.details,
              trace_id: body.meta.trace_id,
            });
          throw error;
        }
      }
      return body.data as RecordValue;
    };
    if (mutation) {
      gateWrite(
        domain.credential,
        "identity-graphql",
        "identity graphql mutations",
        true,
      );
      const before = handoffCount();
      try {
        return { value: { data: await sendDocument(variables) }, help: [] };
      } catch (error) {
        const reconcile = "Reconcile the target before retrying";
        if (refusals.has(error as Error)) throw error;
        if (handoffCount() === before && error instanceof CliError)
          throw new CliError(
            error.code,
            `${error.message}. The write was not sent`,
            error.help,
            error.details,
          );
        if (!(error instanceof CliError))
          throw new CliError(
            "UNKNOWN",
            "the GraphQL mutation outcome is unknown",
            [reconcile],
          );
        if (error.code === "READ_ONLY_VIOLATION") throw error;
        throw new CliError(
          error.code,
          error.message,
          [reconcile, ...(error.code === "WAIT_TIMEOUT" ? [] : error.help)],
          error.details,
        );
      }
    }
    const { connections, alias, directive, duplicate } =
      graphqlConnections(query);
    const page =
      connections.length === 1 && !alias && !directive && !duplicate
        ? connections[0]
        : undefined;
    if (
      (flags.has("--limit") || flags.has("--cursor") || flags.has("--all")) &&
      !page
    )
      pageError(connections.length, alias, directive, duplicate);
    if (!page)
      return { value: { data: await sendDocument(variables) }, help: [] };
    const context = domain.cursor(
      "api_preempt_proxy_post_graphql",
      pythonJson(
        [
          query,
          Object.fromEntries(
            Object.entries(variables)
              .filter(([key]) => key !== page.first && key !== page.after)
              .sort(([left], [right]) =>
                left < right ? -1 : left > right ? 1 : 0,
              ),
          ),
        ],
        true,
      ),
      "token",
    );
    let after: unknown = flags.has("--cursor")
      ? context.decode(flags.get("--cursor")!)
      : variables[page.after];
    if (flags.has("--cursor") && typeof after !== "string")
      throw new CliError(
        "VALIDATION_ERROR",
        "this cursor does not continue the current query",
        [
          "A cursor is bound to its operation, document, variables, region, tenant selection, and credential",
          "Re-run the command without `--cursor` to start a fresh read",
        ],
      );
    const walking = flags.has("--all");
    let remaining = walking ? Number(flags.get("--max-rows") ?? 1000) : limit;
    let data: RecordValue | undefined;
    let next = false;
    let position: string | undefined;
    let pagesRead = 0;
    const seen = new Set<unknown>([
      after === undefined ? page.afterDefault : after,
    ]);
    do {
      const size = walking ? Math.min(command.ceiling!, remaining) : limit;
      const sent: Record<string, unknown> = {
        ...variables,
        [page.first]: size,
      };
      if (after !== undefined) sent[page.after] = after;
      const pageData = await sendDocument(sent);
      const connection = mapping(pageData[page.key]);
      const nodeRows = page.nodes ? connection[page.nodes] : undefined;
      const edgeRows = page.edges ? connection[page.edges] : undefined;
      const selectedRows = Array.isArray(nodeRows) ? nodeRows : edgeRows;
      const rows = Array.isArray(selectedRows) ? selectedRows : [];
      if (!data) data = structuredClone(pageData);
      else {
        const accumulated = mapping(data[page.key]);
        for (const key of [page.nodes, page.edges]) {
          if (key && Array.isArray(connection[key]))
            accumulated[key] = [
              ...(Array.isArray(accumulated[key]) ? accumulated[key] : []),
              ...connection[key],
            ];
        }
        if (object(connection[page.pageInfo]))
          accumulated[page.pageInfo] = connection[page.pageInfo];
      }
      const info = mapping(connection[page.pageInfo]);
      next = info[page.hasNextPage] === true;
      position = text(info[page.endCursor]);
      if (next && !position)
        throw new CliError(
          "UPSTREAM_ERROR",
          "the Identity Protection connection omitted endCursor",
          ["Retry shortly"],
        );
      if (walking && rows.length === 0 && (next || pagesRead > 0))
        throw new CliError(
          "UPSTREAM_ERROR",
          "the Identity Protection connection returned another page without rows",
          ["Retry shortly"],
        );
      if (next && seen.has(position))
        throw new CliError(
          "UPSTREAM_ERROR",
          "the Identity Protection connection repeated its cursor",
          ["Retry shortly"],
        );
      if (next) seen.add(position);
      remaining -= rows.length;
      after = position;
      pagesRead += 1;
    } while (walking && next && remaining > 0);
    const output: Output = { value: { data }, help: [] };
    if (walking && next) {
      output.value.partial = true;
      output.value.stop_reason = "max_rows";
      output.help.push(
        "Raise --max-rows, or follow continuation_cursor to resume from this position",
      );
    }
    if (next) domain.continuation(output, context, position);
    return output;
  }
  const query = async (
    name: string,
    variables: RecordValue,
    subject: string,
  ): Promise<RecordValue> => {
    const response = await requestException(
      "api_preempt_proxy_post_graphql",
      domain.session.base,
      domain.session.token,
      { document: name, variables },
      domain.allowUnknown,
      domain.signal,
    );
    observeRate(domain.session, response);
    if (response.status === 403) {
      const scopes = [
        "Identity Protection GraphQL:write",
        ...document(name).readScopes,
      ];
      throw new CliError(
        "SCOPE_DENIED",
        `this API client is not permitted to read ${subject}`,
        [
          `Grant ${scopes.join(" and ")} to the API client in the Falcon console under Support and resources > API clients and keys`,
          "Falcon requires the GraphQL write scope even for the fixed read-only query this command sends (captain exception N2)",
          "The Identity Protection scopes appear in the console only for tenants licensed for Falcon Identity Protection",
          "Run `falcon-axi scopes` for the matrix",
        ],
        { required_scopes: scopes },
      );
    }
    if (response.status !== 200)
      responseFailure(
        response,
        subject,
        false,
        false,
        "api_preempt_proxy_post_graphql",
      );
    const body = mapping(response.body);
    if (
      (body.errors && (!Array.isArray(body.errors) || body.errors.length)) ||
      !object(body.data)
    ) {
      try {
        malformed(
          response,
          `Falcon reported an error while answering the Identity Protection query for ${subject}`,
          [
            "Retry shortly",
            "Quote the trace_id when opening a CrowdStrike support case",
          ],
        );
      } catch (error) {
        if (
          error instanceof CliError &&
          object(body.meta) &&
          typeof body.meta.trace_id === "string"
        )
          throw new CliError(error.code, error.message, error.help, {
            ...error.details,
            trace_id: body.meta.trace_id,
          });
        throw error;
      }
    }
    return body.data as RecordValue;
  };
  if (command.name === "identity assessment") {
    const name = flags.get("--domain");
    const data = await query(
      "identity_assessment",
      name === undefined ? {} : { domain: name },
      "identity security assessment",
    );
    const assessment = mapping(data.securityAssessment);
    if (!Object.keys(assessment).length)
      return {
        value: { assessment: "0 security assessments" },
        help: [
          "Run `falcon-axi identity assessment --domain <name>` for a configured domain",
        ],
      };
    return {
      value: {
        assessment: {
          ...(name === undefined ? {} : { domain: name }),
          score: assessment.overallScore ?? null,
          level: cell(assessment.overallScoreLevel),
          factors: objects(assessment.assessmentFactors).map((factor) => ({
            type: cell(factor.riskFactorType),
            severity: cell(factor.severity),
            likelihood: cell(factor.likelihood),
          })),
        },
      },
      help: [],
    };
  }
  if (command.name === "identity show") {
    const data = await query(
      "identity_show",
      { entityIds: [entityId(id!)] },
      "identities",
    );
    const node = nodes(data.entities)[0];
    if (!node)
      throw new CliError("NOT_FOUND", "no identity matched that identifier", [
        "Run `falcon-axi identity list --name '<name>'` to find current identity ids",
      ]);
    const associations = objects(node.associations).map((entry) => {
      const related = mapping(entry.entity),
        place = mapping(entry.geoLocation);
      return {
        ["binding"]: cell(entry.bindingType),
        name:
          text(related.primaryDisplayName) ??
          text(entry.accountName) ??
          ([text(place.city), text(place.country)].filter(Boolean).join(", ") ||
            "unknown"),
        ...(text(related.entityId) ? { entity_id: related.entityId } : {}),
      };
    });
    const shown = flags.has("--full")
      ? associations
      : associations.slice(0, 25);
    const detail: RecordValue = {
      ...summary(node),
      risk_factors: objects(node.riskFactors).map((factor) => ({
        type: cell(factor.type),
        severity: cell(factor.severity),
      })),
      accounts: objects(node.accounts).map((account) =>
        Object.fromEntries(
          Object.entries({
            domain: account.domain,
            account: account.samAccountName,
            source: account.dataSource,
            title: account.title,
            ou: account.ou,
            password_last_changed: mapping(account.passwordAttributes)
              .lastChange,
            expires: account.expirationTime,
          }).filter(([, value]) => text(value)),
        ),
      ),
      associations: shown,
      open_incidents: nodes(node.openIncidents).map((incident) => ({
        type: cell(incident.type),
        start: cell(incident.startTime),
        end: cell(incident.endTime),
        compromised:
          objects(incident.compromisedEntities)
            .map((entry) => text(entry.primaryDisplayName))
            .filter(Boolean)
            .join(",") || "unknown",
      })),
    };
    const help = [
      `Run \`falcon-axi identity timeline ${detail.id}\` for this identity's recent activity`,
    ];
    if (shown.length < associations.length) {
      detail.associations_total = associations.length;
      help.push(
        `Run \`falcon-axi identity show ${detail.id} --full\` to list every association`,
      );
    }
    if (mapping(mapping(node.openIncidents).pageInfo).hasNextPage === true) {
      detail.open_incidents_partial = true;
      help.push(
        `Open incidents are limited to the first ${nodes(node.openIncidents).length}; more exist in Falcon. --full expands associations only`,
      );
    }
    return { value: { identity: detail }, help };
  }
  const timeline = command.name === "identity timeline";
  const since = flags.get("--since") ?? "7d";
  const chosen = flags.has("--category")
    ? parseCategories(flags.get("--category")!)
    : [];
  const type = flags.get("--type")?.toLowerCase();
  const fingerprint = timeline
    ? [entityId(id!).toLowerCase(), since.toLowerCase(), chosen.join(",")].join(
        "|",
      )
    : pythonJson(
        [
          type ?? null,
          flags.get("--name") ?? null,
          flags.get("--email") ?? null,
          flags.get("--domain") ?? null,
        ],
        true,
      );
  const context = domain.cursor(
    "api_preempt_proxy_post_graphql",
    fingerprint,
    "token",
  );
  const variables: RecordValue = { first: limit };
  let start = new Date(Date.now() - seconds(since) * 1000)
    .toISOString()
    .replace(/\.\d{3}Z$/, "Z");
  if (timeline) {
    variables.entityIds = [entityId(id!)];
    if (chosen.length)
      variables.categories = chosen.map((name) => name.toUpperCase());
  } else {
    for (const key of ["name", "email"])
      if (flags.has(`--${key}`)) variables[key] = flags.get(`--${key}`)!;
    if (flags.has("--domain")) variables.domains = [flags.get("--domain")!];
  }
  if (flags.has("--cursor")) {
    const after = context.decode(flags.get("--cursor")!) as string;
    if (timeline) {
      const separator = after.indexOf("|");
      start = separator < 0 ? after : after.slice(0, separator);
      variables.after = separator < 0 ? "" : after.slice(separator + 1);
    } else variables.after = after;
  }
  if (timeline) variables.startTime = start;
  const data = await query(
    timeline
      ? "identity_timeline"
      : type === "user"
        ? "identity_list_users"
        : type === "endpoint"
          ? "identity_list_endpoints"
          : "identity_list",
    variables,
    timeline ? "identity timelines" : "identities",
  );
  const connection = mapping(data[timeline ? "timeline" : "entities"]);
  const rows = nodes(connection);
  if (!rows.length) {
    const describe = [
      type,
      flags.has("--name") ? `name ${flags.get("--name")}` : undefined,
      flags.has("--email") ? `email ${flags.get("--email")}` : undefined,
      flags.has("--domain") ? `domain ${flags.get("--domain")}` : undefined,
    ]
      .filter(Boolean)
      .join(" ");
    return timeline
      ? {
          value: { events: `0 events for this identity in the last ${since}` },
          help: [
            `Run \`falcon-axi identity timeline ${entityId(id!)} --since 30d\` to widen the window`,
            `Run \`falcon-axi identity show ${entityId(id!)}\` to confirm the identity exists`,
          ],
        }
      : {
          value: {
            identities: `0 identities${describe ? ` matching ${describe}` : ""}`,
          },
          help: [
            "Run `falcon-axi identity list` without filters to see the directory",
            "Name and email patterns accept `*` wildcards, for example `--name 'Admin*'`",
          ],
        };
  }
  const output: Output = {
    value: {
      ...(timeline ? { window: `the last ${since}` } : {}),
      count: new Raw(`${rows.length} shown`),
    },
    help: timeline
      ? [
          `Run \`falcon-axi identity show ${entityId(id!)}\` for this identity's risk, accounts, and associations`,
          `Run \`falcon-axi identity timeline ${entityId(id!)} --category threat\` to narrow to threat events`,
        ]
      : [
          "Run `falcon-axi identity show <id>` for accounts, risk factors, associations, and open incidents",
          "Run `falcon-axi identity timeline <id>` for recent activity",
        ],
  };
  const page = mapping(connection.pageInfo);
  if (page.hasNextPage === true && text(page.endCursor))
    domain.continuation(
      output,
      context,
      timeline ? `${start}|${page.endCursor}` : String(page.endCursor),
    );
  output.value[timeline ? "events" : "identities"] = timeline
    ? rows.map((event) => ({
        time: cell(event.timestamp),
        type: cell(event.eventType),
        severity: cell(event.eventSeverity),
        user:
          text(event.userDisplayName) ??
          cell(mapping(event.sourceEntity).primaryDisplayName),
        endpoint:
          text(event.endpointDisplayName) ??
          cell(mapping(event.targetEntity).primaryDisplayName),
        ip: cell(event.ipAddress),
      }))
    : rows.map(summary);
  return output;
}
