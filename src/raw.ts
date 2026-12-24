import { createHash, randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { observeRate, authenticate } from "./auth.js";
import type { Session } from "./auth.js";
import {
  CliError,
  object,
  parseRawResponse,
  refusals,
  refusedWrite,
} from "./core.js";
import { credentialBinding, writeLogPath } from "./credentials.js";
import type { Credential } from "./credentials.js";
import {
  hasDuplicateJsonMembers,
  isSecretKey,
  positionalSecretPairs,
  Raw,
  redact,
  redactedKeys,
  errorText,
  redactRawEnvelope,
  render,
  returnsSecretValues,
  revealingNow,
} from "./render.js";
import { origin } from "./origin.js";
import { openRetainedFile } from "./rtr-filesystem.js";
import { readOnly, gateWrite, hosted, writeRefusal } from "./rtr-policy.js";
import type { Invocation } from "./parser.js";
import { handoffCount, requestRaw } from "./transport/https.js";
import type { Response } from "./transport/https.js";
import { routeProblem } from "./transport/raw-authority.js";

const BODY_LIMIT = 1024 * 1024;
export function readJsonInput(
  file: string,
  flag: string,
): { text: string; value: unknown } {
  try {
    const bytes = readFileSync(file === "-" ? 0 : file);
    const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    const value: unknown = JSON.parse(text);
    if (bytes.length > BODY_LIMIT || hasDuplicateJsonMembers(text))
      throw new Error("invalid input");
    return { text, value };
  } catch {
    throw new CliError(
      "VALIDATION_ERROR",
      `${flag} must contain valid UTF-8 JSON of at most 1 MiB without duplicate members`,
    );
  }
}
interface RawRequest {
  method: string;
  path: string;
  query: string;
  body: string;
}
export function validateRawQuerySecrets(query: string): void {
  const params = new URLSearchParams(query);
  if (
    [...params.keys()].some((key) => isSecretKey(key) || redact(key) !== key) ||
    [...params.values()].some((value) => redact(value) !== value)
  )
    throw new CliError(
      "VALIDATION_ERROR",
      "--query cannot contain recognized secret keys or values",
      ["Use --query-file <path|-> with a JSON object for secret query values"],
    );
}
export function validateRawInvocation(invocation: Invocation): RawRequest {
  const { command, flags } = invocation;
  const writing = command.name === "raw write";
  const method = writing ? (flags.get("--method") ?? "").toUpperCase() : "GET";
  const path = flags.get("--path");
  if (writing && !["POST", "PUT", "PATCH", "DELETE"].includes(method))
    throw new CliError(
      "VALIDATION_ERROR",
      "raw write requires --method POST, PUT, PATCH or DELETE",
    );
  if (path === undefined)
    throw new CliError("VALIDATION_ERROR", `${command.name} requires --path`);
  const problem = routeProblem(method, path);
  if (problem) throw new CliError("VALIDATION_ERROR", `--path: ${problem}`);
  const queryText = flags.get("--query") ?? "";
  if (
    queryText.length > 4096 ||
    queryText.startsWith("?") ||
    /[\x00-\x1f\x7f]/.test(queryText)
  )
    throw new CliError(
      "VALIDATION_ERROR",
      "--query must be key=value pairs joined by &, at most 4096 characters, without a leading ?",
    );
  const params = new URLSearchParams(queryText);
  const argvEntries = params.size;
  validateRawQuerySecrets(queryText);
  const queryFile = flags.get("--query-file");
  if (queryFile === "-" && flags.get("--body-file") === "-")
    throw new CliError(
      "VALIDATION_ERROR",
      "--query-file and --body-file cannot both read stdin",
    );
  if (queryFile !== undefined) {
    const { value } = readJsonInput(queryFile, "--query-file");
    if (
      !object(value) ||
      Object.values(value).some(
        (entry) =>
          typeof entry !== "string" &&
          (!Array.isArray(entry) ||
            entry.some((item) => typeof item !== "string")),
      )
    )
      throw new CliError(
        "VALIDATION_ERROR",
        "--query-file must contain a JSON object with string or string-array values",
      );
    for (const [key, entry] of Object.entries(value))
      for (const item of Array.isArray(entry) ? entry : [entry])
        params.append(key, item as string);
  }
  if (
    [...positionalSecretPairs([...params])].some((index) => index < argvEntries)
  )
    throw new CliError(
      "VALIDATION_ERROR",
      "--query cannot contain values paired with secret names",
      ["Use --query-file <path|-> with a JSON object for secret query values"],
    );
  const query = params.toString();
  if (query.length > 4096)
    throw new CliError(
      "VALIDATION_ERROR",
      "the combined query exceeds 4096 characters",
    );
  let body = "";
  if (flags.has("--body-file")) {
    if (!writing)
      throw new CliError(
        "VALIDATION_ERROR",
        "--body-file is only valid for raw write",
      );
    const input = readJsonInput(flags.get("--body-file")!, "--body-file");
    if (!(object(input.value) || Array.isArray(input.value)))
      throw new CliError(
        "VALIDATION_ERROR",
        "--body-file must contain one JSON object or array of at most 1 MiB without duplicate members",
      );
    body = input.text;
  }
  if (writing && readOnly())
    throw new CliError(
      "READ_ONLY_VIOLATION",
      "FALCON_AXI_READ_ONLY forbids raw writes",
    );
  return {
    method,
    path,
    query,
    body,
  };
}

function responseBody(response: Response): unknown {
  if (response.binary)
    throw new CliError(
      "UPSTREAM_ERROR",
      "the response is binary, which raw requests do not print",
      [],
      { status: response.status },
    );
  if (
    (object(response.body) || Array.isArray(response.body)) &&
    response.text &&
    hasDuplicateJsonMembers(response.text)
  )
    return response.text;
  return response.body !== undefined
    ? response.body
    : response.text
      ? response.text
      : undefined;
}

function redactQueryPairs(query: string): string {
  const safe = new URLSearchParams();
  const entries = [...new URLSearchParams(query)];
  const pairs = positionalSecretPairs(entries);
  const keys = redactedKeys(entries.map(([key]) => key));
  for (const [index, [key, value]] of entries.entries()) {
    safe.append(
      keys[index]!,
      isSecretKey(key) || keys[index] !== key || pairs.has(index)
        ? "[redacted]"
        : String(redact(value)),
    );
  }
  return safe.toString();
}

function failure(
  response: Response,
  reconcileHelp?: readonly string[],
  reconcileOnInternalError = false,
  write = false,
): CliError {
  const { status } = response;
  const body = responseBody(response);
  const details = {
    upstream_status: status,
    ...(body === undefined
      ? {}
      : { upstream_body: body === null ? new Raw("null") : body }),
  };
  if (status >= 300 && status < 400)
    return new CliError(
      "ORIGIN_NOT_ALLOWED",
      "Falcon answered with a redirect and no credential was replayed",
      [],
      details,
    );
  const [code, message, help]: [string, string, readonly string[]] =
    status === 401
      ? [
          "AUTH_FAILED",
          "the Falcon credential was rejected",
          ["Run `falcon-axi auth status` after updating the credential"],
        ]
      : status === 403
        ? [
            "SCOPE_DENIED",
            "this API client is not permitted to call that route",
            [
              "Grant the scope CrowdStrike documents for this route in the Falcon console under Support and resources > API clients and keys",
            ],
          ]
        : status === 404
          ? ["NOT_FOUND", "Falcon has no resource at that path", []]
          : status === 429
            ? [
                "RATE_LIMITED",
                "Falcon rate limited this API client",
                reconcileHelp ?? [
                  "Wait for the rate limit window to reset and retry",
                ],
              ]
            : [502, 503, 504].includes(status)
              ? [
                  "UPSTREAM_UNAVAILABLE",
                  "Falcon is temporarily unavailable",
                  reconcileHelp ?? ["Retry shortly"],
                ]
              : [
                  "UPSTREAM_ERROR",
                  "Falcon rejected or could not answer the request",
                  (status === 500 && reconcileOnInternalError
                    ? reconcileHelp
                    : undefined) ?? [
                    "Check the path, query and body against CrowdStrike's API reference",
                  ],
                ];
  // A hosted run keeps the text of release 1.4.0.
  if (write && (status === 401 || status === 403) && !hosted())
    return (
      refusedWrite(code, status, response.body, help, details, errorText) ??
      new CliError(
        code,
        `the write was refused with HTTP ${status}`,
        [...(reconcileHelp ?? []), ...help],
        details,
      )
    );
  return new CliError(code, message, help, details);
}

function present(response: Response): Record<string, unknown> {
  const body = responseBody(response);
  return {
    status: response.status,
    content_type: response.headers["content-type"],
    body: body === null ? new Raw("null") : body,
  };
}

export async function runGatedWrite(input: {
  operationName: string;
  method: string;
  path: string;
  query: string;
  body: string;
  executing: boolean;
  confirm: string | undefined;
  credential: Credential;
  base: string;
  allowUnknown: boolean;
  signal: AbortSignal;
  pendingHelp: readonly string[];
  reconcileSuggestion?: string;
  label?: string;
  refusal?: readonly [string, string];
  send: (session: { base: string; token: string }) => Promise<Response>;
  before?: (session: Session) => Promise<unknown>;
  after?: (
    session: Session,
    response: Response,
    before: unknown,
  ) => Promise<{ fields: Record<string, unknown>; help: string[] }>;
}): Promise<void> {
  const kind = input.label ?? "raw write";
  const {
    operationName,
    method,
    path,
    query,
    body,
    credential,
    base,
    allowUnknown,
    signal,
  } = input;
  // A hosted run refuses with the text of release 1.4.0.
  if (input.refusal && hosted() && writeRefusal(credential, operationName))
    throw new CliError("READ_ONLY_VIOLATION", input.refusal[0], [
      input.refusal[1]!,
    ]);
  gateWrite(credential, operationName, kind);
  const revision = credentialBinding();
  const credentialSegment =
    revision === undefined
      ? ""
      : ` credential:${createHash("sha256").update(revision).digest("hex")}`;
  const digest = createHash("sha256").update(body).digest("hex");
  const destination = origin(base, allowUnknown);
  const identity = createHash("sha256")
    .update(
      JSON.stringify([
        credential.profile,
        credential.clientId,
        destination,
        credential.memberCid ?? "",
        ...(revision === undefined ? [] : [revision]),
      ]),
    )
    .digest("hex");
  const safeQuery = redactQueryPairs(query);
  const safeTarget = safeQuery ? `${path}?${safeQuery}` : path;
  const queryDigest = createHash("sha256").update(query).digest("hex");
  const confirmationHash = createHash("sha256")
    .update(
      JSON.stringify([
        identity,
        method,
        redact(safeTarget),
        createHash("sha256").update(path).digest("hex"),
        queryDigest,
        digest,
        redact(body),
      ]),
    )
    .digest("hex");
  const confirm = `${credential.profile}:${method} sha256:${confirmationHash}${credentialSegment}`;
  if (
    input.executing &&
    credentialSegment &&
    !input.confirm?.endsWith(credentialSegment)
  )
    throw new CliError(
      "CREDENTIAL_CHANGED",
      "the host credential binding differs from the previewed confirmation",
      [
        "Run without --execute to print the confirm value for the current credential",
      ],
    );
  if (input.executing && input.confirm !== redact(confirm))
    throw new CliError(
      "VALIDATION_ERROR",
      "--confirm must match the preview's confirm value exactly",
      ["Run without --execute to print the exact confirm value"],
    );
  process.stdout.write(
    render(
      {
        preview: {
          profile: credential.profile,
          origin: base,
          method,
          path: safeTarget,
          query_sha256: queryDigest,
          body_bytes: Buffer.byteLength(body),
          body_sha256: body ? digest : undefined,
          journal: writeLogPath(),
          confirm,
          ...(body ? { body: parseRawResponse(body) } : {}),
        },
      },
      input.executing ? [] : input.pendingHelp,
      true,
    ),
  );
  if (!input.executing) return;
  const reconcileHelp = [
    "Reconcile the target before retrying",
    ...(input.reconcileSuggestion ? [input.reconcileSuggestion] : []),
  ];
  const journal = openRetainedFile(writeLogPath());
  const run = randomUUID().replaceAll("-", "");
  const append = (record: Record<string, unknown>, sent = false): void => {
    try {
      journal.append(
        Buffer.from(
          JSON.stringify(
            redactRawEnvelope(
              {
                run,
                profile: credential.profile,
                method,
                path: safeTarget,
                body_sha256: body ? digest : undefined,
                ...record,
                timestamp: new Date().toISOString(),
              },
              "journal",
            ),
          ) + "\n",
        ),
      );
    } catch (error) {
      if (sent)
        throw new CliError(
          "CONFIG_INSECURE",
          `the ${kind} was sent but its outcome could not be recorded`,
          reconcileHelp,
          {
            ...(record.status === undefined
              ? {}
              : { upstream_status: record.status }),
          },
        );
      throw error;
    }
  };
  try {
    append({ phase: "intent", outcome: "not_sent" });
    let sent = false;
    let response: Response;
    let session: Session;
    let snapshot: unknown;
    try {
      session = await authenticate(credential, base, allowUnknown, signal);
      if (origin(session.base, allowUnknown) !== destination)
        throw new CliError(
          "REGION_MISMATCH",
          "authentication selected a different region than the preview",
          ["Repeat the preview with the correct --region"],
        );
      if (input.before) snapshot = await input.before(session);
      const before = handoffCount();
      try {
        response = await input.send(session);
      } finally {
        sent = handoffCount() > before;
      }
      observeRate(session, response);
    } catch (error) {
      append(
        { phase: "outcome", outcome: sent ? "unknown" : "not_sent" },
        sent,
      );
      if (sent)
        throw error instanceof CliError
          ? new CliError(
              error.code,
              error.message,
              reconcileHelp,
              error.details,
            )
          : new CliError(
              "UNKNOWN",
              `the ${kind} outcome is unknown`,
              reconcileHelp,
            );
      throw error instanceof CliError
        ? new CliError(
            error.code,
            `${error.message}. The write was not sent`,
            error.help,
            error.details,
          )
        : error;
    }
    append(
      { phase: "outcome", outcome: "responded", status: response.status },
      true,
    );
    if (response.binary)
      throw new CliError(
        "UPSTREAM_ERROR",
        `the ${kind} was sent but the response is binary`,
        reconcileHelp,
        { status: response.status },
      );
    if (response.status < 200 || response.status >= 300)
      throw failure(
        response,
        reconcileHelp,
        input.reconcileSuggestion !== undefined,
        true,
      );
    const extra = input.after
      ? await input.after(session, response, snapshot)
      : { fields: {}, help: [] };
    process.stdout.write(
      revealingNow(credential, () =>
        render(
          { run, ...present(response), ...extra.fields },
          extra.help,
          true,
        ),
      ),
    );
  } finally {
    journal.close();
  }
}

export async function rawRun(
  request: ReturnType<typeof validateRawInvocation>,
  credential: Credential,
  base: string,
  allowUnknown: boolean,
  signal: AbortSignal,
): Promise<void> {
  const { method, path, query, body } = request;
  const writing = method !== "GET";
  const reconcileHelp = writing
    ? [
        "Reconcile the target before retrying",
        "Raw writes read no target state and detect no no-ops",
      ]
    : undefined;
  if (writing) gateWrite(credential, "raw-write", "raw write", true);
  const session = await authenticate(credential, base, allowUnknown, signal);
  let response: Response;
  const before = handoffCount();
  try {
    response = await requestRaw(
      method,
      path,
      query,
      body,
      session.base,
      session.token,
      allowUnknown,
      signal,
    );
  } catch (error) {
    if (
      !reconcileHelp ||
      (error instanceof CliError && error.code === "READ_ONLY_VIOLATION")
    )
      throw error;
    if (handoffCount() === before)
      throw error instanceof CliError
        ? new CliError(
            error.code,
            `${error.message}. The write was not sent`,
            error.help,
            error.details,
          )
        : new CliError("UNKNOWN", "the raw write was not sent");
    throw error instanceof CliError
      ? new CliError(
          error.code,
          error.message,
          [
            ...reconcileHelp,
            ...(error.code === "WAIT_TIMEOUT" ? [] : error.help),
          ],
          error.details,
        )
      : new CliError(
          "UNKNOWN",
          "the raw write outcome is unknown",
          reconcileHelp,
        );
  }
  observeRate(session, response);
  if (writing && response.binary)
    throw new CliError(
      "UPSTREAM_ERROR",
      "the raw write was sent but the response is binary",
      reconcileHelp,
      { status: response.status },
    );
  if (response.status < 200 || response.status >= 300) {
    const error = failure(
      response,
      reconcileHelp ? [] : undefined,
      false,
      writing,
    );
    if (!reconcileHelp || refusals.has(error)) throw error;
    throw new CliError(
      error.code,
      error.message,
      [...reconcileHelp, ...error.help],
      error.details,
    );
  }
  process.stdout.write(
    revealingNow(
      credential,
      () => render(present(response), [], true),
      returnsSecretValues(path),
    ),
  );
}
