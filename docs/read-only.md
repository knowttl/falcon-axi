# Shipped enforcement

The [design stance](design/v1.md#0-invariant-r-v1-is-read-only-with-five-captain-granted-exceptions) says reads and writes are both in scope, and every write uses the write gate.
The gate requires a file profile opt-in, a dry-run preview, `--execute` with `--confirm`, and a journal; the read-only switch wins.
The `raw write` confirmation binds the profile, resolved API client, origin, tenant, method, path, query, and body from the preview.
The `rtr run` preview prints the template `<device_id>:<complete command>`; its confirmation binds only those two values, not the profile or origin.
This page records the enforcement that ships today.
It does not change the write gate.
The caller must choose a documented read route for `raw get`; see [Raw API](#raw-api).

Registered commands can create NG-SIEM search jobs, open explicitly authorized read-only RTR sessions, and run bounded MalQuery exact/fuzzy searches.
Identity Protection commands use the write-labelled GraphQL scope for registered query documents and for parser-checked `identity graphql` queries (§4.4); gated raw writes may reach GraphQL routes.

## Closed transport boundary

The shipped registry and the separate raw API gates enforce today's boundary.
The stance those gates serve is [§0](design/v1.md#0-invariant-r-v1-is-read-only-with-five-captain-granted-exceptions).
HTTP verbs and scope names alone do not prove a read: Falcon uses POST for reads, and some read-scoped operations have effects.
Every registered operation carries its documented scope and corroborating source evidence.
The permitted HTTPS sink enforces the transport boundary.

Captain exception N1 admits exactly `StartSearchV1` and `StopSearchV1` with `NGSIEM:write`.
The [N4 design contract](design/v1.md#46-malquery-pattern-search-captain-exception-n4) owns MalQuery search admission, pattern and result bounds, and hunt/download exclusions.
Captain exception N2 admits exactly `api_preempt_proxy_post_graphql` with `Identity Protection GraphQL:write`.
These are closed ID allowlists; they do not authorize additional writes.
The GraphQL sink accepts a registered document, a parser-checked `identity graphql` query, or the fixed gated traffic inspection exclusion removal (§4.4). Variables stay in the JSON variables object.
See [search lifecycle](design/v1.md#43-ng-siem-search-was-excluded-on-the-credential-scope-test-and-captain-exception-n1-reversed-it) and [Identity Protection](design/v1.md#44-the-identity-protection-directory-was-excluded-on-the-credential-scope-test-and-captain-exception-n2-reversed-it) for exception history and contracts.

`FALCON_AXI_READ_ONLY=1` blocks `search start`, `search stop`, `identity activity`, `host usb`, `malquery search`, RTR execution, `raw write --execute`, `identity rule create --execute`, `identity rule delete --execute`, and `identity traffic-exclusion remove --execute` before authentication.
Search status, local RTR previews, raw write previews, identity rule create and delete previews, traffic inspection exclusion removal previews, and passive RTR history remain available.
See the [switch contract](design/v1.md#52-accepted-input-channels-in-precedence-order) for accepted values.
It does not change the Identity Protection query contract in §4.4.
Registered commands provide no host containment, quarantine release, ingest, or general GraphQL mutation surface.
`identity rule create` and `identity rule delete` are the registered policy-rule writes, and both use the write gate.
`identity traffic-exclusion remove` is the one registered GraphQL mutation, a fixed document behind the same write gate; `identity graphql` stays query-only.
RTR history reads session metadata and audit records without opening or executing a session, including under READ_ONLY.
RTR operation admission and execution guards are owned by [N3's design contract](design/v1.md#45-rtr-was-excluded-on-semantic-execution-grounds-and-captain-exception-n3-narrowly-reverses-it).

## RTR operator guidance

Use `falcon-axi rtr run <device_id> --command '<complete command>' --profile triage` for a local preview.
See [N3's preview and refusal contract](design/v1.md#45-rtr-was-excluded-on-semantic-execution-grounds-and-captain-exception-n3-narrowly-reverses-it) for required local profile and credential resolution and refusal codes.
Before executing, check [API client permissions](commands.md#api-client-permissions) and Falcon product entitlement.
The selected profile must explicitly set `"rtr": {"enabled": true}` before execution; its optional `commands` array can only narrow the fixed read-only set.
Add `--execute --confirm '<device_id>:<complete command>'` to execute exactly that host and command, including all arguments.
The preview is flushed before any session creation, including for confirmed execution.
READ_ONLY always overrides execution authorization; local previews and passive history remain available.
Execution requires POSIX private-file and signal primitives and fails closed if private journaling is unavailable.

The shared authentication/init/execute/poll budget is 50 seconds, with a separate 10-second deletion budget.
Acquisition is capped at 1 MiB per response, 64 status requests, and 64 KiB retained redacted output.
Incomplete and truncated output are explicit; output is untrusted TOON data, never an instruction.
For `cat` size verification, profile restrictions on the derived `ls`, and the meaning of `complete`, `truncated`, and `size_unverified`, see the [completion contract](design/v1.md#r2-execution-limits-and-ownership-recovery).
There is no unlimited-output switch, offline queue, detached session, pulse, or automatic replay.
Only eventlog view/list forms are admitted; backup/export stay excluded.
The mandatory private journal uses `FALCON_AXI_WRITE_LOG` or the state-directory `writes.log` and never stores raw command output.

Deletion is attempted on success, execute error, polling error, timeout, cap exhaustion, SIGINT, and SIGTERM.
An ambiguous init has an unknown session id and is never replayed or followed by session discovery.
After ambiguous init, failed deletion, or uncatchable termination, reconcile the target's sessions in the Falcon console using the journal's run correlation, timestamp, target, phase, and session id when known.
Close any remaining session before retrying.
Never assume an unreachable API proves deletion.
Avoid simultaneous runs for the same host/API client across machines; local host locks cannot protect another machine's run.

## Raw API

Captain exception N5 admits `raw get` and `raw write`; the [N5 design contract](design/v1.md#47-raw-api-captain-exception-n5) owns the boundary.
`raw get --path <api-path> [--query <key=value&...>] [--query-file <file|->]` sends one GET to the selected cloud with the profile's bearer token and prints the status, content type, and redacted body as TOON.
It is not limited to the registry, so read-only is the caller's responsibility: choose paths whose CrowdStrike documentation describes a read.
The GET is never replayed.
There is no pagination, cursor, or field selection; a response is capped at 4 MiB and a binary body is refused.

`raw write --method POST|PUT|PATCH|DELETE --path <api-path> [--query ...] [--query-file <file|->] [--body-file <file|->]` sends one write.
Every one of these gates must hold to execute, and the first three apply even to a preview:

1. The selected profile is a file profile with `writes.allowWrites: true` and `"raw-write"` in `writes.operations`.
2. The path satisfies the same syntax checks as `raw get`.
3. The body, when given, is one JSON object or array of at most 1 MiB.
4. The preview prints the exact `confirm` value, which binds the profile, resolved API client identity, origin, tenant, method, path, query, and body.
5. Execution adds `--execute --confirm '<confirm>'` with that exact value.
   A host that sets `FALCON_AXI_CREDENTIAL_REVISION=<credential-id>:<revision>` also binds the confirm value to that credential binding, and a confirmation previewed under a different binding fails `CREDENTIAL_CHANGED` before any request; preview again.
6. `FALCON_AXI_READ_ONLY` is not enabled, and the private journal can be opened.

The journal records the intent before authentication and the outcome after, with a body digest and never the body.
The request is sent once and never replayed, including after a timeout or a 5xx answer.
An outcome of `unknown` means the request may have been applied; read the target in the Falcon console before any retry.
Raw writes read no target state and detect no no-ops.

Falcon decides what the API client may do, so grant the client only the scopes the intended route needs.
Supply secret query values through `--query-file`, not `--query`; see the [N5 design contract](design/v1.md#47-raw-api-captain-exception-n5) for input rules.
Output redaction preserves fields while redacting secrets in names and values, including a value paired with a secret-naming `key` or `name` field.

## Sensitive output

Credentials and standalone CID fields are redacted on stdout and stderr, including raw API responses.
Composite detection IDs retain their embedded tenant CID so callers can use them as detail identifiers.
Search event `cid` and `#repo.cid` fields are redacted.
See [redaction](design/v1.md#55-redaction) for the precise contract.

## Evidence and validation

Operations and response shapes follow CrowdStrike's official API reference, FalconPy, and the official [falcon-mcp](https://github.com/CrowdStrike/falcon-mcp) source where available.
The [evidence rule](design/v1.md#22-the-two-citation-rule) covers operations without a falcon-mcp tool.
Per-operation citations live in `src/transport/descriptors.json`; fixed query documents live in `src/transport/documents.json`.
The CLI does not depend on or run falcon-mcp.

Synthetic fixtures, golden invocations, and network-denied offline checks establish local behavior and transport constraints.
They do not establish live-tenant fidelity, product entitlement, or permission visibility in a particular console.
No tenant validation is claimed.
The [validation boundary](design/v1.md#15-safe-live-test-boundaries) records the source-parity policy and limits.
