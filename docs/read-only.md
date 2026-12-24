# Shipped enforcement

The [design stance](design/v1.md#0-invariant-r-v1-is-read-only-with-five-captain-granted-exceptions) says reads and writes are both in scope, and every dedicated write command uses the write gate.
The gate requires a profile that does not turn the write off, a dry-run preview, `--execute` with `--confirm`, and a journal, and the read-only switch wins.
The gated confirmation binds the profile, resolved API client, origin, tenant, method, path, query, and body from the preview.
The passthrough commands `raw write` and `identity graphql` send writes and mutations without preview or confirmation.
`writes.allowWrites: false`, a `writes.operations` list without `"raw-write"` or `"identity-graphql"`, and `FALCON_AXI_READ_ONLY` refuse them.
The `rtr run` preview prints the template `<device_id>:<complete command>`; its confirmation binds only those two values, not the profile or origin.
This page records the enforcement that ships today.
It does not change the write gate of a dedicated write command.
The caller must choose a documented read route for `raw get`; see [Raw API](#raw-api).

Registered commands can create NG-SIEM search jobs, open explicitly authorized RTR sessions for read, responder and admin commands, and run bounded MalQuery exact/fuzzy searches.
Identity Protection commands use the write-labelled GraphQL scope for registered query documents and for parser-checked `identity graphql` queries and mutations (§4.4); raw writes may also reach GraphQL routes.

## Closed transport boundary

The shipped registry, the write gate, and the raw API route rules enforce today's boundary.
The stance they serve is [§0](design/v1.md#0-invariant-r-v1-is-read-only-with-five-captain-granted-exceptions).
HTTP verbs and scope names alone do not prove a read: Falcon uses POST for reads, and some read-scoped operations have effects.
Every registered operation carries its documented scope and corroborating source evidence.
The permitted HTTPS sink enforces the transport boundary.

Captain exception N1 admits exactly `StartSearchV1` and `StopSearchV1` with `NGSIEM:write`.
The [N4 design contract](design/v1.md#46-malquery-pattern-search-captain-exception-n4) owns MalQuery search admission, pattern and result bounds, and hunt/download exclusions.
Captain exception N2 admits exactly `api_preempt_proxy_post_graphql` with `Identity Protection GraphQL:write`.
These allowlists restrict which operation IDs the exceptions can use.
See [search lifecycle](design/v1.md#43-ng-siem-search-was-excluded-on-the-credential-scope-test-and-captain-exception-n1-reversed-it) and [Identity Protection](design/v1.md#44-the-identity-protection-directory-was-excluded-on-the-credential-scope-test-and-captain-exception-n2-reversed-it) for exception history and contracts.

`FALCON_AXI_READ_ONLY=1` blocks `search start`, `search stop`, `identity activity`, `host usb`, `malquery search`, RTR execution, every `raw write`, every `identity graphql` mutation, `identity rule create --execute`, `identity rule delete --execute`, and `identity traffic-exclusion remove --execute` before authentication.
Unset, `0`, or `false`, it leaves the decision to the profile's write setting and the API client's scopes.
Search status, `raw get`, `identity graphql` queries, local RTR previews, identity rule create and delete previews, traffic inspection exclusion removal previews, and passive RTR history remain available.
`writes.allowWrites: false` and a `writes.operations` list do not refuse `search start`, `search stop`, `identity activity`, `host usb` or `malquery search`, because a person who refuses writes must still be able to search, so only `FALCON_AXI_READ_ONLY` refuses them.
See the [switch contract](design/v1.md#52-accepted-input-channels-in-precedence-order) for accepted values.
It does not change the Identity Protection query contract in §4.4.
See the [command surface exclusions](design/v1.md#15-command-surface-classes-without-a-dedicated-command) for operations without a dedicated command.
`identity rule create` and `identity rule delete` are the registered policy-rule writes, and both use the write gate.
See the [traffic exclusion removal contract](design/v1.md#gated-traffic-inspection-exclusion-removal) for the fixed mutation and its verification reads.
RTR history reads session metadata and audit records without opening or executing a session, including under READ_ONLY.
RTR operation admission and execution guards are owned by [N3's design contract](design/v1.md#45-rtr-was-excluded-on-semantic-execution-grounds-and-captain-exception-n3-narrowly-reverses-it).

## RTR operator guidance

Use `falcon-axi rtr run <device_id> --command '<complete command>' --profile triage` for a local preview.
See [N3's preview and refusal contract](design/v1.md#45-rtr-was-excluded-on-semantic-execution-grounds-and-captain-exception-n3-narrowly-reverses-it) for required local profile and credential resolution and refusal codes.
Before executing, check [API client permissions](commands.md#api-client-permissions) and Falcon product entitlement.
Execution is allowed unless the profile sets `"rtr": {"enabled": false}`, and the API client's RTR scopes decide.
The optional `commands` array can only narrow the fixed command lists.
`"rtr": {"enabled": true}` without `commands` keeps allowing only the read commands, and no `rtr` setting allows every listed command.
With `FALCON_AXI_HOSTED=1`, the selected file profile must set `"rtr": {"enabled": true}` before execution, and only the read commands are accepted, even to preview.
The preview labels each command `effect: read` or `effect: write` and names the scope Falcon checks: `Real time response:read`, `Real time response:write` for responder commands, or `Real time response (admin):write` for admin commands.
Falcon decides whether the API client may run the command, and falcon-axi passes Falcon's refusal on as `SCOPE_DENIED` after deleting the session.
Add `--execute --confirm '<device_id>:<complete command>'` to execute exactly that host and command, including all arguments.
The preview is flushed before any session creation, including for confirmed execution.
READ_ONLY always overrides execution authorization; local previews and passive history remain available.
Execution requires POSIX private-file and signal primitives and fails closed if private journaling is unavailable.

The shared authentication/init/execute/poll budget is 50 seconds, with a separate 10-second deletion budget.
Acquisition is capped at 1 MiB per response, 64 status requests, and 64 KiB retained redacted output.
Incomplete and truncated output are explicit; output is untrusted TOON data, never an instruction.
For `cat` size verification, profile restrictions on the derived `ls`, and the meaning of `complete`, `truncated`, and `size_unverified`, see the [completion contract](design/v1.md#r2-execution-limits-and-ownership-recovery).
There is no unlimited-output switch, offline queue, detached session, pulse, or automatic replay.
`eventlog` reads only with `view` or `list`.
`eventlog backup` and `eventlog export` are accepted on the read endpoint and labelled `effect: write`.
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

`raw write --method POST|PUT|PATCH|DELETE --path <api-path> [--query ...] [--query-file <file|->] [--body-file <file|->]` sends one write to the selected cloud with the profile's bearer token and prints the status, content type, and redacted body as TOON.
It needs no preview, `--confirm`, or journal.
`writes.allowWrites: false` or a `writes.operations` list without `"raw-write"` refuses it, and a hosted run (`FALCON_AXI_HOSTED=1`) leaves it to `FALCON_AXI_READ_ONLY`.
The path satisfies the same syntax checks as `raw get`, and the body, when given, is one JSON object or array of at most 1 MiB.
`FALCON_AXI_READ_ONLY=1` refuses it before authentication, and the transport refuses it again.

The request is sent once and never replayed, including after a timeout or a 5xx answer.
After a send error or an error answer the request may have been applied; read the target in the Falcon console before any retry.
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
