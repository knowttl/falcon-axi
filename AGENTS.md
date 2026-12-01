# Project agent memory

This file is the project's committed home for project-intrinsic agent knowledge: build, test, release, architecture, and sharp-edge notes that should travel with the code.

- Add durable project-specific notes here as they are discovered through real work.

## v1 stance

**`docs/design/v1.md` §0 owns the stance: reads and writes are both in scope, every dedicated write command uses the write gate, and the passthrough commands (`raw get`, `raw write`, `identity graphql`) send writes as freely as reads unless `FALCON_AXI_READ_ONLY` is set to `1` or `true`.**
The generated command reference in `docs/commands.md` owns delivery status.
A new write command needs its operation evidenced and its own review.
The shipped registry and its gates stay until that review.

Three consequences that catch people out:

- **Read-only is semantic, not method-based.**
  Falcon reads are routinely POSTs (`PostEntitiesAlertsV2`, `PostDeviceDetailsV2`), and Falcon has read-scoped
  operations with real side effects (`RTR_InitSession` is scoped `Real time response:read` and opens a session
  on a live endpoint).
  So neither the HTTP verb nor the scope name proves safety.
- **An endpoint may be added only with two citations**: official CrowdStrike documentation stating its required
  scope, and falcon-mcp's treatment of it as corroboration, or, when falcon-mcp has no tool for the operation,
  falconpy's generated endpoint table plus another official CrowdStrike SDK wrapping it (`docs/design/v1.md` §2.2).
  The transport's operation registry carries that evidence as a required field and the local required-check
  set asserts it, per tier as defined in `docs/design/v1.md` §2.2.
- **Exceptions N1-N4 are closed by id allowlists, not by discipline; N5, the raw API, is bounded by its route rules and the explicit `FALCON_AXI_READ_ONLY` switch, not by the write gate (`docs/design/v1.md` §0, §4.7).**
  Passthrough writes have their own send path in `src/raw.ts` and `src/transport/https.ts`; never loosen `runGatedWrite` to change passthrough behavior.
  The `search-lifecycle` allowlist in `src/transport/operations.ts` is exactly `StartSearchV1` and `StopSearchV1`,
  and registry sealing rejects any other descriptor claiming `effect: "search-lifecycle"`, any scope other than
  `NGSIEM:write` on one, and any `:write` scope on a `read` descriptor.
  The `graphql-query` allowlist is exactly `api_preempt_proxy_post_graphql`, sealed the same way to
  `Identity Protection GraphQL:write`.
  GraphQL queries reach it through the registered or parser-checked document paths specified in `docs/design/v1.md` §3.3 property 8.
  Those paths refuse subscriptions, multi-operation documents, and unparseable documents before send; a caller-written `identity graphql` mutation is sent once, never replayed or paged, and refused when `FALCON_AXI_READ_ONLY` is set to `1` or `true`.
  N4 seals `malquery-search` to exactly `PostMalQueryExactSearchV1` and `PostMalQueryFuzzySearchV1`,
  with `MalQuery:write`, canonical POST routes, validated literal patterns, and bounded results rechecked at the sink.
  N3 separately seals its guarded RTR lifecycle (§4.5); N4 admits no hunt, multidownload, or sample download.
  The `identity-policy-write` allowlist is exactly `post_policy_rules` and `delete_policy_rules`, sealed to `Identity Protection Policy Rules:write`, and `identity rule create` and `identity rule delete` send their fixed requests through the write gate (`runGatedWrite` in `src/raw.ts`).
  The only dedicated GraphQL mutation, `identity traffic-exclusion remove`, is a fixed document in `src/transport/traffic-exclusion.ts` (never in `documents.json`) behind that same gate, tagged `identity-graphql-write` and rebuilt byte-exact at the sink.
  Admitting a further state-changing operation requires editing its closed allowlist (§3.3), which is the reviewable diff §1.6 demands.

See `docs/design/v1.md` §0 (the stance), §1.5 (classes without a dedicated command), §2.2 (the two-citation rule),
§3 (transport enforcement), §4.3-§4.7 (captain exceptions N1-N5 and their boundaries), §5.7
(provisioning), and §15 (live-test boundary).

## The v1 design is authoritative

`docs/design/v1.md` is the committed design: command surface, auth and credential rules, region and Flight
Control tenancy, pagination and rate limits, error envelope, TOON output, fixtures, live-test boundaries, and
the API-client evaluation.
Read it before adding or changing any command surface, and update it in the same change when the surface moves.
Its §17 records closed decisions; check there before re-deriving a decision that was already argued, and its §18
cites every source, so a claim can be re-verified rather than trusted.

`docs/design/v1-typescript.md` owns the current Node TypeScript implementation under `src/`, sealed transport, npm packaging, and offline verification.
Read it and v1.md before changing implementation structure; v1.md still owns behavior.
`docs/design/v1-python.md` preserves the Python v0.9.0 implementation and golden-comparison history.
The current package has no Python runtime, MCP process, falconpy, or `falcon-mcp` dependency.

The implemented surface includes the package foundation, the sealed transport and its closed registry,
AXI credential profiles with `auth status`, `profile list`, and `config path`, the read domains (`detection list`, `detection show`,
`detection summary`, `host list`, `host show`, `host logins`, `host network`, `account list`, `account show`, `asset list`, `asset show`, `application list`, `login list`, `vuln list`, `vuln show`, `cve list`, `cve show`,
`actor list`, `actor show`, `report list`, `report show`, `indicator list`, `indicator show`),
the NG-SIEM search lifecycle (`search start`, `search status`,
`search stop`), the Identity Protection GraphQL reads (`identity list`, `identity show`, `identity timeline`, `identity assessment`, `identity graphql`),
the REST sensor inventory (`identity sensor list`, `identity sensor aggregate`, `identity sensor show`),
the container and serverless reads (`container list`, `image list`, `image vulnerabilities`, `serverless list`),
the Data Protection configuration reads (`classification list`, `classification show`, `data-policy list`, `data-policy show`),
the firewall rule list/show and group list, IOA group list, correlation-rule list, and case list/show,
plus the `scopes` matrix and the home view.
The exclusion inventories (`exclusion list|show` with `--type`) and quarantined file metadata
(`quarantine list|show`) also ship as read-only commands.
Malware family reads (`malware list`, `malware show`), Identity Protection policy-rule reads
(`identity rule list`, `identity rule show`), the gated policy-rule create and delete (`identity rule create`, `identity rule delete`), the gated traffic inspection exclusion removal (`identity traffic-exclusion remove`), and Discover IoT inventory (`iot list`) also ship.
The generated command reference in `docs/commands.md` is the authoritative list of shipped commands, and
no help text, suggestion, or skill may advertise an unshipped command.
`pnpm run verify` is the single local entry point for the complete offline required-check set.
It runs TypeScript compilation, formatting, architecture and generated checks, package artifact checks, and the cumulative native suite with network isolation.
The [TypeScript build notes](docs/design/v1-typescript.md#build-and-offline-verification) own the native and Artium isolation rules.
The Python test files remain frozen safety-ledger provenance and are read as bytes, never executed by this gate.
`tests/golden/` is the recorded-invocation gate; `docs/design/v1-python.md` §5 owns its comparison contract and release-version exception.
Its stage 1 scenarios are also the cross-language parity gate, because the TypeScript stage 1 this port
replaced generated their expected documents.
Changing any output means regenerating nothing; it means the change is a deliberate behavior change that must
be argued in the design first, as stage 2's four changed stage 1 documents and stage 3's eight were.
`tests/golden/history.json` preserves the historical document-change explanations; new explanations belong in
the affected `tests/golden/scenarios/<name>.json`.

The implementation seams are documented in `docs/design/v1-typescript.md`:

- `src/transport/https.ts` owns HTTPS acquisition and consumes invocation-local sealed permits.
  `scripts/typescript/architecture.ts` checks network authority and bypass seeds.
  Synthetic delivery is supplied only by unpackaged test launchers after production origin and operation validation.
- Query/hydrate reads retain totals and query order in `src/investigation.ts` and `src/inventory.ts`; `src/cursor.ts` retains one cursor vocabulary across pagination models.
  `src/search.ts` owns bounded query-job waits and fixed repository paths; ThreatGraph fixes its vertex type to `processes` at the transport boundary.

## Credential rules

- Secrets reach falcon-axi through the environment or an env/file SecretRef in `config.json`, **never** through `argv`.
  POSIX secret files permit 0400 or 0600; config files prohibit group/world writes.
  A flag-registration guard rejects any flag whose name looks like a secret.
- Redaction covers `access_token`, `client_id`, `client_secret`, `member_cid`, `token`, `Authorization`, `cid`, and `#repo.cid`,
  on stdout and on stderr.
  CrowdStrike treats the tenant CID as sensitive, and so do we.
  Alerts v2 composite detection ids contain the own-tenant or selected child CID and are printed as-is, including
  when passed to `detection show`.
  Standalone member-CID values, including those in auth status, suggestions, URLs, and logs, stay masked or
  unprinted; the documented `--member-cid` flag remains allowed.
  NG-SIEM search event CID fields (`cid`, `#repo.cid`) are redacted in output.
- No credential, token, CID, captured live data, or personal data belongs in this repository, including fixtures, docs, and pull-request text.
  Clean it out before it is committed.
  See `docs/design/v1.md` §5 and §14.4.
  Every fixture under `tests/fixtures/` is wholly synthetic and carries a provenance header that an offline test
  asserts.

The automation is `.github/workflows/ci.yml`, which runs `pnpm run verify` with no secrets, and `.github/workflows/release-please.yml`, which proposes releases and, when one is created, builds and publishes to npm with no checks of its own.
Prereleases publish under the `next` dist-tag and never move `latest`.
The final-coverage check allows exactly those two workflow files and rejects `FALCON_AXI_LIVE`, both credential environment names, and their deprecated aliases in decoded workflow settings.

## Build to the AXI skill

Every agent-facing surface in this repo follows the AXI standard (TOON on stdout, minimal schemas, structured
errors on stdout, content-first home view, fail-loud on unknown flags).
Read the `axi` skill at `~/.agents/skills/axi/SKILL.md` and the TOON spec it points to before building or
reviewing any CLI behavior here.
`azure-axi` and `awx-axi` are the sibling references for these patterns; `docs/design/v1.md` §18 lists where
their assumptions do **not** transfer to Falcon.
`skills/falcon-axi/SKILL.md` and its per-command `references/` are this repo's generated agent-facing skill;
regenerate them with `pnpm run generate`.
Its drift check runs in `pnpm run verify`, and it must never name a command the CLI does not ship (`docs/design/v1.md` §12.2).

## Maintaining this file

Keep this file for knowledge useful to almost every future agent session in this project.
Do not repeat what the codebase already shows; point to the authoritative file or command instead.
Prefer rewriting or pruning existing entries over appending new ones.
When updating this file, preserve this bar for all agents and keep entries concise.
The Markdown sentence rule means each sentence starts on its own physical line; a sentence may wrap across
following lines, but two sentences must not share one physical line.
