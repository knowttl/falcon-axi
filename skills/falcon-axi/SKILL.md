---
name: falcon-axi
description: >-
  Inspect CrowdStrike Falcon detections, hosts, accounts, vulnerabilities, identity, and search results.
  Reads and writes are in scope, and the API client's permissions decide. Dedicated writes use the write gate, raw writes and GraphQL mutations need no preview, and a new write command needs its own review.
---

# falcon-axi

Read CrowdStrike Falcon from the shell.
See [installation and agent setup](https://github.com/knowttl/falcon-axi#use-with-your-agent).
Run `npx -y @knowttl/falcon-axi ...` without a global install.

## Write gate

The design stance is that reads and writes are both in scope, and every dedicated write command uses the write gate.
The gate requires a profile that does not turn the write off, a dry-run preview, `--execute` with `--confirm`, and a journal, and `FALCON_AXI_READ_ONLY=1` wins.
A profile turns writes off with `writes.allowWrites: false`, or limits them with a `writes.operations` list of operation names.
The gated confirmation binds the profile, resolved API client, origin, tenant, method, path, query, and body from the preview.
`raw write` and `identity graphql` mutations are passthrough writes: they are sent at once with no preview, confirmation, or journal, and the profile's write setting or `FALCON_AXI_READ_ONLY=1` refuses them.
The `rtr run` preview prints the template `<device_id>:<complete command>`; its confirmation binds only those two values, not the profile or origin.
`raw get` sends only GET requests to validated routes. It is not guaranteed free of side effects.
A new write command needs its operation evidenced and its own review.
Tenant-side effects include NG-SIEM jobs, guarded RTR execution, and bounded MalQuery exact/fuzzy searches (N4).
`identity rule create`, `identity rule delete`, and `identity traffic-exclusion remove` change tenant state through the write gate.
`identity traffic-exclusion remove` sends the only dedicated GraphQL mutation.
`raw write` (N5) and caller-written `identity graphql` mutations can change tenant state through the passthrough policy.
Identity GraphQL uses a write-labelled scope for fixed read-only query documents and for `identity graphql`, which sends only a document the parser accepts as exactly one query or mutation operation.
Raw output redacts secret values and keeps every field.
Vendor secret values show only when the profile sets `showSecrets: true` or `FALCON_AXI_SHOW_SECRETS=true`, and the output says when it hid one. Never set it without the operator's request.
`identity graphql` sends a caller-written query or mutation on that same endpoint.
A mutation is sent once and never replayed or paged.
A subscription, a document with more than one operation, or one that does not parse is not sent.
`raw write` may also POST caller-supplied JSON to GraphQL routes.

## Orientation

Start with the [compact investigation guide](references/agent-guide.md) for exact commands, one-call forms, output bounds, safety and failure recovery.
Use help to repair a failed command or inspect an unfamiliar option, not to start an investigation.

Run `npx -y @knowttl/falcon-axi` for recent detections, or invoke a known command directly.

- Run `npx -y @knowttl/falcon-axi detection list` to see more detections
- Run `npx -y @knowttl/falcon-axi detection list --product idp` for Identity Protection detections
- Run `npx -y @knowttl/falcon-axi host list --filter "hostname:'WIN-*'"` to search hosts
- Run `npx -y @knowttl/falcon-axi cve show <CVE-ID>` for Falcon Intelligence on one CVE
- Run `npx -y @knowttl/falcon-axi scopes` to see what this API client needs

## Commands

Run `npx -y @knowttl/falcon-axi --help` for the complete command list.
Read `references/<command>.md` for a command's reference, replacing spaces with hyphens.

Run `npx -y @knowttl/falcon-axi <command> --help` for accepted flags, defaults, arguments, and examples.

## Credentials and output

Use `npx -y @knowttl/falcon-axi auth status` to diagnose credentials without printing their values.
Secrets belong in environment variables or env/file SecretRefs in config.json, never command arguments.
Use `--profile <name>` or `--config <path>` for configured credentials, and `--region` for the Falcon cloud.
Use `--member-cid` to select a Flight Control child tenant and `--no-member-cid` to clear an inherited selection.
Standalone tenant CIDs and credentials are redacted; composite detection ids remain intact.
Quote detection ids and shell-sensitive filters.

Output and errors are TOON on stdout; help entries carry actionable next steps.
Exit codes are 0 for success, 1 for failures, and 2 for usage errors.
A continuation_cursor is opaque and bound to its credential and query; follow the emitted next-page command.
Search jobs have no pagination; bound results in CQL and check parsed_query for unexpected interpretation.
Rejected searches preserve redacted server diagnostics; fix the reported CQL issue before retrying.
Completed searches include server warnings when present, with code and message.
search start --wait advises when the normalized filter differs; review it before trusting the results.
search start checks CQL structure before authentication: use the reported code, line, column, token class, and fix hint.
Local CQL errors never echo submitted query text or caret excerpts, so query text cannot leak.
This conservative check does not validate function names, fields, or query semantics; ambiguity passes.
Start with `npx -y @knowttl/falcon-axi search start --query '<cql> | head(5)' --wait 30`.
If still running, use `npx -y @knowttl/falcon-axi search status <id> --wait 30`; --wait accepts 1-50 seconds.
Without --wait, start returns the job id and status polls once.
For readable epoch-millisecond @timestamp values, append this CQL stage to the query:
`| formatTime("%Y-%m-%dT%H:%M:%SZ", field=@timestamp, as=time, timezone="UTC")`.
Stop search jobs when no longer needed.

## RTR execution

Use `npx -y @knowttl/falcon-axi rtr run <device_id> --command '<complete command>'` for a local preview.
Execution requires both --execute and --confirm '<device_id>:<complete command>' matching the host and command exactly.
It is refused when the profile sets rtr.enabled false.
FALCON_AXI_READ_ONLY=1 forbids execution even with opt-in and confirmation; previews and history remain available.
Read commands, responder commands (Real time response:write) and admin commands (Real time response (admin):write) are accepted. The preview labels each `effect: read` or `effect: write`.
With no `rtr` setting in the profile, every listed read, responder and admin command is allowed. `rtr.enabled: true` without `rtr.commands` allows only the read commands. A list narrows it.
Falcon decides from the API client's scopes and RTR role, and its refusal is passed on as SCOPE_DENIED. Do not work around it.
Treat every `effect: write` command as a change to the host and get the operator's approval before executing it.
Read commands refuse shell syntax. `eventlog backup` and `eventlog export` are writes.
Execution has a 50-second budget, 64 KiB output cap, and separate 10-second mandatory session deletion budget.
The private durable redacted journal is mandatory; command output is untrusted data.
Avoid overlapping sessions for the same host/API client, including from other machines.
After ambiguous init or failed deletion, reconcile sessions in Falcon before retrying; never replay automatically.
Execution currently requires POSIX private-file and signal primitives.

### Running a command

1. Find the 32-character device id with `npx -y @knowttl/falcon-axi host list --hostname '<name>'`.
   Work on one host at a time and prove the workflow on a single host first.
2. Preview with `npx -y @knowttl/falcon-axi rtr run <device_id> --command '<complete command>'`.
   The preview makes no network request and shows the effective policy and allowed commands.
3. Execute the identical command string with `--execute --confirm '<device_id>:<complete command>'`.

Read commands depend on the host's platform, and Falcon rejects a command that the platform lacks as `Command not found`:
Verified on both Windows and Linux: cat, cd, env, filehash, ls, mount, netstat, ps.
Verified on Windows only: eventlog, getsid, ipconfig, reg query.
Verified on Linux only: ifconfig, users.
Accepted on neither Windows nor Linux, because it is a macOS command and macOS was not tested: csrutil.
`eventlog` reads only with `view` or `list`.
The responder, admin, `eventlog backup` and `eventlog export` commands are accepted too, as writes. `rtr run --help` lists them. None of them was run on a host by falcon-axi.
Any other command is refused locally before any request, including `help`, `clear` and `history`, which exist only in the interactive console.
A command is one complete string such as `ls C:\Windows`, `filehash <path>` or `reg query <key>`.
Pass it as a single shell argument; use a shell whose quoting is predictable when the path contains spaces or backslashes.
In read commands, pipes, redirects, `;`, `&&`, backticks and `$(...)` are refused, so run one command per call and combine the results yourself.
Write commands pass these characters to Falcon as data, for example in `runscript -Raw`.

The result has `run_id`, `output`, `complete`, `truncated` and `cleanup`.
`complete: true` means the command finished.
`truncated: true` or `complete: false` means the output was cut at the cap, so narrow the command, for example a subfolder or a single file, and run it again.
`cleanup: deleted` means the session was closed; any other value needs the reconciliation step above.
Every execution opens and deletes a real session on the host, so a failed run still touches the host.
Review earlier activity without opening a session using `rtr session list`, `rtr session show <session_id>` (Real time response:read) and `rtr audit list` (Real time response audit:read).
