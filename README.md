# falcon-axi

Read CrowdStrike Falcon from the shell with compact, structured results for agents and the humans running them.

The TypeScript package provides the `falcon-axi` and `falcon-axi-hook` executables.
The [distribution record](docs/distribution/typescript-transition.md) preserves the Python rollback proof and separate publication gates.
Python 0.9.0 remains available from its [release source](https://github.com/knowttl/falcon-axi/tree/v0.9.0) and existing PyPI artifacts.

[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE) [![Node](https://img.shields.io/badge/Node-24-green)](https://nodejs.org/) [![AXI](https://img.shields.io/badge/AXI-agent--friendly-blue)](https://github.com/kunchenguid/axi)

[Why](#why-this-exists) • [Quickstart](#quickstart) • [Agents](#use-with-your-agent) • [Coverage](#what-it-covers) • [Safety](#safety) • [Configuration](#configuration) • [Output](#output-and-exit-codes) • [Troubleshooting](#troubleshooting) • [Limitations](#limitations) • [Development](#development) • [Security](#security) • [License](#license)

## Why this exists

Raw Falcon APIs leave agents stitching together routes, pagination, and large product-specific responses.
falcon-axi provides verified routes, bounded pages, compact TOON output, and actionable next-step hints.
Reads and writes are both in scope wherever the Falcon API offers them.
Every dedicated write command uses the [write gate](docs/design/v1.md#0-invariant-r-v1-is-read-only-with-five-captain-granted-exceptions): a file profile opt-in, a dry-run preview, `--execute` with `--confirm`, and the write journal; the read-only switch wins.
The gated confirmation binds the profile, resolved API client, origin, tenant, method, path, query, and body from the preview.
The passthrough commands `raw write` and `identity graphql` send writes and mutations as freely as reads, with no write gate; set `FALCON_AXI_READ_ONLY=1` to refuse them.
The `rtr run` preview prints the template `<device_id>:<complete command>`; its confirmation binds only those two values, not the profile or origin.
For `raw get`, the caller must choose a documented read route; GET routes are not checked for side effects.
This release does not add a write command.
Synthetic offline checks verify local behavior and safety constraints; they do not claim live-tenant validation.

## Quickstart

Requires [Node.js](https://nodejs.org/) 22.18.0 or newer.
After the first stable npm publication, install the CLI globally, or use `npx -y @knowttl/falcon-axi` for one-shot reads:

```sh
npm install --global @knowttl/falcon-axi
```

Before credentials are configured, the home view reports (synthetic offline output excerpt):

```console
$ falcon-axi
error: no Falcon profile configured
code: PROFILE_REQUIRED
```

Create a Falcon API client with the [required permissions](docs/commands.md#api-client-permissions).
Have your secret manager supply `FALCON_AXI_CLIENT_ID` and `FALCON_AXI_CLIENT_SECRET` in the environment.
Keep credentials out of command arguments, shell history, and agent chat.
For named profiles or secret files, see [configuration](docs/configuration.md).

Run `falcon-axi setup` for guidance, then `falcon-axi auth status` to check credentials.

Read a severity count; this empty result is replayed from a synthetic offline fixture:

```console
$ falcon-axi detection summary --severity critical
detections: 0 detections matching critical severity
```

## Use with your agent

Opt in to local session context after installing the CLI in a durable location:

```sh
falcon-axi setup hooks
```

Hooks provide profile status, region, version, and a command hint to Claude Code, Codex, and OpenCode without contacting Falcon.
For on-demand guidance and the full command references, install the [agent skill](skills/falcon-axi/SKILL.md):

```sh
npx skills add knowttl/falcon-axi --skill falcon-axi
```

Start investigations with the [compact agent guide](skills/falcon-axi/references/agent-guide.md), including one-call forms, output controls, safety boundaries, and failure recovery.

Choose either integration or both; neither grants Falcon permissions, and setup does not install the skill.
See [agent integration](docs/agent-integration.md) for targets, durable-install requirements, and hook removal.

<a id="features"></a>
<a id="commands"></a>

## What it covers

Names omit the `falcon-axi` prefix; every group links to its complete command reference.
The [generated leaf table](docs/commands.md#commands) owns the shipped command list.
Run any command with `--help` for arguments, limits, and examples.

| Groups | Purpose | Access | Reference |
| --- | --- | --- | --- |
| `detection`, `host`, `process` | Alerts, endpoint history, and process lineage | Read; `host usb` starts a search | [Investigation](docs/commands.md#detection-summary) |
| `account`, `asset`, `application`, `login`, `iot`, `host-group` | Discover inventory and group membership | Read | [Inventory](docs/commands.md#account-list) |
| `vuln`, `cve` | Spotlight findings and CVE intelligence | Read | [Vulnerabilities](docs/commands.md#vuln-list) |
| `actor`, `report`, `malware`, `indicator`, `ioc`, `sandbox`, `quarantine` | Threat intelligence, observed indicators, and file metadata | Read | [Intelligence](docs/commands.md#actor-list) |
| `identity` | Directory risk, activity, assessment, sensors, rules, and caller-written GraphQL queries or mutations | Read; `activity` starts a search, `graphql` can send an ungated mutation, and `rule create`, `rule delete`, and `traffic-exclusion remove` use the write gate | [Identity](docs/commands.md#identity-list) |
| `search`, `malquery` | NG-SIEM jobs and bounded malware-pattern searches | Read and search lifecycle | [Search](docs/commands.md#search-start), [MalQuery](docs/commands.md#malquery-search) |
| `container`, `image`, `serverless`, `cloud-asset`, `iom`, `cloud-risk` | Workloads, cloud inventory, and misconfigurations | Read | [Cloud](docs/commands.md#cloud-asset-list) |
| `classification`, `data-policy`, `policy`, `exclusion`, `firewall`, `ioa`, `correlation-rule` | Security configuration and rule inventories | Read | [Policies](docs/commands.md#policy-list) |
| `shield`, `file-change`, `case`, `sensor-usage`, `recon-rule`, `recon-notification`, `recon-record` | Posture, change history, cases, usage, and Recon | Read | [Posture](docs/commands.md#shield-list) |
| `rtr` | Passive session history and guarded read-only commands | Read; execution opens a session | [RTR](docs/read-only.md#rtr-operator-guidance) |
| `raw` | Send a GET or a write to a validated Falcon API path | Caller selects a read-only GET; `raw write` changes tenant state without the write gate | [Raw API](docs/read-only.md#raw-api) |
| `auth`, `profile`, `config`, `scopes`, `setup` | Credential diagnostics, permissions, and agent setup | Read; `setup hooks` writes local agent settings | [Setup](docs/commands.md#setup) |

## Safety

The [design stance](docs/design/v1.md#0-invariant-r-v1-is-read-only-with-five-captain-granted-exceptions) is the rule for reads and writes.
What ships today is below.
Registered commands can create NG-SIEM jobs, run bounded MalQuery searches, and open guarded RTR sessions; raw requests depend on the selected route.
RTR previews locally; execution requires profile opt-in, a fixed command allowlist, `--execute`, and exact `--confirm`.
`raw get` sends a GET to any validated Falcon API path; choose a route documented by CrowdStrike as a read.
`raw write` sends one POST, PUT, PATCH or DELETE with no profile opt-in, preview, confirmation, or journal, and never replays it.
`identity graphql` accepts one caller-written query or mutation document.
A query can retry eligible upstream failures and can page over a supported connection.
A mutation needs no profile opt-in, preview, confirmation, or journal and is sent once without replay.
Falcon authorizes the selected route using the API client's scopes.
Raw output preserves fields while redacting secrets in their names and values.
Set `FALCON_AXI_READ_ONLY=1` to block the operations listed in [shipped enforcement](docs/read-only.md).
Passive history, local previews, and Identity Protection query reads remain available.
See the [Identity Protection GraphQL contract](docs/design/v1.md#44-the-identity-protection-directory-was-excluded-on-the-credential-scope-test-and-captain-exception-n2-reversed-it) for queries and gated removal.
Credentials use environment or file references; tokens stay in memory, and credentials and standalone tenant CIDs are redacted.
Composite detection IDs retain embedded tenant CIDs, so treat investigation output as sensitive.
See [shipped enforcement](docs/read-only.md) for gates, data handling, and recovery.

<a id="api-client-permissions"></a>

Create an API client under **Support and resources > API clients and keys** in Falcon, granting only the domains you use.
Run `falcon-axi scopes` offline or consult the [permissions matrix](docs/commands.md#api-client-permissions); product licensing also controls availability.

## Configuration

Run `falcon-axi config path` to inspect config and journal paths.

| Platform | Default config path |
| --- | --- |
| Linux / macOS | `~/.config/falcon-axi/config.json`, or absolute `$XDG_CONFIG_HOME/falcon-axi/config.json` |
| Windows | `%APPDATA%\falcon-axi\config.json`, falling back to `~/AppData/Roaming/falcon-axi/config.json` |

| Environment variable | Purpose | Default |
| --- | --- | --- |
| `FALCON_AXI_PROFILE` | Named profile; overridden by `--profile` | Automatic selection |
| `FALCON_AXI_CONFIG` | Config file; overridden by `--config` | Platform path above |
| `FALCON_AXI_REGION` | Environment profile cloud; `--region` overrides profiles | `us-1` |
| `FALCON_AXI_MEMBER_CID` | Environment profile child tenant; `--member-cid` overrides profiles | None |
| `FALCON_AXI_CLIENT_ID` | Environment profile client ID | Unset |
| `FALCON_AXI_CLIENT_SECRET` | Environment profile secret / default SecretRef | Unset |
| `FALCON_AXI_PROXY_URL` | HTTPS proxy URL | Direct connection |
| `FALCON_AXI_READ_ONLY` | Block search lifecycle, MalQuery search, RTR execution, gated writes, raw writes, and `identity graphql` mutations | `false`; enable with `1` / `true` |
| `FALCON_AXI_WRITE_LOG` | Mandatory RTR and gated write execution journal | State directory `writes.log` |
| `FALCON_AXI_CREDENTIAL_REVISION` | Host-supplied `<credential-id>:<revision>` bound into gated write confirmations | Unset |
| `XDG_CONFIG_HOME`, `XDG_STATE_HOME` | Absolute POSIX config / state roots | `~/.config`, `~/.local/state` |
| `APPDATA`, `LOCALAPPDATA` | Windows config / state roots | `~/AppData/Roaming`, `~/AppData/Local` |
| `HOME` | Home directory for session integrations | OS home directory |
| `CLAUDECODE`, `CODEX_THREAD_ID`, `CODEX_SESSION_ID`, `PI_CODING_AGENT`, `OPENCODE` | Detect the host for skill-install hints | Unset |
| `CLAUDE_CONFIG_DIR`, `PI_CODING_AGENT_DIR` | Host skill-discovery roots | `~/.claude`, `~/.pi/agent` |
| `FALCON_CLIENT_ID`, `FALCON_CLIENT_SECRET`, `FALCON_MEMBER_CID`, `FALCON_BASE_URL`, `FALCON_PROXY_URL` | Deprecated aliases; replacements win | Unset |

See [configuration](docs/configuration.md) for profiles, precedence, regions, SecretRefs, and path defaults.
`--no-member-cid` clears inherited child selection; `--version`, `-v`, and `-V` print the installed version.

<a id="output-and-errors"></a>
<a id="pagination"></a>

## Output and exit codes

Data and structured errors use [TOON](https://toonformat.dev/) on stdout; debug logging and progress use stderr.
Response-invalid errors include bounded diagnostics under the [error translation contract](docs/design/v1.md#94-translation-never-passthrough).
Lists have explicit empty states, small default schemas, and next-step hints.
Supported detail commands preview long fields; use their `--full` flag for complete content.
One invocation reads one page by default; pass emitted `continuation_cursor` values to `--cursor` where supported.
Detection, host, account, and vulnerability lists support bounded `--all` walks; search jobs use CQL result bounds instead.
See [pagination and walks](docs/commands.md#pagination-and-walks) for caps and partial-result semantics.

| Exit code | Meaning |
| --- | --- |
| `0` | Success, including empty results |
| `1` | Authentication, permission, network, policy, or other failure |
| `2` | `VALIDATION_ERROR`, `CONFIG_INVALID`, or `FQL_INVALID` |

Errors include a stable `code` and actionable `help`; unknown commands and flags fail loudly.

## Troubleshooting

| Symptom | Action |
| --- | --- |
| `PROFILE_REQUIRED` / `AUTH_REQUIRED` / `AUTH_FAILED` | Check the credential pair or SecretRef with `falcon-axi auth status` |
| `CONFIG_INSECURE` | Fix ownership, permissions, or Windows DACL as the error directs |
| `SCOPE_DENIED` / `TENANT_DENIED` | Check `falcon-axi scopes`, licensing, and Flight Control access |
| `ORIGIN_NOT_ALLOWED` / `FQL_INVALID` / `RATE_LIMITED` | Follow structured help for the region, filter, or retry delay |
| Hook installation refused | Use a durable installation and repair malformed agent configuration |

## Limitations

- No live-tenant validation is claimed; offline checks use synthetic fixtures only.
- The first stable npm publication has not occurred in this change.
- Native Windows certification and the hosted TypeScript release-candidate fold remain pending.
- Native RTR controller execution supports Linux x64 with glibc 2.33 or newer; Windows controllers refuse execution while ordinary reads remain available.
- Remote skill installation, interactive agent-host sessions, and live commissioning are listed as pending in the [catalog verification record](docs/catalog-verification.md).

## Development

Use Node.js 22.18.0 or newer and the pnpm release pinned in [package.json](package.json), provided through Corepack.
Node 25 and later do not bundle Corepack, so install it first with `npm install --global corepack`.
From a checkout root, run `corepack pnpm install --frozen-lockfile --ignore-scripts --config.confirm-modules-purge=false` and `corepack pnpm run verify`.
The [TypeScript build notes](docs/design/v1-typescript.md#build-and-offline-verification) describe the complete offline gate and installation checks.
See [CONTRIBUTING.md](CONTRIBUTING.md) for tests, fixtures, documentation generation, and releases, and [AGENTS.md](AGENTS.md) for repository constraints.

## Security

See [SECURITY.md](SECURITY.md) for vulnerability reporting and sensitive-output handling.

## License

[MIT](LICENSE).
