# Command reference

[Commands](#commands) • [API client permissions](#api-client-permissions) • [Pagination and walks](#pagination-and-walks) • [Per-command help](#detection-summary)

Seeded from the Python command reference and updated by `pnpm run generate`.
Run `falcon-axi --help` for global flags; run a command with `--help` for its reference.
Run `falcon-axi` without arguments for recent detections and severity counts.

## Commands

This generated table is the authoritative list of shipped commands.
Names omit the `falcon-axi` prefix; positional arguments stay inside code spans.

<!-- commands:start -->
| Command | Purpose |
| --- | --- |
| `detection summary` | counts of detections by severity |
| `detection list` | list detections from the Falcon Alerts collection |
| `detection show <id>` | the full detail for one detection |
| `detection process <id>` | process lineage recorded on one detection |
| `host list` | list hosts from the Falcon Hosts collection |
| `host show <device id>` | the full detail for one host |
| `host logins <device id>` | recent interactive logins on one host |
| `host network <device id>` | IP and MAC address history for one host |
| `host usb <device id>` | start a search for one host's USB activity |
| `account list` | list Discover accounts observed on endpoints |
| `account show <id>` | the full detail for one account |
| `asset list` | list Discover managed and unmanaged assets |
| `asset show <id>` | details for one Discover asset |
| `application list` | list Discover applications |
| `login list` | list Discover-observed logins across assets |
| `iot list` | list Discover IoT assets |
| `vuln show <id>` | details for one Spotlight vulnerability record |
| `vuln list` | list Spotlight vulnerabilities; a filter is required |
| `cve list` | list Falcon Intelligence CVEs |
| `cve show <CVE-ID>` | Falcon Intelligence detail for one CVE |
| `actor list` | list Falcon Intelligence actors |
| `actor show <id>` | the detail for one intelligence actor |
| `report list` | list Falcon Intelligence reports |
| `report show <id>` | the detail for one intelligence report |
| `malware list` | list intelligence malware families |
| `malware show <id>` | the full malware family record |
| `indicator list` | list Falcon Intelligence indicators |
| `indicator show <id>` | detail for one intelligence indicator |
| `container list` | list Kubernetes containers |
| `image list` | list container image assessments |
| `image vulnerabilities` | list container image vulnerabilities |
| `serverless list` | read serverless vulnerability SARIF |
| `classification list` | list Data Protection classifications |
| `classification show <id>` | full Data Protection classification |
| `data-policy list` | list Data Protection policies |
| `data-policy show <id>` | full Data Protection policy |
| `identity activity <acct>` | start a search for one account's identity events |
| `search start` | start an NG-SIEM CQL search job |
| `search status <id>` | poll one search job and read its events |
| `search stop <id>` | cancel one search job |
| `identity list` | list Identity Protection users and endpoints with their risk |
| `identity show <id>` | one identity's risk, accounts, associations, and open incidents |
| `identity timeline <id>` | one identity's recent activity |
| `identity assessment` | security assessment score and risk factors |
| `identity graphql` | run one Identity Protection GraphQL query or mutation |
| `identity sensor list` | list Identity Protection sensors |
| `identity sensor aggregate` | aggregate Identity Protection sensors by a field |
| `identity sensor show <id>` | one Identity Protection sensor's details |
| `identity rule list` | list Identity Protection policy rules |
| `identity rule show <id>` | the full Identity Protection policy rule |
| `identity rule create` | create one Identity Protection policy rule |
| `identity rule delete <id>` | delete one Identity Protection policy rule |
| `identity traffic-exclusion remove <ips>` | remove traffic inspection exclusions |
| `ioc list` | list custom indicators |
| `ioc show <id>` | read one custom indicator |
| `ioc hosts <type:value>` | list observed hosts for a custom IOC |
| `ioc processes <type:value>` | list observed processes for a custom IOC |
| `process show <pid-id>` | read one observed process |
| `process tree <pid-id>` | process, up to five ancestors, and one child level |
| `sandbox list` | existing sandbox reports by hash or FQL |
| `sandbox show <report-id>` | existing report summary and environment details |
| `file-change list` | list FileVantage change history |
| `file-change show <id>` | inspect one FileVantage change |
| `malquery show <sha256>` | indexed file metadata by SHA-256 |
| `malquery quota` | MalQuery quota counters and refresh time |
| `malquery search` | bounded exact or fuzzy literal-pattern search |
| `malquery status <id>` | exact-search request status and bounded metadata results |
| `host-group list` | list host-group list |
| `host-group members <id>` | list host-group members |
| `policy list` | list policies of one required type |
| `policy members <id>` | list hosts assigned to a policy |
| `policy show <id>` | device-control USB classes and exceptions |
| `cloud-asset list` | list CSPM cloud assets |
| `cloud-asset show <id>` | inspect one cloud-asset |
| `iom list` | list cloud Indicators of Misconfiguration |
| `iom show <id>` | inspect one iom |
| `cloud-risk list` | list aggregated cloud risks |
| `shield list` | list SaaS security posture checks |
| `shield show <id>` | detail for one SaaS security posture check |
| `exclusion list` | list ML, IOA, sensor-visibility, or certificate exclusions |
| `exclusion show <id>` | the full exclusion record for a required --type |
| `quarantine list` | list quarantined file metadata |
| `quarantine show <id>` | the full quarantined file record |
| `firewall rule list` | read firewall_rules |
| `firewall rule show <id>` | read one record |
| `firewall group list` | read firewall_groups |
| `ioa group list` | read ioa_groups |
| `correlation-rule list` | read correlation_rules |
| `case list` | read cases |
| `case show <id>` | read one record |
| `rtr session list` | read sessions |
| `rtr session show <id>` | read one record |
| `rtr audit list` | read audit_sessions |
| `rtr run` | preview or execute one RTR command on one host |
| `raw get` | read one Falcon API path with the selected profile |
| `raw write` | send one Falcon API write with the selected profile |
| `auth status` | whether a credential resolved, and where to |
| `profile list` | configured profile names, without reading secrets |
| `config path` | config and write-journal paths |
| `scopes` | the command-to-scope matrix, with no request made |
| `sensor-usage list` | weekly sensor usage reports |
| `recon-rule list` | list Recon monitoring rules |
| `recon-rule show <id>` | full record detail |
| `recon-notification list` | list Recon notifications |
| `recon-notification show <id>` | full record detail |
| `recon-record list` | list Recon exposed-data records |
| `recon-record show <id>` | full record detail |
| `setup` | offline installation and credential guidance |
| `setup hooks` | install or repair all three session integrations |
<!-- commands:end -->

## API client permissions

Create a client under **Support and resources > API clients and keys** in Falcon.
Grant only the scopes needed for the commands you use and the policy or exclusion type you select.
Product licensing also controls availability.
Missing permissions produce `SCOPE_DENIED`; leaving unused scopes ungranted is supported.
Run `falcon-axi scopes` to inspect the matrix offline.

<!-- permissions:start -->
| Scope | Commands | Requirement |
| --- | --- | --- |
| `Alerts:read` | detection summary, detection list, detection show, detection process | yes |
| `Hosts:read` | host list, host show, host logins, host network | yes |
| `NGSIEM:write` | host usb, identity activity, search start, search stop | yes |
| `Assets:read` | account list, account show, asset list, asset show, application list, login list | yes |
| `Falcon Discover IoT:read` | iot list | yes |
| `Vulnerabilities:read` | vuln show, vuln list | yes |
| `Vulnerabilities (Falcon Intelligence):read` | cve list, cve show | yes |
| `Actors (Falcon Intelligence):read` | actor list, actor show | yes |
| `Reports (Falcon Intelligence):read` | report list, report show | yes |
| `Malware Families (Falcon Intelligence):read` | malware list, malware show | yes |
| `Indicators (Falcon Intelligence):read` | indicator list, indicator show | yes |
| `Falcon Container Image:read` | container list, image list, image vulnerabilities, serverless list | yes |
| `Data Protection:read` | classification list, classification show, data-policy list, data-policy show | yes |
| `NGSIEM:read` | search start, search status | yes |
| `Identity Protection GraphQL:write` | identity list, identity show, identity timeline, identity assessment, identity graphql, identity traffic-exclusion remove | yes |
| `Identity Protection Entities:read` | identity list, identity show, identity sensor list, identity sensor aggregate, identity sensor show | yes |
| `Identity Protection Timeline:read` | identity timeline | yes |
| `Identity Protection Assessment:read` | identity assessment | yes |
| `Identity Protection Policy Rules:read` | identity rule list, identity rule show | yes |
| `Identity Protection Policy Rules:write` | identity rule create, identity rule delete | yes |
| `IOC Management:read` | ioc list, ioc show | yes |
| `IOCs (Indicators of Compromise):read` | ioc hosts, ioc processes, process show | yes |
| `Threatgraph:read` | process tree | yes |
| `Sandbox (Falcon Intelligence):read` | sandbox list, sandbox show | yes |
| `Falcon FileVantage:read` | file-change list, file-change show | yes |
| `MalQuery:read` | malquery show, malquery quota, malquery status | yes |
| `MalQuery:write` | malquery search | yes |
| `Host Groups:read` | host-group list, host-group members | yes |
| `Prevention Policies:read` | policy list, policy members | selected --type |
| `Sensor Update Policies:read` | policy list, policy members | selected --type |
| `Firewall Management:read` | policy list, policy members, firewall rule list, firewall rule show, firewall group list | yes |
| `Device Control Policies:read` | policy list, policy members, policy show | selected --type |
| `Response Policies:read` | policy list, policy members | selected --type |
| `Content Update Policies:read` | policy list, policy members | selected --type |
| `Cloud Security API Assets:read` | cloud-asset list, cloud-asset show | yes |
| `Cloud Security API Detections:read` | iom list, iom show | yes |
| `Cloud Security API Risks:read` | cloud-risk list | yes |
| `SaaS Security:read` | shield list, shield show | yes |
| `Machine Learning Exclusions:read` | exclusion list, exclusion show | selected --type |
| `IOA Exclusions:read` | exclusion list, exclusion show | selected --type |
| `Sensor Visibility Exclusions:read` | exclusion list, exclusion show | selected --type |
| `Quarantined Files:read` | quarantine list, quarantine show | yes |
| `Custom IOA Rules:read` | ioa group list | yes |
| `Correlation Rules:read` | correlation-rule list | yes |
| `Cases:read` | case list, case show | yes |
| `Real time response:read` | rtr session list, rtr session show, rtr run | yes |
| `Real time response audit:read` | rtr audit list | yes |
| `Real time response:write` | rtr run | selected --command |
| `Real time response (admin):write` | rtr run | selected --command |
| `Sensor Usage:read` | sensor-usage list | yes |
| `Monitoring rules (Falcon Intelligence Recon):read` | recon-rule list, recon-rule show, recon-notification list, recon-notification show, recon-record list, recon-record show | yes |
<!-- permissions:end -->

## Pagination and walks

One invocation reads one page by default.
Use `--limit N` where supported, then pass the emitted `continuation_cursor` as `--cursor <token>`.
Preserve the query and credential context; cursors cannot move between queries or tenants.

Detection, host, account, and vulnerability lists support `--all --max-rows N` with a default cap of 1000.
An incomplete walk keeps its rows, exits successfully, and prints `partial: true` with a `stop_reason`.
Detection walks stop at 10000 query rows; host walks stop at 9999.
Narrow the filter at these boundaries; a cursor is emitted only if the next page is reachable.
Run the selected list with `--help` for its limits.

NG-SIEM jobs have no `--cursor` or `--limit` flags.
Bound results in CQL, for example with `head(200)`, then poll with `search status <id>`.
Cancel unfinished jobs with `search stop <id>`.
For validation failures and HTTP 400 rejections, follow the diagnostic fix hints.
Review completed-job warnings and `parsed_query` before relying on results.
`search start --wait` advises when the normalized filter differs from the submitted query.

## detection summary

```text
falcon-axi detection summary [--severity <name>] [--status <name>] [--product <name>] [--since <window>] [--filter <FQL>]

--severity   one of informational, low, medium, high, critical
--status     one of new, in_progress, closed, reopened
--product    one of epp, idp, mobile, xdr, overwatch, cwpp, ngsiem, thirdparty, data-protection
--since      relative window such as 24h or 7d
--filter     raw FQL, combined with the shorthand filters as in detection list

Counts by severity across matching alerts, including hidden alerts, without listing them.
other_count, when present, counts alerts in buckets omitted by Falcon.
Examples:
  falcon-axi detection summary --since 24h
  falcon-axi detection summary --product idp --status new

This command is read-only and requires only Alerts:read.
```

## detection list

```text
falcon-axi detection list [--severity <name>] [--status <name>] [--product <name>] [--since <window>] [--filter <FQL>] [--limit N] [--cursor <token>] [--all] [--max-rows N] [--fields <names>]

--severity   one of informational, low, medium, high, critical
--status     one of new, in_progress, closed, reopened
--product    one of epp, idp, mobile, xdr, overwatch, cwpp, ngsiem, thirdparty, data-protection; epp is endpoint alerts, idp is Identity Protection
--since      relative window such as 24h or 7d
--filter     raw FQL; + is AND, `,` is OR, values are single-quoted, relative dates are lowercase
--limit      rows in this call (default 20, ceiling 10000)
--cursor     opaque continuation token from a previous call
--all        walk pages; page size is independent of --limit
--max-rows   row budget (default 1000; requires --all)
--fields     extra columns, comma-separated: status, technique, created_timestamp

Filterable fields include severity_name, status, product, tactic, technique, created_timestamp,
and device.hostname.
Identity Protection alerts have no device: their rows show the endpoint they came from as hostname
(or `n/a`) and add account, account_id, device_id, and product columns when the page holds any.
Examples:
  falcon-axi detection list --severity high --since 24h
  falcon-axi detection list --product idp --since 7d
  falcon-axi detection list --filter "severity_name:'Critical'+status:'new'"

This command is read-only and requires only Alerts:read.
```

## detection show

```text
falcon-axi detection show <composite id> [--full]

--full       print long fields such as the command line without truncation

Example: falcon-axi detection show "ldt:aid:1234"

This command is read-only and requires only Alerts:read.
```

## detection process

```text
falcon-axi detection process <composite id> [--full]

--full       print command lines without the default 800-character truncation

Show the triggering process, parent, and grandparent recorded on the alert.
Rows contain relation, filename, filepath, cmdline, sha256, and process_id.
triggering_process_graph_id is the alert's graph pivot; this view does not fetch a graph.
Absent ancestors and alerts without a process are stated explicitly.
Examples:
  falcon-axi detection process 'ldt:synthetic-agent:1001'
  falcon-axi detection process 'ldt:synthetic-agent:1001' --full

This command is read-only and requires only Alerts:read.
```

## host list

```text
falcon-axi host list [--hostname <name>] [--platform <name>] [--status <name>] [--since <window>] [--filter <FQL>] [--limit N] [--cursor <token>] [--all] [--max-rows N] [--fields <names>]

--hostname   hostname to match; Hosts filters accept wildcards, so WIN-* works
--platform   one of windows, mac, linux
--status     one of normal, containment_pending, contained, lift_containment_pending
--since      last_seen within a relative window such as 24h or 7d
--filter     raw FQL; + is AND, `,` is OR, values are single-quoted, relative dates are lowercase
--limit      rows in this call (default 20, ceiling 5000)
--cursor     opaque continuation token from a previous call
--all        walk pages; page size is independent of --limit
--max-rows   row budget (default 1000; requires --all)
--fields     extra columns, comma-separated: os_version, agent_version, status, first_seen, machine_domain, local_ip, external_ip, product_type_desc, mac_address

Filterable fields include hostname, platform_name, os_version, agent_version, status,
last_seen, first_seen, machine_domain, and local_ip.
Examples:
  falcon-axi host list --platform windows --since 24h
  falcon-axi host list --filter "hostname:'WIN-*'+platform_name:'Windows'"

This command is read-only and requires only Hosts:read. It reports containment status as
data and cannot change it.
```

## host show

```text
falcon-axi host show <device id>

The device id is the agent id Falcon calls the AID, as printed by `falcon-axi host list`.

Example: falcon-axi host show 0123456789abcdef0123456789abcdef

This command is read-only and requires only Hosts:read.
```

## host logins

```text
falcon-axi host logins <device id> [--since <window>] [--limit N]
falcon-axi host logins --hostname <pattern> [--since <window>] [--limit N]

The device id is the agent id Falcon calls the AID, as printed by `falcon-axi host list`.
--hostname   match a hostname (wildcards allowed), instead of a device id; requires exactly one match
--since      window to read, such as 24h or 7d (default 7d, Falcon's own default)
--limit      logins per host in this call (default 20, ceiling 100)

Reports recent interactive logins from the Host Timeline as device_id, user_name, and
login_time. It is a window, not a full audit trail: a host that returns its limit may have more.
Example: falcon-axi host logins abc123 --since 24h
Example: falcon-axi host logins --hostname 'synthetic-host-*' --since 24h --limit 2
Hostname form: one lookup capped at 2 IDs, then one history read; 60s total deadline.
Ambiguous or incomplete lookups fail without reading history; upstream partial errors are disclosed.

This command is read-only and requires only Hosts:read.
```

## host network

```text
falcon-axi host network <device id>
falcon-axi host network --hostname <pattern>

Retrieves the IP and MAC address history Falcon retains for one sensor host.
The device id is the AID printed by `falcon-axi host list`.
--hostname   match a hostname (wildcards allowed), instead of a device id; requires exactly one match
Example: falcon-axi host network abc123
Example: falcon-axi host network --hostname 'synthetic-host-*'
Hostname form: one lookup capped at 2 IDs, then one history read; 60s total deadline.
Ambiguous or incomplete lookups fail without reading history; upstream partial errors are disclosed.
Read-only; requires Hosts:read. This endpoint has no pagination parameters.
```

## host usb

```text
falcon-axi host usb <device id> [--since <window>]

The device id is the 32-character hexadecimal AID printed by `falcon-axi host list`.
--since      relative window such as 24h or 7d (default 24h)

Starts a fixed NG-SIEM search in search-all for USB connections, disconnections, and policy
violations on one host, newest first, bounded to 200 events. Poll with `search status`.
An empty result can mean no USB events or no Device Control licence.
Event and field names come from CrowdStrike's community-content dashboard; not live-verified.

Examples:
  falcon-axi host usb 00000000000000000000000000000001
  falcon-axi host usb 00000000000000000000000000000001 --since 7d

This command starts a job on the tenant and requires NGSIEM:write (captain exception N1).
It changes no host, device, or policy. Polling requires NGSIEM:read.
```

## account list

```text
falcon-axi account list [--filter <FQL>] [--limit N] [--cursor <token>] [--all] [--max-rows N]

--filter     raw FQL; + is AND, `,` is OR, values are single-quoted
--limit      rows in this call (default 20, ceiling 100)
--cursor     opaque continuation token from a previous call
--all        walk pages; page size is independent of --limit
--max-rows   row budget (default 1000; requires --all)

Lists the accounts Falcon Discover has observed logging in on endpoints, which is an
endpoint-observed inventory and not an identity directory.
Filterable fields include username, account_name, account_type, login_domain, user_sid,
admin_privileges, local_admin_privileges, first_seen_timestamp, password_last_set_timestamp,
last_successful_login_timestamp, and last_failed_login_timestamp.
Examples:
  falcon-axi account list --filter "admin_privileges:'Yes'"
  falcon-axi account list --filter "username:'svc-*'"

This command is read-only and requires only Assets:read, which is license-gated to Falcon
Discover or Exposure Management.
```

## account show

```text
falcon-axi account show <account id>

The account id is the identifier printed by `falcon-axi account list`.

Example: falcon-axi account show abc123

This command is read-only and requires only Assets:read, which is license-gated to Falcon
Discover or Exposure Management.
```

## asset list

```text
falcon-axi asset list [--filter <FQL>] [--limit N] [--cursor <token>]

Lists Discover managed and unmanaged assets, distinct from Falcon sensor hosts.
--filter     raw FQL, including entity_type, hostname, platform_name, and criticality
             default id:'*' (all Discover assets)
--limit      rows in this call (default 20, ceiling 1000)
--cursor     opaque continuation token from a previous call

Examples:
  falcon-axi asset list --filter "entity_type:'managed'"
  falcon-axi asset list --filter "entity_type:'unmanaged'"

Read-only; requires Assets:read (Falcon Discover or Exposure Management).
```

## asset show

```text
falcon-axi asset show <id>

Shows one Discover asset's platform, sensor association, network addresses, and observation times.
Use the Discover id from asset list, which is distinct from a Falcon device id.
Example: falcon-axi asset show synthetic-asset-01
Read-only; requires Assets:read (Falcon Discover or Exposure Management).
```

## application list

```text
falcon-axi application list [--filter <FQL>] [--limit N] [--cursor <token>] [--fields <names>] [--full]

Returns every available application field, including nested host and usage details.
--filter     raw FQL on name, vendor, version, and host.hostname
             default name:'*' (all named applications)
--limit      rows in this call (default 20, ceiling 1000)
--cursor     opaque continuation token from a previous call
--fields     select comma-separated top-level response fields, e.g. id,name,version,host
             replaces the full row; missing selected fields are null
--full       print strings beyond the default 500-character preview

Name/vendor/version matching is exact on the whole value and case-insensitive.
Wildcards and partial names are not supported for searches; 0 rows does not prove absence.
The default name:'*' is the broad inventory query, not a partial-name search.
Use + for AND and lists for alternatives: name:['Node.js','Python'].
Spotlight does not accept apps.* filters. For hosts affected by known CVEs, use:
  falcon-axi vuln list --filter "cve.id:['CVE-2026-0001']" --fields product --all

Examples:
  falcon-axi application list --filter "name:'Node.js'+version:'24.18.0'" --fields name,version,host
  falcon-axi application list --filter "name:['Node.js','Python']"
  falcon-axi application list --filter "host.hostname:'<hostname>'"

Read-only; requires Assets:read (Falcon Discover or Exposure Management).
```

## login list

```text
falcon-axi login list [--filter <FQL>] [--limit N] [--cursor <token>]

Lists Discover-observed logins across assets; host logins reads one sensor host's timeline.
--filter     raw FQL, including username, hostname, login_status, and login_timestamp
--limit      rows in this call (default 20, ceiling 100)
--cursor     opaque continuation token from a previous call

Examples:
  falcon-axi login list --filter "login_type:'Interactive'"
  falcon-axi login list --filter "login_status:'Failed'"

Read-only; requires Assets:read (Falcon Discover or Exposure Management).
```

## iot list

```text
falcon-axi iot list [--filter <FQL>] [--limit N] [--cursor <token>]

--filter  raw FQL, including device_family, device_class, and device_type
--limit   rows in this call (default 20, ceiling 100)
--cursor  opaque continuation token from a previous call

Examples:
  falcon-axi iot list
  falcon-axi iot list --limit 50

Read-only. Requires Falcon Discover IoT:read (license-gated).
```

## vuln show

```text
falcon-axi vuln show <id>

Reads one Spotlight vulnerability record by the id returned by vuln list.
A CVE identifier can match many records; use the Spotlight record id here.
Includes CVE description and score, host details, status, product, and timestamps.
Remediation and evaluation logic are not expanded.

Example: falcon-axi vuln show <id>

This command is read-only and requires Vulnerabilities:read.
```

## vuln list

```text
falcon-axi vuln list [--host <device id>] [--severity <name>] [--status <name>] [--since <window>] [--filter <FQL>] [--limit N] [--cursor <token>] [--fields <names>] [--all] [--max-rows N]

--host       device id (AID) whose vulnerabilities to read
--severity   one of low, medium, high, critical
--status     one of open, closed, reopen, expired
--since      created_timestamp within a relative window such as 24h or 7d
--filter     raw FQL; + is AND, `,` is OR, values are single-quoted
--limit      rows in this call (default 20, ceiling 5000)
--cursor     opaque continuation token from a previous call
--all        walk pages; page size is independent of --limit
--max-rows   row budget (default 1000; requires --all)
--fields     extra columns, comma-separated: description, base_score, exprt_rating, status, created, updated, product, remediation, platform, os, local_ip

Default columns are id, cve, severity, and hostname. --fields adds columns from that
allowlist; an unknown name is refused and the valid names are listed.
A filter is required, from a shorthand flag or --filter, because Spotlight requires one.
Wildcards are unsupported and a `*` is refused before the request is made.
Filterable fields include aid, cve.id, cve.severity, cve.exprt_rating, cve.exploit_status,
status, and created_timestamp.
Examples:
  falcon-axi vuln list --severity critical --status open
  falcon-axi vuln list --filter "status:'open'+cve.exploit_status:'90'"

This command is read-only and requires only Vulnerabilities:read.
```

## cve list

```text
falcon-axi cve list [--filter <FQL>] [--severity <name>] [--since <window>] [--limit N] [--cursor <token>]

Lists Falcon Intelligence CVEs, not tenant host exposure.
--filter     raw FQL, combined with shorthand filters using AND
--severity   one of low, medium, high, critical
--since      publish_date within a relative window such as 24h or 7d
--limit      rows in this call (default 20, CLI cap 100; API maximum is undocumented)
--cursor     opaque continuation token from a previous call

Default columns are cve, severity, cvss_v3_score, and exploit_status.
Filterable fields include cve, severity, publish_date, updated_timestamp, and exploit_status.
Examples:
  falcon-axi cve list --severity critical --since 7d
  falcon-axi cve list --filter "exploit_status:'unproven'"

This command is read-only and requires Vulnerabilities (Falcon Intelligence):read.
That scope requires a Falcon Intelligence subscription; Spotlight's Vulnerabilities:read does not satisfy it.
```

## cve show

```text
falcon-axi cve show <CVE-ID>

Reads one CVE from Falcon Intelligence. It is not Spotlight host exposure:
an empty result means CrowdStrike Intelligence has no entry, not that no host is affected.
A CVE identifier matches CVE-<year>-<number>, for example CVE-2021-44228.

Default fields are cve, severity, cvss_v3_score, exploit_status, publish_date, updated,
and description. Related actor, report, threat, and affected-product lists are counts.
This command does not expand those lists. Run `falcon-axi cve list` to find CVEs.

Example: falcon-axi cve show CVE-2021-44228

This command is read-only and requires Vulnerabilities (Falcon Intelligence):read.
That scope is license-gated. Spotlight's Vulnerabilities:read does not satisfy it, and a
scope missing from the API client picker means the tenant has no Falcon Intelligence subscription.
Whether --member-cid carries this scope is unverified.
```

## actor list

```text
falcon-axi actor list [--filter <FQL>] [--limit N] [--cursor <token>]

--filter     raw FQL; + is AND, `,` is OR, values are single-quoted
--limit      rows in this call (default 20, ceiling 5000)
--cursor     opaque continuation token from a previous call

Default fields: id, name, created_date, last_modified_date.
Filterable fields include name, slug, target_countries, and target_industries.
Examples:
  falcon-axi actor list
  falcon-axi actor list --filter "name:'Synthetic*'"

This command is read-only and requires Actors (Falcon Intelligence):read (Falcon Intelligence subscription).
```

## actor show

```text
falcon-axi actor show <id> [--full] [--mitre]

--full       print text fields without truncation (default 800 characters per field)
--mitre      also read this actor's JSON MITRE ATT&CK mappings

Reads the full actor record using an identifier from `falcon-axi actor list`.
No PDF, CSV, or rule file is downloaded or written.
Examples:
  falcon-axi actor show 123456
  falcon-axi actor show 123456 --full

This command is read-only and requires Actors (Falcon Intelligence):read (Falcon Intelligence subscription).
```

## report list

```text
falcon-axi report list [--filter <FQL>] [--limit N] [--cursor <token>]

--filter     raw FQL; + is AND, `,` is OR, values are single-quoted
--limit      rows in this call (default 20, ceiling 5000)
--cursor     opaque continuation token from a previous call

Default fields: id, name, created_date, last_modified_date.
Filterable fields include name, slug, target_countries, and target_industries.
Examples:
  falcon-axi report list
  falcon-axi report list --filter "name:'Synthetic*'"

This command is read-only and requires Reports (Falcon Intelligence):read (Falcon Intelligence subscription).
```

## report show

```text
falcon-axi report show <id> [--full]

--full       print text fields without truncation (default 800 characters per field)

Reads the full report record using an identifier from `falcon-axi report list`.
No PDF, CSV, or rule file is downloaded or written.
Examples:
  falcon-axi report show 123456
  falcon-axi report show 123456 --full

This command is read-only and requires Reports (Falcon Intelligence):read (Falcon Intelligence subscription).
```

## malware list

```text
falcon-axi malware list [--filter <FQL>] [--limit N] [--cursor <token>]

--filter  raw FQL
--limit   rows in this call (default 20, ceiling 5000)
--cursor  opaque continuation token from a previous call

Examples:
  falcon-axi malware list
  falcon-axi malware list --limit 50

Read-only. Requires Malware Families (Falcon Intelligence):read.
```

## malware show

```text
falcon-axi malware show <id> [--full]

--full  show the complete description (default preview: 800 characters)
Use the family slug printed by malware list.
Example: falcon-axi malware show synthetic-family

Read-only. Requires Malware Families (Falcon Intelligence):read.
```

## indicator list

```text
falcon-axi indicator list [--filter <FQL>] [--limit N] [--cursor <token>]

Lists Falcon Intelligence indicators, distinct from tenant custom IOCs.
--filter     raw FQL, for example type:'domain' or malicious_confidence:'high'
--limit      rows per call (default 20, ceiling 10000)
--cursor     opaque continuation token; keep the same filter and credential

Results use fixed marker order. Each page total describes the remaining query,
not a stable snapshot. Pagination uses the complete last marker internally.
Examples:
  falcon-axi indicator list --filter "type:'domain'"
  falcon-axi indicator list --limit 100

Read-only; requires Indicators (Falcon Intelligence):read and the corresponding license.
```

## indicator show

```text
falcon-axi indicator show <id>

Reads the full Falcon Intelligence indicator record, including labels and relations.
Use the identifier printed by indicator list, rather than the indicator value.
Example: falcon-axi indicator show <id>

Read-only; requires Indicators (Falcon Intelligence):read and the corresponding license.
```

## container list

```text
falcon-axi container list [--filter <FQL>] [--limit N] [--cursor <token>]

Lists Kubernetes containers in fixed container_name.asc order.
--filter     FQL fields include container_id, cluster_name, namespace, running_status
--limit      rows per call (default 20, ceiling 200)
--cursor     opaque continuation token; keep the same filter and credential
Falcon exposes at most 10000 records per query; narrow --filter at that boundary.
Examples:
  falcon-axi container list --filter "namespace:'production'"
  falcon-axi container list --limit 100

Read-only; requires Falcon Container Image:read and the corresponding license.
```

## image list

```text
falcon-axi image list [--filter <FQL>] [--limit N] [--cursor <token>]

Lists container image assessments in fixed image_id.asc order.
--filter     FQL fields include image_id, image_digest, registry, repository, tag
--limit      rows per call (default 20, ceiling 100)
--cursor     opaque continuation token; keep the same filter and credential
Falcon exposes at most 10000 records per query; narrow --filter at that boundary.
Examples:
  falcon-axi image list --filter "repository:'example/service'"
  falcon-axi image list --limit 100

Read-only; requires Falcon Container Image:read and the corresponding license.
```

## image vulnerabilities

```text
falcon-axi image vulnerabilities [--filter <FQL>] [--limit N] [--cursor <token>]

Lists vulnerabilities across container images in fixed cve_id.asc order.
--filter     FQL fields include cve_id, cvss_score, image_id, repository, severity
--limit      rows per call (default 20, ceiling 100)
--cursor     opaque continuation token; keep the same filter and credential
Falcon exposes at most 10000 records per query; narrow --filter at that boundary.
Examples:
  falcon-axi image vulnerabilities --filter "cvss_score:>7"
  falcon-axi image vulnerabilities --filter "image_id:'synthetic-image'"

Read-only; requires Falcon Container Image:read and the corresponding license.
```

## serverless list

```text
falcon-axi serverless list --filter <FQL> [--limit N] [--cursor <token>]

Reads serverless function vulnerabilities as SARIF runs in fixed cve_id order.
--filter     required FQL; fields include cloud_provider, cve_id, runtime, severity
--limit      source records per call (default 20, CLI cap 100)
--cursor     opaque continuation token; keep the same filter and credential
SARIF runs aggregate source records; run counts are not vulnerability totals.
Every nonempty page offers continuation; the next page may be empty.
Examples:
  falcon-axi serverless list --filter "cloud_provider:'aws'"
  falcon-axi serverless list --filter "severity:'HIGH'" --limit 100

Read-only; requires Falcon Container Image:read and the corresponding license.
```

## classification list

```text
falcon-axi classification list [--filter <FQL>] [--sort <field.direction>] [--limit N] [--cursor <token>]

--filter  raw FQL; fields include name, created_at, modified_at, properties.protection_mode
--sort    name, created_at or modified_at with .asc or .desc
--limit   rows in this call (default 20, ceiling 500)
--cursor  opaque continuation token from a previous call; maximum offset 10000

Examples:
  falcon-axi classification list --filter "name:'Confidential*'"
  falcon-axi classification list --sort name.asc --limit 100

Read-only. Requires Data Protection:read (license-gated).
```

## classification show

```text
falcon-axi classification show <id>

Shows the classification record, including classification_properties and its rules.
Example: falcon-axi classification show <id>
Read-only. Requires Data Protection:read (license-gated).
```

## data-policy list

```text
falcon-axi data-policy list --platform win|mac [--filter <FQL>] [--sort <field.direction>]
                            [--limit N] [--cursor <token>]

--platform  required: win or mac; sent as the API's platform_name
--filter    raw FQL; fields include name, is_enabled, precedence, created_at, modified_at
--sort      name, precedence, created_at or modified_at with .asc or .desc
--limit     rows in this call (default 20, ceiling 500)
--cursor    opaque continuation token from a previous call; maximum offset 10000

Examples:
  falcon-axi data-policy list --platform win --filter "is_enabled:true"
  falcon-axi data-policy list --platform mac --sort precedence.asc

Read-only. Requires Data Protection:read (license-gated).
```

## data-policy show

```text
falcon-axi data-policy show <id>

Shows the policy record, including policy_properties and classification references.
The get endpoint needs only the id, without a platform selector.
Example: falcon-axi data-policy show <id>
Read-only. Requires Data Protection:read (license-gated).
```

## identity activity

```text
falcon-axi identity activity <account objectGUID or name> [--since <window>]

--since      window to search, such as 24h or 7d (default 24h)

Starts one NG-SIEM search job for an account's Identity Protection events: Active Directory
authentication and service access, LDAP and RPC requests, account changes and audits, SSO
logons, and risk-score changes. It returns the latest 200, newest first.
The account is an objectGUID (account_id in `detection show`), a sAMAccountName, or a UPN.
A name may contain letters, digits, and `. _ @ $ -` only, and is matched in full, ignoring case.
Poll the job with `falcon-axi search status <id>` and cancel it with `falcon-axi search stop <id>`.

Example: falcon-axi identity activity 00000000-0000-0000-0000-000000000000 --since 7d

This command starts a job on the tenant and requires NGSIEM:write.
It changes no identity, account, or detection.
```

## search start

```text
falcon-axi search start --query <CQL> [--repository <name>] [--since <window>] [--wait <seconds>]

--query      the CQL search to run; required
--repository repository or view to search (default search-all)
--since      window to search, such as 24h or 7d (default 24h)
--wait       poll for completion for 1-50 seconds (default: return the job id immediately)

CQL is pipe-based and is neither FQL nor SQL: a filter, then commands.
Start from a tag or field filter and pipe into commands, and bound the result set in the
query itself with `| head(N)` or an aggregate; there is no --limit and no --cursor.
Examples:
  falcon-axi search start --query '#event_simpleName=ProcessRollup2 | head(5)' --wait 30
  falcon-axi search start --query '#event_simpleName=ProcessRollup2 | groupBy([ComputerName], function=count())' --since 7d

This command starts a job on the tenant and requires NGSIEM:write.
Using --wait also requires NGSIEM:read to poll status.
When --wait expires after start, it returns state: running and the job id successfully.
Poll it with `falcon-axi search status <id> --wait 30`; the job keeps running.
For readable epoch-millisecond @timestamp values, append this CQL stage:
| formatTime("%Y-%m-%dT%H:%M:%SZ", field=@timestamp, as=time, timezone="UTC")
```

## search status

```text
falcon-axi search status <search id> [--repository <name>] [--wait <seconds>]

--repository the repository the job was started against (default search-all)
--wait       poll for completion for 1-50 seconds (default: one poll)

Start a job with search start, then use status; --wait bounds polling without cancelling it.
It reports running, cancelled, or done, and carries the events once
the job is done. parsed_query echoes the filter part only; stages after the first pipe
are not echoed. Compare it with the filter you sent, because NG-SIEM turns an
unrecognised word into a free-text stage rather than an error.

Example: falcon-axi search status abc123 --wait 30
Bound results with | head(N) in the original query; format epoch-millisecond @timestamp with:
| formatTime("%Y-%m-%dT%H:%M:%SZ", field=@timestamp, as=time, timezone="UTC")

This command is read-only and requires only NGSIEM:read.
```

## search stop

```text
falcon-axi search stop <search id> [--repository <name>]

--repository the repository the job was started against (default search-all)

Cancels one search job falcon-axi started. It changes no tenant data, no host, and no
detection: the only thing it stops is the job.

Example: falcon-axi search stop abc123

This command requires NGSIEM:write.
```

## identity list

```text
falcon-axi identity list [--name <pattern>] [--email <pattern>] [--domain <name>] [--type <kind>] [--limit N] [--cursor <token>]

--name       display name pattern; `*` is a wildcard, so `Admin*` works
--email      UPN or email pattern, for example `*@example.com`
--domain     Active Directory domain to match
--type       one of user, endpoint; omit for both
--limit      rows in this call (default 20, ceiling 200)
--cursor     opaque continuation token from a previous call

Lists the Falcon Identity Protection directory: users and endpoints with their risk. Filters
combine with AND. Archived identities are excluded, and a bare `*` is refused.
Examples:
  falcon-axi identity list --name 'Admin*' --type user
  falcon-axi identity list --email '*@example.com'

This command sends only a fixed read-only Identity Protection query. It requires Identity Protection
Entities:read and Identity Protection GraphQL:write; the GraphQL scope is labelled write because
Falcon requires it even for reads (captain exception N2).
```

## identity show

```text
falcon-axi identity show <identity id> [--full]

--full       list every association; the default lists the first 25

The identity id is an entity GUID, as printed by `falcon-axi identity list`. For an Active Directory
user it may be the account object GUID, which is unverified (docs/design/v1.md section 17.15). Prints
risk, risk factors, accounts, associations, and open incidents.

Example: falcon-axi identity show 00000000-0000-0000-0000-000000000001

This command sends only a fixed read-only Identity Protection query. It requires Identity Protection
Entities:read and Identity Protection GraphQL:write (captain exception N2).
```

## identity timeline

```text
falcon-axi identity timeline <identity id> [--since <window>] [--category <names>] [--limit N] [--cursor <token>]

--since      relative window such as 24h or 7d (default 7d)
--category   comma-separated, from activity, notification, threat, entity, audit, policy, system
--limit      rows in this call (default 20, ceiling 200)
--cursor     opaque continuation token from a previous call

Prints the identity's recent activity, newest first: authentications, service access, LDAP and
RPC activity, and alerts, each with its user, endpoint, and address.
Examples:
  falcon-axi identity timeline 00000000-0000-0000-0000-000000000001 --since 24h
  falcon-axi identity timeline 00000000-0000-0000-0000-000000000001 --category threat,audit

This command sends only a fixed read-only Identity Protection query. It requires Identity Protection
Timeline:read and Identity Protection GraphQL:write (captain exception N2).
```

## identity assessment

```text
falcon-axi identity assessment [--domain <name>]

--domain     configured Active Directory domain; omit for the overall assessment

Prints the security assessment score, level, and risk factors with severity and likelihood.
Sends only a fixed read-only query and requires Identity Protection Assessment:read and
Identity Protection GraphQL:write. It changes no identity or assessment.
```

## identity graphql

```text
falcon-axi identity graphql --query <text|@file> [--variables <json>] [--limit N] [--cursor <token>] [--all] [--max-rows N]

--query      GraphQL document text, or @path to a UTF-8 file
--variables  JSON object sent as GraphQL variables; omit for {}
--limit      rows in this call (default 20, ceiling 200)
--cursor     opaque continuation token from a previous call
--all        walk pages; page size is independent of --limit
--max-rows   row budget (default 1000; requires --all)

Sends one query or mutation to Identity Protection.
The document is parsed and refused unless it contains exactly one operation and that operation is a query or a mutation.
A document with more than one operation is refused and is not sent.
A subscription or a document that does not parse is not sent.
A mutation changes tenant state: it is sent once, never replayed or paged, and FALCON_AXI_READ_ONLY=1 refuses it.
Outside a hosted run, a profile with writes.allowWrites false, or with a writes.operations list that does not name identity-graphql, also refuses a mutation before it is sent.
Variables are a separate JSON object and are never inserted into the document.
Mutation variables must retain their numeric values when sent and must have unique member names in every object.
--limit, --cursor, and --all apply only to queries and require exactly one top-level connection whose first and after arguments are variables and whose pageInfo selects hasNextPage and endCursor.
The page size follows identity list: default 20 and ceiling 200.
--all follows detection list: each page uses the 200 ceiling or the remaining --max-rows budget, not --limit.
Requires Identity Protection GraphQL:write, which Falcon requires for queries and mutations.
The selected fields may also need Entities:read, Timeline:read, Assessment:read, or Detections:read.
Incidents, riskFactors, riskByMembershipSummary, securityAssessmentGoals and securityAssessmentHistory have no fixed command; read them here with a query you write, using --limit, --cursor and --all where the connection is pageable.
This tool ships no fixed document for them and this repo does not verify their field shapes, so discover fields first with a schema query through this command.
Examples:
  falcon-axi identity graphql --query 'query { securityAssessment { overallScore } }'
  falcon-axi identity graphql --query 'query { __schema { queryType { name fields { name } } } }'
  falcon-axi identity graphql --query @query.graphql --variables '{"domain":"synthetic.example"}'
  falcon-axi identity graphql --query @mutation.graphql --variables '{"id":"synthetic"}'
```

## identity sensor list

```text
falcon-axi identity sensor list [--filter <FQL>] [--limit N] [--cursor <token>]

--filter     Falcon Query Language expression for identity sensors
--limit      rows in this call (default 20, ceiling 200)
--cursor     opaque continuation token from a previous call

Lists Identity Protection sensors with device_id, hostname, status, and agent_version.
This command is read-only and requires Identity Protection Entities:read.
```

## identity sensor aggregate

```text
falcon-axi identity sensor aggregate --name <name> --type <type> --field <field> [--filter <FQL>] [--size N]

--name       label for the aggregation, returned in the result
--type       aggregation type, sent to Falcon as given
--field      sensor field to aggregate
--filter     Falcon Query Language expression for identity sensors
--size       maximum number of buckets

Sends one POST to /identity-protection/aggregates/devices/GET/v1 and prints each result's name, buckets, and counts.
CrowdStrike's references publish the request fields but not the accepted type or field values; Falcon rejects an unsupported value.
This command is read-only and requires Identity Protection Entities:read.
```

## identity sensor show

```text
falcon-axi identity sensor show <device id>

Prints one Identity Protection sensor's status, version, heartbeat, and policy details.
Use a device_id printed by `falcon-axi identity sensor list`.
This command is read-only and requires Identity Protection Entities:read.
```

## identity rule list

```text
falcon-axi identity rule list [--name <name>] [--enabled true|false] [--simulation-mode true|false]

--name             filter by rule name
--enabled          filter by enablement status
--simulation-mode  filter by simulation mode

Queries all matching IDs and hydrates them in chunks of 100; this API has no pagination parameters.
Examples:
  falcon-axi identity rule list
  falcon-axi identity rule list --enabled true

Read-only. Requires Identity Protection Policy Rules:read; no GraphQL permission needed.
```

## identity rule show

```text
falcon-axi identity rule show <id>

Use a rule identifier printed by identity rule list.
Example: falcon-axi identity rule show synthetic-rule

Read-only. Requires Identity Protection Policy Rules:read; no GraphQL permission needed.
```

## identity rule create

```text
falcon-axi identity rule create --body-file <file|-> [--execute --confirm '<confirm>']

Default: local preview, no network request. The preview prints the exact confirm value.
Allowed unless the profile sets writes.allowWrites false or has a writes.operations list without "identity-rule-create".
With FALCON_AXI_HOSTED=1 it needs a file profile with writes.allowWrites true and "identity-rule-create" in writes.operations, even to preview.
Execution also needs --execute and the exact --confirm value; FALCON_AXI_READ_ONLY always forbids execution.
Sends one POST to /identity-protection/entities/policy-rules/v1, never replayed.
A private redacted journal records the intent before sending and the outcome after; it is mandatory.
The body is one JSON object of at most 1 MiB, from a file or stdin (-), without duplicate members.
Required fields are name, action, trigger, enabled, and simulationMode.
action is ADD_TO_WATCH_LIST, ALLOW, APPLY_SSO_POLICY, BLOCK, FORCE_PASSWORD_CHANGE, or MFA.
trigger is access, accountEvent, alert, or federatedAccess.
Optional activity accepts accessType and accessTypeCustom.
Optional destination, sourceEndpoint, and sourceUser accept entityId and groupMembership.
Each condition field is an object with include and/or exclude string arrays.
Requires Identity Protection Policy Rules:write.
The command prints status, content type, and body. CrowdStrike publishes no success schema for this route.
Examples:
  falcon-axi identity rule create --body-file rule.json --profile ops
  falcon-axi identity rule create --body-file rule.json --profile ops --execute --confirm '<confirm>'
```

## identity rule delete

```text
falcon-axi identity rule delete <id> [--execute --confirm '<confirm>']

Use a rule identifier printed by identity rule list.
Default: local preview, no network request. The preview prints the exact confirm value.
Allowed unless the profile sets writes.allowWrites false or has a writes.operations list without "identity-rule-delete".
With FALCON_AXI_HOSTED=1 it needs a file profile with writes.allowWrites true and "identity-rule-delete" in writes.operations, even to preview.
Execution also needs --execute and the exact --confirm value; FALCON_AXI_READ_ONLY always forbids execution.
Sends one DELETE to /identity-protection/entities/policy-rules/v1 with the identifier as ids, never replayed.
A private redacted journal records the intent before sending and the outcome after; it is mandatory.
The identifier may contain only letters, digits, hyphens, and underscores.
Requires Identity Protection Policy Rules:write.
The command prints status, content type, and body. CrowdStrike publishes no success schema for this route.
Examples:
  falcon-axi identity rule delete synthetic-rule --profile ops
  falcon-axi identity rule delete synthetic-rule --profile ops --execute --confirm '<confirm>'
```

## identity traffic-exclusion remove

```text
falcon-axi identity traffic-exclusion remove <ip[,ip...]> [--execute --confirm '<confirm>']

Removes IPv4 or IPv6 addresses from the Identity Protection traffic inspection exclusion list.
Pass at most 100 distinct addresses separated by commas, with no ranges, ports, or spaces.
Default: local preview, no network request. The preview prints the exact confirm value.
Allowed unless the profile sets writes.allowWrites false or has a writes.operations list without "identity-traffic-exclusion-remove".
With FALCON_AXI_HOSTED=1 it needs a file profile with writes.allowWrites true and "identity-traffic-exclusion-remove" in writes.operations, even to preview.
Execution also needs --execute and the exact --confirm value; FALCON_AXI_READ_ONLY always forbids execution.
Execution reads the list, sends one fixed removeFromTrafficInspectionExclusionList mutation, never replayed, then reads the list again.
before and after show the requested addresses; PENDING_REMOVE means Falcon has not applied the removal yet.
A private redacted journal records the intent before sending and the outcome after; it is mandatory.
Requires Identity Protection GraphQL:write.
Examples:
  falcon-axi identity traffic-exclusion remove 192.0.2.10,192.0.2.11 --profile ops
  falcon-axi identity traffic-exclusion remove 192.0.2.10,192.0.2.11 --profile ops --execute --confirm '<confirm>'
```

## ioc list

```text
falcon-axi ioc list [--filter <FQL>] [--limit N] [--cursor <token>]

--filter  FQL on type, value, action, source, severity_number, expired, created_on, modified_on
--limit   rows per call (default 20, ceiling 500)
--cursor  opaque continuation token

Examples:
  falcon-axi ioc list --filter "type:'domain'+expired:false"
  falcon-axi ioc list --limit 100

Read-only; requires IOC Management:read.
```

## ioc show

```text
falcon-axi ioc show <id>

Example: falcon-axi ioc show <id>

Read-only; requires IOC Management:read.
```

## ioc hosts

```text
falcon-axi ioc hosts <type:value> [--limit N] [--cursor <token>]

Types: domain, ipv4, ipv6, md5, sha256. IPv6 values retain their colons.
--limit   identifiers per call (default 20, ceiling 100)
--cursor  opaque continuation token

Returns observed identifiers; no process details or actions are requested.
Example: falcon-axi ioc hosts domain:example.invalid
Read-only; requires IOCs (Indicators of Compromise):read.
```

## ioc processes

```text
falcon-axi ioc processes <type:value> --host <device_id> [--limit N] [--cursor <token>]

Types: domain, ipv4, ipv6, md5, sha256. IPv6 values retain their colons.
--limit   identifiers per call (default 20, ceiling 100)
--cursor  opaque continuation token
--host    required device ID; use ioc hosts to find it

Returns observed identifiers; no process details or actions are requested.
Example: falcon-axi ioc processes domain:example.invalid --host <device_id>
Read-only; requires IOCs (Indicators of Compromise):read.
```

## process show

```text
falcon-axi process show <pid-id> [--full]

ID shape: pid:<32 hex device ID>:<decimal ID>; use ioc processes to find it.
Returns command_line, device_id, file_name, process_id, process_id_local,
start_timestamp, start_timestamp_raw, stop_timestamp, and stop_timestamp_raw.
--full  expand the command line beyond its 800-character preview

Examples:
  falcon-axi process show pid:00000000000000000000000000000001:1234
  falcon-axi process show pid:00000000000000000000000000000001:1234 --full

Read-only; requires IOCs (Indicators of Compromise):read.
Availability depends on the tenant's subscription and API client permissions.
```

## process tree

```text
falcon-axi process tree <pid-id> [--cursor <token>] [--full]

Shows the process first, then up to 5 ancestors in parent order, then one child level.
Children use a fixed 100-edge page; --cursor continues children for the same process.
--full    complete command lines (default preview 800 characters)
--cursor  opaque child continuation token; lineage is read again on each page

Examples:
  falcon-axi process tree pid:synthetic-device:1234
  falcon-axi process tree pid:synthetic-device:1234 --full

Read-only; requires Threatgraph:read and a subscription with ThreatGraph API access.
Response shape source: CrowdStrike SDK sample falconpy samples/threat_graph/threat_finder.py,
not a resource schema in the API spec; source-matched and tested offline, not tenant-validated.
```

## sandbox list

```text
falcon-axi sandbox list (--sha256 <hash> | --filter <FQL>) [--limit <n>] [--cursor <token>]

--sha256  exactly 64 hex characters; builds sandbox.sha256:'<hash>'
--filter  FQL instead of a hash; exactly one selector is required
--limit   reports per page (default 20, maximum 5000)
--cursor  opaque continuation token for the same query
One row per sandbox environment; count and pagination refer to reports.
The hash filter field is partner-corroborated, not CrowdStrike-documented.

Examples:
  falcon-axi sandbox list --sha256 0000000000000000000000000000000000000000000000000000000000000000
  falcon-axi sandbox list --filter "verdict:'malicious'"

Read-only; requires Sandbox (Falcon Intelligence):read and Falcon Intelligence (Sandbox).
Reads existing reports only; an empty result can mean not licensed or no data.
```

## sandbox show

```text
falcon-axi sandbox show <report-id>

Includes file_type, classification_tags, submit_url, and sha256 per environment.
Omits tenant CID, user identity, and artifact download handles.

Examples:
  falcon-axi sandbox show synthetic-report-01
  falcon-axi sandbox list --filter "verdict:'malicious'"

Read-only; requires Sandbox (Falcon Intelligence):read and Falcon Intelligence (Sandbox).
```

## file-change list

```text
falcon-axi file-change list [--filter <FQL>] [--limit N] [--cursor <token>]

Read FileVantage change history, newest action_timestamp first.
--filter   raw FQL; for example host.name:'SYNTHETIC-HOST' or action_timestamp:>'now-7d'
--limit    rows per call (default 20, ceiling 5000); hydration uses batches of 500 ids
--cursor   opaque after token bound to the query, sort, region, tenant and credential
change_ids lists identifiers in the same order as the compact rows.
Read-only; requires Falcon FileVantage:read and Falcon FileVantage licensing.
Empty results can mean no matching changes or no FileVantage license.
Captured file contents are excluded.

Example: falcon-axi file-change list --filter "host.name:'SYNTHETIC-HOST'"
```

## file-change show

```text
falcon-axi file-change show <id>

Show change metadata, process fields and the documented diff object.
The id comes from change_ids in `falcon-axi file-change list`.
Read-only; requires Falcon FileVantage:read and Falcon FileVantage licensing.
Captured file contents are excluded; no content download is performed.

Example: falcon-axi file-change show 00000000000000000000000000000001
```

## malquery show

```text
falcon-axi malquery show <sha256>

sha256 must contain exactly 64 hex characters; validated before authentication.
Renders family, filesize, filetype, first_seen, label, md5, sha1, and sha256.
An empty result can mean no indexed file or missing Falcon MalQuery licensing.

Examples:
  falcon-axi malquery show 0000000000000000000000000000000000000000000000000000000000000000
  falcon-axi malquery quota

Read-only; requires MalQuery:read and Falcon MalQuery. No search or sample download.
```

## malquery quota

```text
falcon-axi malquery quota

Renders download, hunt, and monitor counts and limits, days_left, and refresh_time.
Includes the documented download_counts and hunt_counts arrays; absent fields are unknown.

Examples:
  falcon-axi malquery quota
  falcon-axi malquery show 0000000000000000000000000000000000000000000000000000000000000000

Read-only; requires MalQuery:read and Falcon MalQuery. Does not consume search or download quota.
```

## malquery search

```text
falcon-axi malquery search --string <ASCII> | --hex <bytes> [--fuzzy] [--limit N]

At least one pattern is required; combine --string and --hex to search for both.
--string: 1-4096 printable ASCII characters with nonblank content (API type ascii).
--hex: 1-4096 literal hex byte pairs, optional spaces; no wildcards or YARA.
--fuzzy: synchronous metadata rows, with possible false positives; default exact returns a request id.
--limit: maximum matches, default 20, CLI cap 100 (not a published API maximum).
No pagination, automatic polling, or replay; status uses `malquery status <id>`.

Examples:
  falcon-axi malquery search --string SYNTHETIC-PATTERN --limit 20
  falcon-axi malquery search --hex '4d 5a' --fuzzy --limit 10

Requires MalQuery:write and Falcon MalQuery under captain exception N4.
FALCON_AXI_READ_ONLY refuses searches. Hunt and all sample downloads remain excluded.
```

## malquery status

```text
falcon-axi malquery status <id> [--limit N]

id: UUID returned by exact search; reads once, with no automatic polling.
--limit: maximum displayed rows, default 20, CLI cap 100; no upstream pagination parameter.
Renders request status and sha256, family, filetype, filesize; a capped result is marked partial.

Examples:
  falcon-axi malquery status 00000000-0000-4000-8000-000000000001
  falcon-axi malquery status 00000000-0000-4000-8000-000000000001 --limit 100

Read-only; requires MalQuery:read and Falcon MalQuery. No hunt or download is started.
```

## host-group list

```text
falcon-axi host-group list [--filter <FQL>] [--limit N] [--cursor <token>]

--filter  FQL on group attributes: name, group_type, created_timestamp, modified_timestamp
--limit   rows per call (default 20, ceiling 5000)
--cursor  opaque continuation token

Examples:
  falcon-axi host-group list --limit 100
  falcon-axi host-group list --filter "group_type:'dynamic'"

Read-only; requires Host Groups:read. No membership changes are performed.
```

## host-group members

```text
falcon-axi host-group members <id> [--filter <FQL>] [--limit N] [--cursor <token>]

--filter  FQL on host attributes: hostname, platform_name, status
--limit   rows per call (default 20, ceiling 5000)
--cursor  opaque continuation token

Examples:
  falcon-axi host-group members <id> --limit 100
  falcon-axi host-group members <id> --filter "platform_name:'Windows'"

Read-only; requires Host Groups:read. No membership changes are performed.
```

## policy list

```text
falcon-axi policy list --type <type> [--filter <FQL>] [--limit N] [--cursor <token>]

--type       required: prevention|sensor-update|firewall|device-control|response|content-update
--filter     raw FQL; + is AND, `,` is OR, values are single-quoted
--limit      rows in this call (default 20, ceiling 5000)
--cursor     opaque continuation token from a previous call

Reads policy inventory or assigned host details, without changing policies or precedence.
Requires the selected policy type's read scope; run `falcon-axi scopes` for the matrix.
Device-control inventory queries IDs and hydrates v2 policy data.
Examples:
  falcon-axi policy list --type prevention --filter "enabled:true"
  falcon-axi policy members <id> --type sensor-update
```

## policy members

```text
falcon-axi policy members <id> --type <type> [--filter <FQL>] [--limit N] [--cursor <token>]

--type       required: prevention|sensor-update|firewall|device-control|response|content-update
--filter     raw FQL; + is AND, `,` is OR, values are single-quoted
--limit      rows in this call (default 20, ceiling 5000)
--cursor     opaque continuation token from a previous call

Reads policy inventory or assigned host details, without changing policies or precedence.
Requires the selected policy type's read scope; run `falcon-axi scopes` for the matrix.
Device-control inventory queries IDs and hydrates v2 policy data.
Examples:
  falcon-axi policy list --type prevention --filter "enabled:true"
  falcon-axi policy members <id> --type sensor-update
```

## policy show

```text
falcon-axi policy show <id> --type device-control

--type  required: device-control (the only supported detail type)
Reads v2 USB settings, including enforcement mode, classes, actions, and exceptions.
Requires Device Control Policies:read and Falcon Device Control.
An empty result can mean not licensed or no data; no live-tenant validation is claimed.

Examples:
  falcon-axi policy show synthetic-policy-01 --type device-control
  falcon-axi policy list --type device-control
```

## cloud-asset list

```text
falcon-axi cloud-asset list [--filter <FQL>] [--sort <field.direction>] [--limit N] [--cursor <token>]

list CSPM cloud assets.
--filter   raw FQL; + is AND, `,` is OR, values are single-quoted
--sort     upstream sort expression, for example cloud_provider.asc
--limit    rows in this call (default 20, ceiling 1000)
--cursor   opaque continuation token bound to the filter, sort, region and credential

Read-only; requires Cloud Security API Assets:read.

Examples:
  falcon-axi cloud-asset list --filter "cloud_provider:'aws'"
  falcon-axi cloud-asset list --limit 100
```

## cloud-asset show

```text
falcon-axi cloud-asset show <id>

The id is printed by `falcon-axi cloud-asset list`.
Shows resource identity and security context without raw configuration blobs.
Read-only; requires Cloud Security API Assets:read.

Example: falcon-axi cloud-asset show synthetic-cloud-asset-01
```

## iom list

```text
falcon-axi iom list [--filter <FQL>] [--sort <field.direction>] [--limit N] [--cursor <token>]

list cloud Indicators of Misconfiguration.
--filter   raw FQL; + is AND, `,` is OR, values are single-quoted
--sort     upstream sort expression, for example cloud_provider.asc
--limit    rows in this call (default 20, ceiling 1000)
--cursor   opaque continuation token bound to the filter, sort, region and credential

Read-only; requires Cloud Security API Detections:read.

Examples:
  falcon-axi iom list --filter "severity:'critical'+status:'non-compliant'"
  falcon-axi iom list --limit 100
```

## iom show

```text
falcon-axi iom show <id>

The id is printed by `falcon-axi iom list`.
Shows resource identity and security context without raw configuration blobs.
Read-only; requires Cloud Security API Detections:read.

Example: falcon-axi iom show synthetic-iom-01
```

## cloud-risk list

```text
falcon-axi cloud-risk list [--filter <FQL>] [--sort <field.direction>] [--limit N] [--cursor <token>]

list aggregated cloud risks.
--filter   raw FQL; + is AND, `,` is OR, values are single-quoted
--sort     upstream sort expression, for example cloud_provider.asc
--limit    rows in this call (default 20, ceiling 1000)
--cursor   opaque continuation token bound to the filter, sort, region and credential

Read-only; requires Cloud Security API Risks:read.
Risk detail is not offered: the official API has no risk-detail endpoint or risk-id filter.
Examples:
  falcon-axi cloud-risk list --filter "severity:'Critical'+status:'Open'"
  falcon-axi cloud-risk list --limit 100
```

## shield list

```text
falcon-axi shield list [--status <status>] [--impact <impact>] [--limit N] [--cursor <token>]

List Falcon Shield SaaS security posture checks. This is not the detection alerts list.
--status   Passed, Failed, Dismissed, Pending, Can't Run, Stale, NA, Not Available (case-insensitive)
--impact   Low, Medium, High (case-insensitive)
--limit    rows in this call (default 20, local cap 100)
--cursor   opaque continuation token from a previous call

Examples:
  falcon-axi shield list --status failed --impact high
  falcon-axi shield list --limit 50

Read-only. Requires SaaS Security:read (Falcon Shield).
```

## shield show

```text
falcon-axi shield show <check id> [--full]

Read one Falcon Shield posture check, including remediation details returned by the API.
Long text is truncated at 800 characters by default; --full returns untruncated text.

Examples:
  falcon-axi shield show <id>
  falcon-axi shield show <id> --full

Read-only. Requires SaaS Security:read (Falcon Shield).
```

## exclusion list

```text
falcon-axi exclusion list --type ml|ioa|sensor-visibility|certificate [--filter <FQL>] [--limit N] [--cursor <token>]

--type       required exclusion inventory
--filter     raw FQL; applied_globally and created_on work for all four types
             ml/sensor-visibility: value; ioa: pattern_id; certificate: name, modified_on
             value/name use : for exact matches and :* for substring globs
             unsupported fields may return zero matches without an error
--limit      rows in this call (default 20, ceiling 500; certificate ceiling 100)
--cursor     opaque continuation token from a previous call

Read-only. Requires IOA Exclusions:read, Sensor Visibility Exclusions:read, or
Machine Learning Exclusions:read for ml and certificate.
Examples:
  falcon-axi exclusion list --type ml
  falcon-axi exclusion list --type ioa --filter "pattern_id:'569'"
```

## exclusion show

```text
falcon-axi exclusion show <id> --type ml|ioa|sensor-visibility|certificate

--type       required; use the same type as the list that returned the id
Reads the full exclusion record with the same read scope as exclusion list.
Examples:
  falcon-axi exclusion show synthetic-exclusion-01 --type ml
  falcon-axi exclusion show synthetic-exclusion-02 --type certificate
```

## quarantine list

```text
falcon-axi quarantine list [--filter <FQL>] [--limit N] [--cursor <token>]

--filter     raw FQL (hostname, sha256, state, paths.path, paths.state)
--limit      rows in this call (default 20, ceiling 500)
--cursor     opaque continuation token from a previous call

Reads file metadata only. Requires Quarantined Files:read.
Examples:
  falcon-axi quarantine list
  falcon-axi quarantine list --filter "hostname:'SYNTHETIC-*'"
```

## quarantine show

```text
falcon-axi quarantine show <id>

Reads the full file metadata, including paths and associated alert/detection ids.
Requires Quarantined Files:read. No release, delete, or other action is performed.
Example: falcon-axi quarantine show synthetic-quarantine-01
```

## firewall rule list

```text
falcon-axi firewall rule list [--filter <FQL>] [--limit N] [--cursor <token>]

--filter  raw FQL; + is AND, comma is OR, values are single-quoted
--limit   rows in this call (default 20, ceiling 5000)
--cursor  opaque continuation token from the previous call
Read-only. Requires Firewall Management:read.
Examples:
  falcon-axi firewall rule list
  falcon-axi firewall rule list --limit 2
```

## firewall rule show

```text
falcon-axi firewall rule show <id> [--full]

Use the opaque id from list output. Long text is truncated to 800 characters.
--full  return untruncated text
Read-only. Requires Firewall Management:read.
Example: falcon-axi firewall rule show <id> --full
```

## firewall group list

```text
falcon-axi firewall group list [--filter <FQL>] [--limit N] [--cursor <token>]

--filter  raw FQL; + is AND, comma is OR, values are single-quoted
--limit   rows in this call (default 20, ceiling 5000)
--cursor  opaque continuation token from the previous call
Read-only. Requires Firewall Management:read.
Examples:
  falcon-axi firewall group list
  falcon-axi firewall group list --limit 2
```

## ioa group list

```text
falcon-axi ioa group list [--filter <FQL>] [--limit N] [--cursor <token>]

--filter  raw FQL; + is AND, comma is OR, values are single-quoted
--limit   rows in this call (default 20, ceiling 500)
--cursor  opaque continuation token from the previous call
Read-only. Requires Custom IOA Rules:read.
Examples:
  falcon-axi ioa group list
  falcon-axi ioa group list --limit 2
```

## correlation-rule list

```text
falcon-axi correlation-rule list [--filter <FQL>] [--limit N] [--cursor <token>]

--filter  raw FQL; + is AND, comma is OR, values are single-quoted
--limit   rows in this call (default 20, ceiling 500)
--cursor  opaque continuation token from the previous call
Read-only. Requires Correlation Rules:read.
Examples:
  falcon-axi correlation-rule list
  falcon-axi correlation-rule list --limit 2
```

## case list

```text
falcon-axi case list [--filter <FQL>] [--limit N] [--cursor <token>]

--filter  raw FQL; + is AND, comma is OR, values are single-quoted
--limit   rows in this call (default 20, ceiling 500)
--cursor  opaque continuation token from the previous call
Read-only. Requires Cases:read.
Examples:
  falcon-axi case list
  falcon-axi case list --limit 2
```

## case show

```text
falcon-axi case show <id> [--full]

Use the opaque id from list output. Long text is truncated to 800 characters.
--full  return untruncated text
Read-only. Requires Cases:read.
Example: falcon-axi case show <id> --full
```

## rtr session list

```text
falcon-axi rtr session list [--filter <FQL>] [--limit N] [--cursor <token>]

--filter  raw FQL; + is AND, comma is OR, values are single-quoted
--limit   rows in this call (default 20, ceiling 5000)
--cursor  opaque continuation token from the previous call
Read-only. Requires Real time response:read.
Examples:
  falcon-axi rtr session list
  falcon-axi rtr session list --limit 2
```

## rtr session show

```text
falcon-axi rtr session show <id> [--full]

Use the opaque id from list output. Long text is truncated to 800 characters.
--full  return untruncated text
Read-only. Requires Real time response:read.
Example: falcon-axi rtr session show <id> --full
```

## rtr audit list

```text
falcon-axi rtr audit list [--filter <FQL>] [--limit N] [--cursor <token>]

--filter  raw FQL; + is AND, comma is OR, values are single-quoted
--limit   rows in this call (default 20, ceiling 1000)
--cursor  opaque continuation token from the previous call
Read-only. Requires Real time response audit:read.
Examples:
  falcon-axi rtr audit list
  falcon-axi rtr audit list --limit 2
```

## rtr run

```text
falcon-axi rtr run <device_id> --command '<complete command>' [--execute --confirm '<device_id>:<complete command>']

Default: local preview, no network request. Requires one 32-hex device id.
Execution needs exact host:command confirmation and is refused when the profile sets rtr.enabled false.
With FALCON_AXI_HOSTED=1 it needs a file profile with rtr.enabled true, and only the read commands are accepted, even to preview.
FALCON_AXI_READ_ONLY always forbids execution; previews remain available.
50-second execution budget; separate 10-second mandatory session deletion budget.
Output caps: 64 KiB and 64 status requests; incomplete/truncated output is explicit.
A durable private redacted journal is mandatory; no offline queue, pulse, or replay.
Falcon rejects a command that the host's platform lacks as Command not found.
Verified on both Windows and Linux: cat, cd, env, filehash, ls, mount, netstat, ps.
Verified on Windows only: eventlog, getsid, ipconfig, reg query.
Verified on Linux only: ifconfig, users.
Accepted on neither Windows nor Linux, because it is a macOS command and macOS was not tested: csrutil.
Read commands use Real time response:read, and eventlog reads only with view or list.
Write commands change the host or its files, and the preview labels them effect: write:
  eventlog backup, eventlog export (Real time response:read)
  responder (Real time response:write): cp, encrypt, get, kill, map, memdump, mkdir, mv, reg delete, reg load, reg set, reg unload, restart, rm, runscript, shutdown, tar, umount, unmap, update history, update install, update list, update query, xmemdump, zip
  admin (Real time response (admin):write): cswindiag, falconscript, put, put-and-run, run
Write commands were not run on a host by falcon-axi.
Falcon decides from the API client's scopes and RTR role, and its refusal is passed on as SCOPE_DENIED.
Outside a hosted run, no rtr setting allows every command above. rtr.enabled true without rtr.commands allows only the read commands. A list narrows it.
help, clear and history exist only in the interactive console.
Read commands refuse shell syntax. Write commands pass it to Falcon as data, for example runscript -Raw.
get uploads the file to the Falcon cloud. falcon-axi does not download it.
Examples:
  falcon-axi rtr run aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa --command ps --profile triage
  falcon-axi rtr run aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa --command ps --profile triage --execute --confirm 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:ps'
  falcon-axi rtr run aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa --command 'kill 4242' --profile triage
```

## raw get

```text
falcon-axi raw get --path <api-path> [--query <key=value&...>] [--query-file <file|->]

Sends one GET to the selected profile's Falcon cloud and prints the status, content type and body as TOON.
The path must be an absolute RFC 3986 path without dot segments, repeated slashes, query or fragment.
Use --query-file for secret query values; --query rejects secret-named keys. The file or stdin (-) must contain a JSON object of strings or string arrays.
One request per invocation, never replayed: no pagination, no continuation cursor, no field selection. Responses are capped at 4 MiB and binary bodies are refused.
Secret values are redacted and every field is kept, including the value beside a key that names a secret.
Examples:
  falcon-axi raw get --path /devices/queries/devices/v1 --query 'limit=5'
  falcon-axi raw get --path /detects/queries/detects/v1 --query 'filter=severity:>50&limit=2'
```

## raw write

```text
falcon-axi raw write --method POST|PUT|PATCH|DELETE --path <api-path> [--query <key=value&...>] [--query-file <file|->] [--body-file <file|->]

Sends one write to the selected profile's Falcon cloud and prints the status, content type and body as TOON.
No preview, confirmation or journal is needed.
writes.allowWrites false, a writes.operations list without "raw-write", or FALCON_AXI_READ_ONLY=1 refuses the request before it is sent.
With FALCON_AXI_HOSTED=1 only FALCON_AXI_READ_ONLY=1 refuses it.
One request, never replayed.
Use --query-file for secret query values; --query rejects secret-named keys. The file or stdin (-) must contain a JSON object of strings or string arrays.
The body is one JSON object or array of at most 1 MiB, from a file or stdin (-), without duplicate members at any depth. Query and body cannot both read stdin.
The same path syntax rules as raw get apply. Falcon authorizes the selected route.
Raw writes read no target state and detect no no-ops; reconcile an unknown outcome in the Falcon console before retrying.
Examples:
  falcon-axi raw write --method PATCH --path /example/entities/thing/v1 --body-file body.json --profile ops
  falcon-axi raw write --method POST --path /identity-protection/combined/graphql/v1 --body-file mutation.json
```

## auth status

```text
falcon-axi auth status

Reports whether a credential resolved, from which channel, and which region it resolved to.
No credential value, bearer token, or tenant CID is ever printed.
```

## profile list

```text
falcon-axi profile list [--config <path>]
Lists profile names without resolving secrets.
Example: falcon-axi profile list
```

## config path

```text
falcon-axi config path [--config <path>]
Reports config and write-journal paths.
Example: falcon-axi config path
```

## scopes

```text
falcon-axi scopes

Prints the command-to-scope matrix for provisioning the API client.
It is local only: it makes no request and needs no credential.
```

## sensor-usage list

```text
falcon-axi sensor-usage list [--filter <FQL>]

Read weekly sensor usage reports. Requires Sensor Usage:read.
--filter     raw FQL; supported fields include event_date and period
Returns all weekly reports supplied by Falcon; no limit, cursor or entity detail endpoint.
Reports retain all metric categories so numeric zero values remain visible.
Examples:
  falcon-axi sensor-usage list --filter "period:'30'"
  falcon-axi sensor-usage list --filter "event_date:'2026-10-11'"
```

## recon-rule list

```text
falcon-axi recon-rule list [--filter <FQL>] [--limit N] [--cursor <token>]

list Recon monitoring rules
--filter     raw FQL; + is AND, `,` is OR, values are single-quoted
--limit      rows in this call (default 20, ceiling 500)
--cursor     opaque continuation token; queries stop at 10000 results
Requires Monitoring rules (Falcon Intelligence Recon):read. Read-only.
Examples:
  falcon-axi recon-rule list --filter "status:'active'"
  falcon-axi recon-rule list --limit 100
```

## recon-rule show

```text
falcon-axi recon-rule show <id> [--full]

Shows the complete record, with strings previewed at 800 characters.
--full       print untruncated content
Requires Monitoring rules (Falcon Intelligence Recon):read. Read-only.
Example: falcon-axi recon-rule show <id> --full
```

## recon-notification list

```text
falcon-axi recon-notification list [--filter <FQL>] [--limit N] [--cursor <token>]

list Recon notifications
--filter     raw FQL; + is AND, `,` is OR, values are single-quoted
--limit      rows in this call (default 20, ceiling 500)
--cursor     opaque continuation token; queries stop at 10000 results
Requires Monitoring rules (Falcon Intelligence Recon):read. Read-only.
Examples:
  falcon-axi recon-notification list --filter "status:'new'"
  falcon-axi recon-notification list --limit 100
```

## recon-notification show

```text
falcon-axi recon-notification show <id> [--full]

Shows the complete record, with strings previewed at 800 characters.
--full       print untruncated content
Requires Monitoring rules (Falcon Intelligence Recon):read. Read-only.
Example: falcon-axi recon-notification show <id> --full
```

## recon-record list

```text
falcon-axi recon-record list [--filter <FQL>] [--limit N] [--cursor <token>]

list Recon exposed-data records
--filter     raw FQL; + is AND, `,` is OR, values are single-quoted
--limit      rows in this call (default 20, ceiling 500)
--cursor     opaque continuation token; queries stop at 10000 results
Requires Monitoring rules (Falcon Intelligence Recon):read. Read-only.
Examples:
  falcon-axi recon-record list --filter "domain:'example.com'"
  falcon-axi recon-record list --limit 100
```

## recon-record show

```text
falcon-axi recon-record show <id> [--full]

Shows the complete record, with strings previewed at 800 characters.
--full       print untruncated content
Requires Monitoring rules (Falcon Intelligence Recon):read. Read-only.
Example: falcon-axi recon-record show <id> --full
```

## setup

```text
falcon-axi setup

Print offline guidance without writing files.

Examples:
  falcon-axi setup
  falcon-axi setup hooks
```

## setup hooks

```text
falcon-axi setup hooks

Install or repair Claude Code, Codex, and OpenCode session integrations.
Requires a durable installation. No network calls or skill installation.

Examples:
  falcon-axi setup hooks
  falcon-axi setup hooks --help
```
