import inspectionCommands from "./inspection-commands.json" with { type: "json" };
import searchCommands from "./search-commands.json" with { type: "json" };

export const DESCRIPTION =
  "Read CrowdStrike Falcon from the shell with compact, structured results for agents and the humans running them.";

export interface Command {
  readonly name: string;
  readonly summary: string;
  readonly order: number;
  readonly values: readonly string[];
  readonly booleans: readonly string[];
  readonly operations: readonly string[];
  readonly positional?: string;
  readonly ceiling?: number;
  readonly fields?: readonly string[];
}
const list = ["filter", "limit", "cursor"];
const detection = ["filter", "severity", "status", "product", "since"];
const host = ["filter", "hostname", "platform", "status", "since"];
const declarations: Command[] = [
  {
    name: "setup",
    summary:
      "  setup                     offline installation and credential guidance",
    order: 2800,
    values: [],
    booleans: [],
    operations: [],
  },
  {
    name: "setup hooks",
    summary:
      "  setup hooks               install or repair all three session integrations",
    order: 2900,
    values: [],
    booleans: [],
    operations: [],
  },
  {
    name: "rtr run",
    summary:
      "  rtr run                   preview or execute one RTR command on one host",
    order: 2383,
    values: ["command", "confirm"],
    booleans: ["execute"],
    positional: "device id",
    operations: [
      "RTR_InitSession",
      "RTR_ExecuteCommand",
      "RTR_CheckCommandStatus",
      "RTR_DeleteSession",
      "RTR_ExecuteActiveResponderCommand",
      "RTR_CheckActiveResponderCommandStatus",
      "RTR_ExecuteAdminCommand",
      "RTR_CheckAdminCommandStatus",
    ],
  },
  {
    name: "raw get",
    summary:
      "  raw get                   read one Falcon API path with the selected profile",
    order: 2384,
    values: ["path", "query", "query-file"],
    booleans: [],
    operations: [],
  },
  {
    name: "raw write",
    summary:
      "  raw write                 send one Falcon API write with the selected profile",
    order: 2385,
    values: ["method", "path", "query", "query-file", "body-file"],
    booleans: [],
    operations: [],
  },
  {
    name: "account list",
    order: 700,
    summary:
      "  account list              list Discover accounts observed on endpoints",
    values: ["filter", "limit", "cursor", "max-rows"],
    booleans: ["all"],
    operations: ["query_accounts", "get_accounts"],
    ceiling: 100,
  },
  {
    name: "account show",
    order: 800,
    summary: "  account show <id>         the full detail for one account",
    values: [],
    booleans: [],
    operations: ["get_accounts"],
    positional: "account identifier",
  },
  {
    name: "application list",
    order: 803,
    summary: "  application list          list Discover applications",
    values: ["filter", "limit", "cursor", "fields"],
    booleans: ["full"],
    operations: ["combined_applications"],
    ceiling: 1000,
  },
  {
    name: "asset list",
    order: 801,
    summary:
      "  asset list                list Discover managed and unmanaged assets",
    values: ["filter", "limit", "cursor"],
    booleans: [],
    operations: ["combined_hosts"],
    ceiling: 1000,
  },
  {
    name: "asset show",
    order: 802,
    summary: "  asset show <id>           details for one Discover asset",
    values: [],
    booleans: [],
    operations: ["get_hosts"],
    positional: "asset identifier",
  },
  {
    name: "host-group list",
    order: 2308,
    summary: "  host-group list     list host-group list",
    values: ["filter", "limit", "cursor"],
    booleans: [],
    operations: ["queryCombinedHostGroups"],
    ceiling: 5000,
  },
  {
    name: "host-group members",
    order: 2309,
    summary: "  host-group members <id>     list host-group members",
    values: ["filter", "limit", "cursor"],
    booleans: [],
    operations: ["queryCombinedGroupMembers"],
    ceiling: 5000,
    positional: "host-group identifier",
  },
  {
    name: "identity sensor list",
    order: 2302,
    summary: "  identity sensor list      list Identity Protection sensors",
    values: ["filter", "limit", "cursor"],
    booleans: [],
    operations: ["QuerySensorsByFilter", "GetSensorDetails"],
    ceiling: 200,
  },
  {
    name: "identity sensor aggregate",
    order: 2302.5,
    summary:
      "  identity sensor aggregate aggregate Identity Protection sensors by a field",
    values: ["name", "type", "field", "filter", "size"],
    booleans: [],
    operations: ["GetSensorAggregates"],
  },
  {
    name: "identity rule create",
    order: 2303.75,
    summary:
      "  identity rule create      create one Identity Protection policy rule",
    values: ["body-file", "confirm"],
    booleans: ["execute"],
    operations: ["post_policy_rules"],
  },
  {
    name: "identity rule delete",
    order: 2303.8,
    summary:
      "  identity rule delete <id> delete one Identity Protection policy rule",
    values: ["confirm"],
    booleans: ["execute"],
    operations: ["delete_policy_rules"],
    positional: "rule identifier",
  },
  {
    name: "identity traffic-exclusion remove",
    order: 2303.9,
    summary:
      "  identity traffic-exclusion remove <ips> remove traffic inspection exclusions",
    values: ["confirm"],
    booleans: ["execute"],
    operations: ["api_preempt_proxy_post_graphql"],
    positional: "IP address list",
  },
  {
    name: "identity sensor show",
    order: 2303,
    summary:
      "  identity sensor show <id> one Identity Protection sensor's details",
    values: [],
    booleans: [],
    operations: ["GetSensorDetails"],
    positional: "device identifier",
  },
  {
    name: "iot list",
    order: 804.5,
    summary: "  iot list                  list Discover IoT assets",
    values: ["filter", "limit", "cursor"],
    booleans: [],
    operations: ["query_iot_hostsV2", "get_iot_hosts"],
    ceiling: 100,
  },
  {
    name: "login list",
    order: 804,
    summary:
      "  login list                list Discover-observed logins across assets",
    values: ["filter", "limit", "cursor"],
    booleans: [],
    operations: ["query_logins", "get_logins"],
    ceiling: 100,
  },
  {
    name: "sensor-usage list",
    order: 2701,
    summary: "  sensor-usage list         weekly sensor usage reports",
    values: ["filter"],
    booleans: [],
    operations: ["GetSensorUsageWeekly"],
  },
  {
    name: "cloud-asset list",
    order: 2312,
    summary: "  cloud-asset list              list CSPM cloud assets",
    values: ["filter", "sort", "limit", "cursor"],
    booleans: [],
    operations: [
      "cloud_security_assets_queries",
      "cloud_security_assets_entities_get",
    ],
    ceiling: 1000,
  },
  {
    name: "cloud-asset show",
    order: 2313,
    summary: "  cloud-asset show <id>         inspect one cloud-asset",
    values: [],
    booleans: [],
    operations: ["cloud_security_assets_entities_get"],
    positional: "cloud-asset identifier",
  },
  {
    name: "cloud-risk list",
    order: 2316,
    summary: "  cloud-risk list              list aggregated cloud risks",
    values: ["filter", "sort", "limit", "cursor"],
    booleans: [],
    operations: ["combined_cloud_risks"],
    ceiling: 1000,
  },
  {
    name: "container list",
    order: 1610,
    summary: "  container list            list Kubernetes containers",
    values: ["filter", "limit", "cursor"],
    booleans: [],
    operations: ["ReadContainerCombined"],
    ceiling: 200,
  },
  {
    name: "cve list",
    order: 901,
    summary: "  cve list                  list Falcon Intelligence CVEs",
    values: ["filter", "severity", "since", "limit", "cursor"],
    booleans: [],
    operations: ["QueryVulnerabilities", "GetVulnerabilities"],
    ceiling: 100,
  },
  {
    name: "cve show",
    order: 1000,
    summary:
      "  cve show <CVE-ID>         Falcon Intelligence detail for one CVE",
    values: [],
    booleans: [],
    operations: ["GetVulnerabilities"],
    positional: "CVE identifier",
  },
  {
    name: "image list",
    order: 1611,
    summary: "  image list                list container image assessments",
    values: ["filter", "limit", "cursor"],
    booleans: [],
    operations: ["GetCombinedImages"],
    ceiling: 100,
  },
  {
    name: "image vulnerabilities",
    order: 1612,
    summary: "  image vulnerabilities     list container image vulnerabilities",
    values: ["filter", "limit", "cursor"],
    booleans: [],
    operations: ["ReadCombinedVulnerabilities"],
    ceiling: 100,
  },
  {
    name: "iom list",
    order: 2314,
    summary:
      "  iom list              list cloud Indicators of Misconfiguration",
    values: ["filter", "sort", "limit", "cursor"],
    booleans: [],
    operations: [
      "cspm_evaluations_iom_queries",
      "cspm_evaluations_iom_entities",
    ],
    ceiling: 1000,
  },
  {
    name: "iom show",
    order: 2315,
    summary: "  iom show <id>         inspect one iom",
    values: [],
    booleans: [],
    operations: ["cspm_evaluations_iom_entities"],
    positional: "iom identifier",
  },
  {
    name: "serverless list",
    order: 1613,
    summary: "  serverless list           read serverless vulnerability SARIF",
    values: ["filter", "limit", "cursor"],
    booleans: [],
    operations: ["GetCombinedVulnerabilitiesSARIF"],
    ceiling: 100,
  },
  {
    name: "shield list",
    order: 2320,
    summary: "  shield list               list SaaS security posture checks",
    values: ["status", "impact", "limit", "cursor"],
    booleans: [],
    operations: ["GetSecurityChecksV3"],
    ceiling: 100,
  },
  {
    name: "shield show",
    order: 2321,
    summary:
      "  shield show <id>          detail for one SaaS security posture check",
    values: [],
    booleans: ["full"],
    operations: ["GetSecurityChecksV3"],
    positional: "Shield check identifier",
  },
  {
    name: "vuln list",
    order: 900,
    summary:
      "  vuln list                 list Spotlight vulnerabilities; a filter is required",
    values: [
      "filter",
      "host",
      "severity",
      "status",
      "since",
      "limit",
      "cursor",
      "fields",
      "max-rows",
    ],
    booleans: ["all"],
    operations: ["combinedQueryVulnerabilities"],
    ceiling: 5000,
    fields: [
      "description",
      "base_score",
      "exprt_rating",
      "status",
      "created",
      "updated",
      "product",
      "remediation",
      "platform",
      "os",
      "local_ip",
    ],
  },
  {
    name: "vuln show",
    order: 805,
    summary:
      "  vuln show <id>            details for one Spotlight vulnerability record",
    values: [],
    booleans: [],
    operations: ["getVulnerabilities"],
    positional: "vulnerability identifier",
  },
  {
    name: "auth status",
    summary:
      "  auth status               whether a credential resolved, and where to",
    order: 2400,
    values: [],
    booleans: [],
    operations: [],
  },
  {
    name: "config path",
    summary: "  config path               config and write-journal paths",
    order: 2600,
    values: [],
    booleans: [],
    operations: [],
  },
  {
    name: "profile list",
    summary:
      "  profile list              configured profile names, without reading secrets",
    order: 2500,
    values: [],
    booleans: [],
    operations: [],
  },
  {
    name: "scopes",
    summary:
      "  scopes                    the command-to-scope matrix, with no request made",
    order: 2700,
    values: [],
    booleans: [],
    operations: [],
  },
  {
    name: "detection list",
    summary:
      "  detection list            list detections from the Falcon Alerts collection",
    order: 200,
    fields: [
      "id",
      "severity",
      "tactic",
      "hostname",
      "status",
      "technique",
      "created_timestamp",
    ],
    values: [...detection, "limit", "cursor", "max-rows", "fields"],
    booleans: ["all"],
    ceiling: 10000,
    operations: ["GetQueriesAlertsV2", "PostEntitiesAlertsV2"],
  },
  {
    name: "detection summary",
    summary: "  detection summary         counts of detections by severity",
    order: 100,
    values: detection,
    booleans: [],
    operations: ["PostAggregatesAlertsV2"],
  },
  {
    name: "detection show",
    summary: "  detection show <id>       the full detail for one detection",
    order: 300,
    values: [],
    booleans: ["full"],
    positional: "detection identifier",
    operations: ["PostEntitiesAlertsV2"],
  },
  {
    name: "detection process",
    summary:
      "  detection process <id>    process lineage recorded on one detection",
    order: 350,
    values: [],
    booleans: ["full"],
    positional: "detection identifier",
    operations: ["PostEntitiesAlertsV2"],
  },
  {
    name: "host list",
    summary:
      "  host list                 list hosts from the Falcon Hosts collection",
    order: 400,
    fields: [
      "device_id",
      "hostname",
      "platform",
      "last_seen",
      "os_version",
      "agent_version",
      "status",
      "first_seen",
      "machine_domain",
      "local_ip",
      "external_ip",
      "product_type_desc",
      "mac_address",
    ],
    values: [...host, "limit", "cursor", "max-rows", "fields"],
    booleans: ["all"],
    ceiling: 5000,
    operations: ["QueryDevicesByFilter", "PostDeviceDetailsV2"],
  },
  {
    name: "host show",
    summary: "  host show <device id>     the full detail for one host",
    order: 500,
    values: [],
    booleans: [],
    positional: "device identifier",
    operations: ["PostDeviceDetailsV2"],
  },
  {
    name: "host logins",
    summary:
      "  host logins <device id>   recent interactive logins on one host",
    order: 600,
    values: ["hostname", "since", "limit"],
    booleans: [],
    positional: "device identifier",
    ceiling: 100,
    operations: ["QueryDeviceLoginHistoryV2", "QueryDevicesByFilter"],
  },
  {
    name: "host network",
    summary:
      "  host network <device id>  IP and MAC address history for one host",
    order: 601,
    values: ["hostname"],
    booleans: [],
    positional: "device identifier",
    operations: ["QueryGetNetworkAddressHistoryV1", "QueryDevicesByFilter"],
  },
  {
    name: "ioc list",
    summary: "  ioc list                  list custom indicators",
    order: 2304,
    values: list,
    booleans: [],
    ceiling: 500,
    operations: ["indicator_search_v1", "indicator_get_v1"],
  },
  {
    name: "ioc show",
    summary: "  ioc show <id>             read one custom indicator",
    order: 2305,
    values: [],
    booleans: [],
    positional: "IOC identifier",
    operations: ["indicator_get_v1"],
  },
  {
    name: "ioc hosts",
    summary: "  ioc hosts <type:value>  list observed hosts for a custom IOC",
    order: 2306,
    values: ["limit", "cursor"],
    booleans: [],
    positional: "indicator type:value",
    ceiling: 100,
    operations: ["DevicesRanOn"],
  },
  {
    name: "ioc processes",
    summary:
      "  ioc processes <type:value>  list observed processes for a custom IOC",
    order: 2307,
    values: ["host", "limit", "cursor"],
    booleans: [],
    positional: "indicator type:value",
    ceiling: 100,
    operations: ["ProcessesRanOn"],
  },
  {
    name: "file-change list",
    summary: "  file-change list              list FileVantage change history",
    order: 2307.81,
    values: list,
    booleans: [],
    ceiling: 5000,
    operations: ["highVolumeQueryChanges", "getChanges"],
  },
  {
    name: "file-change show",
    summary: "  file-change show <id>         inspect one FileVantage change",
    order: 2307.82,
    values: [],
    booleans: [],
    positional: "file change identifier",
    operations: ["getChanges"],
  },
  {
    name: "process show",
    summary: "  process show <pid-id>     read one observed process",
    order: 2307.5,
    values: [],
    booleans: ["full"],
    positional: "process identifier",
    operations: ["entities_processes"],
  },
  {
    name: "process tree",
    summary:
      "  process tree <pid-id>     process, up to five ancestors, and one child level",
    order: 2307.6,
    values: ["cursor"],
    booleans: ["full"],
    positional: "process graph identifier",
    operations: ["combined_summary_get", "combined_edges_get"],
  },
  {
    name: "rtr session list",
    summary: "  rtr session list           read sessions",
    order: 2380,
    values: list,
    booleans: [],
    ceiling: 5000,
    operations: ["RTR_ListAllSessions", "RTR_ListSessions"],
  },
  {
    name: "rtr session show",
    summary: "  rtr session show <id>      read one record",
    order: 2381,
    values: [],
    booleans: ["full"],
    positional: "identifier",
    operations: ["RTR_ListSessions"],
  },
  {
    name: "rtr audit list",
    summary: "  rtr audit list             read audit_sessions",
    order: 2382,
    values: list,
    booleans: [],
    ceiling: 1000,
    operations: ["RTRAuditSessions"],
  },
];
export const commands: readonly Command[] = [
  ...declarations,
  ...inspectionCommands,
  ...searchCommands,
].sort((a, b) => a.order - b.order);
export const valueFlags: readonly string[] = [
  "--config",
  "--profile",
  "--region",
  "--member-cid",
];
export const boolFlags: readonly string[] = [
  "--help",
  "--allow-unknown-origin",
  "--no-member-cid",
];
export const commandNames = commands.map((command) => command.name);

// Recovery guidance for an identifier or collection that Falcon did not find.
// Commands whose list needs a selector the failed command may not carry point
// to that list's help instead of an invalid invocation.
export const recoveryHelp = (
  name: string,
  flags: ReadonlyMap<string, string>,
  kind?: string,
): string => {
  if (name.startsWith("process "))
    return "Run `falcon-axi ioc processes <type:value> --host <device_id>` to find process identifiers";
  if (name === "malquery search")
    return "Run `falcon-axi malquery search --help` for the supported literal pattern grammar";
  if (name === "malquery status")
    return "Run `falcon-axi malquery search --help` to start a search and obtain a request identifier";
  if (name === "malquery show")
    return "Run `falcon-axi malquery show --help` for the SHA-256 argument it expects";
  if (name === "identity traffic-exclusion remove")
    return "Run `falcon-axi identity traffic-exclusion remove --help` for the IP address list format";
  const words = name.split(" ");
  const collection =
    name === "rtr run"
      ? "host list"
      : words.at(-1) === "list"
        ? name
        : words.length === 3
          ? `${words[0]} ${words[1]} list`
          : `${words[0]} list`;
  const selector = (
    { exclusion: "type", policy: "type", "data-policy": "platform" } as Record<
      string,
      string
    >
  )[words[0]!];
  const value = selector ? flags.get(`--${selector}`) : undefined;
  const command =
    value !== undefined && /^[A-Za-z0-9_-]+$/.test(value)
      ? `${collection} --${selector} ${value}`
      : selector || ["sandbox", "serverless", "vuln"].includes(words[0]!)
        ? `${collection} --help`
        : collection;
  return `Run \`falcon-axi ${command}\` to ${command.endsWith(" --help") ? "see the selectors it requires" : kind === "policy" ? "find policy ids" : `see current ${kind ? `${kind} ` : ""}identifiers`}`;
};
for (const flag of [
  ...valueFlags,
  ...boolFlags,
  ...commands.flatMap((command) => [...command.values, ...command.booleans]),
])
  if (/(secret|password|token|key|passphrase)/i.test(flag))
    throw new Error(`secret-shaped flag ${flag} is forbidden`);
