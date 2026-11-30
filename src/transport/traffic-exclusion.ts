import { CliError, object } from "../core.js";

export const TRAFFIC_EXCLUSION_REMOVE =
  "mutation RemoveTrafficInspectionExclusions($input: IpList!) {\n  removeFromTrafficInspectionExclusionList(input: $input) {\n    __typename\n  }\n}";
export const TRAFFIC_EXCLUSION_STATUS =
  "query TrafficInspectionExclusions {\n  trafficInspectionExclusionListStatus {\n    ip\n    status\n    protocol\n    port\n  }\n}";
export const TRAFFIC_EXCLUSION_LIMIT = 100;

const octet = "(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])";
const ipv4 = new RegExp(`^${octet}(?:\\.${octet}){3}$`);

export function trafficExclusionIpKey(value: string): string | undefined {
  if (ipv4.test(value)) return value;
  if (!value.includes(":") || !/^[0-9A-Fa-f:.]{2,45}$/.test(value))
    return undefined;
  try {
    return new URL(`http://[${value}]/`).hostname;
  } catch {
    return undefined;
  }
}

const invalid = (message: string): never => {
  throw new CliError("VALIDATION_ERROR", message, [
    "Pass one IPv4 or IPv6 address, or several separated by commas, for example 192.0.2.10,192.0.2.11",
    `At most ${TRAFFIC_EXCLUSION_LIMIT} distinct addresses, with no ranges, ports, or spaces`,
  ]);
};

export function trafficExclusionIps(value: unknown): string[] {
  if (typeof value !== "string" || !value)
    invalid("the IP address list is empty");
  const ips = (value as string).split(",");
  if (ips.length > TRAFFIC_EXCLUSION_LIMIT)
    invalid(
      `at most ${TRAFFIC_EXCLUSION_LIMIT} addresses can be removed at once`,
    );
  const keys = ips.map(trafficExclusionIpKey);
  if (keys.includes(undefined))
    invalid("each entry must be one IPv4 or IPv6 address");
  if (new Set(keys).size !== keys.length)
    invalid("the IP address list repeats an address");
  return ips;
}

export function trafficExclusionRemoveBody(ipList: unknown): {
  query: string;
  variables: { input: { ipList: string[] } };
} {
  if (
    !Array.isArray(ipList) ||
    ipList.some((ip) => typeof ip !== "string" || ip.includes(","))
  )
    invalid("the IP address list is malformed");
  return {
    query: TRAFFIC_EXCLUSION_REMOVE,
    variables: {
      input: { ipList: trafficExclusionIps((ipList as string[]).join(",")) },
    },
  };
}

export function trafficExclusionRemoveAccepted(
  body: unknown,
  text: string,
): boolean {
  if (!object(body) || !object(body.variables) || !object(body.variables.input))
    return false;
  return (
    JSON.stringify(trafficExclusionRemoveBody(body.variables.input.ipList)) ===
    text
  );
}
