# identity traffic-exclusion remove

identity traffic-exclusion remove <ips> remove traffic inspection exclusions

```text
npx -y @knowttl/falcon-axi identity traffic-exclusion remove <ip[,ip...]> [--execute --confirm '<confirm>']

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
  npx -y @knowttl/falcon-axi identity traffic-exclusion remove 192.0.2.10,192.0.2.11 --profile ops
  npx -y @knowttl/falcon-axi identity traffic-exclusion remove 192.0.2.10,192.0.2.11 --profile ops --execute --confirm '<confirm>'
```
