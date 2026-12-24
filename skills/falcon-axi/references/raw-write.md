# raw write

raw write                 send one Falcon API write with the selected profile

```text
npx -y @knowttl/falcon-axi raw write --method POST|PUT|PATCH|DELETE --path <api-path> [--query <key=value&...>] [--query-file <file|->] [--body-file <file|->]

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
  npx -y @knowttl/falcon-axi raw write --method PATCH --path /example/entities/thing/v1 --body-file body.json --profile ops
  npx -y @knowttl/falcon-axi raw write --method POST --path /identity-protection/combined/graphql/v1 --body-file mutation.json
```
