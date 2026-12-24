# rtr run

rtr run                   preview or execute one RTR command on one host

```text
npx -y @knowttl/falcon-axi rtr run <device_id> --command '<complete command>' [--execute --confirm '<device_id>:<complete command>']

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
Write commands were not run on a host by npx -y @knowttl/falcon-axi.
Falcon decides from the API client's scopes and RTR role, and its refusal is passed on as SCOPE_DENIED.
Outside a hosted run, no rtr setting allows every command above. rtr.enabled true without rtr.commands allows only the read commands. A list narrows it.
help, clear and history exist only in the interactive console.
Read commands refuse shell syntax. Write commands pass it to Falcon as data, for example runscript -Raw.
get uploads the file to the Falcon cloud. npx -y @knowttl/falcon-axi does not download it.
Examples:
  npx -y @knowttl/falcon-axi rtr run aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa --command ps --profile triage
  npx -y @knowttl/falcon-axi rtr run aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa --command ps --profile triage --execute --confirm 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:ps'
  npx -y @knowttl/falcon-axi rtr run aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa --command 'kill 4242' --profile triage
```
