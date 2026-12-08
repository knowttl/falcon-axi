# Agent instructions

Follow the bstack Non-negotiables in /bstack-mode.
Read the canonical test-quality rules in the verification skill.
Run `pnpm run verify` before pushing; `pnpm run test:selective` runs the same offline command.
Read docs/agent-notes.md for architecture, sharp edges, credential rules and the AXI standard.
Read docs/design/v1.md before adding or changing any command surface, and update it in the same change.
Read docs/design/v1-typescript.md before changing implementation structure; v1.md still owns behavior.
docs/commands.md is generated and lists the shipped commands; no help text or skill may name an unshipped command.
Regenerate generated docs and skills/falcon-axi with `pnpm run generate`; never hand-edit them.
Read-only is semantic: neither the HTTP verb nor the scope name proves an operation safe.
A new endpoint needs two citations recorded in the operation registry (docs/design/v1.md section 2.2).
A new write command needs its operation evidenced and its own review.
Never loosen `runGatedWrite` to change passthrough behavior.
Secrets reach the CLI through the environment or a SecretRef, never argv.
Redact `access_token`, `client_id`, `client_secret`, `member_cid`, `token`, `Authorization`, `cid` and `#repo.cid` on stdout and stderr.
Never commit a credential, CID, token, captured live data or personal data, including in fixtures.
Changing golden output is a deliberate behavior change argued in the design first; never regenerate it to hide a failure.
