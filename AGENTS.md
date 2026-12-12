# Agent instructions — SSH Gateway

The primary product is a **Web SSH host manager**, with MCP as an optional agent interface. Do not center architecture, naming or UI on MCP alone.

This repository is **PUBLIC** and must remain safe to publish, fork, clone, and index.

## Mandatory publish gate

Before every commit, PR, issue, release, or documentation update:

- Do not include real homelab topology, hostnames, internal/public infrastructure DNS names, real IP addresses, private subnets, identities, usernames tied to private infrastructure, hardware inventories, certificates, credentials, SSH keys, API tokens, server logs, internal URLs, or snippets from private repositories.
- Use placeholder identities (e.g. `example-host`, `operator`) and reserved example domains (`example.com`) and documentation networks (e.g. `192.0.2.10`).
- Never copy live configuration, issue text, or troubleshooting logs from private infrastructure into this repository.
- Keep real hosts, credentials, policies, audit records and deployment-specific settings in private external runtime storage; treat screenshots and test fixtures as publishable content and sanitize them too.
- Run a secret scanner and manually inspect each diff. A clean automated scan does **not** prove that operational data has been removed.
- If there is any doubt, **do not publish**; ask for review.

## Design constraints

- Deny by default; all remote command execution is authenticated and authorized.
- Identity is scoped by agent, target host, and SSH principal.
- Root access requires an explicit time-limited lease and still goes through per-command policy.
- Policy hard denials take precedence over the AI reviewer. The reviewer must never elevate permissions or approve its own request.
- Human approval requires a distinct authenticated human principal.
- Every approval is bound to the exact command invocation, principal, destination, scope, and expiration; invalidate on revocation.
- No `InsecureIgnoreHostKey` or equivalent production bypasses.
- Fail closed if approval providers, auth services, or storage are unavailable.
- Add tests for bypasses, prompt injection in output, revocation, concurrency, and permission boundaries.

## Workflow

Prefer PRs for meaningful changes; run formatting, tests and security checks before merge. Document the changes and remaining security limitations accurately. Never claim a security control exists until it is implemented and tested.
