# SSH Gateway MCP

A self-hosted, multi-agent SSH access gateway with per-host SSH identities, time-limited grants, human approvals, and an MCP interface.

> **Status:** Initial planning. No functional SSH gateway has been implemented yet.

## Goals

- Multiple hosts, multiple SSH users per host.
- Separate API credentials and permissions for each agent.
- A management UI for enabling/disabling hosts and SSH identities.
- Short-lived identity leases, with independent per-command grants.
- Deny-by-default, deterministic command policy rules, human approvals, and optional AI-assisted risk assessments.
- Streamable HTTP MCP; single-binary Go deployment with embedded UI and SQLite.
- Auditable command requests, approvals and execution outcomes.

## Security invariants

1. **All content in this repository is public.** Never commit real server names, DNS domains, addresses, subnets, usernames associated with private infrastructure, API keys, credentials, certificates, SSH keys, inventory exports, logs, or other private infrastructure data. Examples must use fictional names and documentation-only IP addresses.
2. Agents cannot modify policy, issue their own approvals, or elevate their own privileges.
3. AI review cannot bypass a deterministic denial or grant a missing host/user permission.
4. SSH host keys must be verified; do not use permissive host-key callbacks.
5. Access revocation must invalidate pending grants and block new commands; active sessions require termination and remote-process cleanup semantics.
6. Approval grants must be scoped to agent, host, SSH user, command identity, and an expiration time.
7. Commands involving shell interpreters, pipelines, redirects, expansion, or other ambiguous side effects must not be automatically approved solely by simplistic string matching.
8. Secrets belong in runtime-only secure storage, not Git, examples, CI logs, or MCP model context.

## Planned milestones

- **v0.1:** Core Go service, persistence, authentication, identities, ACLs, and SSH execution.
- **v0.2:** Embedded management UI, enable/disable controls, short-lived leases, and revocation.
- **v0.3:** Command classification, approval queue, human approvals, and auditing.
- **v0.4:** Optional lightweight OpenAI-compatible AI reviewer that is subordinate to policy.
- **v0.5:** Background jobs, batch commands, and notifications.
- **v1.0:** Hardening, tests, container release, and operator documentation.

See [SECURITY.md](SECURITY.md) (to be added) for secure deployment and disclosure guidance.
