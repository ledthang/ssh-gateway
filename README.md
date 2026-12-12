# SSH Gateway

A self-hosted **web-based SSH host manager and command console**, designed as a lightweight browser-first alternative to the host-management workflow of MobaXterm. **MCP is an optional agent integration, not the primary product.**

> **Status: experimental.** The Web UI currently provides command-by-command SSH execution and host/identity management, **not** a full interactive PTY terminal. Do not expose to the public internet or use for privileged production access before independent security review.

## Product direction

| Capability | Status |
| --- | --- |
| Multi-host inventory and multiple SSH users per host | Available |
| Enable/disable hosts and identities | Available |
| Browser command console with stdout/stderr and job cancellation | Initial implementation |
| SSH host key verification | Available |
| Persistent interactive Web terminal (PTY, resize, Ctrl-C) | Planned |
| Multiple terminal tabs and sessions | Planned |
| SFTP file browser and transfer | Planned |
| SSH jump hosts, port forwarding | Planned |
| Human identity and RBAC for Web UI | Planned |
| MCP access for AI agents, with per-agent keys and approval | Optional feature available |

**Security model:** Web administration and human console use a dedicated administrator token. MCP agents use different API keys, ACLs, temporary leases and command approvals. Agent API keys cannot invoke the Web console API.

## Features currently implemented

- Node.js 22 server with built-in SQLite (experimental Node API), no npm runtime dependencies.
- Stateless Streamable HTTP JSON-RPC MCP endpoint at `/mcp` with per-agent bearer API keys.
- Hosts, SSH identities, agent API tokens, agent-to-identity grants, temporary leases (1–240 minutes), and per-agent API key rotation.
- A built-in Web UI to enable/disable hosts, users and agents, manage leases and review commands; approve one command or the same exact command for a short TTL.
- Deterministic allow-list for a few strictly bounded read-only commands. All root commands, mutations and unrecognized commands require human approval.
- SSH via system OpenSSH client with host key verification and independently configured key file per identity.
- Bounded prototype execution queue (4 concurrent SSH processes, up to 50 outstanding requests per agent, 60 requests per rolling minute), output truncation, 30-second command timeout, expiration of pending approvals, agent/admin cancellation, SQLite audit trail.
- Unit tests, security guardrail checks, and a GitHub Actions OpenSSH integration test using an ephemeral test account.

## Quick start (development only)

Requires **Node.js 22.13+** and the `ssh` executable. The SQLite binding in Node 22 may print an experimental warning.

```sh
export ADMIN_TOKEN="$(openssl rand -hex 32)"
export DATA_DIR="./data"
export SSH_KNOWN_HOSTS="/absolute/path/to/known_hosts"
npm start
```

Open `http://127.0.0.1:3000` and paste the admin token into the UI. The application binds to loopback by default. **Do not expose this bare HTTP listener to the internet.** For a multi-user deployment, add a TLS reverse proxy with appropriate access controls.

When registering an identity, specify the absolute path to an OpenSSH private key that is already securely mounted **outside the repository**. Host key pinning is mandatory. Creation does not automatically enable the host or identity.

### Docker Compose (experimental)

Keep credentials in a directory **outside the Git checkout**, with file permissions limited to the gateway container user. The directory should contain the pinned `known_hosts` file plus per-identity private SSH keys.

```sh
export ADMIN_TOKEN="$(openssl rand -hex 32)"
export SSH_SECRETS_DIR="/absolute/private/path/to/ssh-secrets"
docker compose -f compose.example.yml up -d --build
```

The example binds the gateway only to `127.0.0.1:3000`, uses a named data volume and mounts SSH credentials read-only. `ssh` keys must be readable by the unprivileged container process. Never commit or copy the secrets directory into the repository.

### End-to-end access setup

1. Create a disabled host and disabled SSH identity.
2. Create an agent, then save its returned API key securely — it is shown only once.
3. Enable the host and identity in the UI.
4. Create an explicit `agent_id × identity_id` grant.
5. Issue a time-limited lease. Even an enabled grant is insufficient without a live lease.
6. Configure the MCP client with `Authorization: Bearer <agent-key>` and `http://127.0.0.1:3000/mcp`.
7. Agent calls `list_hosts`, then `execute`. Requests requiring human approval appear in the UI. Agent checks results with `get_job`. Human approvals can be one-shot or grant the **exact same command** for up to 15 minutes, capped by the **original identity lease expiry**. Each command request is pinned to one specific lease; approval cannot be reused after that lease is revoked or expires, even if another lease for the same agent and SSH identity is later created. Revoking one lease does not revoke another agent or SSH user account's access.

**Rotate compromised agent credentials:** Use the **Rotate key** action beside the agent in the management UI (or authenticated `POST /api/agents/rotate` with `{"id":AGENT_ID}`). The new key is shown once and replaces the old bearer token immediately. Rotation revokes the agent's leases and cached command approvals, denies its queued approval requests, and initiates cancellation of its running local SSH processes. Other agents are unaffected; the rotated agent's ACL grant configuration is preserved but requires a newly issued lease. Rotation **does not guarantee termination of detached processes on remote hosts**.

The administrator's `ADMIN_TOKEN` **must never** be supplied to an agent or MCP client.

### MCP methods and tools

Supported JSON-RPC methods: `initialize`, `ping`, `tools/list`, `tools/call`, `notifications/initialized`. Tools: `list_hosts`, `get_access_status`, `execute`, `execute_batch`, `cancel_job`, `get_job`, `get_approval_status`.

Example of a tool invocation:

```sh
curl -fsS http://127.0.0.1:3000/mcp \
  -H "Authorization: Bearer $AGENT_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_hosts","arguments":{}}}'
```

### Test

```sh
npm test
npm run check
```

### Optional AI reviewer (experimental)

Set `AI_REVIEW_URL` to an OpenAI-compatible chat completions URL, `AI_REVIEW_MODEL` to the model ID, and optionally `AI_REVIEW_KEY` as an environment secret. The gateway never allows the model to expand permissions, grant SSH leases, or approve root commands. Only exact pre-approved read-only command **shapes** are eligible for model-assisted auto-approval; all other commands go to human approval. Missing endpoint, invalid JSON, errors, or timeout fail closed into the human-review queue. The model receives the candidate command and SSH username, not secrets or host address. Do not connect an endpoint you do not trust with command metadata.

## Security limitations — must resolve before production

- Optional bounded AI reviewer supports only a narrow, deterministic non-root read-only command subset. It is **not** a general-purpose shell safety checker. AI is disabled unless configured, and any model uncertainty falls back to human review. Root commands always require human approval. Independent adversarial testing is still required.
- SSH commands execute remotely through the user's shell. Human-approved commands can have arbitrary side effects. Never treat shell command text as a sandbox.
- Local SSH process cancellation sends SIGKILL to a dedicated local process group; cancellation of remote command descendants is still **best effort**. A detached or daemonized process on a remote host may survive. On process restart, all previously queued/running/cancelling jobs are marked `interrupted`, never replayed automatically. `interrupted` means the remote side effect is **unknown**, not that the remote command was safely stopped. Agents must reconcile remote state before resubmitting potentially mutating commands.
- During cancellation, an active job enters `cancelling` and becomes `cancelled` only when the local SSH process finishes. API `/api/jobs/cancel` allows an administrator to cancel; MCP `cancel_job` is only permitted for the submitting agent. Timeouts become `timed_out` after local SSH termination. None of these terminal states prove remote process-tree termination.
- Single administrator bearer token has no separate admin accounts, CSRF-aware cookie login, recovery workflow, or built-in MFA.
- Current audit trail records events but does not provide tamper evidence, retention policies or centralized export.
- No production-grade distributed job scheduler, persistent per-agent rate limiting, command policy versioning, key rotation UI or encrypted secret store. Current concurrency and queue-size limits are fixed and process-local.
- `execute_batch` issues independent command requests, **not an atomic transaction**.
- Container image has no installed credentials; mount the SSH private key and known_hosts from outside this public repository.
- Authorization and approval code needs independent security review before being given privileged accounts.

## Roadmap

See [issues](https://github.com/ledthang/ssh-gateway-mcp/issues) for planned security and operational work. Preserve the invariants in [AGENTS.md](AGENTS.md) and [SECURITY.md](SECURITY.md).

## Public repository policy

**Everything in this repository is public.** Never add real infrastructure hostnames, network addresses, domains, topologies, SSH identities, credentials, tokens, inventory, logs or other private details. Use fictional examples and documentation-only IP ranges.

## License

No license has been selected yet. Copyright remains with the respective contributors.
## Features currently implemented

- Node.js 22 server with built-in SQLite (experimental Node API), no npm runtime dependencies.
- Optional stateless Streamable HTTP JSON-RPC MCP endpoint at `/mcp` with per-agent bearer API keys.
- Hosts, SSH identities, agent API tokens, agent-to-identity grants, temporary leases (1–240 minutes), and per-agent API key rotation.
- A Web UI with host inventory, browser SSH command console, stdout/stderr, exit codes and cancellation, plus management of agent permissions, temporary leases and approvals.
- Deterministic allow-list for a few strictly bounded read-only commands. All root commands, mutations and unrecognized commands require human approval.
- SSH via system OpenSSH client with host key verification and independently configured key file per identity.
- Bounded prototype execution queue (4 concurrent SSH processes, up to 50 outstanding requests per agent, 60 requests per rolling minute), output truncation, 30-second command timeout, expiration of pending approvals, agent/admin cancellation, SQLite audit trail.
- Unit tests, security guardrail checks, and a GitHub Actions OpenSSH integration test using an ephemeral test account.

## Quick start (development only)

Requires **Node.js 22.13+** and the `ssh` executable. The SQLite binding in Node 22 may print an experimental warning.

```sh
export ADMIN_TOKEN="$(openssl rand -hex 32)"
export DATA_DIR="./data"
export SSH_KNOWN_HOSTS="/absolute/path/to/known_hosts"
npm start
```

Open `http://127.0.0.1:3000`, paste the admin token, select an enabled host and SSH identity, then run commands in the **SSH Command Console**. Each command starts a new non-interactive SSH execution; this is not yet a persistent shell/PTY. The application binds to loopback by default. **Do not expose this bare HTTP listener to the internet.** For a multi-user deployment, add a TLS reverse proxy with appropriate access controls.

When registering an identity, specify the absolute path to an OpenSSH private key that is already securely mounted **outside the repository**. Host key pinning is mandatory. Creation does not automatically enable the host or identity.

### Docker Compose (experimental)

Keep credentials in a directory **outside the Git checkout**, with file permissions limited to the gateway container user. The directory should contain the pinned `known_hosts` file plus per-identity private SSH keys.

```sh
export ADMIN_TOKEN="$(openssl rand -hex 32)"
export SSH_SECRETS_DIR="/absolute/private/path/to/ssh-secrets"
docker compose -f compose.example.yml up -d --build
```

The example binds the gateway only to `127.0.0.1:3000`, uses a named data volume and mounts SSH credentials read-only. `ssh` keys must be readable by the unprivileged container process. Never commit or copy the secrets directory into the repository.

### End-to-end access setup

1. Create a disabled host and disabled SSH identity.
2. Create an agent, then save its returned API key securely — it is shown only once.
3. Enable the host and identity in the UI.
4. Create an explicit `agent_id × identity_id` grant.
5. Issue a time-limited lease. Even an enabled grant is insufficient without a live lease.
6. Configure the MCP client with `Authorization: Bearer <agent-key>` and `http://127.0.0.1:3000/mcp`.
7. Agent calls `list_hosts`, then `execute`. Requests requiring human approval appear in the UI. Agent checks results with `get_job`. Human approvals can be one-shot or grant the **exact same command** for up to 15 minutes, capped by the **original identity lease expiry**. Each command request is pinned to one specific lease; approval cannot be reused after that lease is revoked or expires, even if another lease for the same agent and SSH identity is later created. Revoking one lease does not revoke another agent or SSH user account's access.

**Rotate compromised agent credentials:** Use the **Rotate key** action beside the agent in the management UI (or authenticated `POST /api/agents/rotate` with `{"id":AGENT_ID}`). The new key is shown once and replaces the old bearer token immediately. Rotation revokes the agent's leases and cached command approvals, denies its queued approval requests, and initiates cancellation of its running local SSH processes. Other agents are unaffected; the rotated agent's ACL grant configuration is preserved but requires a newly issued lease. Rotation **does not guarantee termination of detached processes on remote hosts**.

The administrator's `ADMIN_TOKEN` **must never** be supplied to an agent or MCP client.

### Optional MCP methods and tools

Supported JSON-RPC methods: `initialize`, `ping`, `tools/list`, `tools/call`, `notifications/initialized`. Tools: `list_hosts`, `get_access_status`, `execute`, `execute_batch`, `cancel_job`, `get_job`, `get_approval_status`.

Example of a tool invocation:

```sh
curl -fsS http://127.0.0.1:3000/mcp \
  -H "Authorization: Bearer $AGENT_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_hosts","arguments":{}}}'
```

### Test

```sh
npm test
npm run check
```

### Optional AI reviewer (experimental)

Set `AI_REVIEW_URL` to an OpenAI-compatible chat completions URL, `AI_REVIEW_MODEL` to the model ID, and optionally `AI_REVIEW_KEY` as an environment secret. The gateway never allows the model to expand permissions, grant SSH leases, or approve root commands. Only exact pre-approved read-only command **shapes** are eligible for model-assisted auto-approval; all other commands go to human approval. Missing endpoint, invalid JSON, errors, or timeout fail closed into the human-review queue. The model receives the candidate command and SSH username, not secrets or host address. Do not connect an endpoint you do not trust with command metadata.

## Security limitations — must resolve before production

- Optional bounded AI reviewer supports only a narrow, deterministic non-root read-only command subset. It is **not** a general-purpose shell safety checker. AI is disabled unless configured, and any model uncertainty falls back to human review. Root commands always require human approval. Independent adversarial testing is still required.
- SSH commands execute remotely through the user's shell. Human-approved commands can have arbitrary side effects. Never treat shell command text as a sandbox.
- Local SSH process cancellation sends SIGKILL to a dedicated local process group; cancellation of remote command descendants is still **best effort**. A detached or daemonized process on a remote host may survive. On process restart, all previously queued/running/cancelling jobs are marked `interrupted`, never replayed automatically. `interrupted` means the remote side effect is **unknown**, not that the remote command was safely stopped. Agents must reconcile remote state before resubmitting potentially mutating commands.
- During cancellation, an active job enters `cancelling` and becomes `cancelled` only when the local SSH process finishes. API `/api/jobs/cancel` allows an administrator to cancel; MCP `cancel_job` is only permitted for the submitting agent. Timeouts become `timed_out` after local SSH termination. None of these terminal states prove remote process-tree termination.
- Single administrator bearer token has no separate admin accounts, CSRF-aware cookie login, recovery workflow, or built-in MFA.
- Current audit trail records events but does not provide tamper evidence, retention policies or centralized export.
- No interactive PTY/SFTP/port forwarding yet. No production-grade distributed job scheduler, persistent per-agent rate limiting, command policy versioning, key rotation UI or encrypted secret store. Current concurrency and queue-size limits are fixed and process-local.
- `execute_batch` issues independent command requests, **not an atomic transaction**.
- Container image has no installed credentials; mount the SSH private key and known_hosts from outside this public repository.
- Authorization and approval code needs independent security review before being given privileged accounts.

## Roadmap

See [issues](https://github.com/ledthang/ssh-gateway/issues) for planned security and operational work. Preserve the invariants in [AGENTS.md](AGENTS.md) and [SECURITY.md](SECURITY.md).

## Public repository policy

**Everything in this repository is public.** Never add real infrastructure hostnames, network addresses, domains, topologies, SSH identities, credentials, tokens, inventory, logs or other private details. Use fictional examples and documentation-only IP ranges.

## License

No license has been selected yet. Copyright remains with the respective contributors.
