# Access and MCP

## Principals and authorization

| Principal | Browser | SSH access |
| --- | --- | --- |
| Administrator | Full administration | Direct/group SSH account assignments only |
| User | Workspace | Direct/group SSH account assignments |
| Service account | No login | Assigned SSH accounts via scoped API keys |

Old viewer records are disabled without elevating privileges. Assign a host's SSH account once to a user or group under Access. API keys inherit their owner's assignment, never expand it. Administrators and host owners need explicit assignments for interactive terminal, SFTP, console and MCP; role or ownership alone does not grant SSH access. Removing the last effective assignment revokes the affected account's execution state, terminal tickets, sessions, transfers and console results. Keys have selected scopes, expiry (1–365 days) and one-time display. Revoke and replace a compromised key.

Account assignments support independent `ssh:connect` (terminal/console), `sftp:read`, `sftp:write` and `mcp:call` capabilities. Effective grants are the union of direct and group assignments, intersected with the credential scope. The grant API accepts a `capabilities` array and replaces the assignment when supplied; the Host Settings editor sends explicit capabilities, while the legacy administration grant UI still sends the all-capability grant. Browser SFTP also requires a live terminal session, while scoped API keys can use SFTP without shell permission. Removing MCP alone revokes its leases/results; removing terminal alone closes PTY and attached transfers. Older development grant rows without a capability column receive no capability automatically. The schema reset atomically revokes old leases, cached approvals, standing access, pending jobs/access requests and historical result access; regrant does not restore them.

Scopes: `web:read`, `ssh:connect`, `sftp:read`, `sftp:write`, `mcp:call`; administrative scopes are `hosts:manage`, `users:manage`, `agents:manage`. Scope selection cannot exceed the owner's current role. Browser SFTP requires the same live authenticated terminal session; scoped API clients can use separate SFTP connections subject to their account access. The MCP listener does not accept browser cookies or standalone legacy keys.

## Host enrollment

New host creation through the Web API requires a live human administrator browser session. The server records that creator as the host's owner in the same transaction as creation and audit; API keys cannot enroll hosts or supply an owner. Ownership permits a live human owner to edit host metadata (not destination), organize their hosts, rename a folder only when they own every affected host, manage SSH accounts and credentials, and share/revoke account capabilities. The host settings endpoint exposes only that host's accounts and grants plus a minimal enabled-user/group directory. Both the old grant endpoint and the new host share endpoint require owner authority; API keys and non-owner admins cannot use them. Root sharing is denied pending explicit policy; an owner may assign root to themselves directly with explicit capabilities. Mounted private key paths are not accepted through HTTP. Admins retain host suspend/resume, which owners cannot override during credential activation. Existing host records are not backfilled. A live human administrator may explicitly assign or transfer ownership using POST `/api/hosts/transfer` with host_id, owner_id, expected_owner_id (null only for an ownerless host), and confirm:true. Transfer is an atomic authority reset: all host account shares, leases, reusable approvals, pending requests/jobs, historical result access and standing grants are invalidated, sessions/transfers closed, and managed SSH setup verification reset. The new owner must explicitly regrant access. Other hosts are unaffected; existing command denials/manual policies and pinned credentials remain. The scoped GET `/api/workspace/state` returns only owned hosts (including empty drafts) and accounts with an effective capability, plus per-account effective capabilities and management flags. It never loads or returns global jobs, audit, lease or credential metadata. API-key callers and ordinary users also receive this scoped response from `/api/state`; only live admin browser sessions retain the legacy administrative state pending separation of the approval inbox. The workspace browser uses the scoped endpoint, renders owner-only Host Settings and organization controls, and gates terminal and file actions on effective capabilities. Host Settings displays the owner, host state and shares; the owner can select an SSH account, recipient and explicit capabilities, edit or revoke a share. Full non-admin credential enrollment UI, administrative owner transfer UI, owner-routed approvals and self-service enrollment remain pending (#59). The administrative inventory still lists resources for management, not as evidence of permission to connect.

## Execution policy

After adding a service account, create an API key with `mcp:call`, save the credential securely, then grant SSH access to its owning account or group. In that account's Access tab select the key and configure its execution policy:

| Mode | Rules |
| --- | --- |
| Denied | Reject MCP execution |
| Temporary | Default for explicitly assigned SSH accounts; key-specific live lease (1–240 minutes) required |
| Standing | Explicit opt-in, non-root only, one command and one distinct human approval per request; no AI/direct/cached approval |

For temporary non-root access, standard policy permits deterministic safe operations and eligible classifier decisions; manual policy requires per-command human approval. Root requires a temporary lease and one-shot approval. Root username checks cannot determine remote UID aliases or sudo rights; use least-privileged accounts. Revoking an assignment, lease or credential invalidates affected execution state. Another lease does not revive an old approval.

## MCP protocol

Use POST /mcp on the dedicated listener, with an account-owned `sgk_` key and Authorization: Bearer header. JSON-RPC methods: initialize, ping, tools/list, tools/call, notifications/initialized. The initialize result includes server version. Tool schemas are authoritative via tools/list.

| Tool | Purpose |
| --- | --- |
| list_hosts | List assigned enabled SSH accounts |
| get_access_status | Effective mode and current lease |
| request_access / get_access_request | Request and track human lease review |
| execute / execute_batch | Submit command(s); batch 1–10 independent requests, not atomic |
| get_job / get_approval_status | Poll job state and scoped results |
| cancel_job | Cancel own pending/queued/running job |

```sh
curl -fsS http://127.0.0.1:3001/mcp \
  -H "Authorization: Bearer $AGENT_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_hosts","arguments":{}}}'
```

`request_access` requires an existing temporary grant, identity_id, minutes (1–240), and purpose (monitoring, diagnostics, maintenance, other). Identical pending requests are deduplicated; expire after 15 minutes; five pending and ten submissions/hour per key. Reviewing or dismissing an access request does not create a lease: grant it separately in Access.

Approval decisions are in Jobs & approvals. API keys cannot approve commands; the approving human must be distinct from the requesting key's linked account. Human WebUI and optional mapped Discord actions are described in [approval](approval.md). Results may be redacted after revocation.

Job states include pending, queued, running, cancelling, completed, failed, denied, expired, timed_out, revoked, cancelled and interrupted. A cancelled or interrupted local process does not prove remote side effects were prevented. Reconcile before retrying.

Use a human administrator session to create/promote/reset administrator accounts or create their keys. A scoped management key may provision ordinary/service accounts but cannot create a new administrator. For an agent that must use the command-approval workflow, grant only `mcp:call` rather than direct SSH/SFTP scopes. The latter are separate access paths governed by the remote account's permissions, not MCP command review.

The inventory endpoint `/api/state` gives administrator API keys with `web:read` the host/account inventory, but additionally requires `agents:manage` for jobs, leases, key-linked execution policy and audit data, and `hosts:manage` for managed SSH metadata. Browser administrator sessions retain the full administrative view.


Command admission is limited to 50 outstanding jobs and 60 requests/minute per agent, plus 500 outstanding jobs and 300 requests/minute across the gateway. These are engineering guardrails, not throughput guarantees.

Administrative noninteractive console jobs are scoped to the exact initiating administrator session or API key with ssh:connect. A different login or key cannot read or cancel them. Logout, key revocation, role change, host disable and restart invalidate result access; running local processes are terminated on revocation checks. Access is audited by account. Remote descendants may survive local cancellation.

Human approval provenance is stored for temporary, standing and remembered command decisions. The approver must remain an eligible distinct administrator; account disable, role or password changes invalidate their approvals and remembered rules. Temporary results require the original live lease (not a replacement lease); cached approvals also retain their original expiry. Explicit revocation irreversibly redacts affected result access. On the provenance migration, old cached decisions and terminal result access are invalidated rather than assigning invented approvers.
