# Access and MCP

## Principals and authorization

| Principal | Browser | SSH access |
| --- | --- | --- |
| Administrator | Full administration | Direct/group SSH account assignments only |
| User | Workspace | Direct/group SSH account assignments |
| Service account | No login | Assigned SSH accounts via scoped API keys |

Human accounts with a temporary password must replace it with a different password before completing account setup; re-entering the temporary password does not unlock access. This is enforced by the server.

Old viewer records are disabled without elevating privileges. Assign a host's SSH account once to a user or group under Access. API keys inherit their owner's assignment, never expand it. Administrators and host owners need explicit assignments for interactive terminal, SFTP, console and MCP; role or ownership alone does not grant SSH access. Removing the last effective assignment revokes the affected account's execution state, terminal tickets, sessions, transfers and console results. Keys have selected scopes, expiry (1–365 days) and one-time display. Revoke and replace a compromised key. API key lists distinguish Active, Expired and Revoked and show the last recorded authenticated Web or MCP request. Usage timestamps are best effort and updated at most once per minute per key; Not recorded does not prove a key has never been used.

Account assignments support independent `ssh:connect` (terminal/console), `sftp:read`, `sftp:write` and `mcp:call` capabilities. Effective grants are the union of direct and group assignments, intersected with the credential scope. The grant API accepts a `capabilities` array and replaces the assignment when supplied; the Host Settings editor sends explicit capabilities, while the legacy administration grant UI still sends the all-capability grant. Browser SFTP also requires a live terminal session, while scoped API keys can use SFTP without shell permission. Removing MCP alone revokes its leases/results; removing terminal alone closes PTY and attached transfers. Older development grant rows without a capability column receive no capability automatically. The schema reset atomically revokes old leases, cached approvals, standing access, pending jobs/access requests and historical result access; regrant does not restore them.

The Create lease dialog uses effective temporary access for the selected API key. An account shortcut locks both the account and the key. If access changes, refresh the permissions view and select the account again.

Scopes: `web:read`, `ssh:connect`, `sftp:read`, `sftp:write`, `mcp:call`; administrative scopes are `hosts:manage`, `users:manage`, `agents:manage`. Scope selection cannot exceed the owner's current role. Browser SFTP requires the same live authenticated terminal session; scoped API clients can use separate SFTP connections subject to their account access. The MCP listener does not accept browser cookies or standalone legacy keys.

## Host enrollment

A live human administrator can create a host directly and becomes its owner. An ordinary human user can claim a single-use destination-scoped enrollment grant issued by an administrator. The grant fixes the recipient, IPv4 address, port, non-root SSH username and independently verified Ed25519 fingerprint. Claiming creates an owned draft; managed SSH setup must verify trust before activation. Unused grants require explicit revocation. Service accounts and API keys cannot enroll hosts, and ownership does not grant SSH access.

Owners can edit host metadata, organize their hosts, manage SSH accounts and credentials, and share or revoke account capabilities. Address changes require new enrollment. An owner can change the SSH port of a directly created host using managed SSH accounts without generating new keys. Confirm the new port against the current port shown by the editor. Existing SSH sessions, leases, queued commands, reusable and standing approvals are revoked; account shares remain. The same pinned server key must authenticate on the new port, and a different server key is rejected. The persistent pin is never replaced; managed connections use a temporary exact-port trust snapshot. Administrator-approved enrollment destinations and mounted-key accounts remain fixed by their existing trust configuration. Recovery destinations are configured separately and may need their deployment port updated. Folder renaming requires ownership of every affected host. Both grant endpoints require owner authority; API keys and non-owner administrators cannot share accounts. Root sharing is restricted to explicit direct self-assignment by the owner. Mounted private key paths are not accepted through HTTP. Administrators retain host suspend/resume; owners cannot override suspension.

In Administration → Hosts, open the host and select **Transfer ownership** beside the current owner. Choose an eligible human account and confirm after reviewing the access changes. Cancel or press Escape to leave ownership unchanged.

A live human administrator can explicitly transfer ownership using POST `/api/hosts/transfer` with host_id, owner_id, expected_owner_id (null only for an ownerless host), expected_ownership_revision (the nonnegative integer ownership_revision from the administrative state snapshot), and confirm:true. The confirmation must match both owner and revision. Every ownership assignment, update or removal advances the revision independently of the clock, so an old confirmation cannot apply after an intervening transfer back to the same owner. Refresh and explicitly confirm again if the server reports a conflict. Transfer atomically resets host shares, leases, reusable approvals, pending requests/jobs, historical result access and standing grants; sessions and transfers close and managed SSH setup verification resets. The new owner must explicitly regrant access. Other hosts remain unaffected; pinned credentials and restrictive command policies remain.

The scoped GET `/api/workspace/state` returns only owned hosts (including drafts) and accounts with effective capabilities, plus management flags. It never returns global job, audit, lease or credential metadata. Ordinary users and API keys also receive scoped inventory from `/api/state`; only a live administrator browser session can retrieve the administrative aggregate. Host Settings exposes the owner, account capabilities, shares and managed credential controls. Existing development hosts are not implicitly assigned owners.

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
| execute / execute_batch | Submit command(s); batch 1–10 independent requests with per-item receipts, not atomic |
| get_job | Poll job state, result availability and scoped results |
| get_approval_status | Same job fields plus bounded approval metadata |
| cancel_job | Cancel own pending/queued/running job |

The `approval` object from `get_approval_status` reports a phase (`reviewer_in_progress`, `waiting_for_owner`, `closed` or `unavailable`) and, after a recorded decision, its source (`built_in`, `remembered`, `ai_reviewer` or `human_webui`). Older jobs with no recorded provenance use `unknown`. The `reason` is a fixed code: `reviewer_processing`, `owner_required`, `reviewer_unavailable`, `reviewer_referred`, `reviewer_decision_stale`, `expired`, `decision_recorded`, `no_recorded_decision` or `access_unavailable`. Treat `reviewer_unavailable` as a request for human review, not a denial or permission to submit again. The object does not include approver identities, command text or provider output. Poll the existing job `status` to distinguish execution outcomes.

```sh
curl -fsS http://127.0.0.1:3001/mcp \
  -H "Authorization: Bearer $AGENT_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_hosts","arguments":{}}}'
```

`request_access` requires an existing temporary grant, identity_id, minutes (1–240), purpose (monitoring, diagnostics, maintenance, other), and a current human host owner with completed account setup. If no eligible owner exists the request fails instead of silently entering an unreachable inbox. Only identical pending requests are deduplicated; requests expire after 15 minutes, with five pending and ten submissions/hour per key. After a denial, expiry or revocation, a newly authorized request can include `retry_of` with the prior request UUID to distinguish it from a cached identical tool call. The prior request must belong to the same key and SSH identity and remain closed. The new submission receives a fresh pending ID unless an identical request is already pending; it does not reopen, approve or extend any lease. Do not automatically retry a denial. Poll the fresh ID, and keep the usual limits and owner approval. The current host owner may grant or deny the request directly from Owner Inbox, even if they own or issued the requesting key. The Owner inbox lists the requested duration without an inline editor. Select Grant access to open a confirmation dialog where the duration defaults to the request and may be shortened, never increased. Cancel leaves the request pending. Approval atomically creates a key-and-identity-specific lease; denial creates none. `get_access_request` returns `approved` or `denied` after the decision, and an approved request includes `lease_expires` and `lease_active` for the exact granted lease. A historical `reviewed` or `dismissed` record does not imply a lease. Always check live access before execution. Command decisions remain separate and require a distinct authenticated human owner under the account-type rules below.

Approval decisions are in the Workspace Owner inbox. The inbox displays up to 50 actionable commands and 50 access requests per page, with at most 200 candidate rows examined per category. Next page continues after the last examined row, even when the previous page contained no actionable requests. Refresh returns to the first page to discover newly eligible requests; the list is live rather than a frozen snapshot. A decision refreshes the current page and remains subject to the final live authorization check. Only the live host owner can review a command. Human key recipients require separation from both recipient and recorded issuer; service key recipients require a distinct human owner, who may also be the recorded issuer. API keys cannot approve commands; there is no administrator fallback. Opt-in Discord DMs can authorize an eligible one-time decision under the same host owner policy. See [approval](approval.md). Results may be redacted after revocation.

Both job polling tools return `result_availability` independently of `status`: `pending` means results are not ready; `available` means at least one scoped result field is available (including an empty output string or exit code zero); `unavailable` means no result is available to this caller. This last code intentionally does not distinguish pruning, access loss or an execution that produced no result. Original lease and result authorization checks are unchanged. Do not resubmit a command solely because its output is unavailable.

Job states include pending, queued, running, cancelling, completed, failed, denied, expired, timed_out, revoked, cancelled and interrupted. A cancelled or interrupted local process does not prove remote side effects were prevented. Reconcile before retrying.

Use a human administrator session to create/promote/reset administrator accounts or create their keys. A scoped management key may provision ordinary/service accounts but cannot create a new administrator. For an agent that must use the command-approval workflow, grant only `mcp:call` rather than direct SSH/SFTP scopes. The latter are separate access paths governed by the remote account's permissions, not MCP command review.

The inventory endpoint `/api/state` returns only scoped workspace inventory to API keys, including administrator keys with management scopes. Those scopes do not confer access to the administrative aggregate.


Command admission is limited to 50 outstanding jobs and 60 requests/minute per agent, plus 500 outstanding jobs and 300 requests/minute across the gateway. These are engineering guardrails, not throughput guarantees.

`execute_batch` preserves the existing independent, sequential admission behavior: it stops at the first error and does not roll back previous admissions. A valid batch response is an array in input order, with a zero-based `index` and an `admission` value per item. `admitted` includes the ordinary `job_id` and `status` receipt; `rejected` means a known request rejection and includes a bounded error message; `unknown` means an unexpected failure prevents confirming admission; `not_attempted` means the request was never dispatched. Inspect every item even if the MCP response is not marked as an error. Poll admitted job IDs; do not retry admitted or unknown items blindly. Only consider retrying rejected items after resolving the cause, or explicitly unattempted items. A lost whole-batch response remains ambiguous; batch submission is not idempotent and does not accept request_id. Invalid batch envelopes and standing-access batches are rejected before any item is submitted.

For single-command `execute`, optionally supply `request_id` (1–80 ASCII letters, digits, underscores or hyphens; a fresh UUID is recommended). Persist this identifier before the first submission. Retrying with the same active API key, request_id, identity_id and exact command returns the existing job ID and its current status without requesting approval or dispatching again. Reusing that identifier for different command bytes or a different SSH identity is rejected. A replay is only a receipt, not renewed access to results or a new execution authorization. Different keys have independent identifier namespaces. No identifier means the original non-idempotent behavior.

The association is stored atomically with the job and survives process restart and history payload redaction. Only digests of the identifier and intent are retained, with the credential's internal ID. The association ends when the job metadata is pruned (normally up to 30 days for terminal jobs; capacity pressure may remove it sooner). After that point the same identifier may admit a new job. Never blindly retry after the retention window or assume a receipt proves whether remote effects occurred; reconcile remote state first.

Administrative noninteractive console jobs are scoped to the exact initiating administrator session or API key with ssh:connect. A different login or key cannot read or cancel them. Logout, key revocation, role change, host disable and restart invalidate result access; running local processes are terminated on revocation checks. Access is audited by account. Remote descendants may survive local cancellation.

Human approval provenance is stored for temporary, standing and remembered command decisions. The approver must remain the eligible human host owner; account disable, role or password changes invalidate their approvals and remembered rules. Temporary results require the original live lease (not a replacement lease); cached approvals also retain their original expiry. Explicit revocation irreversibly redacts affected result access. On the provenance migration, old cached decisions and terminal result access are invalidated rather than assigning invented approvers.
