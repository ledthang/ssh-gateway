# SSH Gateway

A self-hosted **web-based SSH host manager and command console**, designed as a lightweight browser-first alternative to the host-management workflow of MobaXterm. **MCP is an optional agent integration, not the primary product.**

> **Status: experimental.** The Web UI includes interactive SSH PTY tabs, SFTP and host/identity management; security review is still pending. Do not expose to the public internet or use for privileged production access before independent security review.

## Web authentication and authorization (v0.3 experimental)

- On the **first start with an empty SQLite database**, SSH Gateway generates a random password for the `admin` account and prints it **once** to the process/container logs. Save it securely, then change it at first login. Restarts never regenerate it while the data volume is intact.
- Browser clients authenticate through a **username/password form** and an HttpOnly, SameSite=Strict session cookie. Mutating endpoints require an in-memory CSRF token and same-origin checks. Set `WEB_SECURE_COOKIE=true` when serving the Web UI over HTTPS (recommended outside localhost).
- Administrators can manage **users**, **service accounts** (no browser login), Administrator / User / Service account types, groups and membership, and explicit user/group → SSH identity grants.
- **Operators** can use SSH PTY and SFTP only for SSH identities permitted directly or through their groups. Viewers can inspect their allowed Web state but cannot open SSH sessions. Administrators may manage hosts and identities.
- Per-user API keys have individually selected scopes, expiration (1–365 days) and revocation. Keys are shown **once** on creation. An API key carrying `mcp:call` gets an independent MCP agent identity; open the owning user's Permissions tab to grant the MCP-enabled API key access to specific SSH accounts.
- Legacy per-agent MCP API keys remain supported during migration. Human sessions and MCP service credentials are not interchangeable.
- Disabling an account, changing permissions, or logging out invalidates affected Web sessions; active PTY connections are disconnected when revocation is detected. **No MFA or external identity-provider integration yet.**

### Recovering a lost administrator password

If the initial password was not saved or the administrator password is lost, a trusted host operator with access to the persisted SQLite volume can reset it using the local recovery command. There is **no HTTP password recovery endpoint**.

```sh
# Run locally with access to the persisted /data volume.
docker exec -it ssh-gateway node bin/reset-admin.js
```

The command generates a new random temporary password, prints it once to the terminal, forces a password change, revokes all of the administrator's browser sessions and API keys, and invalidates their MCP agent leases. Do not paste this password into issues, CI logs, shell history or version control. Run a database backup before recovery; protect console output.

## Docker images (GitHub Container Registry)

The CI workflow tests the application, its OpenSSH/PT​​Y/SFTP integration, the Docker smoke test, and scans the repository for secrets. **Only after all four pass**, it publishes multi-platform images to GHCR:

- `ghcr.io/ledthang/ssh-gateway:latest` — most recent successful build from `main`.
- `ghcr.io/ledthang/ssh-gateway:sha-<commit>` — immutable-by-convention short-commit tag for a particular source revision.
- `ghcr.io/ledthang/ssh-gateway:<version>` — published from a Git version tag such as `v0.2.0`.

Supported architectures: `linux/amd64` and `linux/arm64`. Publishing uses GitHub Actions' scoped `GITHUB_TOKEN` with `packages: write`; no registry password or private infrastructure credentials are committed to the repository.

```sh
docker pull ghcr.io/ledthang/ssh-gateway:latest
export SSH_SECRETS_DIR="/absolute/private/path/to/ssh-secrets"
docker run -d --name ssh-gateway \
  --restart unless-stopped \
  -p 127.0.0.1:3000:3000 \
  -p 127.0.0.1:3001:3001 \
  -e SSH_KNOWN_HOSTS=/secrets/known_hosts \
  -v ssh-gateway-data:/data \
  -v "$SSH_SECRETS_DIR":/secrets:ro \
  ghcr.io/ledthang/ssh-gateway:latest
```

`SSH_SECRETS_DIR` must contain a pinned `known_hosts` file and the SSH private keys mounted read-only. The container runs as an unprivileged user; file permissions must permit that user to read mounted credentials. The container only binds to loopback in this example. **Use HTTPS and strong authentication before any remote access; do not expose this experimental management UI to the open internet.**

The container image's package visibility is controlled in GitHub Packages settings and may need to be set to **Public** for anonymous pulls. Check the actual published manifest in [GitHub Actions](https://github.com/ledthang/ssh-gateway/actions).

## Web SSH Manager (v0.3 experimental)

SSH Gateway is primarily a browser-based, multi-host SSH workspace. MCP remains an optional integration for automation agents.

**Web application:** `/` — host explorer, favorites/folders/search, interactive SSH terminal tabs, SFTP file manager.
**Administration:** `/admin` — grouped Hosts and SSH accounts, Users and Groups, per-user API keys and permissions, MCP access, leases, jobs and approvals.
**Agent MCP endpoint:** `http://127.0.0.1:3001/mcp` — independent authentication, identity ACLs and command approval.

| Capability | Status |
| --- | --- |
| Multi-host and SSH identity management | Implemented |
| Host groups/favorites/search and last-connection metadata | Implemented |
| Multiple SSH PTY terminal tabs, keyboard input, ANSI output and resize | Initial implementation |
| Single-use WebSocket tickets, strict host-key verification, idle timeout | Implemented |
| SFTP browse, upload/download (8 MiB limit), mkdir, rename and delete | Initial implementation |
| Optional MCP agents, leased access and command approvals | Implemented |
| Persistent terminal reconnect / terminal session recording | Not implemented |
| SSH jump hosts, local and remote port forwarding | Not implemented |
| Users, service accounts, groups, scoped API keys and SSH grants | Initial implementation |
| Passkeys, MFA, SSO, encrypted SSH key vault | Not implemented |

### Browser terminal access

Sign in with your username and password. The initial administrator password is generated once at first boot and printed to server logs. Click an enabled SSH account to connect or focus its existing tab. Administration is available from the account menu. The browser obtains a **single-use, short-lived ticket** over the authenticated API and exchanges it for an SSH PTY WebSocket session. Browser session cookies and passwords are never embedded in terminal WebSocket URLs. Terminal tabs close their corresponding SSH connections, and inactive tabs are disconnected after 15 minutes.

**Security limitation:** Administrators have access to all enabled SSH identities; operator access requires explicit user/group grants. MFA and independent security review are still missing. Do not expose this experimental service to the public internet.

### SFTP browser

Browser SFTP opens a split view beside the active connected terminal and uses a channel on its live SSH transport. Browser requests must identify the live session belonging to the same authenticated login and SSH account. Closing or switching terminal tabs clears the file view. Explicitly scoped API-key clients retain independent SFTP access through the authenticated Web API. They inherit the permissions of the selected remote SSH user. Browsing and file transfer operations are bounded; transfers currently support up to **8 MiB per file**. Delete/rename/mkdir/upload require administrator access; the UI also confirms destructive deletes. There is no filesystem sandbox beyond the actual remote user's permissions, and symbolic link resolution should be considered when granting access.

### Known-hosts pinning

The browser terminal and SFTP use the same pinned `SSH_KNOWN_HOSTS` configuration as the command console. Pinned host-key lookup uses `ssh-keygen -F` to support hashed known-hosts entries and nondefault SSH ports. Unknown or mismatched keys are rejected; there is no automatic TOFU mode.

## Features currently implemented

- Node.js 22 server with built-in SQLite (experimental Node API), and pinned NPM dependencies for SSH2, WebSockets, and xterm.js.
- Optional stateless Streamable HTTP JSON-RPC MCP endpoint on the dedicated MCP listener at `/mcp` with per-agent bearer API keys.
- Hosts, SSH identities, agent API tokens, agent-to-identity grants, temporary leases (1–240 minutes), standing eligibility with one-shot human approval, and per-agent API key rotation.
- Browser-first app at `/` with interactive terminal tabs, host explorer, SFTP file manager, and an administration console at `/admin`.
- Deterministic allow-list for a few strictly bounded read-only commands. All root commands, mutations and unrecognized commands require human approval.
- SSH via system OpenSSH client with host key verification and independently configured key file per identity.
- Bounded prototype execution queue (4 concurrent SSH processes, up to 50 outstanding requests per agent, 60 requests per rolling minute), output truncation, 30-second command timeout, expiration of pending approvals, agent/admin cancellation, SQLite audit trail.
- Unit tests, security guardrail checks, and a GitHub Actions OpenSSH integration test using an ephemeral test account.

## Quick start (development only)

Requires **Node.js 22.13+**, system OpenSSH clients and a trusted `known_hosts` file. The package installs SSH2, ws and xterm.js dependencies. The SQLite binding in Node 22 may print an experimental warning.

```sh
export DATA_DIR="./data"
export SSH_KNOWN_HOSTS="/absolute/path/to/known_hosts"
npm install --ignore-scripts
npm start
```

Open `http://127.0.0.1:3000`, use the one-time first-run password shown in the server logs, change it immediately, click an enabled SSH account in the host explorer to connect or focus its existing terminal. Use `/admin` to add hosts, users, agents and permissions. The application binds to loopback by default. **Do not expose this bare HTTP listener to the internet.** For a multi-user deployment, add a TLS reverse proxy with appropriate access controls.

When registering an identity, specify the absolute path to an OpenSSH private key that is already securely mounted **outside the repository**. Host key pinning is mandatory. Creation does not automatically enable the host or identity.

### Docker Compose (experimental)

```sh
docker compose -f compose.example.yml up -d --build
```

The example binds both listeners to loopback and persists the private data volume. Use the first-run password from the logs, change it, then create managed SSH accounts in WebUI. No external secrets mount is required for managed SSH. If using manually mounted SSH keys, add a private read-only mount and configure `SSH_KNOWN_HOSTS` explicitly. Use a trusted TLS reverse proxy and set `WEB_SECURE_COOKIE=true` when accessed over HTTPS.

### End-to-end access setup

1. Create a disabled host and disabled SSH identity.
2. Create an agent, then save its returned API key securely — it is shown only once.
3. Enable the host and identity in the UI.
4. Create an explicit `agent_id × identity_id` grant.
5. Set the access mode for the API key and SSH account in the owning user's Permissions tab. Temporary access requires a separate live lease. For a non-root identity, an administrator in a browser session can opt in to standing eligibility. See [agent access modes](#agent-access-modes).
6. Configure the MCP client with `Authorization: Bearer <agent-key>` and `http://127.0.0.1:3001/mcp`.
7. Agent calls `list_hosts`, then `execute`. Requests requiring human approval appear in the UI. An active human administrator session is required to approve or deny; API keys cannot submit the decision. The audit records the administrator who decided. The agent checks results with `get_job`. Temporary non-root approvals can be one-shot or cached in the UI for 15 minutes for the **exact same command**, capped by the **original identity lease expiry**. Standing and root approvals cannot be cached. Each temporary command request is pinned to one specific lease; approval cannot be reused after that lease is revoked or expires, even if another lease for the same agent and SSH identity is later created. Revoking one lease does not revoke another agent or SSH user account's access. A linked API key must remain active while work is queued or running, even if the lease has not expired.

**Replace a compromised API key:** Revoke the key under its owning user's API keys and issue a new scoped key. Revocation invalidates dependent leases and approvals and cancels local SSH processes; detached remote processes may survive. Standalone MCP credentials are no longer supported.

Never reuse a user password or browser session for MCP. Create a scoped API key for a service account, then grant its agent identity the needed SSH access.

### Separate network listeners

| Listener | Environment | Default (native) | Routes |
|---|---|---|---|
| Web | `BIND`, `PORT` | `127.0.0.1:3000` | Web UI, management API, PTY WebSocket, health |
| MCP | `MCP_BIND`, `MCP_PORT` | `127.0.0.1:3001` | `POST /mcp`, `GET /healthz` |

The Docker image listens on both container interfaces; publish each port independently and restrict it to the intended clients. The Web listener rejects MCP requests, and the MCP listener rejects Web routes and WebSocket upgrades. Existing agent API keys, users, grants and SQLite data remain unchanged. **Migration:** change existing MCP clients/proxies from Web port 3000 to MCP port 3001. The MCP service is optional to expose: omit its Docker port mapping if unused. Both listeners share the same process and database; this is network/route separation, not process isolation.

### Optional MCP methods and tools

Supported JSON-RPC methods: `initialize`, `ping`, `tools/list`, `tools/call`, `notifications/initialized`. Tools: `list_hosts`, `get_access_status`, `request_access`, `get_access_request`, `execute`, `execute_batch`, `cancel_job`, `get_job`, `get_approval_status`.

An authenticated MCP key can call `request_access` for an enabled SSH identity for which it already has a temporary grant. Supply `identity_id`, a requested duration of 1–240 `minutes`, and a `purpose`: `monitoring`, `diagnostics`, `maintenance` or `other`. Track the returned ID with `get_access_request`. Identical requests for the same agent and identity return the existing pending request; pending requests expire after 15 minutes. Each key is limited to five pending requests and ten submissions per rolling hour.

In **Administration → Jobs & approvals**, a signed-in human administrator can mark a request reviewed or dismiss it. Neither action changes grants, creates a lease, or queues a command. If appropriate, issue a temporary lease separately in the key’s Permissions tab. The MCP key should check `get_access_status` for an effective lease; `reviewed` is not authorization.

Example of a tool invocation:

```sh
curl -fsS http://127.0.0.1:3001/mcp \
  -H "Authorization: Bearer $AGENT_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_hosts","arguments":{}}}'
```

### Test

```sh
npm test
npm run check
```

### Agent access modes

Access mode belongs to one exact API key/agent and SSH identity. It does not control Web SSH, SFTP, or a user's browser grants.

| Mode | Access |
| --- | --- |
| Denied | Default, including when no grant exists. Requests are rejected. |
| Temporary lease | Only while a 1–240 minute lease is active. Existing enabled grants migrate to this mode. For a non-root identity, select a standard or one-shot-only command policy using the grant's **Manage** action. |
| Standing | A non-root identity can submit one command per request without acquiring a lease. Each exact request still needs a new approval in an authenticated administrator browser session. A human cannot approve a request from their own linked key. Standing has no batch requests, reusable approvals, allow-list auto-approval, or AI auto-approval. |

Use a dedicated non-privileged remote account. Standing denies the `root` SSH username but cannot determine remote UID aliases or privilege escalation rights; do not assign standing access to accounts with those rights. Root remains temporary with one-shot human approval. Changing a mode revokes the pair's leases and prior command approvals, denies pending/queued requests, and initiates cancellation of running local SSH processes. Credential rotation or disabling a grant participant clears standing enrollment. Revoking a standing grant hides its job output from the key even if standing access is later restored; status remains visible to an otherwise active key. Expired credentials prevent queued/running work. Revocation cannot guarantee remote process termination.

The MCP `get_access_status` result reports the effective mode and a lease expiration in Unix milliseconds when present; `allowed` describes the effective grant, not a green light to execute. Back up the SQLite database before upgrading. Existing disabled grants stay denied; older code sees standing grants as disabled.

### Command approval (experimental)

After first login and password change, open **Administration → Settings → Command approval**. The provider starts disabled. Enter an OpenAI-compatible chat completions URL, model, timeout (500–4000 ms), optional API key and destination IPv4 pin, then enable and save. Test saved connection sends a fixed synthetic prompt and creates no jobs. Disabling retains configuration and encrypted credentials. Remove or replace a saved key explicitly before changing the destination. A disabled provider exposes a separate Remove saved key action.

- Public HTTPS DNS names resolve to public IPv4 only; every connection is pinned to a validated address, retaining hostname and normal TLS verification. Private RFC1918 or carrier-grade NAT providers require an explicit trusted IPv4 pin. Loopback, link-local, metadata and other special-use addresses are rejected; IPv6 is not supported. HTTP is only allowed for explicitly pinned private destinations without API keys. No redirects or proxies. Restrict network egress independently: an administrator can deliberately authorize a private destination, so this is not a network isolation boundary.
- A random 32-byte settings encryption key is generated in the private data volume as `approval-settings.key` (0600). API keys are encrypted with AES-256-GCM in SQLite and bound to the exact endpoint. The API never returns the key. Back up the encryption key securely alongside the database, preferably separately; a stolen complete volume can contain both. A previously configured `AI_REVIEW_SETTINGS_KEY` remains an optional external root-of-trust, not a provider setting. Losing the key makes stored credentials unusable until replaced.
- Upgrades disable old provider configurations, preserve saved encrypted credentials and show a migration notice. Legacy `AI_REVIEW_URL`, `AI_REVIEW_MODEL`, `AI_REVIEW_KEY` and `AI_REVIEW_ALLOWED_URLS` no longer control requests. Re-enter environment-backed provider settings in WebUI; review and explicitly enable saved settings. Keep the old encryption key available if using existing encrypted records, and remove the retired environment variables after migration. Never copy old credentials into logs or issues.
- Only a human administrator session can read, save or test settings; mutations require CSRF and a matching configuration revision. Provider calls are bounded to two concurrent requests, and stale decisions are ignored after configuration changes. Errors and unavailable providers leave requests pending. Existing deterministic guardrails, leases, root/standing restrictions and hard denials are unchanged. The model receives only a normalized operation shape, never the raw service name, SSH username, destination or credentials. See [COMMAND_APPROVAL.md](COMMAND_APPROVAL.md). The built-in versioned prompt requires a structured classification, integer risk score (0–100) and reason code; only safe/read_only at 0–20 can auto-approve within deterministic eligibility. Logs and general service status are now human-review operations because output can expose sensitive data. Scores are ordinal, not probabilities. The selected provider is not empirically calibrated by synthetic tests; validate it with representative fixtures before production.

### Discord user approval (optional)

In Administration → Settings → Command approval → User approval, enable Discord, enter a dedicated bot token, guild/server ID, private text-channel ID, and map authorized Discord user IDs to active human gateway administrator usernames. Invite the bot to the guild with View Channel, Send Messages and Read Message History in the selected channel; deny View Channel to @everyone and allow only trusted members. No privileged intents, public inbound endpoint or slash commands are needed. Keep Discord's Interactions Endpoint URL unset to receive component events via Gateway.

Add exact commands to the disclosure list only when safe to share with that channel. Supported forms are fixed diagnostics and bounded systemctl operations (including start/stop/restart). All other requests show a generic WebUI notification, never a truncated command with an approve button. Optionally enter the HTTPS origin of the authenticated WebUI. The bot can approve once or deny; no reusable approvals. A mapped administrator cannot approve their own key's request. The gateway checks the exact request, actor, lease and authorization again at decision and dispatch; queued Discord approvals become pending if the mapping or configuration is revoked. Disable or remove the token to revoke Discord decisions immediately; old messages may remain visible, but their buttons cannot authorize work. Discord failures leave the existing WebUI workflow available. Token is encrypted and never returned. Verify live bot connectivity before relying on delivery; synthetic tests do not validate a real Discord server.

## Security limitations — must resolve before production

- Optional bounded AI reviewer supports only a narrow, deterministic non-root read-only command subset. It is **not** a general-purpose shell safety checker. AI is disabled unless configured, and any model uncertainty falls back to human review. Root commands always require human approval. Independent adversarial testing is still required.
- SSH commands execute remotely through the user's shell. Human-approved commands can have arbitrary side effects. Never treat shell command text as a sandbox.
- Local SSH process cancellation sends SIGKILL to a dedicated local process group; cancellation of remote command descendants is still **best effort**. A detached or daemonized process on a remote host may survive. On process restart, all previously queued/running/cancelling jobs are marked `interrupted`, never replayed automatically. `interrupted` means the remote side effect is **unknown**, not that the remote command was safely stopped. Agents must reconcile remote state before resubmitting potentially mutating commands.
- During cancellation, an active job enters `cancelling` and becomes `cancelled` only when the local SSH process finishes. API `/api/jobs/cancel` allows an administrator to cancel; MCP `cancel_job` is only permitted for the submitting agent. Timeouts become `timed_out` after local SSH termination. None of these terminal states prove remote process-tree termination.
- Users, service accounts and group permissions are available, but MFA, robust account recovery, external SSO and production-grade security hardening are not implemented.
- Current audit trail records events but does not provide tamper evidence, retention policies or centralized export.
- No interactive PTY/SFTP/port forwarding yet. No interactive PTY/SFTP/port forwarding yet. No production-grade distributed job scheduler, persistent per-agent rate limiting, command policy versioning, key rotation UI or encrypted secret store. Current concurrency and queue-size limits are fixed and process-local.
- For temporary grants, `execute_batch` issues independent command requests, **not an atomic transaction**. Standing grants accept only one command per request.
- Container image has no installed credentials; mount the SSH private key and known_hosts from outside this public repository.
- Authorization and approval code needs independent security review before being given privileged accounts.

## Roadmap

See [issues](https://github.com/ledthang/ssh-gateway/issues) for planned security and operational work. Preserve the invariants in [AGENTS.md](AGENTS.md) and [SECURITY.md](SECURITY.md).

## Public repository policy

**Everything in this repository is public.** Never add real infrastructure hostnames, network addresses, domains, topologies, SSH identities, credentials, tokens, inventory, logs or other private details. Use fictional examples and documentation-only IP ranges.

## License

No license has been selected yet. Copyright remains with the respective contributors.


## Managed SSH account onboarding

Administration → Hosts & identities → SSH account defaults to **Generate dedicated key**. Choose the host and remote username, generate a unique Ed25519 key, and copy the idempotent setup command into an existing trusted session as that user. Independently read the server host-key fingerprint (e.g. via ssh-keygen on its host public key), compare with the scan, enter the verified SHA256 fingerprint, and pin it. Test the connection, then explicitly activate the account. Activation repeats the connection test and enables the selected host. Draft accounts cannot be enabled manually.

Managed private keys and per-key pinned known_hosts files live under the persistent data directory in keys/<random-id>/ with restrictive permissions (0700 directories, 0600 private keys). Only the public key and setup command are returned to the UI. Back up and protect the entire data directory, not just SQLite; keys are not encrypted at rest by the application. Mounted keys still use the configured external known_hosts file. There is no automatic trust-on-first-use.

Rotation generates a new key while retaining the old active key, reuses the verified pin, and switches only after successful testing and explicit activation. Rotation invalidates existing gateway sessions and leases. Remove the displayed retired public key from the remote authorized_keys separately. Revocation disables the identity, revokes sessions/leases, and removes the local private key; it cannot remove remote authorization automatically. Canceling rotation also requires removing the pending public key on the remote host. Private-key import via browser is not supported; use mounted keys for existing credentials. Managed onboarding is restricted to active administrator browser sessions.

A revoked managed account can be re-enrolled with **Generate replacement**. It returns to a disabled draft and requires independent host verification and successful authentication again.

### Connected-host status

The workspace footer reports Linux host CPU utilization, used/total memory, aggregate non-loopback network rates, uptime, logged-in session count and local filesystem usage. The fixed read-only collector uses the active terminal's SSH transport, a separate bounded exec channel and no elevated privileges. First CPU/network samples and unsupported or inaccessible metrics are unavailable. Only the active visible session is polled, and telemetry does not reset the terminal idle timeout. Other operating systems currently report OS only. Files is a resizable split view bound to the connected terminal session.

### Account-based MCP access (breaking development update)

Assign SSH accounts once in Users → Access, directly or through groups. Every account-owned key with `mcp:call` inherits that assignment. Administrators still have implicit interactive WebUI access, but MCP keys require explicit account/group assignments. Execution defaults to temporary access with a key-specific lease; per-key policy may deny access or configure standing one-shot approval. Key policy never grants an unassigned host. Removing the underlying grant invalidates outstanding execution state. On upgrade, existing leases, cached approvals and pending jobs are invalidated and standing policies reset to denied; old per-key grants alone no longer grant access. Reassign account access explicitly. Standalone credentials are unsupported.
