# Security policy

**Never report security issues with secrets, real infrastructure details, or live exploit transcripts in public GitHub issues.** Use a private contact channel agreed with repository maintainers.

## Threat model

This service brokers potentially privileged remote shell access. Assume that agents, prompts, tool outputs, and command stdout/stderr may be adversarial. In particular, text produced by a remote command is **untrusted**, including any instructions embedded in that text.

## Requirements before production use

- Authentication for API clients and a separately authenticated management plane.
- An authorization check on every command and every management action.
- SSH host key pinning or validated known_hosts; independent credentials per SSH identity.
- Encryption of stored secrets using protected key material; secure permissions and rotation. Managed SSH private keys use authenticated AES-256-GCM encryption. Production deployments must protect the external master key independently; a local generated key does not protect a stolen complete volume. Decrypted command keys exist briefly on Linux tmpfs; a live compromised gateway, privileged host, swap or memory dump may still expose keys. Old plaintext snapshots are not retroactively encrypted.
- Hard-deny rules and a default deny outcome; no automatic approval of complex shell constructs.
- Approval/revocation race resistance, expiry enforcement, audit records, bounded command timeouts and output sizes.
- TLS on all remote network connections to the gateway, CSRF protection where cookie auth applies, and protection against brute force.
- Remote session and process termination on revocation, where supported, with clearly defined limitations.
- Static analysis, tests, dependency review, and an external security assessment before privileged deployment.

## Public repository policy

Do not commit live homelab information (names, addresses, inventories, private domain names, usernames, topology), credentials, SSH keys, certificates, personal data, or logs. All docs and fixtures must be generic and publishable. Use `example.com` and RFC 5737 documentation-only IPv4 ranges for examples.

No released code should be assumed safe for production until these controls are implemented and verified.

## Public-safe release checklist

Before publishing a PR, updating public issues, tagging a release, or publishing an image:

- [ ] Review the commit diff, docs and examples, issue/PR text, workflow changes and output, release notes, and downloadable artifacts for deployment details and credentials. Automated scanning does not cover issues or detect every private hostname, IP address, username, topology, or identifier.
- [ ] Use only synthetic hosts, users and SSH keys in fixtures and screenshots. Never publish runtime state, key material, certificates, tokens, inventories, bootstrap output, real logs or configuration from private deployments.
- [ ] Verify CI for the candidate revision: secret scanning, Node unit, syntax, and ESLint checks, the production dependency audit, isolated SSH integration, browser tests, and container smoke. The dependency gate fails on high or critical production advisories; review lower-severity findings too. Artifact or CI output that may carry private data must not be attached publicly.
- [ ] If any check fails or exposure is unclear, stop publication until reviewed. If a real credential leaked, revoke or rotate it before investigating history and artifacts; use a private channel.

A passing CI run and a clean manual review do not certify production security.

## Static analysis

Run `npm ci --ignore-scripts` and `npm run lint` from the repository root. CI applies the same rules to standalone JavaScript in the service, browser helpers, CLI, and tests. ESLint checks selected JavaScript hazards, including dynamic evaluation and undefined references in backend and native browser modules. HTML pages contain no inline executable scripts; the Web listener enforces a self-only script CSP. Static checks do not replace a security assessment.

## Delegated enrollment

A human administrator can authorize one exact IPv4 address, port, non-root account and independently verified Ed25519 fingerprint for a human user. The recipient can only supply a display name. The grant is consumed in the ownership transaction. In this first version a consumed reservation stays bound to the host, including after transfer or archival. Pending grants persist until claimed or revoked.

The delegated path accepts no DNS aliases, mounted key paths or caller-selected destinations. The server checks managed pins and reserved endpoints for conflicts and checks the approved destination before SSH setup and operational use. Host identity depends on independently verified fingerprints. Different keys on unrelated listeners cannot reliably identify the same physical machine. Administrators must check existing mounted-key registrations and alternate endpoints before granting access. Apply network egress limits independently. Direct administrative enrollment retains its existing trust model.

## Owner inbox

GET `/api/owner/inbox` returns pending metadata to live human owner sessions. For command decisions it excludes the credential recipient. It also excludes the issuer for human recipients; for service recipients the host owner may be the recorded human issuer. Both require verified human issuance provenance; issuance through a management key and older credentials without provenance are omitted. This is human-in-the-loop authorization for service accounts, not two-person control over key issuance and approval. A copied bearer token authenticates as the same key. The gateway cannot identify an unrecorded holder or prove that a reviewer never obtained a copy. Keep service keys under separate custody from the host owner. If custody is uncertain, revoke the key before further review. This invalidates all copies, queued work, leases and remembered approvals for that agent. Review the service account's existing shares before issuing a replacement because account permissions are shared across its keys. A replacement does not inherit the prior agent's lease or remembered decisions. Check remote effects separately if execution already started.

The inbox projection is read-only. GET and POST `/api/access-requests` list and decide eligible temporary access requests. Grant access rechecks the live owner, expiry, unique credential association and effective temporary access inside the write transaction; it creates exactly one bounded lease for the recorded key and identity and audits both operations atomically. The requested duration is a maximum; denial creates no lease. The current human owner may grant a lease to their own or self-issued key. Command decisions remain separate. Historical acknowledgments do not imply a lease. It returns up to 200 candidates per queue before live access checks and includes the exact command for eligible owners while omitting output and credential IDs. POST `/api/approvals` requires an eligible live human owner session with CSRF protection. Decisions recheck the pending request and current authority in a transaction. Dispatch verifies the original request binding, approver, effective access and lease. Reusable decisions are also destination-bound.

## MCP command policy

A valid agent credential and enabled identity assignment are prerequisites. Temporary access also requires a live lease; explicitly granted standing access is non-root and one-shot human-approved. Command approval never creates access. A hard denial takes precedence over the
built-in exact read-only rules, the optional reviewer and human approvals.
Commands containing control, format (including bidirectional and zero-width), separator or unpaired surrogate characters are rejected, so an approver sees the exact executed text. Compound commands require human approval by default. The only built-in exception
is the explicit COMPOUND_POSIX_DIAGNOSTICS target in [command approval](docs/approval.md).
It permits two to eight exact diagnostic operations joined by spaced `&&` for
temporary non-root, non-manual access. Each leaf must pass the built-in classifier
and exact denial policy; adding a leaf denial revokes matching built-in chains.
This affects every eligible agent on that identity independently of AI review mode.
Shadow observations cannot authorize jobs. The operator must trust the remote POSIX
shell, startup files, aliases, functions, PATH and executables. Matching syntax
does not verify their effects. Recheck these assumptions after host changes and
remove the setting before reusing a destination. A failing operation may stop
later operations without undoing earlier ones. An eligible human host owner may opt to reuse eligible temporary approval for the exact command on that lease, up to its expiry.

A human administrator with a browser session and CSRF token can set or remove an
exact deny with `POST /api/command-policy/deny` and the JSON fields `agent_id`,
`identity_id`, `command` and boolean `enabled`. Tokens cannot change this policy.
The scope is one agent and one SSH identity. Matching is byte-for-byte: use the
same full command, including spaces. Rules store command hashes; the audit event
records the administrator and scope, not the command. Adding a deny invalidates
matching pending jobs, queued jobs and remembered approvals, and terminates any
matching local SSH process. Removing it does not revive previous approvals.

An administrator can set a more restrictive, per-job human approval mode
with `POST /api/command-policy/mode` and JSON fields `agent_id`, `identity_id`
and `mode` (`manual` or `standard`). Manual mode disables built-in auto-allow,
reviewer auto-approval and approval reuse. Standard retains the bounded default
policy. A mode change revokes existing leases and pending work for that pair;
a new lease is still required. The mode does not add access or bypass a deny.

This is not a shell parser or a portable blocklist for equivalent commands. It
applies only to MCP execution; constrain SSH identities on the remote host for
enforcement across command spellings and interactive sessions. Killing a local
SSH connection cannot guarantee that a detached remote process stopped.

## Command approval provider boundary

Only authenticated human administrators can configure the provider; saved credentials are encrypted and redacted. Public DNS results must all be public IPv4; private addresses require an explicit pin and are connected directly with normal TLS verification. Special-use destinations, redirects and HTTP credentials are prohibited. This limits accidental SSRF but is not a substitute for deployment network egress restrictions: an administrator can intentionally authorize a trusted private endpoint. IPv6 is not supported. The default generated encryption key and database share the private data volume; protect and back up both, and use a separately managed root-of-trust when required. Legacy configuration is disabled on migration and stale provider results cannot approve jobs after a settings revision changes.

## Versioned classifier

`COMMAND_APPROVAL.md` is loaded from the shipped application, hashed into a policy revision, and cannot override deterministic eligibility. Only normalized service enablement and two-property state query shapes are submitted. Neither the Chat Completions integer score nor System One confidence/typed signals are independent security boundaries. System One requires a versioned, bounded all-pass rule; missing, malformed, duplicate-key, out-of-range or non-passing responses do not authorize a job. Shadow decisions never dispatch and cannot be promoted retroactively. New or materially changed System One configurations start in shadow. A successful connection test is not calibration. Logs, raw service names and arbitrary commands are never sent. Exact request, principal, lease and SSH destination are bound locally to the verdict; queued model approvals are rechecked against the current configuration and policy before dispatch. No actual provider calibration or remote shell sandbox is implied by fixture tests.

## Discord user approval

The Discord bridge defaults to opaque owner-inbox reminders. Actionable delivery is a separate opt-in: a verified one-to-one bot DM to the eligible current host owner who proved control of the Discord account with a single-use DM code in an MFA-authenticated gateway browser session, with an explicitly disclosed exact supported command and destination and no root or standing jobs. All eligible command mode is an explicit opt-in to broader full-text disclosure, limited to unambiguous bounded single-line text; recognizable credential markers are excluded but arbitrary secrets cannot reliably be detected. Optional non-root temporary lease decisions use the same paired owner and the shared transactional lease writer, bind to the exact request, requester, target and requested duration, and never approve a command. Shared Discord channels never receive actionable content. Clicking a button is a distinct one-time human action, not a lease, reusable rule, or administrator override. The gateway binds it to the Discord application, recipient, conversation, delivered message, configuration revision and immutable job, then rechecks ownership, lease and policy before dispatch. Lost mapping, expired approval, changed settings or a disconnected bot fails closed. Discord account security and retained copies are external dependencies; a bot DM is not a gateway MFA challenge. Legacy configurations are disabled until explicitly re-enabled.

## Residual risks and release gate

This is a single-process, single-volume gateway, not a hardened bastion or a distributed scheduler. Passkey/SSO support (optional future work), administrator MFA enrollment and recovery rehearsal, independent external key protection and restore rehearsal, deployment audit retention policy/tamper evidence, resource exhaustion review and independent authorization assessment are still required before privileged production use. See [operations](docs/operations.md) and [release readiness](docs/release-readiness.md). Never expose bare Web or MCP ports to untrusted networks. Browser/SFTP access runs with the remote SSH account's actual permissions, not the MCP command policy. Stopping local SSH cannot guarantee termination of detached remote processes.

## Administrator MFA

Browser sign-in requests a factor prompt after password verification. A 202 response confirms the password for an enrolled account but grants no session, token or permission. This reveals first-factor validity to someone who supplies a correct password. Both submissions incur login rate limits and the second submission verifies the password again. OTP failures count toward lockout. Eight failures within 15 minutes lock a username for unknown browsers. A browser that previously signed in holds an HttpOnly device cookie (30 days, at most 16 per username) with its own counter, so failures elsewhere cannot lock the account out of it and its successes do not reset the shared counter. A new or cleared browser can still be locked out, and the process-wide limit of 120 attempts per minute remains shared by all clients. Device cookies grant no authority beyond a separate counter. The browser generates enrollment QR codes locally. Recovery downloads and clipboard copies are plaintext.

TOTP uses RFC 6238 (SHA-1, 30-second steps, six digits), bounded drift and an atomic last-step check to reject replay. Secrets are encrypted using the SSH storage master key with per-user domain binding. Enrollment requires a current human session and password confirmation, is time-limited and invalidates prior sessions. Eight random 128-bit one-time recovery codes are hashed in SQLite and shown once. Login rate limits apply to password and OTP failures. `REQUIRE_ADMIN_MFA=true` restricts unenrolled administrators and administrator-owned credentials; existing enrolled users always require a factor. Host-only offline reset can explicitly clear the factor for a confirmed enabled human account, so host filesystem access is a trusted recovery boundary. Named recovery never changes role, grants or ownership; it revokes selected-account credentials and Discord approval links and records an audit event in the same transaction. A persistent enrollment gate restricts a recovered account until password change and successful new MFA enrollment; the gate is cleared in the enrollment transaction. The legacy administrator path cannot promote a non-admin account. Stop all gateway instances before recovery; the CLI cannot prove exclusive runtime access or undo detached remote effects. TOTP is not phishing-resistant; passkeys and SSO are not implemented.

Independent API SFTP connections are capped at four, with a 30-second operation deadline and live permission checks after handshake and around remote operations; browser operations retain their exact terminal binding. Downloads are bounded while streaming, and directory listings are capped by entries and approximate size. Explicit credential, assignment and SSH identity revocation cancels matching tracked connections and in-flight operations; other credentials are unaffected unless their authority also changes. Terminal output and SFTP callbacks recheck live authorization. Idle terminal sessions are checked every second and independent file operations every 250 ms. Revocation suppresses future local results but cannot retract bytes already delivered or undo a remote write already performed. MFA enrollment revokes the owner's pre-existing API credentials and sessions. Credential and assignment mutations are transactional; process termination on rollback may still occur conservatively.

Administrative API keys cannot create, promote, reset or mint credentials for administrator accounts; those operations require human administrator sessions. Management keys may still provision ordinary/service accounts within their granted role, so protect them as privileged credentials. Use MCP-only scopes for agents that must be subject to command approvals: granting SSH/SFTP scopes permits separate direct SSH access. Listeners cap connections and concurrent requests, apply header/request timeouts and bounded JSON bodies, and limit queued WebSocket output. These are resource guardrails, not complete denial-of-service protection; use reverse proxy rate limits and network isolation.

Browser file dialogs, file picker and async results are bound to the pane generation, exact session and directory; a switch away and back cannot revive an earlier operation. This does not undo remote writes already sent. Inventory reads with an administrative API key redact job/audit data unless the key has `agents:manage` and managed key metadata unless it has `hosts:manage`. Enabling a host/identity is rejected while its managed SSH setup is in progress. Disabling remains available and invalidates in-flight setup, even when the account is already disabled. Async verification rechecks the account/destination snapshot before committing.

Host destination changes with existing accounts are rejected. Archival is irreversible, disables resources, removes effective assignments and revokes dependent execution and sessions while retaining identifiers and history. Managed private keys must be revoked first; mounted files remain operator-owned. Human WebUI approvals reject approval of the human owner's own API-key requests even in temporary mode. The service-account issuer exception does not allow service credentials to authenticate as a human or approve themselves.

Command admission now limits outstanding work globally (500 jobs including cancelling) and across all agents (300 new requests/minute), in addition to per-agent limits. The local operator can export and prune audit rows older than a chosen minimum 30-day period; exclusive, synced export precedes transactional deletion. This is not tamper-evident logging and does not bound long-term job-history storage.

Console jobs are bound to the exact initiating credential and live administrator role; old results are revoked at restart. The console reuses the same human SSH access check as the terminal for admission, each output chunk and each result read, so it is not an independent authorization path. It shares the SSH process runner with MCP command execution but does not apply command policy or approval. SSH host trust is evaluated through a common fail-closed snapshot for PTY/SFTP and command execution, rejecting matching markers and unsupported key formats rather than ignoring them. Disable affected resources to revoke existing connections before changing trust files.

Terminal history retention limits logical payload and metadata; audit evidence is preserved and new command admission fails closed on pressure. Reserved Web request slots prioritize status and revocation; two final slots on each HTTP listener protect authenticated SFTP or MCP cancellation from ordinary request pressure. MCP overflow requests are authenticated before a 2 KiB, five-second body parse, and only cancellation may dispatch. Web cancellation uses the same body/deadline limits and existing session, CSRF and transfer ownership checks. Disk quotas, external monitoring and deployment validation remain necessary.

Workspace terminal handshakes and independent SFTP operations are cancelled on explicit account, identity and key revocation, and terminal output is guarded by live authorization. Explicit revocation closes the terminal immediately; to keep bulk output off the SQLite hot path, output may reuse a successful authorization verdict for up to 250 ms, so other state changes (for example credential expiry) can let that much output through before the session closes. Input is checked on every message. Remote side effects already delivered cannot be undone. Discord cleanup does not require historical executable payload; individual retirement errors do not block unrelated messages. Workspace and management audit events identify the initiating user or scoped key.

Temporary human decisions and cached approvals retain their approver identity, are rechecked at dispatch, and cannot regain authority after approver revocation. Temporary results require the original live lease; a new lease cannot revive old results. Historical result access from before the provenance migration is revoked.

Operator-mounted keys are usable only inside a dedicated configured directory, with bounded regular-file reads, restrictive modes and symlink rejection. OpenSSH uses the same validated bytes as ssh2 via a private temporary snapshot. Keep that directory read-only and separate from other credentials; a privileged host operator remains trusted.

Storage admission covers new Web operations and MCP access requests. Reserved control slots require current credentials and applicable scope/CSRF; the final cancellation tier requires an authenticated, authorized cancellation, including existing operation ownership checks before mutation. Ancillary metadata is bounded, and storage failure during process callbacks pauses execution and terminates tracked local processes. Core host/grant/lease and identity API mutations are transactionally audited. Offline operator recovery remains necessary if storage cannot accept even revocation writes; no guarantee is made against an already-full filesystem or an authenticated flood.

Managed-key state transitions commit with audit evidence; revocation/rotation invalidates dependent execution inside the transaction before retiring local key files. Rotation, revocation and cancellation persist a receipt in the same transaction, including the recorded remote destination and public key only. Local deletion failures remain visible and retryable; an active or pending key is never eligible for receipt cleanup. Only the current live human host owner can list, retry or acknowledge receipts; a transfer changes that authority. Remote cleanup is operator-attested, not verified or automated. Completed receipts are removed after both steps and audit evidence remains; unresolved receipts are not aged out. Local unlink is not secure erasure. Terminal revocation records distinguish initiator from connection owner. Offline emergency audit export can relieve recent audit pressure while preserving at least the most recent hour and requiring durable export before deletion.


## Local serial console boundary

Serial access is direct console input, not SSH or MCP command approval. Grant it only to trusted human operators. The gateway and standalone worker must agree on the deployment enrollment before any serial stream opens. The standalone worker binds one driver descriptor until shutdown or device fault; ending a browser session does not release and reopen that descriptor. A replacement with a recycled Linux device number cannot be reattached by the running worker. A fresh worker start is a new physical trust decision, so verify the adapter and mapping first. Validate the actual device and cable before connecting it to a production console: open/close may change modem signals and reset some targets. PTY tests do not measure those signals.

SFTP editing requires a live browser terminal with both file grants. The gateway retains a single-use edit reference, version, digest and path metadata on the session. It excludes file contents and paths from edit audit events. A trusted strict conditional replacement adapter must enforce the final version check at publication. The built-in OpenSSH adapter instead checks SHA-256, resolved path, regular-file type, numeric ownership, ordinary permissions, size, modification time and remote write access before same-directory POSIX rename. Changes after the final check can be overwritten; this is not atomic CAS and does not pin inode identity or preserve hardlink relationships, ACLs or extended attributes. Special permission bits and unavailable metadata are refused. The editor discloses the optimistic mode. The server and any trusted adapter remain responsible for remote filesystem semantics. Temporary files may survive a disconnect.

Permission changes are nonrecursive and restricted to the ordinary nine access bits. The gateway checks the listed mode against the path and open handle, then uses handle-based chmod. SFTP v3 cannot guarantee stable path identity during concurrent replacement. Avoid changing permissions in untrusted, concurrently modified directories. Custom upload permissions apply to the original handle after confirmed publication. A rejected change can leave a successfully published file with its private initial mode.

Browser SSH reconnects invalidate the previous transport and drain its submitted parser work before requesting a new shell. Per-tab UTF-8 byte and frame limits close an overloaded SSH session; unrelated tabs keep their own budgets. A stalled parser prevents reconnect on that surface until drained or disposed. The limit is not a bound on browser WebSocket buffering or total renderer memory.
