# Architecture

The product is a single-instance browser-first SSH gateway with a separate optional MCP listener. It has no runtime frontend build step or external asset CDN. Node.js 22, SQLite, system OpenSSH, ssh2, ws and xterm are the principal runtime components.

## Source ownership

```text
server.js                    Process entry / listeners
src/
  application.js             Composition root and service lifecycle
  config.js                  Deployment config and build metadata
  core/                      SQLite schema/migrations, validation, authorization
  auth/identity.js           Users, groups, keys, sessions and CSRF
  access/requests.js         Temporary-access request inbox
  access/policy.js           Agent grants, leases and per-account command policy
  access/revocation.js       Shared API-key revocation records (runtime and offline)
  ssh/                       Managed credentials, verified transport, workspace,
                             SFTP and telemetry
  approval/                  Versioned policy, provider transport, verdict parser,
                             owner decisions, Discord integration
  services/                  Command execution, console, host lifecycle,
                             administration read model, Discord decision bridge
  http/                      Web/MCP listeners, admin/settings handlers,
                             response helpers, exact API route table and
                             exact asset manifest
public/assets/
  shared/                    Auth, dialogs, DOM helpers
  workspace/                 State, explorer, terminal, file controller,
                             file model/view/requests, telemetry, account
  admin/                     State, navigation, editors, tables, resources,
                             accounts, managed SSH, console and settings
  styles/                    Ordered shared and feature stylesheet layers
app.html / ui.html / login.html    Page markup only
test/ / e2e/                 Unit, synthetic security and real SSH/browser tests
bin/                         Local operator recovery and audit retention
docs/                        Operator and developer documentation
```

## Boundaries

The composition root constructs SQLite storage, account auth, authorization, managed SSH, request inbox, execution services, HTTP and Discord integration. Dependencies are passed explicitly; the transport does not own policy. No general-purpose DI framework.

- Web listener authenticates sessions or scoped keys, checks same-origin/CSRF on mutations, then dispatches by route and scope. Admin actions remain server-authorized, never authorized by the UI. `src/http/admin.js` only maps administrative routes to their owning domain module; it holds no SQL. It receives a frozen principal (`principalOf` in `src/core/principal.js`) whose `userId` and `session` fields carry authority; its `name` is the audit attribution only and is never parsed back into an identity.
- MCP listener accepts only scoped account-owned bearer credentials, validates before and after body read, and exposes only MCP/health routes. It cannot serve Web assets or terminal upgrades.
- Core authorization resolves live principal, account/group assignment, identity and host enabled state, key execution mode, lease and distinct human approver for command approval. Revocation invalidates dependent state.
- Execution validates exact command bytes, checks policy and lease, reserves a job, then uses the bounded local worker queue. AI/Discord decisions bind to the immutable request and are revalidated before dispatch. Local SSH processes run with pinned host keys.
- Browser PTY consumes a short-lived single-use ticket bound to the exact live issuing browser session, uses ssh2 transport and revalidates live access. API clients must supply the same live scoped API key in the WebSocket Authorization header that issued their ticket; a ticket alone is not an authentication credential. Browser SFTP opens a channel on the exact live terminal; scoped API-key SFTP has a separate connection. Telemetry uses a bounded separate channel. Each PTY applies a 256 KiB UTF-8 input budget and pauses its WebSocket while the SSH writable is backpressured. Overflow closes only that terminal session and its attached transfers, with an explicit input-limit reason.
- Approval providers and Discord are optional outbound services. Their failures never grant authorization.

## Data and lifecycle

SQLite WAL database contains host/account records, principals, grants, leases, jobs, audits and encrypted provider configuration. Encrypted managed SSH keys and pinned host keys live on the private volume; independently protected master key material is required for production. Archived hosts/accounts preserve identifiers and history while removing access. Do not replay uncertain queued/running/cancelling commands on restart. Access revocation and process shutdown cannot guarantee remote process-tree termination.

## UI composition

HTML pages contain markup; native modules import shared DOM/auth/dialog primitives and domain-specific state. Page entry points initialize UI. The file controller owns session/path/generation and workflow state, file-model handles pure path/selection helpers, file-view renders controls and rows without executing SSH, and file-requests owns per-session in-flight requests. Workspace feature modules reach the shell only through hooks registered in `state.mjs` (only `main.mjs` imports `shell.mjs`), and request series use `shared/latest.mjs` so a superseded response is discarded. The Web listener serves only exact manifest paths; self-only script CSP prohibits inline scripts. Stylesheets preserve ordered design-system and feature layers. See [DESIGN.md](../DESIGN.md) for the current UX contract.

## Extending safely

Add service logic to the owning domain, transport mapping to HTTP, and a unit/behavior test at the same boundary. Keep SQL mutations transactional when they affect permissions or audit. All DDL lives in `src/core/schema.js`; modules never create or alter tables. Change the schema by appending a numbered step to `MIGRATIONS` (never edit or reorder a released step) and extend `test/schema.test.js`. Step 1 is the pre-versioning baseline and is the only step that probes existing columns. Work that must happen on every start, such as interrupting uncertain jobs, belongs in `openStorage` or the owning module, not in a migration. Use the shared `transaction(db, work)` helper from `src/core/sql.js` (re-exported by `src/core/storage.js`) (or `storage.transaction`); it nests through savepoints, so services can call each other inside one transaction. `openStorage` hands out a guarded database handle (`guard` in `src/core/sql.js`); use it, never a raw `DatabaseSync`, so every statement passes one gate. Work must be a synchronous function: async functions are refused before they run, and if work returns a promise the transaction fails and every statement on that database is refused until the promise settles. Keep network and password hashing outside it. If a statement fails and SQLite has discarded the transaction, every later statement in that work is refused and the outermost call fails with the original error, even when work catches it. Never introduce a second independent authorization path: human terminal, file and console access to an SSH identity go through `humanAccess` in `src/core/authorization.js` (live credential, identity capability, enabled target, host trust and storage health), and features such as the administrator-only console only add gates on top of it. Non-interactive SSH commands (console and MCP jobs) start through `runCommand` in `src/ssh/command.js`; callers keep their own job state and rechecks, while the runner terminates its process group on a callback failure or deadline and cleans up credentials after exit. Register every new API path in `src/http/routes.js` with its gate scope, control tier and denial-audit field; unregistered paths return 404 and a handler-authorized route (`scope: null`) is denied if it falls through to the generic gate. Add new browser assets explicitly to the manifest and syntax/lint checks. Maintain the canonical documentation and [security gate](release-readiness.md).

## Local serial transport foundation

The Linux serial worker is separate from Node, with no network listener, shell subprocesses or package dependencies. It opens and retains one exclusive descriptor for the configured TTY at worker startup (the fixed device target in production). The connecting process selects only its enrolled port ID. Every session uses that same descriptor, with kernel queues flushed at session boundaries. An idle unplug or active device fault latches offline; a reused Linux device number cannot cause the running worker to open a replacement TTY. Verify the same physical adapter and mapping before explicitly restarting the worker. Startup and shutdown may change modem line state depending on the adapter and driver; software PTY tests do not prove that the target stays powered or running. It refuses root and does not log console bytes. The private socket directory is owned by the worker's UID and primary GID and is not group-writable; only the intended gateway group may connect. The socket is the trust boundary for this worker, not proof of browser identity. The optional [Linux Docker overlay](serial-console.md) maps exactly one TTY into the separate worker. The gateway receives only a read-only bind of the private socket directory. There is no MCP exposure or remote worker.

Over the Unix socket the gateway sends a bounded OPEN record with the exact configured port ID and enrollment. Legacy unbound or mismatched requests are rejected before READY. Allowlisted status lines are `READY <baud>`, legacy `READY`, `BUSY`, `OFFLINE`, and `INVALID`. Only a valid READY line switches to raw bidirectional bytes. The worker checks the accepted termios speed and framing on the pinned descriptor before reporting the allowlisted baud; a legacy READY has no profile. One attached controller at a time; connection, device, timeout or process failure ends its session. Each transfer direction has a 16 KiB user-space queue plus OS buffers. Device output alone does not extend idle expiry. New sessions do not replay input. The worker latches a detected device fault offline until operator restart. The initial serial profile is 8N1 without flow control, with a bounded set of configured baud rates.

The browser transport checks live per-port human authorization and closes its worker connection on revocation. The future deployment must grant only one device mapping and must not silently re-enroll a replacement; checking a device node's identity does not prove a physical USB adapter stayed attached while no session was open. Confirm unplug/replug behavior, independent management access and any DTR/RTS effects on the real adapter before enabling recovery use. This stage is exercised by Linux pseudo-terminal fixtures only.

The gateway authorization foundation is separate from the transport. `SERIAL_PORT_JSON` can identify one operator-enrolled port by ID, label and a fresh UUIDv4 `enrollment`. Do not reuse an enrollment ID for a replacement mapping. Removing or changing enrollment on restart clears prior grants. A human administrator who signed in with MFA must explicitly grant the enrolled port to a human account; neither the admin role nor SSH access implies serial authority. Enrollment by itself does not retroactively mark an existing session as MFA-authenticated. One-use serial tickets are bounded to 15 seconds, the live browser credential, port, enrollment and grant revision. Revoking and regranting does not restore earlier tickets or authorization.

The internal Node serial link uses a fixed private Unix socket path with the configured port and enrollment. It waits up to two seconds for an allowlisted worker result, holds raw output until the caller is ready, and never reconnects or replays data. It checks live authorization before sending the handshake, before forwarding input or output, and every 250 ms while idle. Failure closes the worker connection; already transmitted bytes cannot be recalled. The browser transport also caps its output queue; it closes rather than buffering unbounded output. A synthetic Linux CI test connects the Node link to the actual Python worker and a PTY.

Browser transport is off unless `SERIAL_BROWSER_ENABLED=true`, a port is enrolled, and `WEB_SECURE_COOKIE=true`. The reverse proxy must preserve the HTTPS browser Origin and original Host. `/api/serial/state` shows only the caller's granted port, `/api/serial/grants` requires a current MFA administrator, and `/api/serial/ticket` accepts only that port ID from a live same-origin, CSRF-protected browser session. The ticket is never returned in a negotiated WebSocket protocol or URL. `/ws/serial` uses a matching HTTPS Origin, the exact browser cookie and the ticket as the second offered subprotocol; only `ssh-gateway-serial` is negotiated. After the text READY message (optionally carrying the worker-verified baud), only binary console frames are accepted. Exactly one browser controller can use the fixed `/run/ssh-gateway-serial/console.sock` worker endpoint. Audit records contain actor, port and a bounded close reason, never terminal input, output, paths or credentials. An unavailable worker does not prevent SSH or gateway startup.

In Workspace, a granted human MFA session can open the named Serial tab. Connect is explicit; the browser does not send input before READY, use SSH resize/telemetry messages, or retry and replay after loss. The terminal uses binary frames, a bounded parser queue and a 4 KiB paste limit with review for multiple lines. The selected workspace tab controls keyboard input; Files and host metrics apply only to SSH.

Browser SSH terminal output uses a per-tab parser budget of 1 MiB UTF-8 and 256 outstanding writes, including local status text, released by xterm's write-completion callback rather than socket receipt. Overflow closes only the affected SSH session instead of truncating the stream. A reconnect invalidates the old transport and waits for outstanding parser work and the local reconnect marker before requesting a new ticket. If parsing cannot finish within the connection deadline, no fresh shell is opened; retry or close the tab. This bounds application-submitted parser work, not browser networking buffers or total xterm memory.
