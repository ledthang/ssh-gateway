# Operations

## Deployment and monitoring

Use a single gateway instance per data directory. Run the non-root image with private volume, read-only root filesystem, dropped capabilities and a small tmpfs as in the sample. Restrict Web/MCP ingress and SSH/provider/Discord egress to intended destinations; use TLS for remote clients. Set `WEB_SECURE_COOKIE=true` for HTTPS. Both listeners expose GET /healthz; the image health check checks both. Health means process/listener availability, not that every SSH host or provider works.

Monitor container restarts, disk usage, failed SSH/authentication and approval events. Audit records and command output live in SQLite and may contain sensitive operational information; export only to private systems. Offline audit export and retention are available; tamper evidence, automatic retention and distributed resource scheduling are not implemented. Avoid uncontrolled data growth and review disk use periodically.

On SIGTERM/SIGINT, the process stops accepting new connections, stops dispatching queued commands, terminates tracked local command processes and closes workspace sessions, then closes SQLite after the listeners and services settle. A 30-second hard deadline bounds shutdown; compose allows 35 seconds. Incomplete command work is marked interrupted rather than replayed. Remote descendants may survive local process termination: always reconcile remote state before resubmitting.

## Backup and restore

Take a consistent **offline backup of the complete data volume**, not only the SQLite file. Stop the container, verify no instance uses the volume, then archive it with a trusted host backup tool preserving ownership and permissions. Include the SQLite WAL/SHM files if present, encrypted managed keys/pins and the generated approval key. Back up the SSH storage master key separately; for external mode preserve the exact key file across deployment/restore. Do not change the master key without a planned re-encryption migration. To move an existing local master key outside the volume, stop the service, copy the exact existing 32 bytes to protected external storage, configure SSH_STORAGE_KEY_FILE, test a restore/startup and then remove the local copy. The volume marker detects a wrong or missing key even if there are no managed SSH identities. Never use a newly generated key for an existing volume. Old plaintext backups/snapshots remain sensitive after migration; rotate remote keys if exposure is suspected. If using mounted SSH credentials or an external encryption key, back those up separately under equivalent protection. Encrypt backups and restrict restore access.

Restore to an empty private volume with original owner (UID 10001 in the image) and restrictive permissions. Mount it at the original DATA_DIR path (normally /data), because SSH identities store absolute credential paths. Restoring a snapshot can also restore credentials, sessions, permissions and leases that were revoked later; reconcile them before making either listener reachable. Start the matching image in an isolated environment; verify login, host/account inventory, key pinning, credential decryption and disabled/active approval state before production traffic. Never start two instances against the same restored volume. A backup does not revoke remote keys that were authorized after the snapshot; reconcile remote authorized_keys and access assignments.

## Working across terminals

Use the tab bar to choose **Single**, **Dual**, **Triple** or **Quad**. Each mode requires that many open SSH tabs. Triple shows two terminals above a full-width third terminal, even when more tabs are open. Quad fills a 2 × 2 grid. A pane header shows the host, account and session number. Click the terminal or its header to focus it, or press **Alt+Shift+1** through **Alt+Shift+4** in reading order. Use the swap arrow on another pane to exchange positions. Selecting an off-screen tab replaces the focused pane.

Drag a pane header onto another terminal to swap positions. Drag an off-grid SSH tab onto the highlighted destination to replace just that pane. The displaced session stays open in the tab bar. Drag the vertical or horizontal divider to resize the grid between 25% and 75%. Double-click a divider to reset it. With keyboard focus on a divider, arrow keys adjust it in 5% steps and Enter resets it.

Input, paste, diagnostics and reconnect follow the highlighted pane. Changing focus closes Files. Reopen it on the new session to browse there. **Single view** preserves the other sessions in the tab bar. At widths of 760 px or less, the workspace temporarily shows only the selected terminal. Serial consoles always use a single pane. Layout changes never open new connections.

## Terminal connection diagnostics

A failed SSH terminal attempt reports a fixed message for a known stage: gateway admission/configuration, DNS, TCP connect, host trust, authentication or terminal startup/channel. Ambiguous handshake or socket failures remain unknown. A WebSocket that never opens is reported separately as a browser-to-gateway failure. Device-to-host reachability is not tested. Open **Details** on the failed tab to copy the fixed diagnostic, which excludes gateway logs, private paths, and credentials. **Copy SSH command** is available for valid metadata on the authorized connection; use your own SSH credential and an independently reachable network. Host-trust failures withhold the command and require independent fingerprint verification. These controls never reconnect or probe the host.
The browser allows 30 seconds from ticket request to shell readiness, even if the WebSocket has already opened. Reconnect first rechecks access with its own 30-second limit. A timeout leaves the tab available for manual retry and discards input typed before readiness. Each account can hold at most four open terminals, counting unconsumed tickets, so one account cannot take more than half of the eight-terminal gateway limit.


A failed or disconnected tab remains open with its local scrollback. Selecting the account focuses an existing tab; use the plus picker’s New session choice to open an independent shell for the same account. The picker lists each open session separately. **Reconnect** rechecks the authorized account and destination and opens a **new shell** in the same tab; it does not resume the old process or replay keystrokes. Files stays closed until explicitly opened on the new connection. Closing the tab or refreshing the page discards its local scrollback.

Multiline or long paste shows the clipboard text and destination before sending. A line break can make the remote shell run a command. **Paste text** sends only the reviewed clipboard text, without appending Enter. The gateway accepts at most 64 KiB of plain text and does not read the system clipboard in the background. Changing or disconnecting the target clears a pending review.

The **Terminal keys** row appears only for the active connected shell. **Esc**, **Tab**, and **Ctrl+C** send individual keystrokes. **Copy selection** copies selected terminal text to the local clipboard and sends nothing to SSH.

## Host recovery

Use **Console & recovery** in Host Settings to write up to 500 characters of plain-text instructions and enable the approved KVM or hypervisor landing pages for that host. Do not put passwords, tokens or private keys in notes. Only the current owner can edit. To share the card, explicitly enable sharing with people who have Terminal access to an enabled account on that host; SFTP-only access, administrator status by itself, and API keys do not qualify. A host transfer clears these settings.

A deployment operator can optionally pin console origins in `RECOVERY_CONSOLES_JSON` (a JSON array). A record must match the host ID and its SSH address and port. Only HTTPS origins are supported; do not include paths, user information, query strings or fragments. Keep this deployment-specific variable out of source control. Example with synthetic values:

```json
[{"host_id":1,"address":"example-host.example.com","port":22,"kvm":"https://kvm.example.com/","hypervisor":"https://hypervisor.example.com:8443/"}]
```

Open **Console & recovery** by the host name or from the failed terminal's **Connection details**. The shortcut is shown only when the current user has a configured console or recovery instructions available. Owners can always configure them in Host Settings; other users need explicit sharing and Terminal access, with a separate serial grant for serial access. External consoles open separately with no gateway referrer and require their own sign-in. The gateway does not test, proxy or embed them. The card is not evidence that a console is reachable.

## Upgrade and rollback

Pin a tested image digest/tag. Back up first, stop service, deploy candidate, then check both health endpoints, first login/session, representative host connect/SFTP, user/group permissions, MCP and optional approval paths. SQLite migrations run at startup, each step in one transaction that also advances `PRAGMA user_version`; a failed step leaves the previous version intact. A release refuses to start, and `reset-admin` and `audit-retention` refuse to run, against a database whose `user_version` is newer than the release supports. Do not downgrade against a migrated database; restore the matching pre-upgrade volume and image together. `sqlite3 gateway.sqlite 'PRAGMA user_version;'` on an offline copy shows the schema version; 0 means the volume predates schema versioning and will run the legacy baseline once. Treat existing queued/running/cancelling jobs as interrupted after restart; never blindly retry mutating commands.

Reload the workspace after upgrading. The terminal runtime, stylesheet and fit addon share a content-derived URL revision so a cached previous build cannot be mixed with the new terminal bundle. Vendor asset responses are not stored.

Breaking development migrations already shipped: MCP listener separated from Web; legacy standalone agent keys retired; account/group SSH grants authoritative; old leases/cached approvals/pending jobs invalidated on migration and standing reset to denied. Provider environment mode is retired and prior configurations are disabled until explicitly reviewed. Recreate explicit account access and lease, confirm provider settings.

## Administrator recovery

Stop the gateway and back up its data volume first. A trusted host operator may run:

```sh
docker compose -f compose.example.yml stop ssh-gateway
docker compose -f compose.example.yml run --rm --no-deps ssh-gateway ssh-gateway reset-admin
docker compose -f compose.example.yml up -d ssh-gateway
```

For a native npm installation, stop the service and run `ssh-gateway reset-admin` as the service account with the same `DATA_DIR`. For a source checkout without the installed CLI, use `node bin/ssh-gateway.js reset-admin` with the explicit data directory.

It generates a temporary administrator password, forces change and revokes that administrator's sessions and API keys, invalidating associated leases. Protect console output and sign in immediately. There is no HTTP password reset endpoint for lost administrator credentials. Exercise the MFA recovery procedure below before production deployment.

## SSH credential lifecycle

Managed key generation, rotation and replacement run the SSH key generator asynchronously, with at most two concurrent generations per gateway. If both slots are occupied, retry after an in-progress operation completes. Unrelated requests do not wait for key generation. The gateway rechecks the live owner and target state before saving a generated key and discards the new key if setup is no longer valid.

Rotation generates a new managed key, retains the old active key and verified pin, and switches only after successful test and explicit activation. Rotation completion, revocation and cancellation commit a retirement receipt for each retired key before attempting local private-key removal. In Workspace → Host Settings → SSH credentials → Pending key cleanup, the current host owner can retrieve the exact public key, fingerprint and recorded destination even after a lost response or restart. Retry local cleanup if it is pending; confirm remote removal only after independently removing that public key from the remote account's authorized_keys. The two states are independent. The receipt remains until both are complete; audit events retain the receipt identifier. Ownership transfer transfers pending cleanup to the new owner. Host archival requires resolving its receipts; disabling or revoking remains available. The gateway never edits remote authorization or verifies the operator's confirmation. Local cleanup is unlink and directory sync, not secure erasure of backups or memory. Receipts apply to retirements after upgrading, not historical keys. Generate replacement re-enrolls a disabled draft, requiring verification again.

## Troubleshooting

| Symptom | Checks |
| --- | --- |
| Cannot sign in | Volume persisted? First password changed? Secure cookie matches HTTPS? Proxy Host preserved? |
| SSH unavailable | Account and host enabled, remote network/port, correct username/key, independently verified pin |
| Files unavailable | Live connected terminal and same authenticated session; switch/reconnect then retry |
| MCP rejects request | Dedicated port 3001, scoped account-owned key, assignment, mode, active lease |
| Approval remains pending | Manual/root/standing rules, provider disabled, risk/timeout, credential or config revision |
| Discord unavailable | Bot token, guild/channel, private channel, mapping and trusted membership; use WebUI |
| Interrupted/cancelled job | Check remote state before retry; detached remote processes may survive |

Do not attach real logs, credentials, keys, hostnames, addresses or runtime data to public issues.

If an authenticator and all recovery codes are lost, stop all gateway instances using the volume, restrict ingress to a trusted recovery path, and take a consistent offline backup. Run the recovery CLI with the same data volume. For a named enabled human account, explicitly confirm the exact stored username (example):

```sh
docker compose -f compose.example.yml stop ssh-gateway
docker compose -f compose.example.yml run --rm --no-deps ssh-gateway ssh-gateway reset-admin --reset-mfa --user operator --confirm operator
docker compose -f compose.example.yml up -d ssh-gateway
```

The command preserves the account role, enabled state, group memberships, SSH permissions and host ownership. It clears the selected account's TOTP, recovery codes, sessions, API keys, associated agent access and Discord approval link. It rejects missing/mismatched confirmation, unknown names, service accounts and disabled named accounts. The temporary password is printed once; protect the output and deliver it through a trusted channel. Sign in locally, change the password, enroll a new authenticator, save the new recovery codes and sign in again using MFA before restoring normal access. Reissue only necessary credentials and re-pair Discord independently. The enrollment requirement persists across restarts and applies even when administrator MFA policy is disabled.

Use `ssh-gateway reset-admin --help` (or `-h`) for usage without accessing the database.

The legacy `ssh-gateway reset-admin --reset-mfa` command still targets the built-in administrator, without changing its role; it can restore an existing disabled administrator named admin. Without the flag, the authenticator remains enabled. A normal WebUI password reset does not clear MFA. Never run recovery against a live production database; the CLI cannot stop another gateway process or revoke already-running remote commands.

For production, apply reverse proxy request/rate limits and resource quotas as well as the gateway's limits. Authentication uses account failure throttling, separate login, MFA enrollment and MFA confirmation rate windows (120 attempts per minute each), and asynchronous scrypt for online password work. Per gateway process, at most two login operations and one authenticated password operation run concurrently; excess work receives HTTP 429 without an additional waiting queue. MFA confirmation and non-password controls do not acquire those password slots. Recovery codes are verified in the login path with the same replay protection. These are configured limits, not deployment benchmarks; a hostile client may still cause denial of service. Restrict reachability and use a private administrative network. Local recovery clears account login throttling and records an audit event.

## Host and account lifecycle

Edit host names and groups without touching credentials. An address/port can change only before any account exists and while disabled. For a different destination, enroll a new host; never retarget existing approvals or host-key pins. Rename a group to move its member hosts together. Mounted key replacement requires a disabled account and removes grants, leases, cached approvals and prior result access; verify the mounted key/pin before enabling and reassign permissions explicitly. Managed keys use rotation/revocation instead.

Archive is irreversible, not physical deletion: disable each account and revoke managed keys first, remove remote authorized_keys entries, then archive the account or disabled host. Archived rows reserve IDs and names/usernames to retain job history. Use a new host record for a replacement destination. The archived records are hidden from normal inventory. Mounted private key files are operator-owned and never deleted by the gateway.

## Audit retention and export

Administration → Operations → Audit log shows recent events with current account/key names when resolvable. Open a detail to inspect or copy the recorded actor ID, action, original target and formatted JSON (when valid). Names reflect current inventory, not historical identity evidence. The offline export format and recorded audit rows are unchanged.

Audit data may contain sensitive operational details. Choose a retention period according to local policy; there is no automatic deletion.

Authenticated Web requests to selected workspace and management routes that return 403 or 404 after request validation produce best-effort `web.operation.denied` records. The actor is the human account or scoped key; the target contains a fixed operation name, method, status and a validated numeric/UUID resource identifier when available. It excludes commands, paths, request bodies, query strings, tokens and error messages. Identical records are deduplicated within each one-minute window, and at most 30 distinct denial records are attempted per process per window. Storage-pressure admission applies; if the budget or storage reserve is exhausted, additional denial events are omitted. Unauthenticated requests, invalid CSRF, unknown routes and MCP tool errors are outside this policy. Use independent proxy/security monitoring when comprehensive attempt accounting is required. Stop the gateway, take an offline backup, and run the local maintenance script with the same data volume and an operator-controlled private export directory. Example native commands (replace DATA_DIR with the actual volume path):

```sh
DATA_DIR=/data ssh-gateway audit-retention --days 90
DATA_DIR=/data ssh-gateway audit-retention --days 90 --apply --export /protected-archive/audit-archive.jsonl
```

For Compose, use a one-off container with the same volume, e.g. `docker compose -f compose.example.yml run --rm --no-deps ssh-gateway ssh-gateway audit-retention --days 90` while the service is stopped. Apply requires a new absolute export path and refuses overwrite; it writes a mode-0600 JSONL archive and syncs it before deleting matching rows in one transaction. Minimum retention is 30 days to preserve recent rate-limit evidence. A failed export leaves all records unchanged; a durable export can remain if database commit fails. Move the archive to protected external storage and verify it. The operation logs only counts, not record contents. This is retention, not tamper-evident logging; job outputs and database pages are not pruned by this script. Monitor storage and plan separate job-history retention.

## Command history and disk pressure

A periodic sweep redacts terminal command/output payload after 7 days, with a combined 1,000-row / 64 MiB logical payload budget. Terminal metadata is retained for 30 days, with a 20,000-row aggregate ceiling; dependent classifier/decision records are deleted atomically. Active work is never pruned. Audit is not automatically deleted: new commands pause at 250,000 audit rows until operator export/pruning. A 256 MiB filesystem free-space reserve pauses command/console admission. Admin inventory returns pressure reasons and limits; eight of 32 in-flight Web request slots are reserved for status/control: four are shared by eligible administrators and live human host owners; the final four are administrator-only. SQLite pages, WAL, unrelated files and socket floods are not hard-capped. Existing in-flight work can temporarily exceed logical budgets; use external monitoring and filesystem quotas. Control capacity is best effort, not guaranteed when storage is already full. If an admission-triggered retention transaction fails, the gateway enters degraded mode and pauses new work. A later successful maintenance sweep must record recovery in audit before clearing the fault.

Before upgrading, migrate externally mounted SSH identities into the dedicated `SSH_MOUNTED_KEYS_DIR` (default `/ssh-secrets`) and update the stored key paths while disabled. Ensure the directory contains only intended SSH identity keys, not encryption master keys or other application secrets. External identities outside the new boundary fail closed. Managed keys are unaffected.

Storage pressure checks also apply to new Web operations and access requests; selected status and control routes retain reserved capacity for authenticated administrative credentials and live human host owners with an existing non-archived host. Owner admission is limited to the shared tier; target-specific ownership, CSRF and storage-growth checks still apply in the request handler. Maintenance removes expired sessions, stale login attempts, expired login device records, expired cached grants and unreferenced old leases/access requests. Session limits are 32 per account / 2,048 total; API key metadata is capped at 200 per account / 10,000 total and lease metadata at 50,000 total (16 concurrent per pair). Key tombstones are preserved; reaching the cap requires operator maintenance, not identifier reuse. Local operator recovery and a physical disk quota are still required; no audit evidence is silently pruned.

Unexpected storage failures in asynchronous execution or console callbacks pause new execution, revoke local connections and terminate tracked SSH processes. Once maintenance succeeds, it records recovery; orphaned local job states are interrupted rather than replayed. Core management mutations and the identity API commit alongside their audit event. Revocation writes still require writable storage; a host operator must recover an exhausted or unavailable volume. An authorized MCP command cancellation requests termination of the tracked local SSH process even if the cancellation state or audit write fails. A recording failure returns an error rather than a cancellation receipt and pauses execution through the storage-fault gate. A cancellation state successfully written before an audit failure is retained. Check job state after storage recovery; an unsuccessful queued cancellation may still leave the job queued. Local termination does not undo remote effects or guarantee remote descendants have stopped. SQLite may automatically roll back a failed transaction; the gateway preserves the original error so storage faults remain detectable. Errors reading `Database is blocked until abandoned asynchronous transaction work settles` mean a code defect handed asynchronous work to a transaction; storage stays refused (fail closed) until that work settles. If it persists, restart the gateway, which clears the block without replaying work, and report the defect with the surrounding log lines. Automated tests exercise SQLite page-limit exhaustion and automatic rollback on isolated fixture databases. This is not a physical-volume exhaustion or deployment recovery drill.

If the audit threshold is reached before any record qualifies for normal 30-day retention, stop the gateway and use the explicit emergency export mode. For example, `ssh-gateway audit-retention --emergency-hours 24` previews eligibility, and `ssh-gateway audit-retention --emergency-hours 24 --apply --export /protected-archive/audit-emergency.jsonl` exports durably before pruning. Emergency mode preserves at least one hour of evidence and records a distinct audit event. Do not use it to replace routine archival; preserve the exported evidence outside the volume. Free space for export and SQLite writes is required.

### Offline recovery from low filesystem space

Audit capacity and filesystem capacity are separate limits. Review the storage pressure reasons in Administration: `audit_capacity` requires evidence export and retention, while `disk_reserve` indicates less than 256 MiB of available space (or a failed space measurement). `storage_fault` or `storage_unavailable` needs storage diagnosis. Logical row deletion can leave reusable SQLite pages allocated; it does not establish that the filesystem has recovered.

1. Stop gateway traffic and all gateway instances sharing the volume. Identify the actual data mount, any filesystem quota, and the protected external archive/backup mount. On the Linux host, use `df -h -- "$DATA_DIR" "$ARCHIVE_DIR"`, `df -i` on the same paths and `du -sh -- "$DATA_DIR"`. Use actual host paths, not assumed container paths. Confirm the archive location is on separate storage, with sufficient capacity and restricted access.
2. Free verified unrelated space or expand the filesystem/quota first. Do not delete database files, WAL/SHM files, managed keys, or unknown files to gain headroom. If safe capacity cannot be restored, leave the service offline.
3. Take a consistent offline backup of the complete volume using the backup procedure above. Preserve the original image revision, ownership, permissions and external key material. Preview audit retention, then export eligible rows to a new absolute filename on the external archive mount using the existing maintenance script. For Compose, explicitly mount the protected archive directory in the one-off maintenance container. Verify the exported JSONL row count against the reported count, and record a checksum on protected storage. Check that recent audit rows and current account/permission records remain intact.
4. Re-measure actual free bytes. If compaction is needed, keep the gateway stopped; use a compatible SQLite tool against the verified database path. Check integrity before and after compaction with `PRAGMA integrity_check;` (expect `ok`) and check foreign keys with `PRAGMA foreign_key_check;` (expect no rows). Inspect `PRAGMA page_count;`, `PRAGMA freelist_count;` and `PRAGMA page_size;` to estimate reusable pages. SQLite's [VACUUM documentation](https://www.sqlite.org/lang_vacuum.html) notes that in-place VACUUM may require free space up to twice the original database size. Provision that headroom plus the gateway reserve and additional operating margin, including space for temporary files, WAL/journal and filesystem quotas; otherwise do not compact. Run VACUUM only with exclusive offline access, an independently verified backup, and no open transaction. Never remove sidecars manually or enable automatic compaction as an emergency action.
5. Verify actual filesystem headroom again, not only database size or row counts. Start the matching image in isolation and check storage pressure, audit history, accounts, host assignments and key/lease state. Resume traffic only after admission is healthy and the normal upgrade/restore checks pass. If integrity or logical-state checks fail, stop, retain evidence and restore the matching pre-maintenance volume and image; reconcile any restored revocations before enabling traffic.

The disposable database test in `test/audit-retention.test.js` rehearses logical export, preservation and offline compaction. It is not a real deployment or physical low-space recovery drill; an operator must verify actual mount headroom on the affected system.

Explicit host suspension, identity disable, ownership transfer, archive, credential replacement and managed-key rotation/revocation attribute affected console revocations to the initiating principal. Background expiry and authorization checks retain system attribution. A result already revoked is not audited again. Console revocation checks running processes every second, independently of a cursor-based sweep of at most 64 historical result records per tick. The monitor selects authorization metadata only. Historical access is revalidated synchronously before any output is returned, even if its asynchronous cleanup batch has not yet run. Local revocation cannot recall output already delivered.

**Go to terminal directory** beside Refresh opens the last OSC 7 directory reported by this SSH tab. Clear any selection first. Reconnecting clears the report. Any remote program can report a misleading or stale path, so check the resulting breadcrumb before making changes. SFTP permissions still apply and chroot paths may differ. Use Edit remote path if the shell does not report a directory.

If no report is available, choose **Copy** in the setup dialog. Run the block in the remote Bash session (5.1+ with Python 3), then retry sync. For future sessions, add the block once to the remote user's ~/.bashrc. Copying alone never sends input or edits files. Zsh users can call the function from a precmd hook instead of using PROMPT_COMMAND. Use an empty URI host as below or the exact configured SSH address.

~~~bash
__gateway_osc7() {
  python3 -c 'import os, urllib.parse; print("\033]7;file://" + urllib.parse.quote_from_bytes(os.getcwdb()) + "\007", end="")'
}
if [[ " ${PROMPT_COMMAND[*]} " != *" __gateway_osc7 "* ]]; then
  PROMPT_COMMAND+=(__gateway_osc7)
fi
~~~

In Files, select a regular file and choose **Preview** to read at most 64 KiB of UTF-8 text. The preview requires the same live terminal and SFTP read permission, renders text without interpreting markup, and clears when the pane, session or selection changes. Unsupported text encodings, binary or larger files remain download-only.

The **Permissions** column shows Unix access bits. Select a permission value on a regular file or directory to change it. Enter three octal digits (optionally prefixed with zero) or toggle Read, Write and Execute for Owner, Group and Others. On directories, Enter means traversal. For example, `0640` grants owner read/write and group read. Changes apply to one item only. They require SFTP read and write, remote authorization and a server that accepts opening the item for reading and changing its permissions by handle. Symbolic links, special files and entries with setuid, setgid or sticky bits are display-only. A dash means no mode was reported.

**New file** creates an empty file with a default of `0600`. **New folder** requests `0755` by default. The server's umask can further restrict folder permissions. Use the arrow next to Upload to select permissions for one upload. The regular Upload button keeps its private default. Nonempty custom uploads also need `fsync@openssh.com`. The gateway verifies custom file permissions after publishing through the existing no-overwrite flow. If confirmation fails, check the Permissions column before using the file. Do not repeat the upload.

**Edit text file** requires both SFTP read and write on the connected terminal. Stock OpenSSH supports optimistic Save when the negotiated POSIX rename extension and target metadata/write-access checks pass. Mixed line endings, unsupported metadata and unsupported transports remain read-only. Preview remains available with read access alone.

Check the account, host and absolute path before choosing **Save**. The built-in OpenSSH adapter checks SHA-256 and available POSIX metadata immediately before atomic replacement, but a concurrent change between that check and rename can still be overwritten. It verifies numeric UID/GID and ordinary mode bits; do not use it on files that depend on ACLs, extended attributes, hardlinks, stable inode identity or special permission bits. Use the terminal for those files. A strict conditional replacement adapter, if explicitly supplied, provides a stronger contract. The 64 KiB limit includes the UTF-8 BOM and original line endings. Closing a changed draft prompts for confirmation. Hiding the browser tab keeps a changed draft. Switching terminal tabs asks before discarding it; losing access or disconnecting clears it. After a conflict, copy your changes before reopening the current file. After a missing receipt, verify the remote contents before editing again. The gateway never retries publication. An interruption may leave a private `.ssh-gateway-edit-*.part` file. Check for active edits before removing it.

Set **Admin → Settings → File transfers** to an integer from 1 to 1024 GiB per file. The default is 10 GiB. Refresh Files after a change. The gateway checks the limit again when a transfer starts and counts actual bytes. The legacy JSON API retains its 8 MiB ceiling and accumulates downloads in a single bounded buffer, released on cancellation, timeout or revocation.

Files sends raw upload bytes and uses the browser download manager for downloads. Check browser download status for final local completion. The gateway stops a transfer after 60 seconds without byte progress. Keep the terminal and login session active. Session expiry, permission changes, remote disk capacity or a proxy deadline can still interrupt a transfer. Set the reverse proxy body limit at least as high as the configured maximum, disable request and response buffering, allow idle timeouts longer than 60 seconds and avoid a shorter total upstream deadline.

For example, inside the existing authenticated Nginx proxy location for the transfer endpoints, retain the upstream and forwarded headers and add these directives for the default limit. Adjust every intermediary, including any CDN with a smaller hard cap. HTTP 413 can come from either the gateway or a proxy.

```nginx
client_max_body_size 10g;
proxy_http_version 1.1;
proxy_request_buffering off;
proxy_buffering off;
client_body_timeout 120s;
proxy_send_timeout 120s;
proxy_read_timeout 120s;
send_timeout 120s;
```

Before registration, **Stop browser upload** aborts only the local request. A buffering proxy might already have sent the body. If status stays unavailable, check proxy routing and buffering. Inspect the destination before retrying an uncertain upload.

Files measures acknowledged writes or bytes handed to the download sink. Speed and ETA use successive status samples. Download totals come from the initial file size and disappear if the file grows past it. Even at 100%, wait for publication and the final upload confirmation.

Only a successfully listed directory enables Upload and New folder. During publication, Cancel is disabled. A staging cleanup warning confirms that the destination was published. Do not upload the file again.

SFTP uploads create new files only. An existing destination, including a symlink, is not replaced: choose a different name. The gateway stages a mode-0600 file in the destination directory, writes bounded SFTP chunks, then uses the server's `hardlink@openssh.com` extension to publish without replacing an existing name. The destination filesystem must support hard links; the gateway does not fall back to a destructive upload.

On an error the gateway tries to remove its staging name while the authorized file channel is usable. After disconnect, timeout, or process exit, verify the destination before retrying: publication may have completed without a response. An interrupted publication or missing acknowledgement is reported as an unknown outcome, not confirmed failure. Refresh the directory and inspect the final file; the browser never retries an upload automatically. An abandoned `.ssh-gateway-upload-*.part` may remain. After verifying it does not belong to an active transfer, an authorized operator can remove it. A successful API response can include `cleanup_pending: true` if the final file was published but removing the staging name failed.

A transfer continues when the Files pane closes or another terminal becomes active; its final outcome then appears in the status notice, prefixed with the account, host and directory. **Cancel transfer** stops an in-flight upload or download on the active browser's exact terminal session. The gateway closes only that transfer's SFTP channel, not the terminal. If the upload is already being published, the gateway does not cancel it; check the destination. An interrupted upload can leave a staging name (see above). Once the gateway starts transferring, the active Files pane shows bytes acknowledged by SFTP on upload or bytes read by the gateway on download. The upload total is known; downloads do not show a percentage because the remote file can change. These counters do not measure browser-to-gateway traffic, and publication is a separate step. An operation too fast to sample or waiting on the browser request shows activity rather than an estimate.

A browser SFTP timeout closes the file channel only; a healthy interactive terminal can remain connected. Revocation still closes the affected terminal transport through workspace lifecycle handling. Login commits the new session and its audit event together before issuing the session cookie; host organization changes are likewise audited transactionally.

### Manage browser serial grants

When browser serial is enabled, a signed-in administrator who used MFA can open **Administration → Users → [human account] → Overview** and grant or revoke access to the displayed port. A grant does not confer SSH access. The recipient must sign in using MFA to open the serial console. Revoking a grant terminates that account's active serial session. Reload the account Overview if the operator replaces the enrolled port before confirming a change. Serial selection is also bound to the enrollment and current grant: replacing either invalidates an old Recovery action or Serial tab even if the displayed port name is unchanged. Select the port again before connecting. Tickets still require live MFA and the original session.
