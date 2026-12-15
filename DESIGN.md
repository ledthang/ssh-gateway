# SSH Gateway design contract

A dense, terminal-first remote-access client for operators. MCP is an optional agent interface, not the organizing principle of the product.

## Connection and inventory layout

Keep search visible in the rail. Filters discloses folder and favorite controls and reports active filter count. The idle terminal searches all eligible SSH accounts independently of rail filters, with favorites first. The plus button opens the same search with independently selectable open sessions first, followed by a New session choice for every eligible account. Duplicate tabs have distinct numbered labels and independent terminal and file contexts. Arrow keys navigate results and Enter in search selects a sole match. Switching to an existing tab never retries a failed connection. Use the same session activation path as the explorer. Show the session footer only with an open tab. On narrow screens, arrange host inventory rows over multiple lines. Keep routine storage information under Storage details below administration content and blocked admission warnings above it.

## Visual system
- Settings rows pair a current value with a trailing action. Transfer ownership opens a separate dialog with no recipient preselected. Keep short detail lists free of search controls. Routine storage metrics are expandable, while blocked admission stays visible.
- Canvas #14191f, panels #1b232c, controls #25313d, dividers #354452.
- Text #e6edf4, muted #a7b6c6, selected/focus #8ccaff / #203e56.
- Terminal #101212. Green #70d7ac indicates enabled/ready; red #ff9993 indicates inactive or error states, and amber #efc178 identifies pending work.
- System UI typography, 14px UI / 12px secondary; monospace for terminal and credentials. Radius 4px; 8–12px working gaps.
- Flat surfaces, real labels, visible focus, contextual toolbars. No decorative gradients, cards, remote assets or editorial styling. Preserve consistent tokens across login, workspace and administration.

## Workspace
The sidebar contains the grouped host/account explorer. Clicking an enabled SSH account always starts a new connection. Its indented terminal children show the session number, live connection state and active selection; selecting a child focuses that exact open tab without reconnecting. Closed or revoked sessions disappear from the tree. A multi-account host expands its accounts. No independent Terminal, Files, Manage or Operations navigation. Failed/disconnected tabs expose explicit reconnect. It reuses the tab and local scrollback, identifies the new shell, and opens no Files pane automatically. A parser overload closes only its tab connection with a diagnostic reason; a stalled parser blocks reconnect rather than sending late replies to another shell. Administration is accessible only to administrators via the account menu.

Multiline or long paste opens a target-scoped, plain-text review dialog with Cancel focused. No paste is replayed on tab switch or reconnect; short single-line text behaves like normal paste. The active terminal has compact Esc, Tab and Ctrl+C controls with larger touch targets on narrow screens. Copy selection is a separate local clipboard action.

An enrolled and granted serial console opens in a named terminal tab. Opening the tab does not claim the adapter. The active tab footer has explicit Connect/Disconnect, shows an allowlisted connection status, and does not offer Files or host metrics. A connected serial tab displays the checked line settings (or explicitly unknown for a legacy worker); after disconnect, it does not show stale settings. A new connection does not replay input.

Single, Dual, Triple and Quad views reuse the same tab-owned terminal surfaces. Keep a single input target. Highlight the focused pane header and keep host, account, session number and connection state visible in split layouts. The tab bar switches sessions and the swap control changes positions without reconnecting. Highlight the drop target when dragging a tab or pane header. Keep adjustable row and column dividers keyboard accessible. Fit each visible surface independently. Preserve the desktop layout across narrow-screen fallback.

The terminal tab strip and active-session footer frame the operation area. Files opens as a resizable split only on a live connected terminal, uses its exact SSH transport, and closes/resets on session change or disconnect. Narrow screens stack panes. Scoped non-browser API clients retain a separate SFTP policy. Never infer a live session from the selected host. The terminal grid fits the visible pane on resize and split changes. Hide scrollbar tracks while preserving scrollback.


File picker, selection dialogs and transfer results are scoped to the current pane generation as well as session and directory. Editing the directory clears old rows; reopening the same session does not revive an old picker or dialog. A completed remote operation cannot be undone by switching tabs.

Show Unix permissions after Size in a monospace column. Editable values open a single-item permissions dialog. Keep octal input and the nine access checkboxes synchronized. New file and folder dialogs reuse those controls. Preserve the one-click upload picker and expose custom upload permissions on its adjacent arrow.

Keep Edit adjacent to Preview. Reuse the text dialog and show the resolved path, host and SSH account. Enable Save only for a changed draft on a supported conditional replacement or optimistic OpenSSH transport. Explain read-only mode and keep the concurrency and metadata warning visible for optimistic drafts. Distinguish a conflict from a missing save receipt and never offer an automatic retry.

The icon-only Files toggle has a tooltip and accessible name. Files has one compact icon toolbar with stable disabled actions, accessible names and tooltips, Home (remote SFTP starting directory), parent, refresh, file operations and Show hidden (off on pane open). One breadcrumb shows the current directory and opens an explicit path editor; no duplicate input or Go. Click a folder name to navigate, use checkboxes for selection, and sort by Name or Size column headers. Write controls require a successfully loaded current directory. In-flight request status remains indeterminate until the gateway reports measured SFTP bytes. Show upload total and download bytes read, not an estimate of HTTP transfer progress. No recursive deletion; batch stops on failure or changed pane context. Go to terminal directory is a one-shot action beside Refresh. It leaves manual navigation in control. Show transfer progress and upload outcomes directly below the path. Keep the selection and size limit in the footer. Disable cancellation during final publication and mark pending staging cleanup as a warning.

The footer samples the active connected Linux host using a separate bounded SSH exec channel, not the interactive PTY. CPU and network rates require two samples; unavailable metrics are not zero. Poll visible active sessions only, without extending idle timeout. Stop on disconnect or revocation.

Host Settings exposes managed SSH keys only to the owner. Key setup requires independent host fingerprint verification and a connection test before activation. Show retired public keys for remote removal. Host Settings lists pending retirement receipts with the recorded account, destination, fingerprint and separate local cleanup and remote removal states. Copy the public key, retry local cleanup, or explicitly confirm remote removal using existing dialogs; completed items disappear. Keep the selected SSH account and recipient after sharing changes while both remain available.

Recovery belongs to an individual host. Place a compact action next to Settings and offer the configured card in failed connection details. List only approved console actions and plain-text notes. An explicitly mapped Serial action requires the separate live MFA serial grant and opens the named tab without connecting. Distinguish no configuration from unavailable access without claiming connectivity. Collapsing SSH accounts leaves Settings and Recovery available in the host heading.

For delegated enrollment, User Overview displays the pending Add server permission with its exact account and destination. The Workspace action appears only for a live recipient. Naming the server opens its disabled draft in Host Settings, with the approved SSH username fixed.

## Administration

User and group SSH assignments are read-only in Administration. Owners change sharing in Host Settings. Host administration displays the current owner and requires explicit confirmation before transfer to another human account.
Shared header/account menu uses vertically centered brand mark, title and version with consistent spacing. A stable sidebar:
- Manage: Hosts; Users (including Groups).
- Operations: Jobs & approvals; Audit log; Command console.
- Settings: Command approval.

Audit keeps Time, Actor and Action columns readable; details display a one-line summary with a keyboard-accessible full-event dialog and copy action. Classifier summaries show model, mode, decision, hypothetical approval and latency when present. Current user/key labels are secondary to immutable recorded actor IDs, retained in the detail and original exports. Other long table values truncate with an explicit full-value action; narrow activity rows use labeled fields without page overflow.

Resource lists lead to details with contextual actions and named selectors. Routine execution and approval actions are directly visible in their rows; complex SSH credential lifecycle operations retain contextual menus. Group membership and account grants are managed from their owning resource. Use native modal editors for creation and sensitive changes, and one-time credential dialogs for generated secrets. Preserve grouped host → SSH account onboarding, explicit host-key verification, connection test, activation and rotation. Confirm destructive operations. Never render private SSH key material.

Users offers three creation types: User, Service account, Administrator. Service accounts cannot log in interactively. Old viewer records are disabled without privilege elevation; do not offer Viewer as a new role. Details expose Overview, Access and API keys. Groups expose Members and Permissions. When enabled, the human account Overview offers a separately confirmed serial grant against the named enrolled port; no serial controls appear on service accounts.

Account/group SSH grants are authoritative for every principal. Administration and ownership alone confer no terminal, SFTP or MCP access. The workspace uses scoped inventory; owners can open Host Settings for their hosts, including drafts, and manage sharing with explicit per-account capability checkboxes. Shared users cannot open Host Settings. File split requires read capability and write controls require write capability. Keys narrow access via scopes and per-key execution policy. Default MCP execution requires a temporary lease; standing requires one-shot approval, and root cannot use standing. The Access tab separates direct/inherited SSH assignments from the selected key's execution policy and active leases. Denying a key does not revoke its owning account's grant; removing an assignment revokes dependent execution state only if effective access is lost. No standalone Agents, Agent permissions or Legacy keys routes.

Only account-owned scoped sgk_ credentials authenticate to MCP. Legacy standalone issuance and authentication are retired. Existing database history is not an authentication compatibility path.

## Access requests

Open Owner inbox from the workspace account menu. A live host owner can grant or deny an existing temporary access request. Show the requester, SSH account, host, purpose, requested duration and expiry; default the duration to the request and allow shortening. Confirm the exact requester, target and duration before issuing a lease. Command approval remains separate. Keep this inbox out of global administration.

## Command approval
The settings page manages the optional provider and displays the actual enforced approval policy and fallback behavior without overriding deterministic SSH authorization or root/standing restrictions. Provider settings are managed in WebUI with explicit enable/disable, destination policy, encrypted credentials and revision checks. Legacy environment configuration is retired. The settings form has a protocol selector and shadow/automatic approval selector. Show the saved policy revision and the fixed risk limit or System One all-pass limits; do not expose editable thresholds. Keep the endpoint, model, timeout and credential controls in the same flat form. Shadow decisions never authorize execution. Job rows show bounded risk/reason metadata, with protocol-specific signals in the audit rather than a fabricated chat risk score. Owners review the exact command and destination in the workspace inbox and confirm one-shot approvals. Discord offers opt-in one-time decisions in the mapped owner’s private bot DM. Shared reminders stay opaque; unsupported requests stay in the Owner inbox. Command decisions have notification-only, selected and all-eligible modes, with a separate lease decision opt-in and clear external-disclosure warning. Lease DM actions grant the requested duration only; shortening remains in the Owner inbox.

## Verification
Use synthetic fixtures and review actual Chromium desktop/narrow screenshots, keyboard focus, error and empty states, multi-tab terminal/SFTP, and user/group/key workflows. Keep authorization fail-closed. CI and scanner findings are evidence, not proof of visual quality or production readiness.

## Implementation ownership

Page markup lives in `login.html`, `app.html` and `ui.html`. Shared auth, dialogs and DOM primitives live under `public/assets/shared`; workspace and administration modules own their respective workflows. `public/assets/styles/main.css` loads ordered stylesheet layers; preserve the cascade and consolidate redundant overrides when changing a component. The Web listener serves an explicit asset allowlist and disallows inline JavaScript. No framework or bundler is required.

## Authentication and settings

Show a password-only sign-in form first. A native modal asks enrolled users for an authenticator code, with an explicit switch to recovery. Optional enrollment starts under My account. Keep mandatory administrator setup gated. Offer a local QR code with a manual fallback, then a one-time numbered list of recovery codes. Separate account security from API keys. Show readable permission names with their scope strings. Host owners see existing grants before opening Manage access. Keep the approval policy summary visible above the expandable rules. After factor acceptance, retry only the session check. Expired or exhausted enrollment returns to password confirmation and clears the QR code and setup key.

## Contextual actions

Show saved reviewer and Discord states before revealing either editor. Closing an editor discards its unsaved fields. Keep delivery warnings, migration notices and the active policy visible. Owner inbox shows one-time actions first. Longer approval windows require expanding Allow repeated use and confirming the exact scope.

List permissions separately for each direct and inherited assignment. Label configured shares separately from effective access. Offer leases only for accounts with effective temporary access on the selected key. Show leases only when present. Label narrow table fields. File actions follow selection and write permissions. On narrow screens the explorer folds while files are open and is restored unless the operator changes it.
