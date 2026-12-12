# SSH Gateway design contract

A dense remote-access client for operators, not a landing page. Preserve terminal space and let users find, select and connect to SSH accounts without digging through forms.

## Tokens
- Canvas #171919, panels #202323, controls #292d2d, dividers #3a4140.
- Text #e6e9e7, muted #a7afac, selected/focus #9cc2d8 / #2e4149.
- Terminal #101212. Green #87bca1 indicates enabled/ready; red #e9a39e indicates errors.
- Native system UI typography, 14px UI / 12px secondary; monospace for terminal and credentials. Radius 4px; 8–12px working gaps.

## Structure
Workspace: one header, collapsible folder tree with named SSH identities, full-height terminal, tab strip, status line; separate files and account views. Administration: grouped persistent sidebar, one resource list per route, compact page title/description, search, and resource-specific actions. Keep create forms in native modal editors; use a dedicated setup dialog and a Manage dialog for multi-action rows. Login: a standalone form without workspace DOM, decoration or unrelated content.

## Interaction
Selection and connection are separate actions. Enter or double-click connects; the explicit Connect button is always available for selected enabled accounts. Show disabled controls rather than invite requests that will fail. No automatic SSH connections on host selection. Use named resources, visible input labels, and permissions checkboxes. Credentials use a one-time modal, never a general notification. Destructive actions require confirmation; no background credential copying or saving.

## Refused defaults
No decorative gradients, card dashboard, editorial hero, emoji illustrations, giant whitespace, all-caps microheadings or remote assets. Neutral technical chrome is intentional. Scanner findings are heuristics, not authority. Preserve existing auth, host-key verification, backend deny-by-default and permissions. Screenshots/test fixtures must be synthetic.

Managed SSH setup is a dedicated modal task sequence: generate, copy public setup command, independently verify host identity, test, activate. Resume incomplete setups from the account table. Keep errors next to the relevant task and never render private key material.

Resource-first administration is inspired by MCPHub's separated management routes and server editor dialogs, without copying code or branding. Hosts, SSH accounts, users, groups, user permissions, API keys, MCP agents, agent permissions, leases, jobs, audit and console have distinct navigation entries. Preserve the terminal-first workspace and existing permission semantics; no new dependencies.

Workspace hierarchy: group headings have distinct weight, count and disclosure markers; each host appears once above its remote user accounts. Selection controls and Connect live together in the explorer footer. Terminal/Files switches sit above the work surface, with optional explorer collapse and status-aware terminal tabs. Account management uses a list plus modal editors. Administration group headings use a higher contrast and structural divider, with child navigation indented. Do not conflate selected SSH account with an already active terminal session.

Consolidated management: Hosts (grouped list → host detail with SSH accounts), Users (Users/Groups lists → detail with contextual permissions, membership and API keys), Jobs & approvals, Audit log, Command console. MCP-enabled keys retain their key-scoped access and leases under the owning user's API-key detail. Existing standalone keys are visible only for compatibility; never create a second MCP key in the UI. Preserve separate existing authorization semantics without implicit permission elevation. Shared version and local SVG favicon.

Workspace has persistent Terminal / Files / Administration navigation in the sidebar, independently collapsible connection explorer, and a contextual operation header. The account dropdown owns account and sign-out actions. Files uses a single toolbar with selected-row operations rather than repetitive action buttons; double-click/Enter opens a directory or downloads a file. Preserve SFTP guards for selected connection and directory.

User Permissions is the single detail tab for user/group SSH grants and key-scoped MCP grants/leases; API Keys creates or revokes credentials and links to Permissions. Contextual host, user, group and key form selectors are locked to the entity being edited. User/group permissions remain distinct from MCP-key permissions in the underlying security model.

## Host-first workspace (current direction)
The workspace sidebar contains only the grouped SSH host/account explorer. Clicking an account connects or focuses its existing live/connecting tab. Administration is reached through the account dropdown (admin only). Terminal tabs and a compact active-session footer frame the operation area. Files opens as a split view only on a connected terminal, uses its exact SSH transport, and closes/reset selection on tab switch/disconnect. Existing scoped API clients retain independent SFTP. Telemetry collectors, unified account permissions, and WebUI-first command approval settings are separate follow-up tasks. This supersedes earlier persistent Terminal/Files navigation and separate Connect button proposals.

The session footer samples the active connected Linux host over a separate bounded SSH exec channel, never the interactive PTY. CPU/network require two samples; unsupported metrics are unavailable, not zero. Poll only active visible workspace sessions, do not extend idle timeout for metrics, stop on disconnect or revocation, and cap output/time/failure retries. Files split is resizable on desktop using pointer or arrow keys; narrow screens stack the panes.

Users redesign stage 1: one creation choice for User, Service account and Administrator; existing Viewer records remain restricted pending migration. Direct resource links, account property rows and contextual actions replace duplicate Open controls and one-row account tables. Remove standalone Agent creation and Legacy keys management from WebUI; legacy credentials remain accepted during migration. Grant sources remain separate until migration tests are complete.

Breaking development change: only account-owned `sgk_` credentials with `mcp:call` authenticate to MCP. Standalone credential issuance/rotation is removed; orphan principals are disabled at startup with their pending execution state invalidated. Viewer cannot be newly created or assigned; old Viewer accounts are disabled without privilege elevation. Keep old database history, not compatibility authentication. Internal per-key execution policy remains until unified account access is implemented.

Account access is authoritative for MCP as well as ordinary users: explicit user/group assignments supply the permitted identities. Administrator interactive access remains implicit, but administrator MCP keys need explicit assignments. Default key execution is temporary (requires a lease), optional key policy may restrict it or choose standing one-shot approval; no separate key grant is needed. Access removal revokes dependent execution state. One-time development cutover invalidates old leases, reusable approvals, pending jobs and standing policies. UI Access displays direct/inherited grants together and separate execution controls only for assigned hosts.
