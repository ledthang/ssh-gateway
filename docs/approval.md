# Command approval

The gateway checks the live key, owner, SSH assignment, effective access policy, lease and hard denials before accepting a request. This policy governs MCP execution only, not interactive SSH or the administrator console.

- A few exact non-root diagnostics are directly allowed under standard temporary policy.
- The optional classifier may approve only normalized service enablement or bounded ActiveState/SubState operation shapes. Logs, general service status, arbitrary shell commands and sensitive reads require human review unless an exact valid human approval already exists.
- Hard denials cannot be overridden. Root and standing require one-shot human approval. Human approval (WebUI or Discord) requires an approver distinct from the requesting API key's linked account.
- Temporary non-root standard approvals can be reused for the exact command only, capped by the original live lease. The WebUI offers 15 minutes. Manual, root and standing approvals cannot be reused.

The immutable built-in prompt is [COMMAND_APPROVAL.md](../COMMAND_APPROVAL.md). The classifier returns a structured classification, integer score (0–100) and reason code; safe/read_only at 0–20 may auto-approve within deterministic eligibility. The score is ordinal, not a calibrated probability. The provider receives only the operation shape, never literal service name, host, user or SSH credentials. Verdicts bind to the exact request/principal/destination/lease and policy/config revision and are rechecked before dispatch. Malformed, stale, risky or unavailable outcomes stay pending.

## Provider setup

Administration → Settings → Command approval. Disabled by default. Enter OpenAI-compatible chat completions URL, model, 500–4000 ms timeout, optional API key and destination IPv4 pin. Enable/save and test the saved connection (synthetic prompt, no job creation). Use HTTPS with credentials. Private destinations require an explicit IPv4 pin; HTTP is permitted only for pinned private providers without a key. Public DNS must resolve to allowed public IPv4 and is pinned for each connection; no redirects or proxies. Special-use destinations and IPv6 are rejected. Enforce network egress restrictions separately.

Secrets are write-only, encrypted and bound to the endpoint. Disable retains config and key; remove or replace explicitly before changing destination. Settings updates use human administrator sessions, CSRF, revision checks and audit. Two concurrent model requests are allowed. Real model performance still requires calibration and operational verification.

## Discord (optional)

In User approval, enter a dedicated bot token, guild/server ID, private text-channel ID and Discord user ID = gateway administrator username mappings. Invite the bot with View Channel, Send Messages and Read Message History in that channel. Deny View Channel to @everyone; permit only trusted members. Leave Discord's Interactions Endpoint URL unset for outbound Gateway component events. No public inbound webhook or privileged intents required.

Specify exact commands allowed to appear externally, limited to fixed diagnostics and bounded systemctl forms. Only these receive Approve once / Deny buttons. Other requests omit command and target and link to WebUI if a trusted HTTPS origin is supplied. Review the external disclosure risk before listing commands. Live mapping, channel/message identity, immutable job and current permissions are checked before decision and dispatch; self approval and replay are rejected. No cached approval via Discord.

Disable or remove bot token to invalidate old buttons. Previously sent messages can remain visible; active message updates are best effort. Network/provider/bot errors leave WebUI authoritative. Synthetic tests do not validate a real Discord guild. See [security](../SECURITY.md).

Discord notifications default to opaque request IDs. Command disclosure requires an explicit exact-command list; destination disclosure is a separate opt-in. Both are required for actionable buttons. Requester identity is withheld. A configuration revision, expiry, invalid audience mapping or channel privacy change invalidates old buttons and triggers best-effort message retirement; cleanup is reported in Settings. Disable before removing the bot token and check pending cleanup. Lost or replaced credentials and uncertain deliveries may require manual deletion. Anyone with channel access can read/copy content; previously delivered copies cannot be recalled.
