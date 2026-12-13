# Command approval

The gateway checks the live key, owner, SSH assignment, effective access policy, lease and hard denials before accepting a request. This policy governs MCP execution only, not interactive SSH or the administrator console.

- A few exact non-root diagnostics are directly allowed under standard temporary policy.
- The optional classifier may approve only normalized service enablement or bounded ActiveState/SubState operation shapes. Logs, general service status, arbitrary shell commands and sensitive reads require human review unless an exact valid human approval already exists.
- Hard denials cannot be overridden. Root and standing require one-shot human approval. Only the live host owner may approve or deny a pending command. The owner must be independent of both the key recipient and its recorded human issuer.
- Temporary non-root standard approvals can be reused for the exact command only, capped by the original live lease. The WebUI offers 15 minutes. Manual, root and standing approvals cannot be reused.

The immutable built-in prompt is [COMMAND_APPROVAL.md](../COMMAND_APPROVAL.md). The classifier returns a structured classification, integer score (0–100) and reason code; safe/read_only at 0–20 may auto-approve within deterministic eligibility. The score is ordinal, not a calibrated probability. The provider receives only the operation shape, never literal service name, host, user or SSH credentials. Verdicts bind to the exact request/principal/destination/lease and policy/config revision and are rechecked before dispatch. Malformed, stale, risky or unavailable outcomes stay pending.

## Provider setup

Administration → Settings → Command approval. Disabled by default. Enter OpenAI-compatible chat completions URL, model, 500–4000 ms timeout, optional API key and destination IPv4 pin. Enable/save and test the saved connection (synthetic prompt, no job creation). Use HTTPS with credentials. Private destinations require an explicit IPv4 pin; HTTP is permitted only for pinned private providers without a key. Public DNS must resolve to allowed public IPv4 and is pinned for each connection; no redirects or proxies. Special-use destinations and IPv6 are rejected. Enforce network egress restrictions separately.

Secrets are write-only, encrypted and bound to the endpoint. Disable retains config and key; remove or replace explicitly before changing destination. Settings updates use human administrator sessions, CSRF, revision checks and audit. Two concurrent model requests are allowed. Real model performance still requires calibration and operational verification.

## Owner inbox

Open the Workspace account menu and select Owner inbox. Check the requester, key label, host, destination, SSH account and exact command before choosing Approve once or Deny. Reviewing or dismissing a temporary access request never grants a lease.

Missing ownership, unknown issuance or conflicting roles leave human review unavailable until expiry. No administrator fallback is provided. Use a fresh key issued by an independent human session when provenance is missing. Ownership transfer invalidates pending work. Issuance records cannot detect copied credentials.

Discord command delivery and decisions are suspended. Existing configuration does not authorize an external decision. Old messages may remain visible.
