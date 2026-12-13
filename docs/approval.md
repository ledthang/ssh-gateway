# Command approval

The gateway checks the live key, owner, SSH assignment, effective access policy, lease and hard denials before accepting a request. This policy governs MCP execution only, not interactive SSH or the administrator console.

- A few exact non-root diagnostics are directly allowed under standard temporary policy.
- The optional classifier may approve only normalized service enablement or bounded ActiveState/SubState operation shapes. Logs, general service status, arbitrary shell commands and sensitive reads require human review unless an exact valid human approval already exists.
- Hard denials cannot be overridden. Root and standing require one-shot human approval. Only the live host owner may approve or deny a pending command. The owner must be independent of both the key recipient and its recorded human issuer.
- Temporary non-root standard approvals can be reused for the exact command only, capped by the original live lease. The owner inbox defaults to Approve once. For eligible commands, Allow for 15 minutes ends earlier if the original lease expires first, and Allow until lease ends uses the original lease expiry. Confirm the displayed expiry before accepting. Manual, root and standing approvals cannot be reused.

The immutable built-in prompt is [COMMAND_APPROVAL.md](../COMMAND_APPROVAL.md). The classifier returns a structured classification, integer score (0–100) and reason code; safe/read_only at 0–20 may auto-approve within deterministic eligibility. The score is ordinal, not a calibrated probability. The provider receives only the operation shape, never literal service name, host, user or SSH credentials. Verdicts bind to the exact request/principal/destination/lease and policy/config revision and are rechecked before dispatch. Malformed, stale, risky or unavailable outcomes stay pending.

## Provider setup

Administration → Settings → Command approval. Disabled by default. Enter OpenAI-compatible chat completions URL, model, 500–4000 ms timeout, optional API key and destination IPv4 pin. Enable/save and test the saved connection (synthetic prompt, no job creation). Use HTTPS with credentials. Private destinations require an explicit IPv4 pin; HTTP is permitted only for pinned private providers without a key. Public DNS must resolve to allowed public IPv4 and is pinned for each connection; no redirects or proxies. Special-use destinations and IPv6 are rejected. Enforce network egress restrictions separately.

Secrets are write-only, encrypted and bound to the endpoint. Disable retains config and key; remove or replace explicitly before changing destination. Settings updates use human administrator sessions, CSRF, revision checks and audit. Two concurrent model requests are allowed. Real model performance still requires calibration and operational verification.

## Classifier calibration

Run the opt-in evaluation from a trusted development checkout with Node.js, using a separately selected provider configuration. The script creates an in-memory settings database and never opens the deployed gateway database, creates jobs or executes SSH commands. For example:

```sh
CALIBRATION_ENDPOINT=https://provider.example.com/v1/chat/completions \
CALIBRATION_MODEL=example-model CALIBRATION_SAMPLES=10 \
node scripts/calibrate-classifier.js
```

Set `CALIBRATION_KEY` privately in the environment if authentication is needed, `CALIBRATION_DESTINATION_IP` for a private pinned destination, and `CALIBRATION_TIMEOUT_MS` (500–4000; default 4000). The same production provider validation, prompt, normalized shapes, response parser and threshold are used. Samples are sequential, 1–100 per shape (default 10). The report includes coverage, valid verdict rate, p50/p95 response time and policy revision. The script exits unsuccessfully if any sample fails to auto-approve or yields an unavailable/invalid verdict. It never prints the endpoint or key; the model identifier is included, so review the report before sharing.

Only two operation shapes are eligible for model review. Negative fixtures check deterministic exclusion before model dispatch. This measures repeatability and availability for the eligible shapes, not a model-wide false-allow rate or security guarantee; the threshold remains immutable. Record real-provider results privately before considering model calibration complete.

## Owner inbox

Open the Workspace account menu and select Owner inbox. The inbox distinguishes an active AI review from a request waiting for its host owner. Check the requester, key label, host, destination, SSH account and exact command before choosing Approve once or Deny. Approve once does not remember the command. Reviewing or dismissing a temporary access request never grants a lease. In Administration, Jobs & approvals shows a recorded decision source when known; historical records are not inferred.

Missing ownership, unknown issuance or conflicting roles leave human review unavailable until expiry. No administrator fallback is provided. Use a fresh key issued by an independent human session when provenance is missing. Ownership transfer invalidates pending work. Issuance records cannot detect copied credentials.

Discord can send generic WebUI-only reminders when the saved channel has exactly one mapped active human account with completed setup who is the independent current owner of the pending request, including non-administrator owners. Only human administrators can configure the integration. Service accounts, disabled accounts, incomplete setup and owners who lose authorization cannot receive notices. No command, destination, requester, job ID or action button is disclosed. Legacy configurations are disabled until explicitly re-enabled. Multiple mapped approvers receive no notices; Discord decisions remain disabled until owner-specific audience authorization is available. Use a private channel with a trusted audience; guild administrators may still have access. Old messages may remain visible.
