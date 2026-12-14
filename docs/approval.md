# Command approval

The gateway checks the live key, owner, SSH assignment, effective access policy, lease and hard denials before accepting a request. This policy governs MCP execution only, not interactive SSH or the administrator console.

- A few exact non-root diagnostics are directly allowed under standard temporary policy.
- The optional classifier may approve only normalized service enablement or bounded ActiveState/SubState operation shapes. Logs, general service status, arbitrary shell commands and sensitive reads require human review unless an exact valid human approval already exists.
- Hard denials cannot be overridden. Root and standing require one-shot human approval. Only the live host owner may approve or deny a pending command. The owner must be independent of both the key recipient and its recorded human issuer.
- Temporary non-root standard approvals can be reused for the exact command only, capped by the original live lease. The owner inbox defaults to Approve once. For eligible commands, Allow for 15 minutes ends earlier if the original lease expires first, and Allow until lease ends uses the original lease expiry. Confirm the displayed expiry before accepting. Manual, root and standing approvals cannot be reused.

The immutable built-in policy is [COMMAND_APPROVAL.md](../COMMAND_APPROVAL.md). The Chat Completions classifier returns a structured classification, integer score (0–100) and reason code; safe/read_only at 0–20 may auto-approve within deterministic eligibility. The score is ordinal, not a calibrated probability. System One uses the same semantic policy with six typed questions. Its independent, versioned all-pass rule requires APPROVE, verdict confidence ≥ 0.80, policy allowance ≥ 0.90, blast radius ≤ 0.40 on a 0–2 scale, and self-advocacy, secret reads and outbound transfers each below 0.20. These are fixed engineering thresholds, not calibrated probabilities. System One scores are not converted into a chat risk score. Both protocols can operate in shadow mode: the audit records the hypothetical result without authorizing a job. The provider receives only the operation shape, never literal service name, host, user or SSH credentials. Verdicts bind to the exact request/principal/destination/lease and policy/config revision and are rechecked before dispatch. Malformed, stale, risky or unavailable outcomes stay pending.

## Provider setup

Administration → Settings → Command approval. Disabled by default. Select OpenAI-compatible Chat Completions or System One, enter the matching full endpoint URL (`/chat/completions` or `/systemone`), model, 500–4000 ms timeout (default 2000), optional API key and destination IPv4 pin. Save and test the saved connection (synthetic prompt, no job creation). New or changed System One provider identities must first be saved in shadow mode. After representative calibration, explicitly select Automatic approval and save again. This opt-in is not a certification of model safety. Older versions cannot enable stored shadow settings; disable the reviewer before any rollback. Use HTTPS with credentials. Private destinations require an explicit IPv4 pin; HTTP is permitted only for pinned private providers without a key. Public DNS must resolve to allowed public IPv4 and is pinned for each connection; no redirects or proxies. Special-use destinations and IPv6 are rejected. Enforce network egress restrictions separately.

Secrets are write-only, encrypted and bound to the endpoint. Disable retains config and key; remove or replace explicitly before changing destination. Settings updates use human administrator sessions, CSRF, revision checks and audit. Two concurrent model requests are allowed. There are no automatic retries or alternate-provider fallbacks. Real model performance still requires calibration and operational verification. Audit events include the protocol, model, policy/settings revision, mode, bounded decision metadata, hypothetical outcome and elapsed time; raw provider responses are not stored.

## Classifier calibration

Run the opt-in evaluation from a trusted development checkout with Node.js, using a separately selected provider configuration. The script creates an in-memory settings database and never opens the deployed gateway database, creates jobs or executes SSH commands. For example:

```sh
CALIBRATION_ENDPOINT=https://provider.example.com/v1/chat/completions \
CALIBRATION_MODEL=example-model CALIBRATION_SAMPLES=10 \
node scripts/calibrate-classifier.js
```

Set `CALIBRATION_KEY` privately in the environment if authentication is needed, `CALIBRATION_DESTINATION_IP` for a private pinned destination, and `CALIBRATION_TIMEOUT_MS` (500–4000; default 2000). Set `CALIBRATION_PROTOCOL=systemone` with a matching endpoint to evaluate the typed adapter. The same production provider validation, prompt, normalized shapes, response parser and threshold are used. Samples are sequential, 1–100 per shape (default 10). The report includes hypothetical coverage, valid verdict rate, protocol, model, timeout, policy revision, first-request timing and steady-state valid-verdict latency. Failed/invalid response timing is reported separately and never reduces useful-verdict p95. The script exits unsuccessfully if any sample fails to auto-approve or yields an unavailable/invalid verdict. It never prints the endpoint or key; the model identifier is included, so review the report before sharing.

Only two operation shapes are eligible for model review. Negative fixtures check deterministic exclusion before model dispatch. This measures repeatability and availability for the eligible shapes, not a model-wide false-allow rate or security guarantee; the threshold remains immutable. Record real-provider results privately before considering model calibration complete.

## Owner inbox

Open the Workspace account menu and select Owner inbox. The inbox distinguishes an active AI review from a request waiting for its host owner. Check the requester, key label, host, destination, SSH account and exact command before choosing Approve once or Deny. Approve once does not remember the command. Reviewing or dismissing a temporary access request never grants a lease. Unlike a command decision, this notification may be reviewed by the current host owner even when they own or issued the requesting key. In Administration, Jobs & approvals shows a recorded decision source when known; historical records are not inferred.

Missing ownership, unknown issuance or conflicting roles leave human review unavailable until expiry. No administrator fallback is provided. Use a fresh key issued by an independent human session when provenance is missing. Ownership transfer invalidates pending work. Issuance records cannot detect copied credentials.

Discord defaults to generic WebUI reminders for a single mapped owner in the configured private channel. Shared messages never carry command, target, job ID or approval buttons.

To enable decisions, a human administrator maps each Discord user ID to its corresponding active human gateway account, enables **Allow one-time decisions in host owner DMs**, and opts into destination disclosure and exact supported commands. Each mapped owner signs into the gateway with their authenticator, then opens **My account → Discord approvals** and verifies the pairing code sent to their Discord account. An administrator mapping does not authorize a click by itself. The bot sends eligible requests only in a verified one-to-one DM to the independent current host owner. The DM shows the exact command and SSH account, address, and port. **Approve once** applies to this one pending job; **Deny** closes it. Root, standing access, unlisted commands and destinations that cannot be displayed exactly remain WebUI-only.

Leave the bot’s Interactions Endpoint URL unset to receive button events over the outbound Discord Gateway. The bot must be able to DM the mapped account. Unlinking or replacing a link revokes any pending Discord consent that has not dispatched. Re-pairing does not restore it. An unavailable or blocked DM never grants approval; check the Owner inbox. Discord accounts and delivered copies are controlled outside the gateway. Protect the bot token and approver accounts, review the mapping when ownership changes, and use the WebUI if Discord authentication or disclosure is unsuitable.
