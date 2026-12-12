# Agent instructions — SSH Gateway

The primary product is a **Web SSH host manager**, with MCP as an optional agent interface. Do not center architecture, naming or UI on MCP alone.

This repository is **PUBLIC** and must remain safe to publish, fork, clone, and index.

## Mandatory publish gate

Before every commit, PR, issue, release, or documentation update:

- Do not include real homelab topology, hostnames, internal/public infrastructure DNS names, real IP addresses, private subnets, identities, usernames tied to private infrastructure, hardware inventories, certificates, credentials, SSH keys, API tokens, server logs, internal URLs, or snippets from private repositories.
- Use placeholder identities (e.g. `example-host`, `operator`) and reserved example domains (`example.com`) and documentation networks (e.g. `192.0.2.10`).
- Never copy live configuration, issue text, or troubleshooting logs from private infrastructure into this repository.
- Keep real hosts, credentials, policies, audit records and deployment-specific settings in private external runtime storage; treat screenshots and test fixtures as publishable content and sanitize them too.
- Run a secret scanner and manually inspect each diff. A clean automated scan does **not** prove that operational data has been removed.
- If there is any doubt, **do not publish**; ask for review.

## Design constraints

- Deny by default; all remote command execution is authenticated and authorized.
- Identity is scoped by agent, target host, and SSH principal.
- Root access requires an explicit time-limited lease and still goes through per-command policy.
- Policy hard denials take precedence over the AI reviewer. The reviewer must never elevate permissions or approve its own request.
- Human approval requires a distinct authenticated human principal.
- Every approval is bound to the exact command invocation, principal, destination, scope, and expiration; invalidate on revocation.
- No `InsecureIgnoreHostKey` or equivalent production bypasses.
- Fail closed if approval providers, auth services, or storage are unavailable.
- Add tests for bypasses, prompt injection in output, revocation, concurrency, and permission boundaries.

## Frontend design and UX gate

For any change to HTML, CSS, browser JavaScript, layout, navigation, dialogs, forms, terminal tabs, file browser, account management, or administration:

1. **Read both installed skills first**: `.agents/skills/minimalist-ui/SKILL.md` for restraint and visual hierarchy, and `.agents/skills/avoid-ai-design/SKILL.md` for anti-pattern auditing. The former is intentionally opt-in upstream; this project explicitly opts in for UI work. Read the relevant anti-pattern references when needed.
2. **Product context overrides generic aesthetics.** This is a daily-use technical SSH client, not a marketing site or editorial document. Use restrained neutral surfaces, high legibility, compact predictable spacing, stable navigation, semantic status colors, and a terminal-first workspace. Do not copy the minimalist skill's warm-light palette, editorial serifs, bento grids, giant spacing, animated reveals, or decorative imagery into this application. System UI fonts and readable monospace are valid. Use existing intentional theme choices rather than blindly swapping them for another trend.
3. Do not ship decorative gradients, glow, glass effects, badge clutter, nested cards, ornamental headings, generic SaaS copy, arbitrary icon containers, or excessive rounded surfaces. Use flat dividers, real semantic labels, functional controls, and task-driven hierarchy. Dark/light themes must share a coherent token contract.
4. Start from actual user flows and realistic synthetic data. Preserve existing behavior and access controls. Favor keyboard shortcuts and focus order, named resource selectors instead of numeric IDs, visible loading/empty/error states, accessible dialogs, and useful feedback. No unrequested dependencies, external assets or CDN calls.
5. Maintain a single shared design contract in `DESIGN.md` for substantive multi-page work; reuse tokens and primitives. Do not let login, workspace and administration become unrelated styles.
6. For source review, run `node .agents/skills/avoid-ai-design/scripts/detect.mjs login.html app.html ui.html public/assets` (adjust to actual changed frontend paths). Treat findings as heuristics, not a substitute for product judgment. This scanner is manual and read-only; do not enable its optional hooks or scan private runtime directories. Document intentional exceptions rather than mechanically chasing a score.
7. Render the affected screens with Chromium/Playwright, inspect sanitized screenshots at desktop and narrow widths, test keyboard navigation, meaningful task completion, error states, login/password flows where relevant, and check that no console errors occur. CI passing alone does not certify visual quality. Do not claim screenshots were reviewed or a workflow verified unless actually checked. Use synthetic hosts and credentials for all artifacts. Never upload private deployment screenshots into this public repository.

## Workflow

Prefer PRs for meaningful changes; run formatting, tests and security checks before merge. Document the changes and remaining security limitations accurately. Never claim a security control exists until it is implemented and tested.

## Source and documentation ownership

Use `src/application.js` as the composition root; keep HTTP transport, access control, SSH, approval and persistence in their own modules. Browser pages contain markup only; use explicit native modules under `public/assets` and register every served asset in the exact-path manifest. No production data is permitted in tests. See [architecture](docs/architecture.md) and [development](docs/development.md). Update the relevant canonical document with each behavioral change: README for entry points, `docs/` for operator/developer workflows, SECURITY.md for threat model and residual risks, DESIGN.md for UI contract, COMMAND_APPROVAL.md for the shipped prompt. Do not duplicate policy or maintain historical progress logs in these documents. Track unresolved work in issues.
