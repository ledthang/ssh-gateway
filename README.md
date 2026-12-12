# SSH Gateway

Self-hosted, browser-first SSH host manager: a compact multi-host workspace with terminal tabs, connected-session SFTP, host telemetry and administration. MCP is an optional integration for automation agents.

> **Release status: pre-production.** The implementation is tested, but independent security review, independent key protection/restore verification and administrator MFA enforcement/recovery rehearsal remain open. Do not expose the service publicly or use it for privileged production access until the [release-readiness gate](docs/release-readiness.md) is satisfied.

## Start

```sh
docker compose -f compose.example.yml up -d --build
```

Open [http://127.0.0.1:3000](http://127.0.0.1:3000). Retrieve the one-time administrator password from private container logs and change it at first login. Add a host and generate a dedicated SSH account in Administration. Verify the remote host key independently, install the public key, test and activate. No mounted secrets or AI configuration is required for managed onboarding.

The Web listener uses port 3000; MCP uses 3001. Both are published only to loopback in the sample. Use a trusted TLS reverse proxy, set secure cookies and restrict network access before remote use. Keep the entire data volume private and backed up.

## Capabilities

- Grouped SSH hosts/accounts, multiple PTY tabs, reconnect, favorites and search.
- Session-bound SFTP and Linux host telemetry.
- Human users, service accounts, groups, scoped API keys and account-based authorization.
- Managed SSH key generation, verified host-key pinning, rotation and revocation.
- Optional MCP access with leases, explicit standing eligibility and auditable command approval.
- Optional bounded AI classifier and Discord one-shot approval, configured in WebUI.

## Documentation

| Guide | Contents |
| --- | --- |
| [Getting started](docs/getting-started.md) | Install, first login, SSH onboarding and workspace |
| [Configuration](docs/configuration.md) | Deployment variables, data and settings contract |
| [Access and MCP](docs/access.md) | Users, groups, API keys, leases and MCP tools |
| [Command approval](docs/approval.md) | Deterministic rules, classifier and Discord |
| [Operations](docs/operations.md) | Backup/restore, upgrade, recovery, troubleshooting |
| [Architecture](docs/architecture.md) | Source layout, boundaries and execution lifecycle |
| [Development](docs/development.md) | Tests, coding workflow and release process |
| [Release readiness](docs/release-readiness.md) | Verified controls and outstanding production gates |
| [Security](SECURITY.md) | Threat model, limitations and reporting |
| [Design](DESIGN.md) | Current UI contract |

## Images and development

CI publishes `ghcr.io/ledthang/ssh-gateway:latest` (main), `sha-<short-commit>` and semantic release tags for AMD64 and ARM64 after all five gates pass. Pin a tested tag or digest for deployment. Package visibility is controlled by the repository owner.

For local development: Node.js 22.13+, OpenSSH client tools, `npm ci --ignore-scripts`, `npm start`. Run `npm test`, `npm run check`, `npm run lint` before submitting a PR. See the development guide for isolated SSH and browser fixtures.

Everything in this repository is public. Use only synthetic, publishable examples. See [AGENTS.md](AGENTS.md). No license has been selected; copyright remains with contributors.
