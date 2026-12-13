# SSH Gateway

A self-hosted SSH workspace for operators and automation agents. Manage remote
hosts from a browser, open multiple terminals, transfer files through the active
SSH session, and grant scoped command access to MCP clients when needed.

**Status:** Pre-production. Use in a controlled private network only.
See [release readiness](docs/release-readiness.md) and [security](SECURITY.md)
before deploying against privileged systems.

## Features

- Host-first workspace with terminal tabs, reconnect, favorites and Linux telemetry.
- Session-bound SFTP with breadcrumbs, filtering, sorting and bounded multi-selection.
- Managed SSH credentials with encryption at rest, host-key pinning and rotation.
- Human and service accounts, groups, scoped API keys, administrator TOTP MFA.
- Optional MCP command access with leases, deterministic authorization, manual
  approval, a bounded AI classifier and Discord approval.
- Auditable host/account lifecycle, offline backup and audit export.

## Quick start

Requires Docker Engine and Compose. From a checked-out revision:

```sh
docker compose -f compose.example.yml up -d --build
docker compose -f compose.example.yml logs ssh-gateway
```

1. Open [http://127.0.0.1:3000](http://127.0.0.1:3000) and sign in as `admin` using the
   one-time password from private container logs.
2. Change the password and enroll an authenticator when prompted. Store recovery
   codes securely. The container enforces administrator MFA by default.
3. Open Administration, create a host and enroll a dedicated SSH account.
   Verify its host fingerprint through an independently trusted channel.
4. Return to Workspace and connect.

WebUI and MCP listen separately on ports 3000 and 3001; the example publishes
both to loopback only. No AI provider or external secrets mount is needed for
initial setup. Use a trusted TLS reverse proxy, secure cookies, network
restrictions, protected encryption keys and consistent offline backups before
remote operation. See [configuration](docs/configuration.md).

## Container images

Images for Linux AMD64 and ARM64 are published to
`ghcr.io/ledthang/ssh-gateway` by the main/tag CI workflow.
Use a tested revision tag (`sha-<short-commit>`) or immutable digest rather than
an unpinned `latest`. See [operations](docs/operations.md) for upgrades and rollback.
Publishing a build does not certify its suitability for production.

## Documentation

| Guide | Purpose |
| --- | --- |
| [Getting started](docs/getting-started.md) | Install, MFA, SSH onboarding and workspace |
| [Configuration](docs/configuration.md) | Deployment settings, storage and encryption |
| [Access and MCP](docs/access.md) | Users, groups, API keys, leases and tool protocol |
| [Command approval](docs/approval.md) | Manual, AI and Discord approval |
| [Operations](docs/operations.md) | Backup, restore, recovery, archival and audit |
| [Architecture](docs/architecture.md) | Module boundaries and execution lifecycle |
| [Development](docs/development.md) | Local tests, contributions and release workflow |
| [Release readiness](docs/release-readiness.md) | Required verification before production |
| [Security](SECURITY.md) | Threat model, limitations and vulnerability reporting |
| [Design](DESIGN.md) | Workspace and administration UI contract |

## Development

Node.js 22.13+ and OpenSSH client tools are required for native development.

```sh
npm ci --ignore-scripts
npm test
npm run check
npm run lint
npm start
```

Use isolated synthetic data and the SSH/browser fixtures described in the
[development guide](docs/development.md). The project does not require a frontend
framework or bundler. Read [AGENTS.md](AGENTS.md) before contributing.
Do not put private infrastructure configuration, logs or credentials in public issues.

## License

[MIT](LICENSE). Third-party software retains its original terms; see
[third-party notices](THIRD_PARTY_NOTICES.md).
