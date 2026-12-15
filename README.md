# SSH Gateway

A self-hosted SSH workspace for operators and automation agents. Manage remote
hosts from a browser, open multiple terminals, transfer files through the active
SSH session, and grant scoped command access to MCP clients when needed.

**Status:** Pre-production. Use in a controlled private network only.
See [release readiness](docs/release-readiness.md) and [security](SECURITY.md)
before deploying against privileged systems.

## Features

- Host-first workspace with independent terminal tabs per SSH account, reconnect,
  favorites and Linux telemetry.
- Session-bound SFTP with breadcrumbs, sorting, bounded multi-selection and
  on-demand navigation to the terminal-reported directory.
- Managed SSH credentials with encryption at rest, host-key pinning and rotation.
- Human and service accounts, groups, scoped API keys, administrator TOTP MFA.
- Optional MCP command access with leases, deterministic authorization, manual
  approval, a bounded AI classifier and a host owner inbox.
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

## Add server for a user

1. As a human administrator, open Administration → Users → the user's Overview. Choose Grant Add server. Enter a trusted IPv4 address, SSH port, non-root username and the server's Ed25519 SHA256 fingerprint verified through a separate trusted channel. One pending permission is allowed per user.
2. The user refreshes Connections, selects Add server and names the draft. The grant is consumed when the draft is created. Revoke Add server removes an unused grant. Existing hosts keep their owners.
3. In Host Settings, generate the managed key, install its public key on the approved remote account, verify and pin the approved fingerprint, test the connection and activate the account. Grant access explicitly under Sharing, including for the owner if needed.

Use host suspension to stop access after enrollment. Contact the administrator if a destination or fingerprint changes. The grant cannot retarget an existing host.

## Container images

Images for Linux AMD64 and ARM64 are published to
`ghcr.io/ledthang/ssh-gateway` by the main/tag CI workflow.
Use a tested revision tag (`sha-<short-commit>`) or immutable digest rather than
an unpinned `latest`. See [operations](docs/operations.md) for upgrades and rollback.
Publishing a build does not certify its suitability for production.

## Native Linux (npm distribution)

The npm distribution is intended for a dedicated unprivileged Linux service account with Node.js 22.13+ (22, 24 or 26), system OpenSSH client tools and a Linux tmpfs at `/dev/shm`. Once a release is published, install an explicit reviewed version (replace X.Y.Z with the published version):

```sh
npm install -g --ignore-scripts @ledthang/ssh-gateway@X.Y.Z
ssh-gateway --version
ssh-gateway start
```

Use a user-owned npm prefix. The CLI defaults to `~/.local/share/ssh-gateway` for data, loopback Web/MCP listeners on 3000/3001, and administrator MFA enforcement. Set `DATA_DIR` explicitly for a long-running service. The initial password is printed to private logs. The package does not install a service, start at install time or include the Docker serial worker. See [native installation](docs/getting-started.md#native-linux-installation) and [release workflow](docs/development.md#npm-distribution).

## Documentation

| Guide | Purpose |
| --- | --- |
| [Getting started](docs/getting-started.md) | Install, MFA, SSH onboarding and workspace |
| [Configuration](docs/configuration.md) | Deployment settings, storage and encryption |
| [Access and MCP](docs/access.md) | Users, groups, API keys, leases and tool protocol |
| [Command approval](docs/approval.md) | Host owner and AI approval |
| [Operations](docs/operations.md) | Backup, restore, recovery, archival and audit |
| [USB serial console](docs/serial-console.md) | Optional Linux Docker worker, device enrollment and physical acceptance |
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
