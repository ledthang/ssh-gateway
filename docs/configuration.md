# Configuration

Routine configuration is WebUI-first. Environment variables are limited to deployment concerns and an optional external encryption root of trust. There is no environment-configured approval provider mode.

| Variable | Native default | Purpose |
| --- | --- | --- |
| DATA_DIR | ./data | Private SQLite, managed SSH keys and approval secret key |
| BIND | 127.0.0.1 | Web listener interface |
| PORT | 3000 | Web listener port |
| MCP_BIND | 127.0.0.1 | MCP listener interface |
| MCP_PORT | 3001 | MCP listener port, distinct from Web |
| WEB_SECURE_COOKIE | false | Set true when behind HTTPS |
| SSH_KNOWN_HOSTS | DATA_DIR/known_hosts | Optional mounted SSH identity host-key file |
| REQUIRE_ADMIN_MFA | false | Administrator authenticator enforcement; true in the container |
| SSH_STORAGE_KEY_FILE | generated file | Optional separately mounted 32-byte binary master key |
| AI_REVIEW_SETTINGS_KEY | generated file | Optional existing external 32-byte Base64 encryption key |
| SSH_GATEWAY_BUILD_REVISION | unset | Build metadata; populated from build arg, not operator policy |

The container defaults both listeners to 0.0.0.0 *inside* the container. Publish independent host ports, restrict network access, and preserve the original Host header through a trusted TLS reverse proxy. Do not expose either listener directly to the internet. WebSocket upgrade support is needed for the Web listener. Web and MCP share one process and database; separate listeners are not process isolation. No approval or host credentials should appear in Compose files, Git, logs or public issue text.

## Persistent storage

`gateway.sqlite` is SQLite in WAL mode. `keys/<random-id>/` stores generated private/public key pairs and per-key pinned known_hosts. Managed private keys are encrypted using AES-256-GCM, with authenticated per-key identity binding. `SSH_STORAGE_KEY_FILE` optionally points to a separately mounted 32-byte binary key (0400/0600, readable by gateway UID); otherwise `ssh-storage.key` is created in DATA_DIR. Use a separate external key for production: a complete volume backup with the local key permits decryption. Legacy plaintext managed keys are atomically migrated at startup; invalid or missing key fails startup. `/dev/shm` must be Linux tmpfs; OpenSSH receives temporary 0600 decrypted key files there, removed on process completion. PTY/SFTP decrypt in memory. Protect swap, core dumps, runtime UID and any old plaintext snapshots. Protect the directory (0700) and private files (0600), and the container identity (UID 10001).

`approval-settings.key` is a generated 32-byte file (0600) unless an external `AI_REVIEW_SETTINGS_KEY` is supplied. Provider and Discord credentials are AES-256-GCM encrypted in SQLite. A stolen complete data volume may contain both ciphertext and key. Protect backups and keep the external key separately if used; changing or losing it disables stored credentials until replaced.

Routine settings: Administration → Settings → Command approval. See [approval](approval.md). Retired `AI_REVIEW_URL`, `AI_REVIEW_MODEL`, `AI_REVIEW_KEY` and `AI_REVIEW_ALLOWED_URLS` are not runtime policy. Existing configurations are disabled during migration and must be explicitly reviewed/re-enabled. Never transfer old secrets through public logs or chat.

See [operations](operations.md) for consistent backup and restore.

The published container and sample Compose require administrator MFA by default; native source runs leave enforcement off for local development. Set `REQUIRE_ADMIN_MFA=true` to require authenticator enrollment for human administrators before any management access (including administrator-owned API keys and mapped Discord decisions). Existing users can enroll through Account → Authenticator setup; enrolled users always require their second factor regardless of this flag. Use trusted HTTPS and accurate NTP; enroll through a trusted local session before exposing remote access. Service accounts do not use browser MFA.

For external SSH master key storage, generate the 32-byte binary secret on the trusted deployment host using `openssl rand -out /private/path/ssh-storage.key 32`, restrict it to the gateway UID, mount it read-only outside `/data`, and set `SSH_STORAGE_KEY_FILE` to the mounted path. Use this for a fresh deployment only; to migrate an existing volume, copy its existing master key instead of generating a new one. Keep an independently protected backup.

SSH trust files support OpenSSH hostname patterns and hashed entries, including custom-port lookups, with raw Ed25519, ECDSA and RSA keys (RSA SHA-2 only). A matching @revoked, @cert-authority or unsupported key entry rejects the entire destination. Both ssh2 and OpenSSH use the same validated trust snapshot for new connections. Editing a trust file does not retroactively terminate existing sessions; disable the affected host/account to revoke live access before changing pins.

Mounted (operator-provided) SSH private keys must be stored in a dedicated read-only directory, default `/ssh-secrets`, configurable with `SSH_MOUNTED_KEYS_DIR`. Keep this separate from DATA_DIR, the master-key mount and other credentials. Use absolute paths, regular files no larger than 64 KiB, restrictive permissions (0400/0600), and no symbolic links. Existing stored paths outside this boundary remain visible for migration but cannot be used to connect. Both ssh2 and OpenSSH load the same bounded file; OpenSSH uses a private tmpfs snapshot. Configure the mount before enabling external identities.
