# Getting started

## Deployment

Prerequisites: Docker Engine and Compose, a private persistent volume, and network access to the SSH hosts you intend to manage. For native development use Node.js 22.13+ (22.x, 24.x or 26.x) and system OpenSSH client tools.

```sh
docker compose -f compose.example.yml up -d --build
docker compose -f compose.example.yml logs ssh-gateway
```

For a published image, replace `build: .` with `image: ghcr.io/ledthang/ssh-gateway:sha-<tested-revision>` (substitute a real published tag). Keep both host port bindings on loopback; omit the MCP mapping if unused. Protect log output: the initial password is printed once. Do not attach logs to public issues.

Open the WebUI on port 3000. Sign in as `admin`, immediately change the temporary password, and complete [authenticator enrollment](#authenticator-enrollment) before entering Administration when MFA is enforced. No runtime environment variables for users, hosts or command approval are needed.

## Native Linux installation

Use an unprivileged dedicated service account, a user-owned global npm prefix, Node.js 22.13+ (22, 24 or 26), OpenSSH client tools at `/usr/bin/ssh`, `/usr/bin/ssh-keygen` and `/usr/bin/ssh-keyscan`, and Linux tmpfs at `/dev/shm`. macOS and Windows are not supported by this native distribution. The source checkout and Docker paths remain available.

After a reviewed npm version is available, substitute its exact version for X.Y.Z:

```sh
npm install --global --ignore-scripts @ledthang/ssh-gateway@X.Y.Z
ssh-gateway --version
export DATA_DIR="$HOME/.local/share/ssh-gateway"
ssh-gateway start
```

Run the gateway in the foreground initially. Protect the initial administrator password in its private output and complete the password change and authenticator setup. Native CLI starts with loopback listeners and administrator MFA enabled unless explicitly overridden; other settings are in [configuration](configuration.md). Installation executes no package lifecycle scripts when using the command above and does not automatically start the gateway. Use an operator-managed service supervisor for persistence.

Stop the gateway before upgrading or offline maintenance; preserve its data directory and external keys with a consistent backup. Install the exact new version, start and verify both listeners and access workflows. For maintenance use the same `DATA_DIR` and service account: `ssh-gateway audit-retention --days 90` previews eligible rows, and `ssh-gateway reset-admin` invokes offline administrator recovery. Use `ssh-gateway reset-admin --help` for named human account MFA recovery. See [operations](operations.md) for safeguards and rollback. The serial worker remains a separate optional Docker deployment; the npm package does not bundle or enroll it.

## Managed SSH account

1. Create a host in Administration → Hosts. Specify a name, reachable address and SSH port. Host/account start disabled.
2. Add SSH account, choose Generate dedicated key, and enter a dedicated least-privileged remote username.
3. Copy the generated public-key installation command into an **existing trusted session** for that remote account. It does not send a private key to the host.
4. Scan host keys; independently obtain the server fingerprint through an already trusted channel (for example from its host public key using ssh-keygen). Enter the matching SHA256 fingerprint and pin it. Never approve a fingerprint just because the gateway scan returned it.
5. Test the SSH connection and activate. Activation repeats verification and enables the host; a draft cannot be enabled through the ordinary toggle.
6. Return to Workspace, click the account and connect. Create user/group assignments if other users need access.

For mounted credentials, mount the private key and pinned known_hosts read-only outside the repository, readable by the unprivileged gateway user, and register the absolute path. Browser private-key import is not supported. See [configuration](configuration.md).

## Workspace

Click an enabled account to start a new SSH connection. Select its indented terminal child to focus that exact existing session without reconnecting. The plus picker also offers open sessions and a **New session** choice for each eligible account. A multi-account host expands to show its accounts. Close the tab to close its SSH transport; disconnected tabs offer intentional reconnect. The idle timeout is 15 minutes; no persistent terminal reconnect or recording is implemented.

Use **Find** or Ctrl+Shift+F (Cmd+Shift+F on macOS) to search the active SSH pane's retained local output, including a disconnected tab. Search is literal and case-sensitive; Enter and Shift+Enter cycle matches, and Escape closes Find and restores terminal focus. The current match is selected in the terminal. Switching sessions clears the search; it never runs a remote command or stores output.

Open Files from the active connected terminal footer. File browse, stat, upload/download (10 GiB default per file), mkdir, rename and delete operate through that exact authenticated terminal session. Switching or closing the terminal resets the pane. Operations inherit the remote SSH user's filesystem permissions; there is no independent path sandbox.

The Files pane has a single icon toolbar, a breadcrumb with an explicit path editor, Home, Parent directory, Refresh and Show hidden. Click a folder name to navigate; use the Name and Size headings to sort and checkboxes to select entries. Write controls require a successfully loaded directory and write permission. Select up to 20 entries for sequential nonrecursive deletion after an explicit confirmation. A failure stops the batch and reports the completed count; operations already sent cannot be rolled back. Preview, rename and download remain single-selection.

Use **Go to terminal directory** to navigate once to the active shell’s last OSC 7 directory report. The shell must emit OSC 7; a report may be stale or misleading, so verify the breadcrumb before changing files. See [operations](operations.md) for shell setup and limitations. Transfer progress reports measured SFTP bytes when available, not browser-to-gateway progress.

Linux telemetry samples CPU, RAM, network, uptime, users and disk from the active visible session using a separate bounded exec channel. Unsupported or stale metrics are unavailable, not zero. Telemetry does not extend idle timeout. Transient failures retry on visible requests after 8, 16, 32 and then 60 seconds. CPU and network rates resume after two fresh samples. A confirmed non-Linux OS stops sampling for that session.

## Next steps

- [Access and MCP](access.md) for additional users, keys and permissions.
- [Command approval](approval.md) for optional automation review.
- [Operations](operations.md) for backups, SSH key rotation and recovery.

## Authenticator enrollment

For administrators, enable `REQUIRE_ADMIN_MFA=true` in the service environment. After password change, the login flow prompts enrollment. Re-enter the current password, scan the locally generated QR code or enter the setup key in a TOTP authenticator (SHA-1, 6 digits, 30 seconds), verify a fresh code, save the eight one-time recovery codes securely, then sign in again with a new code. The authenticator, hashed recovery codes and enrollment audit event are committed together. If recording fails before commit, enrollment is not completed; retry confirmation with a fresh authenticator code while the original setup challenge remains valid, or restart setup after expiry. Pending enrollment secrets expire after five minutes; a bounded lifecycle sweep also clears revoked or expired issuing sessions, and logout clears that session's challenge immediately. Shutdown clears all pending challenges. A lost response after a successful commit is not recoverable by retrying confirmation; use the existing trusted local recovery procedure if the recovery codes were not received. Already enrolled accounts require a code even if the enforcement flag is later disabled. Optional enrollment is available from Workspace → My account → Sign-in security → Set up authenticator. After entering your password, use the verification dialog for a fresh code or select Use a recovery code. A downloaded recovery file is plain text. Move it to secure storage and clear any clipboard copies. Do not share setup keys or recovery codes. TOTP does not resist phishing; restrict network exposure and use HTTPS.
