# Release readiness

This gateway is intended for controlled self-hosted use. A modular structure and green CI are necessary, not sufficient, for privileged production access.

## Automated gate (per candidate revision)

- [ ] Unit, syntax, lint and production dependency audit pass.
- [ ] Isolated real SSH integration passes (including host-key verification, PTY and SFTP).
- [ ] Chromium desktop/narrow flows pass; review actual sanitized screenshots, focus and errors.
- [ ] Container boots with both health listeners, non-root data and first-run login.
- [ ] Secret scan and manual public-safe diff review pass.

## Operational and security gate

- [ ] Independently review authorization, revocation races, migration, privilege escalation and resource bounds (#34, #26).
- [ ] Verify encrypted managed SSH keys with separately protected external master key, restore and rotation in the actual deployment (#27).
- [ ] Enable administrator MFA enforcement, enroll on a trusted channel and exercise local recovery (#32).
- [ ] Perform backup/restore and upgrade/rollback exercise against isolated private data.
- [ ] Verify real SSH fleet compatibility, browser session lifecycle and SFTP behavior (#29, #30, #37).
- [ ] If enabled, calibrate real AI provider with labeled representative commands (#35), smoke-test actual Discord channel/bot (#36).
- [ ] Exercise offline audit export/retention, define deployment retention policy and job-history retention, monitor disk/resource limits, enforce network segmentation and TLS.
- [ ] Record exact tested image digest, revision and outstanding accepted risk; approve deployment explicitly.

Known limitations: single-process queue and SQLite storage; no distributed scheduling; TOTP is not phishing-resistant; no passkeys/SSO; unattended key unlock means a compromised running gateway can decrypt managed keys; remote detached processes may survive local cancellation; MCP command policy is not a shell sandbox; audit has offline export/prune but no tamper evidence or automatic retention; optional providers may be unavailable. See SECURITY.md for threat model. The current CI is regression evidence, not a certification.

Runtime publication requires both OS/library architecture scans and a digest-preserving promotion of the same scanned candidate index. On a version tag, the GitHub release job runs only after the GHCR publisher succeeds. It rechecks the exact source tag, source/lock versions, promoted version and revision tags, and both platform image configurations against the scanned index digest before creating release notes containing the immutable container reference. It does not publish on main or pull requests, rewrite existing releases, or certify npm publication. Create the source tag first; let CI create the GitHub release instead of publishing it manually. Verify the actual tagged release-path run before marking image publication accepted. The historical v0.4.0 release remains unverified; do not deploy it on the strength of its release notes.
