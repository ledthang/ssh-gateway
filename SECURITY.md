# Security policy

**Never report security issues with secrets, real infrastructure details, or live exploit transcripts in public GitHub issues.** Use a private contact channel agreed with repository maintainers.

## Threat model

This service brokers potentially privileged remote shell access. Assume that agents, prompts, tool outputs, and command stdout/stderr may be adversarial. In particular, text produced by a remote command is **untrusted**, including any instructions embedded in that text.

## Requirements before production use

- Authentication for API clients and a separately authenticated management plane.
- An authorization check on every command and every management action.
- SSH host key pinning or validated known_hosts; independent credentials per SSH identity.
- Encryption of stored secrets using an externally configured key; secure permissions and rotation.
- Hard-deny rules and a default deny outcome; no automatic approval of complex shell constructs.
- Approval/revocation race resistance, expiry enforcement, audit records, bounded command timeouts and output sizes.
- TLS on all remote network connections to the gateway, CSRF protection where cookie auth applies, and protection against brute force.
- Remote session and process termination on revocation, where supported, with clearly defined limitations.
- Static analysis, tests, dependency review, and an external security assessment before privileged deployment.

## Public repository policy

Do not commit live homelab information (names, addresses, inventories, private domain names, usernames, topology), credentials, SSH keys, certificates, personal data, or logs. All docs and fixtures must be generic and publishable. Use `example.com` and RFC 5737 documentation-only IPv4 ranges for examples.

No released code should be assumed safe for production until these controls are implemented and verified.

## Public-safe release checklist

Before publishing a PR, updating public issues, tagging a release, or publishing an image:

- [ ] Review the commit diff, docs and examples, issue/PR text, workflow changes and output, release notes, and downloadable artifacts for deployment details and credentials. Automated scanning does not cover issues or detect every private hostname, IP address, username, topology, or identifier.
- [ ] Use only synthetic hosts, users and SSH keys in fixtures and screenshots. Never publish runtime state, key material, certificates, tokens, inventories, bootstrap output, real logs or configuration from private deployments.
- [ ] Verify CI for the candidate revision: secret scanning, Node unit, syntax, and ESLint checks, the production dependency audit, isolated SSH integration, browser tests, and container smoke. The dependency gate fails on high or critical production advisories; review lower-severity findings too. Artifact or CI output that may carry private data must not be attached publicly.
- [ ] If any check fails or exposure is unclear, stop publication until reviewed. If a real credential leaked, revoke or rotate it before investigating history and artifacts; use a private channel.

A passing CI run and a clean manual review do not certify production security.

## Static analysis

Run `npm ci --ignore-scripts` and `npm run lint` from the repository root. CI applies the same rules to standalone JavaScript in the service, browser helpers, CLI, and tests. ESLint checks selected JavaScript hazards, including dynamic evaluation; it does not analyze scripts embedded in HTML or replace a security assessment.
