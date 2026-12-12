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
