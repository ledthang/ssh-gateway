# Development

## Local checks

Node.js 22.13+ (22.x, 24.x or 26.x), OpenSSH client tools and npm. Use a synthetic private temporary data directory for testing.

```sh
npm ci --ignore-scripts
npm test
npm run check
npm run lint
npm audit --omit=dev --audit-level=high
```

Node unit tests exercise storage/migrations, auth/authorization, approval, provider/Discord, API and workspace modules. Some SSH tests skip without an isolated SSH fixture. CI provisions an ephemeral OpenSSH user with pinned keys and runs test/ssh.integration.test.js and test/web-features.test.js. Follow the SSH fixture steps in .github/workflows/ci.yml rather than testing against personal infrastructure.

Browser CI installs pinned Playwright and Chromium; `node e2e/browser.cjs` and `node e2e/reviewer.cjs` exercise real SSH/SFTP and synthetic admin/provider/Discord workflows. Artifacts contain synthetic screenshots only. Run the scanner on changed frontend source:

```sh
node .agents/skills/avoid-ai-design/scripts/detect.mjs login.html app.html ui.html public/assets
```

Its findings are heuristics, not a visual or security certification. Inspect actual desktop/narrow Chromium screens and console errors. Browser JS is native ESM, checked by recursive syntax and ESLint rules; no framework or bundler.

## PR workflow

Read AGENTS.md and SECURITY.md. Use a focused branch/PR. Keep transport separation, fail-closed authorization and migration behavior. Test behavior and failure cases, update the owning docs, review the public-safe diff. CI gates: unit/lint/syntax/dependency audit, SSH integration, Chromium, Docker smoke and secret scan. Do not merge if any fail. Document remaining operational validation in issues; do not turn README into a development diary.

## Release workflow

Package and lockfile version must match. On a reviewed release PR update both together (npm version can update them), validate all CI gates and outstanding [release readiness](release-readiness.md) items. Create a matching vX.Y.Z tag only after review; no automatic version increment. The pipeline builds AMD64/ARM64 and publishes main/latest, source revision and semantic tags with OCI metadata and provenance/SBOM. Build revision is injected as a validated Git SHA; WebUI and MCP version include its short suffix. Native source runs without build revision display the package version. Pin an image digest or tested tag and use the operations upgrade checklist. Never force release a failed build.

## Documentation ownership

README: entry point and links. docs/getting-started.md, configuration.md, access.md, approval.md and operations.md: operator workflows. architecture.md and this guide: development. SECURITY.md: threats, safeguards, gaps/reporting. DESIGN.md: current UX contract. COMMAND_APPROVAL.md: actual versioned runtime prompt. release-readiness.md: release gate and residual risks. Update the canonical owner, link rather than duplicate, track unresolved work in issues.

## Licensing and redistribution

Project contributions are submitted under the MIT license (see [LICENSE](../LICENSE)). Preserve original third-party notices, including vendored development skills and runtime package license files. Review [third-party notices](../THIRD_PARTY_NOTICES.md) when changing dependencies or distribution contents. Keep the package and lockfile root license metadata aligned; the container includes the project license and notices.

## Runtime supply-chain gate

Workflow action references are pinned to full upstream commit SHAs. The unit job runs the complete test suite on Node.js 22, 24 and 26; SSH integration and browser jobs run on Node.js 26. The Node 26 Alpine base is pinned to a multi-architecture index digest. Dependabot proposes weekly npm, Docker and GitHub Actions updates. The PR matrix scans both Linux architectures for HIGH/CRITICAL OS and library vulnerabilities, including unfixed findings. On main/tag CI, a candidate index is staged under a unique candidate tag; the two exact child manifest digests are independently scanned before promoting the same index to ordinary image tags. A failed scan leaves only the candidate tag, never promotes latest/version tags. Candidate tags are not deployment targets. Promotion verifies the tag digest equals the candidate index digest; no rebuild occurs after scanning. Trivy is pinned and vulnerability data is intentionally refreshed. Exceptions must be narrowly scoped to a CVE, reviewed in a linked security issue with a reason and expiration date in .trivyignore.yaml. No exceptions initially. Action transitive tools, Alpine repository package selection, runner images and vulnerability data remain external build inputs; this is not a reproducible-build guarantee.

The container uses a dependency build stage and removes npm, Corepack and Yarn from the runtime filesystem. Only the application production node_modules are copied from the dependency stage. Runtime maintenance uses the shipped Node scripts rather than installing packages inside a running container. Base image layers remain part of the image; the vulnerability scan evaluates the effective runtime filesystem.
