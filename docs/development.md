# Development

## Local checks

Node.js 22.13+, OpenSSH client tools and npm. Use a synthetic private temporary data directory for testing.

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
