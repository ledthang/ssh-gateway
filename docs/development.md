# Development

## Local checks

Use Linux or WSL2 with Node.js 22.13+ (22.x, 24.x or 26.x), OpenSSH client tools, Python 3 and npm. Native Windows/macOS are not the supported integration-test environment. Use a synthetic private temporary data directory for testing.

```sh
npm ci --ignore-scripts
npm test
npm run test:coverage # Node 26; report only, no arbitrary coverage threshold
npm run check
npm run lint
npm run format:check
npm audit --omit=dev --audit-level=high
```

Node unit tests exercise storage/migrations, auth/authorization, approval, provider/Discord, API and workspace modules. Some SSH tests skip without an isolated SSH fixture. CI provisions an ephemeral OpenSSH user with pinned keys and runs test/ssh.integration.test.js and test/web-features.test.js. The Node 22.13.0 and 26 jobs run SSH integration after the unit tests. Chromium runs on both runtimes. These jobs share `scripts/setup-ci-ssh.sh` on their isolated runners. Do not use personal infrastructure for tests.

New commits supersede older CI runs on the same PR. Main and tag runs stay independent. The AMD64 runtime job builds and smoke-tests the gateway and serial worker once. Trivy uses those local images for PR checks. On main and release tags the gateway scan runs against the staged registry digests for both architectures before promotion.

Browser CI installs pinned Playwright and Chromium; `node e2e/browser.cjs` and `node e2e/reviewer.cjs` exercise real SSH/SFTP and synthetic admin/provider/Discord workflows. Artifacts contain synthetic screenshots only. Run the scanner on changed frontend source:

```sh
node .agents/skills/avoid-ai-design/scripts/detect.mjs login.html app.html ui.html public/assets
```

Its findings are heuristics, not a visual or security certification. Inspect actual desktop/narrow Chromium screens and console errors. Browser JS is native ESM, checked by recursive syntax and ESLint rules; no framework or bundler.

## PR workflow

Read AGENTS.md and SECURITY.md. Use a focused branch/PR. Keep transport separation, fail-closed authorization and migration behavior. Test behavior and failure cases, update the owning docs, review the public-safe diff. CI gates: unit/lint/syntax/dependency audit, SSH integration, Chromium, Docker smoke and secret scan. Do not merge if any fail. Run `node scripts/check-public-data.js <base-commit>` against the proposed changes; it flags common private IPv4 ranges and private DNS suffixes in added text. It is a heuristic, not a replacement for Gitleaks or manual review of all operational data, public DNS names, IPv6, screenshots and binary files. Document remaining operational validation in issues; do not turn README into a development diary.

## Release workflow

The private-infrastructure gate checks the entire tracked text snapshot on every run, independently of the old tag ref or a previous release. This covers new and moved tags, including previously unchanged lines. The scanner recognizes only exact, path-bound existing public metadata-deny examples and an audit event name in snapshot mode; all other matching text fails. PR and main additionally retain their existing added-line scans; Gitleaks remains required: PR/main use the pinned action, while tag runs use the same pinned engine version with a verified Linux archive and scan the released commit's reachable history even if the push event has no commits. Run `node scripts/check-public-data.js --snapshot` on the proposed release commit.

The unit and npm packaging jobs check package.json, both package-lock.json version fields and the exact Git tag before their tests or packaging. GHCR and npm publication repeat this validation. There is no separate preflight job. Public GitHub release creation remains a separate maintainer-controlled step after the matching tag run and registry verification. On a reviewed release PR update both together (npm version can update them), validate all CI gates and outstanding [release readiness](release-readiness.md) items. Create a matching vX.Y.Z tag only after review; no automatic version increment. The pipeline builds AMD64/ARM64 and publishes main/latest, source revision and semantic tags with OCI metadata and provenance/SBOM. Build revision is injected as a validated Git SHA; WebUI and MCP version include its short suffix. Native source runs without build revision display the package version. Pin an image digest or tested tag and use the operations upgrade checklist. Never force release a failed build.

## npm distribution

The source package remains private. `scripts/build-npm.js` prepares an isolated runtime-only scoped package, `@ledthang/ssh-gateway`, from the source version and production lockfile. It includes the WebUI assets, command policy, CLI, existing maintenance scripts, documentation and license notices, but no tests, workflow files, runtime data, secrets or installed dependencies. The production-only shrinkwrap retains pinned dependency metadata. Build into a new empty directory:

```sh
out="$(mktemp -d)"
node scripts/build-npm.js "$out"
bash scripts/smoke-npm.sh "$out"
```

The smoke starts a temporary global install on loopback ports 3018/3019; use an isolated test machine without those ports in use. One CI job creates a tarball and SHA-512 manifest, runs install smoke sequentially on Node 26, 24 and 22 against those same bytes, and uploads the tested npm-release artifact. Review the tarball contents as part of the release gate. Both publication jobs require this check.

Before the first public npm release, confirm that the maintainer controls the proposed `@ledthang` scope and approves the package name. Keep `NPM_PUBLISH_ENABLED` unset. Create a reviewed version/tag through the normal release process, verify all CI gates and release readiness, then download and inspect that exact run's npm-release artifact and verify SHA-512. An authenticated npm maintainer with 2FA must explicitly publish the first approved tarball (for example, `npm publish PATH_TO_APPROVED_TARBALL --ignore-scripts --access public --tag latest`). Do not publish a placeholder or the current development build just to register the name.

After the first publication, configure a trusted publisher in npm package settings:

| Setting | Value |
| --- | --- |
| GitHub owner | ledthang |
| Repository | ssh-gateway |
| Workflow filename | ci.yml |
| Environment | npm-release |
| Allowed actions | npm publish |

Create the GitHub `npm-release` environment with maintainer approval and release-tag protection, then explicitly enable repository variable `NPM_PUBLISH_ENABLED=true`. Configure trust close to the first OIDC release because npm expires unused new trust configurations. No long-lived npm publish token is needed. See [npm trusted publishing](https://docs.npmjs.com/trusted-publishers/).

Subsequent stable vX.Y.Z tags can publish the exact tested tarball after all existing checks, npm install smoke and successful GHCR promotion. The publisher verifies tag/package/lock version and refuses an older or equal npm latest version. Main commits, PRs and prerelease tags never publish to npm. A failed npm publish is not atomic with Docker promotion: investigate and verify both registries before announcing a release. If a version already exists, verify the published integrity rather than overwriting or blindly retrying. Creating GitHub releases and enabling actual npm publication remain maintainer-controlled.

## Documentation ownership

README: entry point and links. docs/getting-started.md, configuration.md, access.md, approval.md and operations.md: operator workflows. architecture.md and this guide: development. SECURITY.md: threats, safeguards, gaps/reporting. DESIGN.md: current UX contract. COMMAND_APPROVAL.md: actual versioned runtime prompt. release-readiness.md: release gate and residual risks. Update the canonical owner, link rather than duplicate, track unresolved work in issues.

## Licensing and redistribution

Project contributions are submitted under the MIT license (see [LICENSE](../LICENSE)). Preserve original third-party notices, including vendored development skills and runtime package license files. Review [third-party notices](../THIRD_PARTY_NOTICES.md) when changing dependencies or distribution contents. Keep the package and lockfile root license metadata aligned; the container includes the project license and notices.

## Runtime supply-chain gate

Workflow action references are pinned to full upstream commit SHAs. The unit matrix runs the complete Node test suite and serial-link integration on Node.js 22.13.0, 24 and 26. Node 26 reports source line, branch and function coverage without imposing a threshold before a baseline is established. Syntax, lint, format check, production dependency audit and standalone Python worker tests run once on Node 26. SSH integration and browser run on both the minimum supported runtime and Node 26. The Node 26 Alpine base is pinned to a multi-architecture index digest. Dependabot proposes weekly npm, Docker and GitHub Actions updates. The PR matrix scans gateway and serial-worker images on both Linux architectures for HIGH/CRITICAL OS and library vulnerabilities, including unfixed findings. Serial-worker scans also run on main/tag CI; redundant local gateway scans are omitted on those publishing runs because the exact gateway candidate is scanned before promotion. On main/tag CI, a candidate index is staged under a unique candidate tag; the two exact child manifest digests are independently scanned before promoting the same index to ordinary image tags. A failed scan leaves only the candidate tag, never promotes latest/version tags. Candidate tags are not deployment targets. Immediately before serialized promotion, refresh remote refs: only the current main revision may move `latest`, and a superseded stable release skips its minor alias while retaining its exact version and revision tags. A moved or deleted release tag aborts promotion. The minor alias check is conservative: a newer stable tag blocks an older run even if that newer tag has not published yet. Promotion verifies each selected tag digest equals the candidate index digest; no rebuild occurs after scanning. This protects runs using this workflow, not older workflow definitions or external registry writers. Trivy is pinned and vulnerability data is intentionally refreshed. Exceptions must be narrowly scoped to a CVE, reviewed in a linked security issue with a reason and expiration date in .trivyignore.yaml. No exceptions initially. Action transitive tools, Alpine repository package selection, runner images and vulnerability data remain external build inputs; this is not a reproducible-build guarantee.

The container uses a dependency build stage and removes npm, Corepack and Yarn from the runtime filesystem. Only the application production node_modules are copied from the dependency stage. Runtime maintenance uses the shipped `ssh-gateway` CLI, also installed as a command in the container, without npm or extra packages. A source checkout can invoke `node bin/ssh-gateway.js` directly. Base image layers remain part of the image; the vulnerability scan evaluates the effective runtime filesystem.

### Conditional SFTP edits

The embedded application accepts a trusted transport adapter through `createApplication(config, {fileEditor})`. The default application uses an optimistic OpenSSH adapter when the negotiated POSIX rename extension and per-file checks permit it. An explicitly supplied strict adapter replaces that default; browser input cannot select or install an adapter. Adapters operate only on the connected SFTP channel through the guarded call supplied to each method.

- `inspect({sftp, call, guard, path})` verifies support for the specific absolute path. Return null unless the server provides an atomic conditional replacement. Return a version string bound to the file identity, revision and metadata plus a lowercase SHA-256 hex digest in `sha256` for the same snapshot.
- `replaceStaged({sftp, call, guard, path, originalPath, version, stage, sha256})` must use one server operation that validates the original path mapping, regular target, exact version and staged bytes, preserves ownership and permissions and consumes the staging name on success. Return `saved` only on acknowledgement, or `conflict` for a confirmed rejection without publication. Other results are uncertain. Never emulate this with separate stat and rename commands.

The synthetic strict adapter in the editor tests models that contract. It provides no deployment capability. The built-in optimistic adapter checks SHA-256, resolved path and available POSIX metadata, including numeric ownership and ordinary mode bits, before same-directory POSIX rename. It cannot atomically compare versions, pin inode identity, detect hardlinks, or preserve ACLs and extended attributes. Its final check-to-rename race is intentional and disclosed to the operator. An explicitly supplied strict adapter must not silently degrade to optimistic publication.

### Streaming SFTP benchmark

Use a disposable loopback OpenSSH server with the SFTP subsystem, the current test user, and a private temporary directory shared with the client. Set `D` to its absolute path and `PORT` to the listener port. Provide the fixture client key as `client`, the pinned Ed25519 server public key as `host.pub` and the verified host entry as `known_hosts` in that directory. Never use live credentials or commit the directory.

```sh
dd if=/dev/urandom of="$D/input" bs=1M count=4
for width in 1 8 16 32 64; do
  node scripts/bench-sftp.js "$D" "$PORT" 4 "$width"
done
printf 'put %s/input %s/native\nget %s/native %s/output\n' "$D" "$D" "$D" "$D" |
  time sftp -F /dev/null -b - -P "$PORT" -i "$D/client" -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$D/known_hosts" 127.0.0.1
cmp "$D/input" "$D/output"
```

Each row reports width, upload and download MB/s, client CPU ms and peak RSS MiB. Width 1 models sequential 32 KiB writes and 64 KiB reads with default TCP behavior. Parallel runs enable TCP_NODELAY. The client checks SHA-256 and includes staging and publication. Native batch timing also includes connection setup. Repeat through a loopback delay relay with 3.5 ms per direction, keeping the same pinned key and updating the test port. Repeat at 128 MiB by changing both the input count and size argument. Measure disk and link ceilings separately before interpreting a LAN result. This microbenchmark excludes HTTP, proxy, browser and live authorization overhead.

The streaming window holds up to 32 requests of 32 KiB per session, including reordered reads. Eight simultaneous sessions allow up to 8 MiB of scheduled payload plus source chunks, HTTP, SSH and runtime buffers. The legacy buffered API retains separate limits. TCP_NODELAY stays enabled on the shared SSH connection after the first stream.
