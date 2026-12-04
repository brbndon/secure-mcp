# Changelog

Notable changes to secure-mcp are documented here. The project follows [Semantic Versioning](https://semver.org/).

## Unreleased

### Added

- Compatibility and deprecation policy in the tool-design documentation: stable surfaces (tool names, required Finding fields, envelope keys, enums, annotations, pack ids), additive evolution rules, and what counts as a breaking change.
- `schemas/finding.schema.json`, a standalone JSON Schema (draft 2020-12) for the Finding contract, generated from the Zod source of truth with `pnpm gen:schemas`. A drift test regenerates it so the committed artifact can never silently diverge from what `secure_mcp_produce_findings` enforces.
- Server instructions advertised on every discovery response: a compact defensive-review workflow orientation pointing agents at the canonical tool sequence and guardrails.
- `swift-storage` knowledge pack for local SQLite, GRDB, SwiftData, and Core Data stores (SQL construction, imports and ATTACH, WAL/journal files, data protection, encryption keys, backups, migrations, deletion, shared containers, predicates, logging). Routed automatically for Swift projects.
- Narrow Swift storage detectors: SQL strings built with interpolation (`SWIFT-SQL-INTERPOLATION`, GRDB `literal:`/`SQL(` excluded), `NSPredicate(format:)` interpolation, hardcoded database passphrases, disabled file protection, databases in Caches/temporary directories, and direct copy/move/delete of database files. All are heuristic candidates under the existing injection, configuration, and secrets detector families.
- Findings paging for `secure_mcp_analyze_injection_risks`, `secure_mcp_review_secrets`, and `secure_mcp_check_authentication`: optional `findings_offset` input, `findings_total` / `findings_offset` output, and a `findings_page` block (`next_offset`, `omitted`, `omitted_by_severity`, `next_step`) when a response is size-limited.
- Troubleshooting documentation covering unsupported-protocol-version rejections (`-32022`), allowlist wiring failures, restart-after-install, and runtime/platform requirements.
- Authorization surface graph on `secure_mcp_analyze_architecture`: `authz_graph` classifies each `authz_sensitive` path as having an object/tenant identifier, an observed owner/tenant predicate, or a sampleable coverage gap (`authz_id`) when no object-level check was observed. `secure_mcp_check_authentication` emits a `needs_review` `core.authorization` candidate with the same `authz:<path>` identifier for identifier-bearing web handlers that lack an owner predicate. Architecture still does not emit findings.
- Secret-safe first-scan fixture: `fixtures/tiny-app` plants a non-vendor API key; eval fails if `secrets.secret-patterns` stops recalling or if the raw token appears in JSON, markdown, or SARIF.
- Caller-supplied `disposition_baseline` on `secure_mcp_produce_findings` and category tools: closed dispositions stay closed when `evidence_hash` is unchanged, and return to `needs_review` when the cited evidence changes. The agent holds the ledger; the server does not write a baseline file.
- package-e2e asserts the published bin recalls a redacted secrets finding over MCP `2026-07-28`.
- Kept the host-side PR/`focus_paths` recipe in `examples/agents-md-snippet.md`; consumer CI orchestration is intentionally not shipped because it must be trusted and maintained by the consumer repository.
- Apache `NOTICE` identifying the project authors; included in the published npm tarball.

### Changed

- The README now leads with the skill file and Swift. The MCP server is described as optional.
- Upgraded Blume to 2.2.7 and cleared the dependency advisories. Building the docs site now needs Node.js 22.19 or newer; the MCP server still supports Node.js 20 or newer.
- Ended npm publishing. `@brdndon/secure-mcp@2.0.0` stays on npm without updates, and the git checkout is the only maintained install path. Removed the release workflow, and `package.json` is now `"private": true`.
- Size-limited responses no longer halve the findings list blindly: path and coverage bulk shrinks first, then the longest findings prefix that fits is kept (about twice as many findings on the `tiny-swift` fixture), and the rest is reachable through `findings_offset`.
- The master agent skill is now the simplified local-first version (iOS, macOS, Expo/React Native; SQLite-focused storage review). Tool names and schemas are unchanged.
- `normalizeProjectRoot` emits a stderr warning when a non-absolute `project_root` is resolved against the MCP server process cwd. Relative roots remain accepted; the warning recommends absolute paths because cwd differs per client launch context.
- Completed the stable tool-name table in the tool-design documentation (it previously listed 8 of 12 tools) and documented that the PowerShell installer scripts are maintained for installer-test parity only; Linux and macOS remain the only supported platforms.
- Contributing guide now requires pasting local verification output (`pnpm verify` or targeted tests) into pull request descriptions, since pull-request CI is intentionally not run.
- Added explicit five-minute public cache hints for the process-static MCP v2 discovery response and deterministic tool catalog. Raw stdio protocol coverage now pins final `2026-07-28` behavior: optional client identity, `resultType`, response-side server identity metadata, required cache fields, stable tool ordering, and JSON Schema 2020-12.
- Documented Linux/macOS-only support; Windows is not supported.
- Removed automatic CI, docs-build, and Dependabot automation.
- Made optional local scanner integration offline-only; Semgrep now requires a repository-local configuration.
- Documented Grok Build TUI as unsupported until it negotiates MCP `2026-07-28`. It currently requests `2025-11-25`; the installer does not write `~/.grok/config.toml`.
- Setup and README now treat `SECURE_MCP_ALLOWED_ROOTS` as a parent that can contain multiple Swift/web checkouts, with `install-agents add-root` to append another directory without repeating the bootstrap.
- `secure_mcp_list_projects` now treats `*.xcodeproj` / `*.xcworkspace` bundles as project markers (parent of the bundle), so typical Xcode iOS/macOS apps are discoverable without `Package.swift`.
- `secure_mcp_list_projects` now returns an absolute `project_root` alongside the parent-relative `path`, so discovered packages can be passed to other tools without resolving against the MCP process cwd.
- Relocated the eval-harness notes into the public docs tree and removed local planning, vendored `mcp-builder`, unused icon/screenshot variants, and unused logos.
- Inventory now reports `hasExpo` and `hasMacOS`. Next.js is claimed only from `next.config.*` or a `next` dependency; a `package.json` or top-level `app/`/`pages/` directory is no longer enough. The TypeScript/JS stack is claimed from `.ts`/`.tsx`/`.js`/`.jsx` files or a tsconfig — a `package.json` alone is not enough, but a plain-JS service still routes to the TS/JS packs.
- `secure_mcp_produce_findings` SARIF exports that exceed the response budget now drop the lowest-priority findings first and mark the run `secure_mcp_truncated: "true"`, so the document stays valid SARIF instead of collapsing to a generic envelope.

### Fixed

- `secure_mcp_run_local_scanners` now treats scanner exit code 1 with JSON stdout as a completed report (semgrep/gitleaks exit 1 when they find issues). Findings are no longer discarded as a scanner error. Any other non-zero exit (e.g. a config/fatal error that also prints JSON) still surfaces as a scanner error — never as a clean scan.

## 2.0.0 — 2026-08-14

### Changed

- Became a strict MCP v2 project: protocol revision `2026-07-28` only, served via `serveStdio` with `legacy: "reject"`. Legacy 2025-era `initialize` openings are rejected with the SDK's unsupported-protocol-version error; there is no SDK v1 dependency or compatibility fallback.
- Set the package, server-reported version, changelog, registry metadata, and future tag identity to `2.0.0`.
- Made clone + build + `install-agents` the primary onboarding path. The README, docs site, help page, and `llms.txt` now lead with the checkout, skill, installer, fixtures, and source.
- Documented npm as a server-only fallback that targets `@brdndon/secure-mcp@2` explicitly and intentionally excludes the skill, installer, fixtures, and source.
- Hardened `scripts/install-agents.sh` with an ownership marker, refusal to overwrite conflicting non-owned entries or skills, and verified temp-home install/check/uninstall behavior.
- Added `scripts/install-agents.ps1`, a Windows installer with equivalent ownership and safety behavior, plus cross-platform installer integration coverage.
- Added a one-command bootstrap — `scripts/setup.sh` and `scripts/setup.ps1` — that installs dependencies, builds the server, prompts for the filesystem allowlist when unset, then wires the skill and MCP server for pi, Cursor, and Codex and verifies the result. The checkout path is the primary distribution channel; npm is a server-only last resort.
- Added a nonpublishing npm tarball E2E test that installs the packed artifact in a temporary consumer directory, checks the `secure-mcp` bin, and connects with the MCP v2 client pinned to `2026-07-28`.
- Added a documented client compatibility and configuration matrix for Codex, Cursor, Claude Desktop, Claude Code, VS Code / GitHub Copilot, pi, and generic stdio clients. The server does not claim compatibility with clients that have not adopted `2026-07-28`.
- Added MCP Registry metadata (`server.json` with `io.github.brbndon/secure-mcp`, matching `mcpName` in `package.json`) and deterministic consistency validation in the test and release gates.
- Added a manual-only, OIDC trusted-publishing release workflow that refuses non-`main`, non-canonical-repository runs and verifies identity, tag, and changelog before publishing.
- Expanded CI to Linux, macOS, and Windows, including Bash and PowerShell installer tests, protocol tests, package E2E, and documentation checks.
- Updated the security policy so 2.x is supported and 1.x is historical and unsupported.

### Fixed

- Removed claims that legacy SDK v1 clients continue to work and stale `1.0.0` server identity outside the historical changelog.
- Replaced shell-only cleanup in package scripts with cross-platform Node cleanup.
- Accepted explicit `null` values in pre-existing client JSON configs (`.pi/agent/mcp.json`, `.cursor/mcp.json`) during PowerShell install, check, and uninstall; the mandatory-parameter binding previously rejected null fields and aborted every action. Single-element arrays and nested entries are preserved byte-for-byte through the round-trip.
- Surfaced malformed `semgrep`/`gitleaks` output as a scanner `error` status with an explanatory note instead of a false `completed` with zero findings, so a misbehaving local scanner can never read as a clean scan.
- Documented the default-off `SECURE_MCP_LOCAL_SCANNERS` environment gate in `.env.example` alongside the required allowlist variable.

## 1.0.0 — 2026-08-09

Initial public release of `@brdndon/secure-mcp`.

### Added

- Local stdio MCP server for defensive, remediation-focused secure code review.
- Tools for project inventory, architecture analysis, knowledge packs, authentication, injection risks, secrets review, threat-model fragments, and findings reports.
- Knowledge packs for core, secrets, auth-web, web-next, web-api, swift-ios, apple-desktop, expo-rn, and threat-model workflows.
- Filesystem allowlist (`SECURE_MCP_ALLOWED_ROOTS`), read caps, coverage contracts, and secret redaction before MCP responses.
- Public package metadata, Apache-2.0 license, CI, Dependabot, contributor guidance, issue/PR templates, and release checklist.
- Documentation site and sample audit session for agent-oriented workflows.

### Changed

- Re-licensed the project under Apache-2.0 and removed the proprietary runtime license gate.
- Made explicit filesystem-root authorization mandatory for process-level repository reads.
