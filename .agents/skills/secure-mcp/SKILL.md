---
name: secure-mcp
description: Audits security and data privacy in local-first iOS, macOS, and Expo/React Native apps, especially SQLite storage, backups, imports, permissions, and data exposure. Use when the user asks to assess app security, audit data privacy, or use Secure MCP. Excludes basic code reviews, ordinary SQLite implementation or debugging, routine feature work, and isolated security fixes unless an audit or Secure MCP is requested.
---

# Secure MCP

Conduct a focused security audit of an app the user owns or places in scope. Start with its actual data and trust boundaries. Secure MCP tools can assist but are not required for a manual review.

## Scope and evidence

- Resolve the repository/app and requested scope. Inspect relevant manifests, storage, imports/exports, permissions, and release configuration. Classify iOS, macOS, Expo/RN, and any backend from evidence; Swift alone does not distinguish iOS from macOS.
- Briefly record sensitive data, storage/access, and external inputs/outputs. Check network, sync, and SDK behavior instead of assuming offline means no data leaves. Keep coverage and evidence separate across package roots.
- Keep one lightweight scope/coverage note in chat or the host plan. No mandatory goal, duplicate TODO, or repository audit artifact; follow host rules for goal creation.
- Audit requests authorize inspection, not fixes. Do not install dependencies, change settings, contact app services, or open personal app databases. Use source/configuration and synthetic fixtures. Run existing trusted checks only within task authorization and with isolated test data; otherwise describe required verification.
- Redact credentials and personal data in tool payloads, reports, and logs. Never test discovered credentials; recommend rotation when appropriate. Keep validation defensive and bounded; do not produce exploit or bypass recipes.

## SQLite and local storage

Apply when SQLite is used, directly or through GRDB, SQLite.swift, Core Data/SwiftData, or Expo SQLite. Verify the wrapper's behavior before assuming raw SQLite semantics.

- **Queries:** trace untrusted imports, search text, URLs, and other input into SQL. Check bound values or safe wrapper APIs. Dynamic identifiers and sort expressions need fixed mappings or allowlists; value binding does not parameterize SQL syntax. String interpolation alone is not proof of injection.
- **Files:** locate the database, WAL/shared-memory files, rollback journals, temporary files, attachments, and exports where applicable. Check container/app-group access and actual file protection, including created/replaced files. Protection of the main database does not establish protection of every related file. Never alter a live store or its PRAGMAs during inspection.
- **Protection:** assess iOS Data Protection and Keychain/SecureStore choices against sensitivity and locked-device/background requirements; assess macOS sandbox/file access separately. Plain SQLite or absence of SQLCipher is not itself a vulnerability. Recommend additional encryption only for a concrete threat; if present, inspect key storage/recovery and auxiliary plaintext copies.
- **Backups/exports:** verify intended backup inclusion, destination access, redaction, and temporary-copy cleanup. Do not exclude irreplaceable user data from backups by default. Check consistent snapshots via SQLite's backup API or another documented safe strategy; copying only an active database file can omit committed WAL data. Do not solve this by deleting sidecars.
- **Migrations/restore:** inspect transaction/error handling and validation of imported stores/schema versions before replacement. Preserve the original on failure; propose checks on disposable synthetic copies, never the user's original data.
- **Deletion:** trace retention through attachments, caches, exports, and backups. SQL DELETE alone does not establish physical erasure. Do not promise VACUUM, secure_delete, or file deletion removes every historical copy or flash-storage remnant; evaluate the actual privacy promise.

## Other local trust boundaries

Apply only to surfaces present; explain material exclusions instead of inventing irrelevant findings.

- **Exposure:** logs/crash reports, notifications, app-switcher previews, pasteboard, widgets/extensions, shared containers, caches, SDK traffic. Distinguish sensitive secrets from public client configuration.
- **Inputs:** document/archive parsing, path handling and resource limits, deep links, URL handlers, share extensions, App Intents, WebView/native bridges, local HTTP/WebSocket listeners. Trace input to file access, SQL, commands, or privileged actions; local input is not inherently trusted.
- **Access:** distinguish biometric/app-lock UI gates from stored-data/key protection. Compare with the privacy promise and threat model; key-bound biometrics are not required for every app lock. Inspect Keychain access groups/accessibility where relevant.
- **Platform:** sandbox/entitlements, security-scoped file access, macOS XPC/helpers, release debug exceptions, dependency/native-module trust, and Expo OTA/update trust when present. Do not weaken protections as cleanup.
- **Accounts/sync/backend, if present:** local account separation, credential lifecycle, queued work after logout/reconnect, and service boundaries. Review server authentication, object/tenant authorization, and injection only when that server is in scope. Client checks cannot establish server enforcement. Skip server-specific categories for apps without a backend.

## Optional Secure MCP tools

Discover live tools and schemas, including through the host integration router. Confirm the target root is allowed; never broaden the allowlist to run a scan. Live schemas override names/hints below.

1. Use secure_mcp_list_project_structure for bounded inventory, then secure_mcp_analyze_architecture for relevant surfaces and coverage gaps.
2. Load only relevant secure_mcp_get_knowledge_pack summaries. Use evidence-based supported stack hints: Swift for Swift, Expo for an Expo app, not a dev-only Expo dependency. Route differing packages separately.
3. Use secure_mcp_review_secrets, secure_mcp_analyze_injection_risks, and secure_mcp_check_authentication for applicable surfaces, including native storage/access controls when supported. Preserve coverage, exclusions, caps, and truncation; follow up on partial high-value paths before claiming them reviewed. If a result reports `findings_page.next_offset`, read the next page with `findings_offset`; the review is not complete until every page is read.
4. Confirm candidates manually. Use secure_mcp_produce_findings only when useful and its live schema is satisfied; no mandatory SARIF or cross-run disposition store.

Tools are heuristic assistance. If missing, unauthorized for the root, unsupported for a surface, or unavailable mid-review, continue useful manual inspection in scope and state the limitation. Never label manual review an MCP scan. Do not install scanners or transmit local code/data to another service without authorization.

## Confirmation and handoff

Trace each candidate's input → control → sensitive operation; check reachability, configuration, wrapper behavior, tests, and counterevidence. Sample important storage/import/access paths with no detector hits too. Empty or unsupported detector results do not establish safety. Verify dependency advisories against authoritative sources, resolved versions, and usage rather than memory.

Separate confirmed findings, unresolved questions, and dismissed candidates. Each confirmed finding needs severity/confidence, redacted file:line evidence, plausible impact under the threat model, smallest remediation, and verification suggestion. Distinguish static conclusions from runtime/device checks still needed; never claim unperformed verification.

Finish with scope, relevant surfaces reviewed, tools/checks, coverage gaps, prioritized findings, and retests. Say no confirmed issues in the reviewed scope when appropriate; never declare the app secure. A scoped review can finish with stated limits without implying full-app coverage.

When fixes are requested, make the smallest authorized change and verify affected paths with trusted checks and synthetic data. Rerun only relevant useful scanners. Dependencies, storage formats, backup policy, keys, or entitlements need scope and compatibility consideration, not incidental cleanup.

SQLite references when needed: [bound values](https://sqlite.org/c3ref/bind_blob.html), [WAL lifecycle](https://sqlite.org/wal.html), [consistent backups](https://sqlite.org/backup.html). Verify current platform/wrapper documentation for the app under review.
