/**
 * Pack: swift-storage — SQLite, GRDB, SwiftData, and Core Data local stores.
 *
 * Checklist for local-first Apple apps. Plain SQLite or the absence of
 * SQLCipher is not itself a vulnerability; items focus on how the store is
 * queried, protected, backed up, migrated, shared, and deleted.
 */

import type { KnowledgePack } from "./types.js";

export const swiftStoragePack: KnowledgePack = {
  id: "swift-storage",
  title: "Swift local storage (SQLite / GRDB / SwiftData / Core Data)",
  description:
    "Local database controls: SQL construction, WAL/journal files, data protection, backups, migrations, sharing, and deletion.",
  stackTags: ["swift", "ios", "sqlite", "swiftdata", "coredata"],
  categories: ["injection-risk", "configuration", "privacy", "cryptography", "secrets"],
  estimatedTokens: 1700,
  items: [
    {
      id: "SWIFT-DB-SQL-CONSTRUCTION",
      title: "SQL built from untrusted values",
      description:
        "Imports, search text, URLs, and deep-link parameters must reach SQL as bound values (sqlite3_bind_*, GRDB arguments or SQL literals, SQLite.swift bindings). Binding does not parameterize identifiers or sort expressions. String interpolation alone is not proof of injection; trace the value.",
      category: "injection-risk",
      severityHint: "high",
      cwe: "CWE-89",
      tags: ["sqlite", "grdb", "sql"],
      stacks: ["swift"],
      impact_if_unremediated:
        "Crafted input can alter queries against the local store, exposing or corrupting user data.",
      remediation:
        "Bind values; map table, column, and sort choices through fixed enums or allowlists; use the wrapper's safe interpolation API instead of raw strings.",
      verification_suggestion:
        "List every sqlite3_exec/prepare and execute(sql:) call site, confirm each dynamic piece is a bound value or an allowlisted identifier, and test with synthetic hostile strings on a disposable database.",
    },
    {
      id: "SWIFT-DB-IMPORT-ATTACH",
      title: "Imported files and ATTACH paths",
      description:
        "User-chosen files, shared documents, and archives that feed a database import or ATTACH DATABASE need path and size validation. A restored or attached store replaces trusted data, so its schema version and contents are untrusted input.",
      category: "injection-risk",
      severityHint: "medium",
      cwe: "CWE-73",
      tags: ["import", "attach", "restore"],
      stacks: ["swift"],
      impact_if_unremediated:
        "A malicious or malformed import can overwrite, corrupt, or read from unintended local stores.",
      remediation:
        "Validate file type, size, schema version, and integrity before use; never build ATTACH paths from user text; import into a staging database and swap only after validation.",
      verification_suggestion:
        "Trace document pickers, share extensions, and URL handlers to any open/attach/copy of a database; try a corrupt synthetic file on a disposable copy.",
    },
    {
      id: "SWIFT-DB-SIDECAR-FILES",
      title: "WAL, shared-memory, and journal files",
      description:
        "A SQLite database in WAL mode also writes -wal and -shm files, and rollback mode writes -journal files. Temporary and exported copies exist too. Protection of the main file does not establish protection of every related file.",
      category: "configuration",
      severityHint: "medium",
      cwe: "CWE-312",
      tags: ["sqlite", "wal", "file-protection"],
      stacks: ["swift", "ios"],
      impact_if_unremediated:
        "Committed data may sit in sidecar or temporary files with weaker access or protection than the main database.",
      remediation:
        "Locate the database directory and apply the intended protection class to the directory or every related file; confirm created and replaced files inherit it.",
      verification_suggestion:
        "Inspect the database directory on a synthetic dataset after writes, a checkpoint, and a replace; compare attributes across the main, -wal, -shm, and -journal files. Do not alter a live store.",
    },
    {
      id: "SWIFT-DB-PROTECTION-CLASS",
      title: "Data protection class vs background access",
      description:
        "Match the file protection class to sensitivity and to when the app must read the store (background fetch, notifications, widgets). Stricter classes make the database unreadable while the device is locked; looser ones widen exposure. Core Data and SwiftData store URLs have their own protection settings.",
      category: "privacy",
      severityHint: "medium",
      cwe: "CWE-311",
      tags: ["file-protection", "coredata", "swiftdata"],
      stacks: ["swift", "ios"],
      impact_if_unremediated:
        "A too-loose class exposes data on a locked device; a too-strict class breaks background features and invites unsafe workarounds.",
      remediation:
        "Choose the class from the actual locked-device and background requirements, set it explicitly on the store location, and document the choice.",
      verification_suggestion:
        "Review store-creation code and entitlements for the protection setting and compare with the app's background and extension behavior.",
    },
    {
      id: "SWIFT-DB-ENCRYPTION-KEYS",
      title: "Database encryption and key handling",
      description:
        "Plain SQLite is not a vulnerability by itself; add encryption for a concrete threat. When SQLCipher or another encrypted store is used, the key must not be hardcoded or derived from public values, and no plaintext copies (exports, caches, backups) should exist.",
      category: "cryptography",
      severityHint: "medium",
      cwe: "CWE-321",
      tags: ["sqlcipher", "keychain", "keys"],
      stacks: ["swift"],
      impact_if_unremediated:
        "A hardcoded or weakly stored key makes the encryption ineffective, and plaintext copies bypass it.",
      remediation:
        "Generate a random key, store it in Keychain with an accessibility class matching the background needs, plan recovery, and remove plaintext side copies.",
      verification_suggestion:
        "Search for passphrase and key setup, confirm the key source, and look for exports, caches, or logs that hold decrypted data.",
    },
    {
      id: "SWIFT-DB-BACKUP-EXPORT",
      title: "Backups, exports, and consistent snapshots",
      description:
        "Copying only an active database file can omit committed WAL data. Use SQLite's backup API, VACUUM INTO, or another documented safe strategy for exports and in-app backups. Do not exclude irreplaceable user data from device backups by default; exclude only regenerable caches.",
      category: "privacy",
      severityHint: "medium",
      cwe: "CWE-200",
      tags: ["backup", "export", "wal"],
      stacks: ["swift", "ios"],
      impact_if_unremediated:
        "Inconsistent snapshots lose recent data, and unredacted or lingering export files leak personal data or leave it unrecoverable.",
      remediation:
        "Create snapshots with the backup API, redact exports to what the user chose, delete temporary copies after sharing, and keep irreplaceable data in device backups.",
      verification_suggestion:
        "Find every copyItem/moveItem of a database file and every export path; confirm snapshots are consistent and temp files are removed. Do not solve WAL issues by deleting sidecars.",
    },
    {
      id: "SWIFT-DB-MIGRATION-RESTORE",
      title: "Migrations and store replacement",
      description:
        "Schema migrations and restores must run in transactions, check versions, handle failure without data loss, and keep the original until the new store is validated. SwiftData and Core Data lightweight migrations still need a failure path that does not delete the store.",
      category: "configuration",
      severityHint: "medium",
      cwe: "CWE-754",
      tags: ["migration", "restore", "integrity"],
      stacks: ["swift"],
      impact_if_unremediated:
        "A failed migration or restore can destroy or silently corrupt the user's only copy of their data.",
      remediation:
        "Wrap migrations in transactions, validate before swapping, preserve the original on failure, and surface a recoverable error instead of recreating the store.",
      verification_suggestion:
        "Review migrator and container-creation error handling for delete-and-recreate fallbacks; exercise upgrade and failure paths on disposable synthetic copies.",
    },
    {
      id: "SWIFT-DB-DELETION",
      title: "Deletion and retention promises",
      description:
        "SQL DELETE does not establish physical erasure. Trace retention through attachments, caches, thumbnails, exports, and backups. Do not promise VACUUM, secure_delete, or file deletion removes every historical copy or flash-storage remnant; evaluate the actual privacy promise.",
      category: "privacy",
      severityHint: "medium",
      cwe: "CWE-212",
      tags: ["deletion", "retention"],
      stacks: ["swift"],
      impact_if_unremediated:
        "Users may believe data is gone while copies remain in attachments, exports, or backups.",
      remediation:
        "Delete dependent files and caches with the record, state honestly what deletion covers, and use secure_delete or VACUUM only where the promise requires it.",
      verification_suggestion:
        "Follow one deleted record through attachments, caches, and export folders in a synthetic dataset; compare with the privacy policy and in-app wording.",
    },
    {
      id: "SWIFT-DB-SHARED-CONTAINER",
      title: "App-group and extension access to the store",
      description:
        "Placing a database or SwiftData/Core Data store in an app-group container gives every target in the group access. Widgets and extensions may be hardened less than the main app, and CloudKit sync adds another copy of the data.",
      category: "configuration",
      severityHint: "medium",
      cwe: "CWE-732",
      tags: ["app-groups", "extensions", "cloudkit"],
      stacks: ["swift", "ios"],
      impact_if_unremediated:
        "A less-hardened extension, or an unintended sync destination, becomes a path to data the main app protects.",
      remediation:
        "Share only the minimum fields extensions need, keep sensitive tables in an app-private store, and confirm sync settings match the privacy promise.",
      verification_suggestion:
        "List app-group entitlements per target and the store URL and configuration (group container, CloudKit database) in the container setup.",
    },
    {
      id: "SWIFT-DB-PREDICATES",
      title: "Core Data and SwiftData predicate construction",
      description:
        "NSPredicate(format:) built by string interpolation can change the predicate. Use %@ arguments, key-path predicates, or #Predicate with typed values, and fixed key paths for sort descriptors chosen by the user.",
      category: "injection-risk",
      severityHint: "medium",
      cwe: "CWE-943",
      tags: ["coredata", "swiftdata", "nspredicate"],
      stacks: ["swift"],
      impact_if_unremediated:
        "User text spliced into a predicate can change which records are fetched, modified, or deleted.",
      remediation:
        "Pass values as predicate arguments or typed #Predicate captures and allowlist sort keys.",
      verification_suggestion:
        "Search NSPredicate(format:) and NSSortDescriptor key sources for interpolated or user-controlled strings.",
    },
    {
      id: "SWIFT-DB-LOGGING",
      title: "SQL tracing and logging of stored data",
      description:
        "Statement tracing (GRDB trace, sqlite3_trace) and log lines that print rows or bound arguments can copy personal data into logs and crash reports. Keep tracing debug-only and use privacy-aware logging.",
      category: "privacy",
      severityHint: "low",
      cwe: "CWE-532",
      tags: ["logging", "trace"],
      stacks: ["swift"],
      impact_if_unremediated:
        "Logs and crash reports can retain database contents beyond the store's own protections.",
      remediation:
        "Disable tracing in release builds, log identifiers or counts rather than values, and use os_log privacy annotations.",
      verification_suggestion:
        "Search for trace configuration and print/log calls that include query results or arguments.",
    },
  ],
};
