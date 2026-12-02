import CoreData
import Foundation
import GRDB

enum StorageBits {
  static func search(db: Database, query: String) throws {
    try db.execute(sql: "DELETE FROM notes WHERE title = '\(query)'")
  }

  static func sorted(db: Database, column: String) throws -> [Row] {
    try Row.fetchAll(db, sql: "SELECT * FROM notes ORDER BY \(column)")
  }

  static func fetch(title: String) -> NSPredicate {
    NSPredicate(format: "title == '\(title)'")
  }

  static func configure(_ db: Database) throws {
    try db.usePassphrase("demo-hardcoded-passphrase")
  }

  static func relax(_ url: URL) throws {
    try FileManager.default.setAttributes(
      [.protectionKey: FileProtectionType.none],
      ofItemAtPath: url.path
    )
  }

  static func cacheLocation() -> URL {
    FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)[0]
      .appendingPathComponent("notes.sqlite")
  }

  static func exportStore(databaseURL: URL, to destination: URL) throws {
    try FileManager.default.copyItem(at: databaseURL, to: destination)
  }
}
