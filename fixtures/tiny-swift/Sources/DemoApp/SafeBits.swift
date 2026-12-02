import Foundation
import CoreData
import CryptoKit
import GRDB

enum SafeBits {
  static func storePreference() {
    UserDefaults.standard.set(true, forKey: "hasSeenOnboarding")
  }

  static func hash(_ data: Data) -> SHA256Digest {
    SHA256.hash(data: data)
  }

  static func httpsEndpoint() -> URL? {
    URL(string: "https://api.example.com/v1/session")
  }
}

enum SafeStorage {
  static func search(db: Database, query: String) throws {
    try db.execute(sql: "DELETE FROM notes WHERE title = ?", arguments: [query])
  }

  static func literalSearch(db: Database, query: String) throws {
    try db.execute(literal: "DELETE FROM notes WHERE title = \(query)")
  }

  static func fetch(title: String) -> NSPredicate {
    NSPredicate(format: "title == %@", title)
  }

  static func snapshot(from source: Database, to destination: Database) throws {
    try source.backup(to: destination)
  }
}
