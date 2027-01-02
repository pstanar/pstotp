import Foundation
import GRDB

/// Handles vault encryption/decryption and persistence.
///
/// Entries are stored as AES-256-GCM encrypted JSON payloads. The entry ID is the associated data,
/// binding each ciphertext to its entry. The vault key is passed in per call and never stored here.
///
/// Every local change is marked unsynced (`pendingSync`, `pendingReorder`) whatever the mode: the flag means
/// "the server hasn't seen this", so changes made while disconnected, or before the first connect, are
/// pushed when the device next connects instead of being left behind (and later overwritten by a pull).
///
/// Biometric key storage lives in the app (`KeychainBiometricKeyStore`): it needs the Keychain and
/// LocalAuthentication. Not yet ported from Android: `runInTransaction` (only the sync service uses it).
public final class VaultRepository: Sendable {
    private let db: AppDatabase
    private let now: @Sendable () -> Int64

    /// - Parameter now: Clock in Unix milliseconds; injectable for tests.
    public init(db: AppDatabase, now: @escaping @Sendable () -> Int64 = VaultRepository.systemNow) {
        self.db = db
        self.now = now
    }

    public static let systemNow: @Sendable () -> Int64 = { Int64(Date().timeIntervalSince1970 * 1000) }

    // MARK: Setup & unlock

    public func isSetUp() async throws -> Bool {
        try await db.writer.read { try SettingsQueries.isSetUp($0) }
    }

    /// Create the password, persist the salt/verifier/wrapped vault key atomically, and return the
    /// new vault key.
    ///
    /// - Throws: ``RepositoryError/alreadySetUp`` when there is a vault: a new key would make its
    ///   entries unreadable for good.
    public func setupPassword(_ password: String) async throws -> Data {
        let result = try await Self.offMainThread { try KeyDerivation.setupPassword(password) }

        // One transaction: a crash between the verifier and the wrapped key must not leave a vault
        // that reports itself set up but can never be unlocked.
        try await db.writer.write { db in
            guard try !SettingsQueries.isSetUp(db) else { throw RepositoryError.alreadySetUp }
            try SettingsQueries.set(db, SettingsKeys.kdfSalt, result.salt.base64EncodedString())
            try SettingsQueries.set(db, SettingsKeys.passwordVerifier, result.verifier.base64EncodedString())
            try SettingsQueries.set(db, SettingsKeys.encryptedVaultKey, result.encryptedVaultKey.base64EncodedString())
            try SettingsQueries.set(db, SettingsKeys.mode, SettingsKeys.modeStandalone)
        }
        return result.vaultKey
    }

    /// - Returns: The vault key, or nil if the password is wrong or the vault isn't set up.
    public func unlockVault(password: String) async throws -> Data? {
        let stored = try await db.writer.read { db in
            (try SettingsQueries.get(db, SettingsKeys.kdfSalt),
             try SettingsQueries.get(db, SettingsKeys.passwordVerifier),
             try SettingsQueries.get(db, SettingsKeys.encryptedVaultKey))
        }
        guard let saltB64 = stored.0, let verifierB64 = stored.1, let encKeyB64 = stored.2 else { return nil }
        guard let salt = Data(base64Encoded: saltB64),
              let verifier = Data(base64Encoded: verifierB64),
              let encKey = Data(base64Encoded: encKeyB64)
        else { throw RepositoryError.corruptSettings }

        return try await Self.offMainThread {
            try KeyDerivation.unlockVault(
                password: password, salt: salt, storedVerifier: verifier, encryptedVaultKey: encKey)
        }
    }

    // MARK: Vault CRUD

    /// Decrypt all stored entries with the given vault key.
    ///
    /// Silently skipping undecryptable entries once hid a class of wrong-key bugs (the user saw an
    /// empty vault with no error). So a single sporadic failure is tolerated — rare storage
    /// corruption — but anything beyond that throws ``VaultKeyMismatchError``.
    public func getAllEntries(vaultKey: Data) async throws -> [VaultEntry] {
        let all = try await db.writer.read { try VaultEntryQueries.live($0) }
        return try Self.decrypt(vaultKey: vaultKey, records: all)
    }

    /// Live, ordered snapshots of the encrypted rows (decrypt with ``decrypt(vaultKey:records:)``).
    public func observeRecords() -> AsyncValueObservation<[VaultEntryRecord]> {
        VaultEntryQueries.observeLive().values(in: db.writer)
    }

    @discardableResult
    public func addEntry(vaultKey: Data, plaintext: VaultEntryPlaintext) async throws -> VaultEntry {
        // Lowercase: the id is the AES-GCM associated data and the server GUID, and Android/web
        // generate lowercase ids. Swift's `uuidString` is uppercase.
        let id = UUID().uuidString.lowercased()
        let timestamp = now()
        let encrypted = try Self.encryptPayload(vaultKey: vaultKey, id: id, plaintext: plaintext)

        let sortOrder = try await db.writer.write { db in
            let sortOrder = (try VaultEntryQueries.maxSortOrder(db) ?? -1) + 1
            try VaultEntryQueries.upsert(db, VaultEntryRecord(
                id: id,
                encryptedPayload: encrypted,
                sortOrder: sortOrder,
                createdAt: timestamp,
                updatedAt: timestamp,
                pendingSync: true))
            return sortOrder
        }

        return VaultEntry(id: id, plaintext: plaintext, sortOrder: sortOrder)
    }

    /// Re-encrypt and store an edited entry. Does nothing if the entry doesn't exist.
    public func updateEntry(vaultKey: Data, entry: VaultEntry) async throws {
        let encrypted = try Self.encryptPayload(vaultKey: vaultKey, id: entry.id, plaintext: entry.plaintext)
        let timestamp = now()

        try await db.writer.write { db in
            guard var existing = try VaultEntryQueries.byId(db, entry.id) else { return }
            existing.encryptedPayload = encrypted
            existing.updatedAt = timestamp
            existing.pendingSync = true
            try VaultEntryQueries.upsert(db, existing)
        }
    }

    /// Apply a confirmed import in one transaction: overwrite `plan.updates` (entries deleted in the
    /// meantime are skipped) and append `plan.additions` after the current last entry. Either all of it
    /// lands or none of it does.
    public func importEntries(vaultKey: Data, plan: ImportPlan) async throws {
        let timestamp = now()
        let updates = try plan.updates.map {
            ($0.id, try Self.encryptPayload(vaultKey: vaultKey, id: $0.id, plaintext: $0.plaintext))
        }
        let additions = try plan.additions.map { plaintext in
            let id = UUID().uuidString.lowercased()   // lowercase: see addEntry
            return (id, try Self.encryptPayload(vaultKey: vaultKey, id: id, plaintext: plaintext))
        }

        try await db.writer.write { db in
            for (id, encrypted) in updates {
                guard var existing = try VaultEntryQueries.byId(db, id), existing.deletedAt == nil else { continue }
                existing.encryptedPayload = encrypted
                existing.updatedAt = timestamp
                existing.pendingSync = true
                try VaultEntryQueries.upsert(db, existing)
            }
            var sortOrder = (try VaultEntryQueries.maxSortOrder(db) ?? -1) + 1
            for (id, encrypted) in additions {
                try VaultEntryQueries.upsert(db, VaultEntryRecord(
                    id: id,
                    encryptedPayload: encrypted,
                    sortOrder: sortOrder,
                    createdAt: timestamp,
                    updatedAt: timestamp,
                    pendingSync: true))
                sortOrder += 1
            }
        }
    }

    /// Soft-delete (so the deletion can sync) and forget local usage stats.
    public func deleteEntry(id: String) async throws {
        let timestamp = now()
        try await db.writer.write { db in
            try VaultEntryQueries.softDelete(db, id: id, timestamp: timestamp)
            try VaultEntryQueries.markPendingSync(db, id: id)
            try EntryUsageQueries.delete(db, entryId: id)
        }
    }

    public func reorderEntries(orderedIds: [String]) async throws {
        try await db.writer.write { db in
            for (index, id) in orderedIds.enumerated() {
                try VaultEntryQueries.updateSortOrder(db, id: id, sortOrder: index)
            }
            try SettingsQueries.set(db, SettingsKeys.pendingReorder, "true")
        }
    }

    // MARK: Usage tracking (local only)

    public func getAllUsage() async throws -> [EntryUsageRecord] {
        try await db.writer.read { try EntryUsageQueries.all($0) }
    }

    public func recordEntryUse(entryId: String) async throws {
        let timestamp = now()
        try await db.writer.write { try EntryUsageQueries.recordUse($0, entryId: entryId, now: timestamp) }
    }

    // MARK: Sync state

    public func isConnected() async throws -> Bool {
        try await getSetting(SettingsKeys.mode) == SettingsKeys.modeConnected
    }

    public func isPendingReorder() async throws -> Bool {
        try await getSetting(SettingsKeys.pendingReorder) == "true"
    }

    public func clearPendingReorder() async throws {
        try await deleteSetting(SettingsKeys.pendingReorder)
    }

    /// The encrypted payload as base64, for pushing to the server.
    public func getEntryPayloadBase64(entryId: String) async throws -> String? {
        try await db.writer.read { try VaultEntryQueries.byId($0, entryId) }?
            .encryptedPayload.base64EncodedString()
    }

    /// The server entry version (0 = never synced or unknown).
    public func getEntryVersion(entryId: String) async throws -> Int {
        try await db.writer.read { try VaultEntryQueries.byId($0, entryId) }?.entryVersion ?? 0
    }

    // MARK: Settings

    public func getSetting(_ key: String) async throws -> String? {
        try await db.writer.read { try SettingsQueries.get($0, key) }
    }

    public func setSetting(_ key: String, _ value: String) async throws {
        try await db.writer.write { try SettingsQueries.set($0, key, value) }
    }

    public func deleteSetting(_ key: String) async throws {
        try await db.writer.write { try SettingsQueries.delete($0, key) }
    }

    /// Writes and deletes several settings in one transaction, so a crash can't leave a half-updated
    /// session (e.g. a new verifier with the old wrapped key).
    public func updateSettings(set values: [String: String] = [:], delete keys: [String] = []) async throws {
        try await db.writer.write { db in
            for (key, value) in values { try SettingsQueries.set(db, key, value) }
            for key in keys { try SettingsQueries.delete(db, key) }
        }
    }

    /// Switches the vault to `newKey` in one transaction: every live entry and the icon library are
    /// re-encrypted from `oldKey` (and marked unsynced), and `settings` (the new password envelope,
    /// session, …) are written. All or nothing, so the stored wrapper can never hold a key that
    /// the entries aren't encrypted with.
    ///
    /// Connecting to a server replaces the local vault key with the account's. Entries made in
    /// standalone mode are encrypted with the old key; left alone they would be unreadable.
    ///
    /// The new account may have entries with the same ids, if this device was connected to it before. So nothing
    /// that the earlier account's server said is taken along: with its version, a push could overwrite the new
    /// account's copy, and a deletion would delete it there too. The ids stay: with new ones, going back to an
    /// account would leave every entry in it twice.
    ///
    /// - Throws: ``VaultKeyMismatchError`` when `oldKey` doesn't decrypt the stored entries.
    public func replaceVaultKey(from oldKey: Data, to newKey: Data, settings: [String: String]) async throws {
        try await db.writer.write { db in
            if oldKey != newKey {
                try VaultEntryQueries.forgetDeleted(db)
                let live = try VaultEntryQueries.live(db)
                var unreadable = 0
                for var record in live {
                    guard let entry = (try? Self.decryptEntry(vaultKey: oldKey, record: record))
                            ?? (try? Self.decryptEntry(vaultKey: newKey, record: record)) else {
                        // Pushing it would only hand garbage to the other devices, and the account may have a good copy.
                        unreadable += 1
                        try VaultEntryQueries.fetchAgain(db, id: record.id)
                        continue
                    }
                    record.encryptedPayload = try Self.encryptPayload(vaultKey: newKey, id: record.id, plaintext: entry.plaintext)
                    record.pendingSync = true
                    record.entryVersion = 0
                    record.serverUpdatedAt = nil
                    try VaultEntryQueries.upsert(db, record)
                }
                // Undoes all of the above.
                if isVaultKeyMismatch(failures: unreadable, successes: live.count - unreadable) {
                    throw VaultKeyMismatchError(failed: unreadable, total: live.count)
                }
                try SettingsQueries.set(db, SettingsKeys.pendingReorder, "true")

                if let stored = try SettingsQueries.get(db, SettingsKeys.iconLibraryCiphertext), !stored.isEmpty,
                   let payload = Data(base64Encoded: stored),
                   let blob = try? IconLibraryCrypto.decrypt(vaultKey: oldKey, payload: payload) {
                    let reencrypted = try IconLibraryCrypto.encrypt(vaultKey: newKey, blob: blob)
                    try SettingsQueries.set(db, SettingsKeys.iconLibraryCiphertext, reencrypted.base64EncodedString())
                    try SettingsQueries.set(db, SettingsKeys.iconLibraryDirty, "true")
                }
                // Without it, the first sync merges with the icons the new account has, instead of replacing them.
                try SettingsQueries.delete(db, SettingsKeys.iconLibraryServerVersion)
            }
            for (key, value) in settings { try SettingsQueries.set(db, key, value) }
        }
    }

    // MARK: Encryption helpers

    /// Decrypt rows previously delivered by ``observeRecords()``. Failures follow the same
    /// tolerance rule as ``getAllEntries(vaultKey:)``.
    public static func decrypt(vaultKey: Data, records: [VaultEntryRecord]) throws -> [VaultEntry] {
        var decrypted = [VaultEntry]()
        var failures = 0
        for record in records {
            do { decrypted.append(try decryptEntry(vaultKey: vaultKey, record: record)) }
            catch { failures += 1 }
        }
        if isVaultKeyMismatch(failures: failures, successes: decrypted.count) {
            throw VaultKeyMismatchError(failed: failures, total: records.count)
        }
        return decrypted
    }

    static func encryptPayload(vaultKey: Data, id: String, plaintext: VaultEntryPlaintext) throws -> Data {
        try AesGcm.encrypt(
            key: vaultKey, plaintext: try plaintextToJson(plaintext), associatedData: Data(id.utf8))
    }

    static func decryptEntry(vaultKey: Data, record: VaultEntryRecord) throws -> VaultEntry {
        let json = try AesGcm.decrypt(
            key: vaultKey, payload: record.encryptedPayload, associatedData: Data(record.id.utf8))
        return VaultEntry(id: record.id, plaintext: try jsonToPlaintext(json), sortOrder: record.sortOrder)
    }

    static func plaintextToJson(_ p: VaultEntryPlaintext) throws -> Data {
        try JSONSerialization.data(withJSONObject: p.jsonObject, options: [.withoutEscapingSlashes])
    }

    static func jsonToPlaintext(_ json: Data) throws -> VaultEntryPlaintext {
        guard let obj = try JSONSerialization.jsonObject(with: json) as? JSONObject,
              let plaintext = VaultEntryPlaintext(json: obj)
        else { throw RepositoryError.malformedPayload }
        return plaintext
    }

    /// Argon2 is deliberately expensive (64 MB, ~100+ ms); keep it off the caller's executor.
    private static func offMainThread<T: Sendable>(_ work: @escaping @Sendable () throws -> T) async throws -> T {
        try await Task.detached(priority: .userInitiated, operation: work).value
    }
}

public enum RepositoryError: Error, Equatable {
    case alreadySetUp
    case corruptSettings
    case malformedPayload
}
