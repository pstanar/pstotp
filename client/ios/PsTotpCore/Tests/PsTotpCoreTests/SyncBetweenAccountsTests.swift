import Foundation
import GRDB
import Testing
@testable import PsTotpCore

/// Two accounts on one server: the access token says whose vault a request is for.
private final class TwoAccountServer: HTTPTransport, @unchecked Sendable {
    let first = FakeVaultServer(), second = FakeVaultServer()

    func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        let isFirst = request.value(forHTTPHeaderField: "Authorization") == "Bearer first"
        return try await (isFirst ? first : second).send(request)
    }
}

/// A device that moves between two accounts, and entries that the server refuses (Android's
/// `SyncBetweenAccountsTest`).
@Suite("Sync between accounts")
final class SyncBetweenAccountsTests {
    private struct Account { let name: String; let key: Data; let server: FakeVaultServer }

    private let db: AppDatabase
    private let repo: VaultRepository
    private let server = TwoAccountServer()
    private let client: ApiClient
    private let sync: SyncService
    private let first: Account, second: Account
    private var deviceKey = KeyDerivation.generateVaultKey()

    init() throws {
        db = try AppDatabase.inMemory()
        repo = VaultRepository(db: db)
        client = ApiClient(baseURL: "https://x.test/api", transport: server)
        sync = SyncService(db: db, client: client, repository: repo)
        first = Account(name: "first", key: KeyDerivation.generateVaultKey(), server: server.first)
        second = Account(name: "second", key: KeyDerivation.generateVaultKey(), server: server.second)
    }

    /// What a sign-in does with the device's data, and the sync after it.
    @discardableResult
    private func connect(_ account: Account) async throws -> SyncResult {
        try await repo.replaceVaultKey(from: deviceKey, to: account.key, settings: [SettingsKeys.userId: account.name])
        deviceKey = account.key
        await client.setTokens(access: account.name, refresh: "refresh")
        return await sync.fullSync()
    }

    private func add(_ issuer: String) async throws -> String {
        try await repo.addEntry(vaultKey: deviceKey, plaintext: plain(issuer)).id
    }

    /// Renames the only entry.
    private func edit(_ issuer: String) async throws {
        let entry = try #require(try await repo.getAllEntries(vaultKey: deviceKey).first)
        try await repo.updateEntry(
            vaultKey: deviceKey, entry: EntryValidation.edited(entry, issuer: issuer, accountName: "me", icon: nil))
    }

    private func plain(_ issuer: String) -> VaultEntryPlaintext {
        VaultEntryPlaintext(issuer: issuer, accountName: "me", secret: "JBSWY3DPEHPK3PXP")
    }

    private func shown() async throws -> [String] { try await repo.getAllEntries(vaultKey: deviceKey).map(\.issuer).sorted() }

    private func records() async throws -> [VaultEntryRecord] { try await db.writer.read { try VaultEntryRecord.fetchAll($0) } }

    // MARK: Moving

    @Test func theEntriesMoveAlong() async throws {
        let bank = try await add("Bank")
        try await connect(first)
        try await connect(second)
        #expect(Array(second.server.entries.keys) == [bank])
        #expect(first.server.entries[bank]?.version == 1)
    }

    /// They were made in the other account, whose entries may have the same ids.
    @Test func deletionsStayInTheAccountTheyWereMadeIn() async throws {
        let bank = try await add("Bank"), mail = try await add("Mail")
        try await connect(first)
        try await connect(second)
        // One is deleted on another device, the other one here and offline.
        second.server.entries[bank]?.deleted = true
        second.server.entries[bank]?.version = 2
        _ = await sync.fullSync()
        try await repo.deleteEntry(id: mail)

        try await connect(first)
        #expect(first.server.entries[bank]?.deleted == false)
        #expect(first.server.entries[mail]?.deleted == false)
        #expect(try await shown() == ["Bank", "Mail"])
    }

    @Test func goingBackToAnAccountTakesItsOwnCopy() async throws {
        let bank = try await add("Bank")
        try await connect(first)
        try await connect(second)
        for n in 0..<3 { try await edit("Edited in second \(n)"); _ = await sync.fullSync() }

        try await connect(first)
        #expect(try await shown() == ["Bank"])
        #expect(first.server.entries[bank]?.version == 1)

        // It is in step again: the next edit arrives.
        try await edit("Edited in first")
        _ = await sync.fullSync()
        #expect(first.server.entries[bank]?.version == 2)
    }

    /// The versions of two accounts have nothing to do with each other, so equal ones mean nothing.
    @Test func anEqualVersionInTheOtherAccountDoesNotOverwriteIt() async throws {
        let bank = try await add("Bank")
        try await connect(first)
        try await connect(second)
        try await edit("Edited in second")
        _ = await sync.fullSync()
        first.server.entries[bank]?.version = try #require(second.server.entries[bank]?.version)
        let payload = first.server.entries[bank]?.payload

        try await connect(first)
        #expect(first.server.entries[bank]?.payload == payload)
    }

    /// With the earlier account's version, the first push would replace the library the new account has.
    @Test func theIconLibraryVersionStaysBehind() async throws {
        try await repo.setSetting(SettingsKeys.iconLibraryServerVersion, "4")
        try await connect(first)
        #expect(try await repo.getSetting(SettingsKeys.iconLibraryServerVersion) == nil)
    }

    /// Neither key opens it, and the account may have a good copy.
    @Test func anUnreadableEntryIsNotPushed() async throws {
        _ = try await add("Bank")
        let broken = try await add("Broken")
        try await db.writer.write {
            try $0.execute(sql: "UPDATE vault_entries SET encryptedPayload = ? WHERE id = ?", arguments: [Data(count: 40), broken])
        }
        try await connect(first)
        #expect(first.server.entries.count == 1 && first.server.entries[broken] == nil)
        #expect(try await records().count == 2)
    }

    @Test func anEntryAlreadyUnderTheNewKeyIsPushedToo() async throws {
        _ = try await add("Bank")
        let mail = try await repo.addEntry(vaultKey: first.key, plaintext: plain("Mail")).id
        try await connect(first)
        #expect(first.server.entries[mail]?.version == 1)
        #expect(try await shown() == ["Bank", "Mail"])
    }

    // MARK: Conflicts

    /// What the server has is older than what this device had synced: taking it could bring back an old secret.
    @Test func afterTheServerWasRestoredFromABackupTheDevicesCopyWins() async throws {
        let bank = try await add("Bank")
        try await connect(first)
        let older = try #require(first.server.entries[bank])
        for n in 0..<3 { try await edit("Later \(n)"); _ = await sync.fullSync() }
        first.server.entries[bank] = older
        try await edit("Latest")

        _ = await sync.fullSync()
        #expect(try await shown() == ["Latest"])
        let record = try #require(try await records().first)
        #expect(first.server.entries[bank]?.version == older.version + 1)
        #expect(first.server.entries[bank]?.payload == record.encryptedPayload.base64EncodedString())
        #expect(!record.pendingSync)
    }

    @Test func aDeletionDuringAConflictingPushIsStillSent() async throws {
        let bank = try await add("Bank")
        try await connect(first)
        first.server.entries[bank]?.version = 5
        try await edit("Edited here")
        let repo = repo
        first.server.duringPut = { id in try? await repo.deleteEntry(id: id) }
        _ = await sync.fullSync()
        first.server.duringPut = nil
        _ = await sync.fullSync()
        #expect(first.server.entries[bank]?.deleted == true)
    }

    // MARK: Refused entries

    @Test func anEntryTheServerRefusesDoesNotStopTheOthers() async throws {
        let bank = try await add("Bank"), mail = try await add("Mail")
        first.server.refused[bank] = 500
        let shop = UUID().uuidString.lowercased()
        let payload = try VaultRepository.encryptPayload(vaultKey: first.key, id: shop, plaintext: plain("Shop"))
        first.server.entries[shop] = .init(payload: payload.base64EncodedString(), version: 1, deleted: false, sortOrder: 0)

        let result = try await connect(first)
        #expect(result == .success(pulled: 1, pushed: 1, failure: "1 account could not be synced: Server error (HTTP 500)"))
        #expect(Set(first.server.entries.keys) == [mail, shop])
        #expect(try await shown() == ["Bank", "Mail", "Shop"])
        #expect(try await records().filter(\.pendingSync).map(\.id) == [bank])

        first.server.refused = [:]
        guard case .success(_, pushed: 1, failure: nil) = await sync.fullSync() else { Issue.record("still refused"); return }
        #expect(first.server.entries[bank] != nil)
    }

    @Test(arguments: [403, 429, 502, 503, 504])
    func aFailureThatConcernsAllEntriesStopsTheSync(status: Int) async throws {
        for issuer in ["Bank", "Mail", "Shop"] { first.server.refused[try await add(issuer)] = status }
        let result = try await connect(first)
        if case .success = result { Issue.record("expected the sync to stop, got \(result)") }
        #expect(Set(first.server.log.filter { $0.hasPrefix("PUT") }).count == 1)
        #expect(try await records().filter(\.pendingSync).count == 3)
    }

    @Test func aRejectedSessionConcernsAllEntries() {
        #expect(!ApiError.http(status: 401, message: "").concernsOnlyOneEntry)
        #expect(!ApiError.sessionExpired.concernsOnlyOneEntry)
    }
}
