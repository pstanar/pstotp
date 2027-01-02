import Foundation
import PsTotpCore
import Testing
@testable import PsTotp

/// A scripted server for the app tests (the package's `StubTransport` lives in its own test target).
final class ScriptedTransport: HTTPTransport, @unchecked Sendable {
    struct Reply { var status = 200; var body = "{}" }
    private let lock = NSLock()
    private var replies: [Reply]
    private(set) var paths: [String] = []
    /// Status for the vault endpoints, which are answered automatically (an empty, accepting vault)
    /// and don't use up scripted replies.
    var vaultStatus = 200
    var vaultErrorBody = "{}"
    /// Status for the icon-library endpoint (an empty library on the server).
    var iconStatus = 200
    /// What GET /devices returns, and the status for device actions.
    var devicesBody = #"{"devices":[]}"#
    var deviceActionStatus = 200
    /// What GET /security/audit-events returns, and its status.
    var auditBody = #"{"events":[]}"#
    /// What GET /webauthn/credentials returns, and the status for passkey actions.
    var passkeysBody = #"{"credentials":[]}"#
    var passkeyActionStatus = 200
    /// "METHOD /path" for every /webauthn request.
    private(set) var passkeyRequests: [String] = []
    private(set) var lastPasskeyBody: Data?
    var auditStatus = 200
    private(set) var auditPaths: [String] = []
    /// "METHOD /path" for every /devices request.
    private(set) var deviceRequests: [String] = []
    private(set) var lastDeviceBody: Data?

    /// Status for the PUT of a vault entry.
    var vaultPutStatus = 200
    private var holds: [String: Hold] = [:]

    /// A request that stays unanswered until it is released.
    struct Hold: Sendable {
        private let reached = AsyncStream.makeStream(of: Void.self)
        private let released = AsyncStream.makeStream(of: Void.self)
        func waitUntilReached() async { for await _ in reached.stream {} }
        func release() { released.continuation.finish() }
        func pause() async {
            reached.continuation.finish()
            for await _ in released.stream {}
        }
    }

    func holdNext(_ method: String, _ path: String) -> Hold {
        let hold = Hold()
        lock.withLock { holds["\(method) \(path)"] = hold }
        return hold
    }

    init(_ replies: [Reply]) { self.replies = replies }

    private static let requiredFields = [
        "/api/account/password/change": ["currentProof", "newVerifier", "newPasswordEnvelope", "newRecoveryEnvelope"],
        "/api/recovery/codes/regenerate": ["currentProof", "rotatedRecovery"],
    ]

    private static func isMissingRequiredFields(_ request: URLRequest) -> Bool {
        guard let required = requiredFields[request.url?.path ?? ""] else { return false }
        let body = (try? JSONSerialization.jsonObject(with: request.httpBody ?? Data())) as? [String: Any] ?? [:]
        return !required.allSatisfy { body[$0] != nil }
    }

    /// Everything the test script isn't about: the requests a sync makes.
    var vaultPaths: [String] { lock.withLock { paths.filter { $0.hasPrefix("/api/vault") && $0 != Self.iconPath } } }
    var authPaths: [String] { lock.withLock { paths.filter { !$0.hasPrefix("/api/vault") } } }
    /// One entry per request to the icon-library endpoint, as "GET" / "PUT".
    private(set) var iconRequests: [String] = []
    static let iconPath = "/api/vault/icon-library"

    func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        let path = request.url?.path ?? ""
        let reply = lock.withLock { () -> Reply in
            paths.append(path)
            if path.hasPrefix("/api/webauthn/") {
                passkeyRequests.append("\(request.httpMethod ?? "") \(path.dropFirst("/api".count))")
                lastPasskeyBody = request.httpBody
                if request.httpMethod == "GET" { return Reply(body: passkeysBody) }
                return Reply(status: passkeyActionStatus)
            }
            if path == "/api/security/audit-events" {
                auditPaths.append(request.url?.absoluteString ?? "")
                return auditStatus == 200 ? Reply(body: auditBody) : Reply(status: auditStatus)
            }
            if path.hasPrefix("/api/devices") && path != "/api/devices/self/envelope" {
                deviceRequests.append("\(request.httpMethod ?? "") \(path.dropFirst("/api".count))")
                lastDeviceBody = request.httpBody
                if request.httpMethod == "GET" { return Reply(body: devicesBody) }
                return Reply(status: deviceActionStatus)
            }
            if path == Self.iconPath {
                iconRequests.append(request.httpMethod ?? "")
                if iconStatus != 200 { return Reply(status: iconStatus) }
                return request.httpMethod == "GET"
                    ? Reply(body: #"{"encryptedPayload":"","version":0}"#)
                    : Reply(body: #"{"version":1,"updatedAt":"2026-11-19T10:00:00Z"}"#)
            }
            if path.hasPrefix("/api/vault") {
                if vaultStatus != 200 { return Reply(status: vaultStatus, body: vaultErrorBody) }
                switch request.httpMethod {
                case "GET": return Reply(body: #"{"entries":[],"serverTime":"2026-11-19T12:00:00Z"}"#)
                case "PUT" where vaultPutStatus != 200: return Reply(status: vaultPutStatus)
                case "PUT": return Reply(body: #"{"id":"x","entryVersion":1,"updatedAt":"2026-11-19T10:00:00Z"}"#)
                default: return Reply()
                }
            }
            return replies.isEmpty ? Reply(status: 500) : replies.removeFirst()
        }
        if let hold = lock.withLock({ holds.removeValue(forKey: "\(request.httpMethod ?? "") \(path)") }) { await hold.pause() }
        // Like the server, refuse a request without its required fields, whatever the script says.
        let status = Self.isMissingRequiredFields(request) ? 400 : reply.status
        let http = HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: nil,
                                   headerFields: ["Content-Type": "application/json"])!
        return (Data(reply.body.utf8), http)
    }
}

/// A Keychain that can be made unreadable, as it can be before the first unlock after a restart.
final class FlakySecretStore: SecretStore, @unchecked Sendable {
    struct Unreadable: Error {}
    private let store: InMemorySecretStore
    private let lock = NSLock()
    private var broken: Bool
    /// Runs once, before the next read.
    var beforeNextRead: (@Sendable () -> Void)?

    init(_ store: InMemorySecretStore, broken: Bool) {
        self.store = store
        self.broken = broken
    }

    func repair() { lock.withLock { broken = false } }

    private func check() throws { if lock.withLock({ broken }) { throw Unreadable() } }
    func get(_ key: SecretKey) throws -> String? {
        let work = lock.withLock { defer { beforeNextRead = nil }; return beforeNextRead }
        work?()
        try check()
        return try store.get(key)
    }
    func setAll(_ items: [SecretKey: String]) throws { try check(); try store.setAll(items) }
    func remove(_ key: SecretKey) throws { try check(); try store.remove(key) }
}

@MainActor
@Suite("AppModel connected mode")
struct AppModelConnectionTests {
    let db: AppDatabase
    let secrets = InMemorySecretStore()
    let biometrics = FakeBiometrics()
    private let strong = "Str0ng!Passw0rd"
    private let guid = "0f8fad5b-d9cb-469f-a165-70867728950e"
    private let salt = Data((1...16).map { UInt8($0) })

    init() throws { db = try AppDatabase.inMemory() }

    private func model(_ replies: [ScriptedTransport.Reply], secrets: SecretStore? = nil) -> (AppModel, ScriptedTransport) {
        let transport = ScriptedTransport(replies)
        let repository = VaultRepository(db: db)
        let server = AppModel.makeServerSession(db: db, repository: repository, biometrics: biometrics, secrets: secrets ?? self.secrets, transport: transport)
        return (AppModel(repository: repository, iconLibrary: IconLibraryRepository(db: db), biometrics: biometrics, server: server), transport)
    }

    /// An unlocked vault with two accounts.
    private func unlockedModel(_ replies: [ScriptedTransport.Reply]) async -> (AppModel, ScriptedTransport) {
        let (model, transport) = model(replies)
        await model.start()
        _ = await model.setupPassword(strong, confirm: strong)
        _ = await model.addEntry(VaultEntryPlaintext(issuer: "GitHub", accountName: "me", secret: "JBSWY3DPEHPK3PXP"))
        _ = await model.addEntry(VaultEntryPlaintext(issuer: "AWS", accountName: "me", secret: "JBSWY3DPEHPK3PXP"))
        return (model, transport)
    }

    private func loginReplies(password: String, serverKey: Data) throws -> [ScriptedTransport.Reply] {
        let authKey = try Argon2.hash(password: password, salt: salt, memoryMb: 32, iterations: 2, parallelism: 1)
        let envelope = try EnvelopeHelper.encrypt(key: KeyDerivation.deriveEnvelopeKey(authKey: authKey), plaintext: serverKey)
        return [
            .init(body: """
            {"loginSessionId":"\(guid)","challenge":{"nonce":"AAAAAAAAAAAAAAAAAAAAAA==",
             "kdf":{"algorithm":"argon2id","memoryMb":32,"iterations":2,"parallelism":1,"salt":"\(salt.base64EncodedString())"}}}
            """),
            .init(body: """
            {"userId":"u1","accessToken":"AT","refreshToken":"RT","device":{"deviceId":"d1","status":"approved"},
             "envelopes":{"password":{"ciphertext":"\(envelope.ciphertext)","nonce":"\(envelope.nonce)","version":1}}}
            """),
            .init(),
        ]
    }

    @Test func connectingKeepsTheLocalAccountsReadable() async throws {
        let serverKey = KeyDerivation.generateVaultKey()
        let (model, _) = await unlockedModel(try loginReplies(password: "server pw", serverKey: serverKey))

        let outcome = await model.connect(serverUrl: "totp.example.com", email: " me@x.test ", password: "server pw")
        #expect(outcome == .connected)
        #expect(model.connection == .connected(serverUrl: "https://totp.example.com/api", email: "me@x.test"))
        #expect(model.entries.map(\.issuer) == ["GitHub", "AWS"])

        // A new launch finds the saved session.
        let relaunch = await restarted()
        #expect(relaunch.connection == .connected(serverUrl: "https://totp.example.com/api", email: "me@x.test"))
    }

    private func restarted() async -> AppModel {
        let (model, _) = model([])
        await model.start()
        return model
    }

    @Test func aKeychainErrorAtStartupKeepsTheVaultAndReconnectsOnceReadable() async throws {
        let (first, _) = await unlockedModel(try loginReplies(password: "server pw", serverKey: KeyDerivation.generateVaultKey()))
        #expect(await first.connect(serverUrl: "x.test", email: "me@x.test", password: "server pw") == .connected)
        await first.waitForPendingSync()

        let keychain = FlakySecretStore(secrets, broken: true)
        let (relaunch, _) = model([], secrets: keychain)
        await relaunch.start()
        #expect(relaunch.phase == .locked)
        #expect(relaunch.connection == .expired(serverUrl: "https://x.test/api", email: "me@x.test"))

        // Still unreadable: the vault opens all the same.
        #expect(await relaunch.unlock(password: "server pw"))
        #expect(relaunch.entries.map(\.issuer) == ["GitHub", "AWS"])
        #expect(relaunch.connection == .expired(serverUrl: "https://x.test/api", email: "me@x.test"))

        relaunch.lock()
        keychain.repair()
        #expect(await relaunch.unlock(password: "server pw"))
        #expect(relaunch.connection == .connected(serverUrl: "https://x.test/api", email: "me@x.test"))
        await relaunch.waitForPendingSync()
        #expect(relaunch.syncState == .idle)
    }

    @Test func connectingTurnsOffTheBiometricCopyOfTheOldKey() async throws {
        let serverKey = KeyDerivation.generateVaultKey()
        let (model, _) = await unlockedModel(try loginReplies(password: "pw", serverKey: serverKey))
        #expect(await model.setBiometricEnabled(true) == nil)
        #expect(model.biometricEnabled)

        #expect(await model.connect(serverUrl: "x.test", email: "a@b.c", password: "pw") == .connected)
        #expect(!model.biometricEnabled)
        #expect(!biometrics.hasStoredKey())
    }

    @Test func invalidAddressIsRejectedBeforeAnyRequest() async {
        let (model, transport) = await unlockedModel([])
        #expect(await model.connect(serverUrl: "ftp://x", email: "a@b.c", password: "pw") == .failed("Enter a valid server address"))
        #expect(transport.paths.isEmpty)
    }

    @Test func serverErrorsAreShownAndNothingChanges() async {
        let (model, _) = await unlockedModel([.init(status: 403, body: #"{"error":"This account has been disabled"}"#)])
        #expect(await model.connect(serverUrl: "x.test", email: "a@b.c", password: "pw")
                == .failed("This account has been disabled"))
        #expect(model.connection == .standalone)
        #expect(model.entries.count == 2)
    }

    /// The server answers a wrong password, or an unknown email, with a bare 401.
    @Test func aRefusedSignInSaysWhatToCheck() async throws {
        let (model, _) = await unlockedModel([try challengeReply(), .init(status: 401, body: "")])
        #expect(await model.connect(serverUrl: "x.test", email: "a@b.c", password: "bad")
                == .failed("Incorrect email or password"))
        #expect(model.connection == .standalone)
    }

    @Test func aRefusedRecoveryStartSaysWhatToCheck() async throws {
        let (model, _) = await unlockedModel([try challengeReply(), .init(status: 401, body: "")])
        guard case .failure(let failure) = await model.startRecovery(
            serverUrl: "x.test", email: "a@b.c", password: "bad", code: "ABCDEFGHJK")
        else { Issue.record("expected a failure"); return }
        #expect(failure.message == "Incorrect email or password")
        #expect(await model.pendingRecovery() == nil)
    }

    @Test func keyDerivationSettingsThatAreTooHighAreExplained() async {
        let (model, _) = await unlockedModel([
            .init(body: #"{"loginSessionId":"\#(guid)","challenge":{"nonce":"AAAA","kdf":{"algorithm":"argon2id","memoryMb":257,"iterations":2,"parallelism":1,"salt":"AQIDBAUGBwgJCgsMDQ4PEA=="}}}"#),
        ])

        let outcome = await model.connect(serverUrl: "x.test", email: "a@b.c", password: "pw")

        guard case .failed(let message) = outcome else { Issue.record("expected a failure, got \(outcome)"); return }
        #expect(message.hasPrefix("The server's key-derivation settings are too high"), "\(message)")
    }

    @Test func pendingDeviceIsReportedNotConnected() async {
        let (model, _) = await unlockedModel([
            .init(body: #"{"loginSessionId":"\#(guid)","challenge":{"nonce":"AAAA","kdf":{"algorithm":"argon2id","memoryMb":32,"iterations":2,"parallelism":1,"salt":"AQIDBAUGBwgJCgsMDQ4PEA=="}}}"#),
            .init(body: #"{"userId":"u","accessToken":"AT","refreshToken":"RT","device":{"deviceId":"d","status":"pending"},"approvalRequestId":"r"}"#),
        ])
        #expect(await model.connect(serverUrl: "x.test", email: "a@b.c", password: "pw") == .pendingApproval)
        #expect(model.connection == .standalone)
    }

    @Test func registeringReturnsRecoveryCodesAndAdoptsTheNewKey() async throws {
        let (model, transport) = await unlockedModel([
            .init(body: #"{"registrationSessionId":"s1","emailVerificationRequired":true,"verificationCode":"123456"}"#),
            .init(body: #"{"verified":true}"#),
            .init(body: #"{"userId":"u1","deviceId":"d1","accessToken":"AT","refreshToken":"RT"}"#),
        ])
        guard case .started(let sessionId, let needsCode, let devCode) = await model.beginRegistration(serverUrl: "x.test", email: "a@b.c")
        else { Issue.record("registration didn't start"); return }
        #expect(needsCode && devCode == "123456")
        #expect(await model.verifyEmail(sessionId: sessionId, code: " 123456 ") == nil)

        guard case .success(let codes) = await model.register(serverUrl: "x.test", email: "a@b.c", password: "longenough", sessionId: sessionId)
        else { Issue.record("register failed"); return }
        #expect(codes.count == RecoveryCodes.count)
        #expect(model.connection == .connected(serverUrl: "https://x.test/api", email: "a@b.c"))
        #expect(model.entries.count == 2)
        // New entries are written under the new key and survive a relaunch + unlock with the new password.
        #expect(await model.addEntry(VaultEntryPlaintext(issuer: "New", accountName: "x", secret: "JBSWY3DPEHPK3PXP")) == nil)
        let relaunch = await restarted()
        #expect(await relaunch.unlock(password: "longenough"))
        #expect(relaunch.entries.map(\.issuer).sorted() == ["AWS", "GitHub", "New"])
        #expect(transport.authPaths == ["/api/auth/register/begin", "/api/auth/register/verify-email", "/api/auth/register"])
    }

    @Test func registerRejectsAShortPasswordWithoutContactingTheServer() async {
        let (model, transport) = await unlockedModel([])
        guard case .failure(let failure) = await model.register(serverUrl: "x.test", email: "a@b.c", password: "short", sessionId: nil)
        else { Issue.record("expected a failure"); return }
        #expect(failure.message == "Password must be at least 8 characters")
        #expect(transport.paths.isEmpty)
    }

    @Test func wrongEmailCodeIsReported() async {
        let (model, _) = await unlockedModel([.init(body: #"{"verified":false}"#)])
        #expect(await model.verifyEmail(sessionId: "s", code: "000000") == "Invalid verification code")
    }

    @Test func disconnectingReturnsToStandaloneAndKeepsTheAccounts() async throws {
        let serverKey = KeyDerivation.generateVaultKey()
        let (model, _) = await unlockedModel(try loginReplies(password: "pw", serverKey: serverKey) + [.init()])
        _ = await model.connect(serverUrl: "x.test", email: "a@b.c", password: "pw")
        await model.disconnect()
        #expect(model.connection == .standalone)
        #expect(model.entries.count == 2)
        #expect(await restarted().connection == .standalone)
    }

    @Test func freshInstallClearsSecretsLeftByAnEarlierInstall() async throws {
        try secrets.setAll([.accessToken: "old", .refreshToken: "old", .ecdhPrivateKey: "old"])
        let (model, _) = model([])
        await model.start()
        #expect(model.phase == .needsSetup)
        for key in SecretKey.allCases { #expect(try secrets.get(key) == nil) }
    }

    // MARK: Sync

    @Test func connectingPushesTheLocalAccountsAndRecordsTheSyncTime() async throws {
        let (model, transport) = await unlockedModel(try loginReplies(password: "pw", serverKey: KeyDerivation.generateVaultKey()))
        #expect(await model.connect(serverUrl: "x.test", email: "a@b.c", password: "pw") == .connected)
        await model.waitForPendingSync()
        #expect(transport.vaultPaths.filter { $0.hasPrefix("/api/vault/") && $0 != "/api/vault/reorder" }.count == 2)   // two PUTs
        #expect(transport.vaultPaths.contains("/api/vault/reorder") && transport.vaultPaths.contains("/api/vault"))
        #expect(model.lastSyncAt == "2026-11-19T12:00:00Z")
        #expect(model.syncState == .idle)
    }

    @Test func editsAreSyncedAsTheyHappen() async throws {
        let (model, transport) = await unlockedModel(try loginReplies(password: "pw", serverKey: KeyDerivation.generateVaultKey()))
        _ = await model.connect(serverUrl: "x.test", email: "a@b.c", password: "pw")
        await model.waitForPendingSync()
        let before = transport.vaultPaths.count

        #expect(await model.addEntry(VaultEntryPlaintext(issuer: "New", accountName: "x", secret: "JBSWY3DPEHPK3PXP")) == nil)
        await model.waitForPendingSync()
        #expect(transport.vaultPaths.count > before)
        #expect(transport.vaultPaths.last == "/api/vault")   // push, order, then pull
    }

    @Test func standaloneNeverTouchesTheNetwork() async {
        let (model, transport) = await unlockedModel([])
        _ = await model.addEntry(VaultEntryPlaintext(issuer: "New", accountName: "x", secret: "JBSWY3DPEHPK3PXP"))
        await model.syncNow()
        #expect(transport.paths.isEmpty)
        #expect(model.syncState == .idle)
    }

    @Test func aFailedSyncIsShownAndRetriedByTheNextOne() async throws {
        let (model, transport) = await unlockedModel(try loginReplies(password: "pw", serverKey: KeyDerivation.generateVaultKey()))
        transport.vaultStatus = 500
        _ = await model.connect(serverUrl: "x.test", email: "a@b.c", password: "pw")
        await model.waitForPendingSync()
        #expect(model.syncState == .failed("Server error (HTTP 500)"))
        #expect(model.connection != .standalone)

        transport.vaultStatus = 200
        await model.syncNow()
        #expect(model.syncState == .idle)
    }

    @Test func anExpiredSessionAsksForANewSignIn() async throws {
        let (model, transport) = await unlockedModel(try loginReplies(password: "pw", serverKey: KeyDerivation.generateVaultKey()) + [.init(status: 401)])
        transport.vaultStatus = 401
        _ = await model.connect(serverUrl: "x.test", email: " a@b.c", password: "pw")
        await model.waitForPendingSync()
        #expect(model.connection == .expired(serverUrl: "https://x.test/api", email: "a@b.c"))
        #expect(model.syncState == .idle)
        #expect(model.entries.count == 2)   // nothing lost
    }

    @Test func disconnectingForgetsTheSyncTime() async throws {
        let (model, _) = await unlockedModel(try loginReplies(password: "pw", serverKey: KeyDerivation.generateVaultKey()) + [.init()])
        _ = await model.connect(serverUrl: "x.test", email: "a@b.c", password: "pw")
        await model.waitForPendingSync()
        await model.disconnect()
        #expect(model.lastSyncAt == nil && model.syncState == .idle)
    }

    /// The next sign-in may be to another account, whose vault a late answer must not end up in.
    private func expectDisconnectWaits(_ model: AppModel, _ transport: ScriptedTransport, for hold: ScriptedTransport.Hold) async throws {
        let disconnect = Task { await model.disconnect() }
        try await Task.sleep(for: .milliseconds(200))
        #expect(!transport.paths.contains("/api/auth/logout"))
        hold.release()
        await disconnect.value
        #expect(transport.paths.last == "/api/auth/logout")
        #expect(model.connection == .standalone && model.syncState == .idle && model.lastSyncAt == nil)
    }

    private let newEntry = VaultEntryPlaintext(issuer: "New", accountName: "x", secret: "JBSWY3DPEHPK3PXP")

    @Test func disconnectingWaitsForARunningSync() async throws {
        let (model, transport) = try await connectedModel(extra: [.init()])
        let hold = transport.holdNext("GET", "/api/vault")
        let sync = Task { await model.syncNow() }
        await hold.waitUntilReached()
        try await expectDisconnectWaits(model, transport, for: hold)
        await sync.value
    }

    @Test func disconnectingWaitsForTheIconsOfASyncAlsoAfterAnEdit() async throws {
        let (model, transport) = try await connectedModel(extra: [.init()])
        let hold = transport.holdNext("GET", ScriptedTransport.iconPath)
        let sync = Task { await model.syncNow() }
        await hold.waitUntilReached()
        #expect(model.syncState == .syncing)
        #expect(await model.addEntry(newEntry) == nil)
        try await Task.sleep(for: .milliseconds(200))   // time for a second sync, if the edit started one
        try await expectDisconnectWaits(model, transport, for: hold)
        await sync.value
    }

    @Test func disconnectingWaitsForAnIconEdit() async throws {
        let (model, transport) = await unlockedModel(try loginReplies(password: "pw", serverKey: KeyDerivation.generateVaultKey()) + [.init()])
        transport.iconStatus = 500   // the edit has to fetch the server's library first
        _ = await model.connect(serverUrl: "x.test", email: "a@b.c", password: "pw")
        await model.waitForPendingSync()
        transport.iconStatus = 200

        let hold = transport.holdNext("GET", ScriptedTransport.iconPath)
        let edit = Task { await model.addLibraryIcon(label: "X", dataUrl: iconData, source: nil) }
        await hold.waitUntilReached()
        try await expectDisconnectWaits(model, transport, for: hold)
        #expect(await edit.value == nil)
    }

    /// The session can end while a sync is still running: here another request finds out first.
    @Test func signingInAgainWaitsForARunningSync() async throws {
        let login = try loginReplies(password: "pw", serverKey: KeyDerivation.generateVaultKey())
        let (model, transport) = await unlockedModel(login + [.init(status: 401)] + login)
        _ = await model.connect(serverUrl: "x.test", email: "a@b.c", password: "pw")
        await model.waitForPendingSync()

        let hold = transport.holdNext("GET", "/api/vault")
        let sync = Task { await model.syncNow() }
        await hold.waitUntilReached()
        transport.auditStatus = 401
        _ = await model.loadAuditEvents()
        #expect(model.connection == .expired(serverUrl: "https://x.test/api", email: "a@b.c"))

        let before = transport.authPaths.count
        let signIn = Task { await model.connect(serverUrl: "x.test", email: "other@b.c", password: "pw") }
        try await Task.sleep(for: .milliseconds(200))
        #expect(transport.authPaths.count == before)

        hold.release()
        await sync.value
        #expect(await signIn.value == .connected)
        await model.waitForPendingSync()
        #expect(model.connection == .connected(serverUrl: "https://x.test/api", email: "other@b.c"))
    }

    @Test func aSyncThatFailsTwiceShowsBothReasons() async throws {
        let (model, transport) = await unlockedModel(try loginReplies(password: "pw", serverKey: KeyDerivation.generateVaultKey()))
        transport.vaultPutStatus = 500
        transport.iconStatus = 500
        _ = await model.connect(serverUrl: "x.test", email: "a@b.c", password: "pw")
        await model.waitForPendingSync()
        #expect(model.syncState == .failed("2 accounts could not be synced: Server error (HTTP 500)\n"
                                           + "Couldn't sync My icons: Server error (HTTP 500)"))
    }

    // MARK: Icon library

    private let iconData = "data:image/png;base64,AAAA"

    @Test func connectingPushesTheLocalIconLibrary() async throws {
        let (model, transport) = await unlockedModel(try loginReplies(password: "pw", serverKey: KeyDerivation.generateVaultKey()))
        #expect(await model.addLibraryIcon(label: "Mine", dataUrl: iconData, source: nil) == nil)
        #expect(model.libraryIcons.count == 1)

        _ = await model.connect(serverUrl: "x.test", email: "a@b.c", password: "pw")
        await model.waitForPendingSync()
        // The server had none, so ours is created there.
        #expect(transport.iconRequests == ["GET", "PUT"])
        #expect(model.libraryIcons.map(\.label) == ["Mine"])
        #expect(model.syncState == .idle)
    }

    @Test func connectedLibraryEditsGoToTheServer() async throws {
        let (model, transport) = await unlockedModel(try loginReplies(password: "pw", serverKey: KeyDerivation.generateVaultKey()))
        _ = await model.connect(serverUrl: "x.test", email: "a@b.c", password: "pw")
        await model.waitForPendingSync()
        let before = transport.iconRequests.count

        #expect(await model.addLibraryIcon(label: "New", dataUrl: iconData, source: nil) == nil)
        await model.waitForPendingSync()
        #expect(transport.iconRequests.count > before)
        #expect(transport.iconRequests.last == "PUT")
        #expect(model.libraryIcons.map(\.label) == ["New"])
    }

    @Test func aLibraryEditIsRefusedWhenTheServerCopyCantBeFetched() async throws {
        let (model, transport) = await unlockedModel(try loginReplies(password: "pw", serverKey: KeyDerivation.generateVaultKey()))
        transport.iconStatus = 500
        _ = await model.connect(serverUrl: "x.test", email: "a@b.c", password: "pw")
        await model.waitForPendingSync()
        #expect(model.syncState == .failed("Couldn't sync My icons: Server error (HTTP 500)"))

        // Fail closed: editing from an unreconciled local copy could overwrite the account's library.
        #expect(await model.addLibraryIcon(label: "X", dataUrl: iconData, source: nil)
                == "Couldn't sync icon library — check your connection and try again.")
        #expect(await model.removeLibraryIcon(id: "any") == "Couldn't sync icon library — check your connection and try again.")
        #expect(model.libraryIcons.isEmpty)
        #expect(!transport.iconRequests.contains("PUT"))

        transport.iconStatus = 200
        #expect(await model.addLibraryIcon(label: "X", dataUrl: iconData, source: nil) == nil)
    }

    @Test func standaloneLibraryEditsNeverTouchTheNetwork() async {
        let (model, transport) = await unlockedModel([])
        #expect(await model.addLibraryIcon(label: "Mine", dataUrl: iconData, source: nil) == nil)
        await model.waitForPendingSync()
        #expect(transport.paths.isEmpty)
    }

    // MARK: Change password

    private func connectedModel(password: String = "pw", extra: [ScriptedTransport.Reply]) async throws -> (AppModel, ScriptedTransport) {
        let replies = try loginReplies(password: password, serverKey: KeyDerivation.generateVaultKey())
        let (model, transport) = await unlockedModel(replies + extra)
        _ = await model.connect(serverUrl: "x.test", email: "a@b.c", password: password)
        await model.waitForPendingSync()
        return (model, transport)
    }

    @Test func changingThePasswordSucceedsAndTheNewOneUnlocksTheVault() async throws {
        let challenge = try loginReplies(password: "pw", serverKey: KeyDerivation.generateVaultKey())[0]
        let (model, transport) = try await connectedModel(extra: [challenge, .init(body: #"{"accessToken":"AT2","refreshToken":"RT2"}"#)])

        #expect(await model.changePassword(current: "pw", new: "NewPassw0rd!", confirm: "NewPassw0rd!") == nil)
        #expect(model.toast == "Password changed")
        #expect(transport.authPaths.last == "/api/account/password/change")
        #expect(model.connection != .standalone)

        let relaunch = await restarted()
        #expect(await relaunch.unlock(password: "NewPassw0rd!"))
        #expect(relaunch.entries.count == 2)
        let old = await restarted()
        #expect(await old.unlock(password: "pw") == false)
    }

    @Test func aWrongCurrentPasswordIsExplained() async throws {
        let challenge = try loginReplies(password: "pw", serverKey: KeyDerivation.generateVaultKey())[0]
        let (model, _) = try await connectedModel(extra: [challenge, .init(status: 401), .init(body: #"{"accessToken":"A","refreshToken":"R"}"#), .init(status: 401)])
        #expect(await model.changePassword(current: "nope", new: "NewPassw0rd!", confirm: "NewPassw0rd!") == "Current password is incorrect")
        #expect(model.toast == nil)
    }

    @Test func changePasswordChecksTheFormBeforeTheNetwork() async throws {
        let (model, transport) = try await connectedModel(extra: [])
        let before = transport.paths.count
        #expect(await model.changePassword(current: "pw", new: "NewPassw0rd!", confirm: "different") == "Passwords do not match")
        #expect(await model.changePassword(current: "pw", new: "short", confirm: "short") == "Password must be at least 8 characters")
        #expect(transport.paths.count == before)
    }

    @Test func changePasswordNeedsAConnection() async {
        let (model, transport) = await unlockedModel([])
        #expect(await model.changePassword(current: "pw", new: "NewPassw0rd!", confirm: "NewPassw0rd!") == "Not connected or vault locked")
        #expect(transport.paths.isEmpty)
    }

    @Test func anExpiredSessionDuringAPasswordChangeAsksToSignInAgain() async throws {
        let challenge = try loginReplies(password: "pw", serverKey: KeyDerivation.generateVaultKey())[0]
        let (model, _) = try await connectedModel(extra: [challenge, .init(status: 401), .init(status: 401)])
        let message = await model.changePassword(current: "pw", new: "NewPassw0rd!", confirm: "NewPassw0rd!")
        #expect(message == "Session expired — sign in again, then change the password")
        #expect(model.connection == .expired(serverUrl: "https://x.test/api", email: "a@b.c"))
    }

    // MARK: Forced password reset

    @Test func aRefusedSyncAsksForANewPassword() async throws {
        let (model, transport) = try await connectedModel(extra: [])
        #expect(!model.passwordResetRequired)

        transport.vaultStatus = 403
        transport.vaultErrorBody = #"{"error":"Password reset required"}"#
        await model.syncNow()

        #expect(model.passwordResetRequired)
        #expect(model.syncState == .failed("Password reset required"))
    }

    @Test func aForcedChangeNeedsADifferentPasswordAndThenSyncsAgain() async throws {
        let challenge = try loginReplies(password: "old password", serverKey: KeyDerivation.generateVaultKey())[0]
        let (model, transport) = try await connectedModel(password: "old password", extra: [
            challenge, .init(body: #"{"accessToken":"AT2","refreshToken":"RT2"}"#), .init(),
        ])
        transport.vaultStatus = 403
        transport.vaultErrorBody = #"{"error":"Password reset required"}"#
        await model.syncNow()

        #expect(await model.changePassword(current: "old password", new: "old password", confirm: "old password")
            == "The new password must be different from the current one")
        #expect(model.passwordResetRequired)

        transport.vaultStatus = 200
        #expect(await model.changePassword(current: "old password", new: "NewPassw0rd!", confirm: "NewPassw0rd!") == nil)
        await model.waitForPendingSync()
        #expect(!model.passwordResetRequired)
        #expect(model.syncState == .idle)
        // The server refused the device envelope while the reset was forced, so it is made after the change.
        #expect(transport.authPaths.last == "/api/devices/self/envelope")
    }

    // MARK: Devices

    private func deviceJSON(_ id: String, _ status: String, key: String? = nil) -> String {
        let keyField = key.map { "\"\($0)\"" } ?? "null"
        return """
        {"deviceId":"\(id)","deviceName":"Dev \(id)","platform":"ios","status":"\(status)","devicePublicKey":\(keyField),
         "approvalRequestId":null,"approvedAt":"2026-11-01T00:00:00Z","revokedAt":null}
        """
    }

    @Test func theDeviceListIsGroupedAndKnowsWhichOneIsThisDevice() async throws {
        let (model, transport) = try await connectedModel(extra: [])
        transport.devicesBody = "{\"devices\":[\(deviceJSON("d1", "approved")),\(deviceJSON("other", "pending")),\(deviceJSON("old", "revoked"))]}"
        guard case .success(let snapshot) = await model.loadDevices() else { Issue.record("load failed"); return }
        #expect(snapshot.currentDeviceId == "d1")        // the id the server gave this device at login
        #expect(snapshot.groups.pending.map(\.deviceId) == ["other"])
        #expect(snapshot.groups.approved.map(\.deviceId) == ["d1"])
        #expect(snapshot.groups.revoked.map(\.deviceId) == ["old"])
    }

    @Test func approvingHandsTheVaultKeyToThePendingDevice() async throws {
        let (model, transport) = try await connectedModel(extra: [])
        let theirKey = Ecdh.generateKeyPair()
        let pending = try JSONDecoder().decode(DeviceInfoDto.self, from: Data(
            deviceJSON("new", "pending", key: Ecdh.exportPublicKey(theirKey.publicKey).base64EncodedString()).utf8))

        #expect(await model.approveDevice(pending) == nil)
        #expect(transport.deviceRequests == ["POST /devices/new/approve"])
        // The envelope in the request opens with the new device's key, to the key this vault uses.
        let sentData = try #require(transport.lastDeviceBody)
        let body = try #require(try JSONSerialization.jsonObject(with: sentData) as? [String: Any])
        let env = try #require(body["deviceEnvelope"] as? [String: Any])
        let sent = Envelope(ciphertext: try #require(env["ciphertext"] as? String), nonce: try #require(env["nonce"] as? String))
        let unwrapped = try Ecdh.unpackDeviceEnvelope(sent, devicePrivateKey: theirKey)
        #expect(unwrapped.count == 32)
        #expect((body["approvalAuth"] as? [String: Any])?["type"] as? String == "device")
        #expect(body["approvalRequestId"] as? String == "new")
    }

    @Test func aDeviceWithoutAKeyCantBeApprovedAndNothingIsSent() async throws {
        let (model, transport) = try await connectedModel(extra: [])
        let pending = try JSONDecoder().decode(DeviceInfoDto.self, from: Data(deviceJSON("new", "pending").utf8))
        #expect(await model.approveDevice(pending) == "Approve failed: This device didn't provide a key, so it can't be approved.")
        #expect(transport.deviceRequests.isEmpty)
    }

    @Test func rejectAndRevokeCallTheServer() async throws {
        let (model, transport) = try await connectedModel(extra: [])
        let other = try JSONDecoder().decode(DeviceInfoDto.self, from: Data(deviceJSON("other", "approved").utf8))
        #expect(await model.rejectDevice(other) == nil)
        #expect(await model.revokeDevice(other) == nil)
        #expect(transport.deviceRequests == ["POST /devices/other/reject", "POST /devices/other/revoke"])
    }

    @Test func thisDeviceCantBeRevokedFromHere() async throws {
        let (model, transport) = try await connectedModel(extra: [])
        let mine = try JSONDecoder().decode(DeviceInfoDto.self, from: Data(deviceJSON("d1", "approved").utf8))
        #expect(await model.revokeDevice(mine) == "This is the device you're using. Use Disconnect in Settings instead.")
        #expect(transport.deviceRequests.isEmpty)
    }

    @Test func serverRefusalsAreShownAndAnExpiredSessionAsksToSignInAgain() async throws {
        let (model, transport) = try await connectedModel(extra: [.init(status: 401)])   // the refresh is refused too
        let other = try JSONDecoder().decode(DeviceInfoDto.self, from: Data(deviceJSON("other", "approved").utf8))
        transport.deviceActionStatus = 403
        #expect(await model.revokeDevice(other) == "Revoke failed: Access denied (HTTP 403)")
        #expect(model.connection != .standalone)

        transport.deviceActionStatus = 401   // and the refresh is refused (scripted above): the session is over
        _ = await model.revokeDevice(other)
        if case .expired = model.connection {} else { Issue.record("expected an expired session, got \(model.connection)") }
    }

    // MARK: Audit log

    @Test func theAuditLogIsLoadedNewestFirstAsTheServerSendsIt() async throws {
        let (model, transport) = try await connectedModel(extra: [])
        transport.auditBody = """
        {"events":[
          {"id":"e2","eventType":"DeviceApproved","eventData":"{\\"deviceName\\":\\"iPhone\\"}","ipAddress":"203.0.113.9","createdAt":"2026-11-19T10:30:00.1234567Z","deviceId":"d1"},
          {"id":"e1","eventType":"LoginSuccess","eventData":null,"ipAddress":null,"createdAt":"2026-11-19T09:00:00Z","deviceId":null}]}
        """
        guard case .success(let events) = await model.loadAuditEvents() else { Issue.record("load failed"); return }
        #expect(events.map(\.id) == ["e2", "e1"])
        #expect(events[0].ipAddress == "203.0.113.9" && events[1].ipAddress == nil)
        #expect(transport.auditPaths == ["https://x.test/api/security/audit-events?limit=100"])
    }

    @Test func anAuditLogFailureIsShown() async throws {
        let (model, transport) = try await connectedModel(extra: [])
        transport.auditStatus = 403
        guard case .failure(let failure) = await model.loadAuditEvents() else { Issue.record("expected a failure"); return }
        #expect(failure.message == "Access denied (HTTP 403)")
        #expect(model.connection != .standalone)
    }

    @Test func anExpiredSessionWhileLoadingTheAuditLogAsksToSignInAgain() async throws {
        let (model, transport) = try await connectedModel(extra: [.init(status: 401)])
        transport.auditStatus = 401   // and the scripted refresh is refused too
        _ = await model.loadAuditEvents()
        if case .expired = model.connection {} else { Issue.record("expected an expired session, got \(model.connection)") }
    }

    // MARK: Recovery codes

    @Test func regeneratingRecoveryCodesReturnsEightNewOnes() async throws {
        let challenge = try loginReplies(password: "pw", serverKey: KeyDerivation.generateVaultKey())[0]
        let (model, transport) = try await connectedModel(extra: [challenge, .init()])
        guard case .success(let codes) = await model.regenerateRecoveryCodes(password: "pw") else { Issue.record("failed"); return }
        #expect(codes.count == RecoveryCodes.count)
        #expect(transport.authPaths.last == "/api/recovery/codes/regenerate")
    }

    @Test func aWrongPasswordIsRefusedByTheServer() async throws {
        let challenge = try loginReplies(password: "pw", serverKey: KeyDerivation.generateVaultKey())[0]
        let (model, _) = try await connectedModel(extra: [challenge, .init(status: 401), .init(body: #"{"accessToken":"A","refreshToken":"R"}"#), .init(status: 401)])
        guard case .failure(let failure) = await model.regenerateRecoveryCodes(password: "nope") else { Issue.record("expected a failure"); return }
        #expect(failure.message == "Incorrect password")
        #expect(model.connection != .standalone)
    }

    @Test func regeneratingNeedsAConnection() async {
        let (model, _) = await unlockedModel([])
        guard case .failure(let failure) = await model.regenerateRecoveryCodes(password: "pw") else { Issue.record("expected a failure"); return }
        #expect(failure.message == "Not connected")
    }

    @Test func anExpiredSessionWhileRegeneratingAsksToSignInAgain() async throws {
        let challenge = try loginReplies(password: "pw", serverKey: KeyDerivation.generateVaultKey())[0]
        let (model, _) = try await connectedModel(extra: [challenge, .init(status: 401), .init(status: 401)])
        _ = await model.regenerateRecoveryCodes(password: "pw")
        if case .expired = model.connection {} else { Issue.record("expected an expired session, got \(model.connection)") }
    }

    // MARK: Passkeys

    @Test func passkeysAreListedWithTheirDates() async throws {
        let (model, transport) = try await connectedModel(extra: [])
        transport.passkeysBody = """
        {"credentials":[
          {"id":"c1","friendlyName":"MacBook","createdAt":"2026-10-01T08:00:00Z","lastUsedAt":"2026-11-02T09:00:00Z"},
          {"id":"c2","friendlyName":null,"createdAt":"2026-09-01T08:00:00Z","lastUsedAt":null}]}
        """
        guard case .success(let passkeys) = await model.loadPasskeys() else { Issue.record("load failed"); return }
        #expect(passkeys.map(\.id) == ["c1", "c2"])
        #expect(passkeys[0].friendlyName == "MacBook" && passkeys[1].friendlyName == nil && passkeys[1].lastUsedAt == nil)
        #expect(transport.passkeyRequests == ["GET /webauthn/credentials"])
    }

    @Test func renamingTrimsTheNameAndRefusesABlankOne() async throws {
        let (model, transport) = try await connectedModel(extra: [])
        #expect(await model.renamePasskey(id: "c1", to: "   ") == "Enter a name")
        #expect(transport.passkeyRequests.isEmpty)

        #expect(await model.renamePasskey(id: "c1", to: "  Work laptop ") == nil)
        #expect(transport.passkeyRequests == ["PUT /webauthn/credentials/c1/rename"])
        let sent = try #require(transport.lastPasskeyBody)
        let body = try #require(try JSONSerialization.jsonObject(with: sent) as? [String: Any])
        #expect(body["friendlyName"] as? String == "Work laptop")
    }

    @Test func revokingCallsTheServerAndFailuresAreShown() async throws {
        let (model, transport) = try await connectedModel(extra: [])
        #expect(await model.revokePasskey(id: "c1") == nil)
        #expect(transport.passkeyRequests == ["POST /webauthn/credentials/c1/revoke"])

        transport.passkeyActionStatus = 404
        #expect(await model.revokePasskey(id: "gone") == "Revoke failed: Not found (HTTP 404)")
        #expect(model.connection != .standalone)
    }

    @Test func aServerErrorDuringRefreshDoesNotEndTheSession() async throws {
        let (model, transport) = try await connectedModel(extra: [.init(status: 503)])
        transport.auditStatus = 401          // the token is rejected, then the refresh hits a 503
        guard case .failure(let failure) = await model.loadAuditEvents() else { Issue.record("expected a failure"); return }
        #expect(failure.message == "Service unavailable (HTTP 503)")
        #expect(model.connection == .connected(serverUrl: "https://x.test/api", email: "a@b.c"))   // not "sign in again"
    }

    @Test func anExpiredSessionWhileManagingPasskeysAsksToSignInAgain() async throws {
        let (model, transport) = try await connectedModel(extra: [.init(status: 401)])
        transport.passkeyActionStatus = 401
        _ = await model.revokePasskey(id: "c1")
        if case .expired = model.connection {} else { Issue.record("expected an expired session, got \(model.connection)") }
    }

    // MARK: Account recovery

    private let recoverySession = "11111111-2222-3333-4444-555555555555"

    private func redeemReply(passkey: Bool = false) -> ScriptedTransport.Reply {
        .init(body: #"{"recoverySessionId":"\#(recoverySession)","requiresWebAuthn":\#(passkey),"releaseEarliestAt":"2026-11-20T10:00:00Z"}"#)
    }

    private func challengeReply() throws -> ScriptedTransport.Reply {
        try loginReplies(password: "x", serverKey: KeyDerivation.generateVaultKey())[0]
    }

    @Test func startingARecoveryIsRememberedAcrossLaunches() async throws {
        let (model, transport) = await unlockedModel([try challengeReply(), redeemReply()])
        guard case .success(let pending) = await model.startRecovery(serverUrl: "x.test", email: " a@b.c ", password: "pw", code: " ABCDEFGHJK ")
        else { Issue.record("start failed"); return }
        #expect(pending.sessionId == recoverySession && pending.email == "a@b.c" && pending.serverUrl == "https://x.test/api")
        #expect(transport.authPaths.last == "/api/recovery/codes/redeem")

        let relaunch = await restarted()
        #expect(await relaunch.pendingRecovery() == pending)
        await relaunch.forgetRecovery()
        #expect(await relaunch.pendingRecovery() == nil)
    }

    @Test func recoveryProgressFollowsTheServer() async throws {
        let (model, _) = await unlockedModel([
            .init(body: #"{"status":"pending","releaseEarliestAt":"2026-11-20T12:00:00Z"}"#),
            .init(body: #"{"status":"webauthn_required"}"#),
            .init(body: #"{"status":"ready","recoveryEnvelope":{"ciphertext":"cc","nonce":"nn","version":1},"replacementDeviceId":"dev"}"#),
            .init(status: 404),
        ])
        let pending = PendingRecovery(sessionId: recoverySession, serverUrl: "https://x.test/api", email: "a@b.c",
                                      releaseEarliestAt: "2026-11-20T10:00:00Z", requiresPasskey: false)
        var waiting = pending
        waiting.releaseEarliestAt = "2026-11-20T12:00:00Z"
        #expect(await model.checkRecovery(pending) == .waiting(waiting))
        #expect(await model.checkRecovery(pending) == .needsPasskey(pending))
        #expect(await model.checkRecovery(pending) == .ready(pending, envelope: Envelope(ciphertext: "cc", nonce: "nn"), replacementDeviceId: "dev"))
        #expect(await model.checkRecovery(pending)
                == .failed("This recovery has expired or was cancelled. Start again with a recovery code."))
    }

    @Test func finishingARecoveryKeepsTheLocalAccountsAndSignsIn() async throws {
        let password = "RecPassw0rd!"
        let accountKey = KeyDerivation.generateVaultKey()
        let authKey = try Argon2.hash(password: password, salt: salt, memoryMb: 32, iterations: 2, parallelism: 1)
        let envelope = try EnvelopeHelper.encrypt(key: KeyDerivation.deriveRecoveryUnlockKey(recoverySeed: authKey), plaintext: accountKey)
        let (model, transport) = await unlockedModel([
            try challengeReply(), .init(body: #"{"userId":"u1","accessToken":"AT","refreshToken":"RT"}"#)])
        let pending = PendingRecovery(sessionId: recoverySession, serverUrl: "https://x.test/api", email: "a@b.c",
                                      releaseEarliestAt: "2026-11-20T10:00:00Z", requiresPasskey: false)

        guard case .success(let codes) = await model.completeRecovery(pending, password: password, envelope: envelope, replacementDeviceId: "dev-1")
        else { Issue.record("recovery failed: \(model.errorMessage ?? "")"); return }
        #expect(codes.count == RecoveryCodes.count)
        #expect(model.connection == .connected(serverUrl: "https://x.test/api", email: "a@b.c"))
        #expect(model.entries.map(\.issuer) == ["GitHub", "AWS"])
        #expect(transport.authPaths.last == "/api/recovery/session/\(recoverySession)/complete")
        await model.waitForPendingSync()

        // The recovery password now unlocks this device's vault, with the account's key.
        let relaunch = await restarted()
        #expect(await relaunch.unlock(password: password))
        #expect(relaunch.entries.count == 2)
    }

    @Test func aWrongPasswordWhenFinishingChangesNothing() async throws {
        let envelope = try EnvelopeHelper.encrypt(key: KeyDerivation.generateVaultKey(), plaintext: KeyDerivation.generateVaultKey())
        let (model, transport) = await unlockedModel([try challengeReply()])
        let pending = PendingRecovery(sessionId: recoverySession, serverUrl: "https://x.test/api", email: "a@b.c",
                                      releaseEarliestAt: "2026-11-20T10:00:00Z", requiresPasskey: false)
        guard case .failure(let failure) = await model.completeRecovery(pending, password: "wrong", envelope: envelope, replacementDeviceId: "d")
        else { Issue.record("expected a failure"); return }
        #expect(failure.message == "Incorrect password")
        #expect(model.connection == .standalone)
        #expect(transport.authPaths == ["/api/auth/login"])      // only the challenge was requested
    }

    @Test func startingRecoveryNeedsAValidAddress() async {
        let (model, transport) = await unlockedModel([])
        guard case .failure(let failure) = await model.startRecovery(serverUrl: "ftp://x", email: "a@b.c", password: "pw", code: "X")
        else { Issue.record("expected a failure"); return }
        #expect(failure.message == "Enter a valid server address")
        #expect(transport.paths.isEmpty)
    }
}

// MARK: - Locking while something is still running

extension AppModelConnectionTests {
    /// Locks the vault while `work` waits for the server's answer to a request.
    private func lock<T: Sendable>(
        _ model: AppModel, during hold: ScriptedTransport.Hold, thenUnlockWith password: String? = nil,
        _ work: @escaping @MainActor () async -> T
    ) async -> T {
        let task = Task { await work() }
        await hold.waitUntilReached()
        model.lock()
        if let password { #expect(await model.unlock(password: password)) }
        hold.release()
        return await task.value
    }

    @Test func aSignInThatEndsAfterALockLeavesTheVaultLocked() async throws {
        let (model, transport) = await unlockedModel(try loginReplies(password: "server pw", serverKey: KeyDerivation.generateVaultKey()))
        let hold = transport.holdNext("POST", "/api/auth/login/complete")
        let outcome = await lock(model, during: hold) { await model.connect(serverUrl: "x.test", email: "a@b.c", password: "server pw") }
        #expect(outcome == .connected)
        #expect(model.connection == .connected(serverUrl: "https://x.test/api", email: "a@b.c"))
        #expect(model.phase == .locked && model.entries.isEmpty)
        #expect(await model.addEntry(newEntry) == "Vault is locked")

        #expect(await model.unlock(password: "server pw"))
        #expect(model.entries.count == 2)
    }

    /// The account's key has to replace the one that was unlocked in the meantime.
    @Test func aSignInThatEndsAfterALockAndAnUnlockSwitchesTheKey() async throws {
        let (model, transport) = await unlockedModel(try loginReplies(password: "server pw", serverKey: KeyDerivation.generateVaultKey()))
        let hold = transport.holdNext("POST", "/api/auth/login/complete")
        _ = await lock(model, during: hold, thenUnlockWith: strong) {
            await model.connect(serverUrl: "x.test", email: "a@b.c", password: "server pw")
        }
        #expect(model.entries.count == 2)
        #expect(await model.addEntry(newEntry) == nil)

        let relaunch = await restarted()
        #expect(await relaunch.unlock(password: "server pw"))
        #expect(relaunch.entries.count == 3)
    }

    /// A lock empties the icons in memory. An edit that went on with those replaced the whole library.
    @Test(arguments: [nil, "pw"], ["add", "rename"])
    func anIconEditThatWasLockedOutKeepsTheLibrary(unlockWith: String?, edit: String) async throws {
        let (model, transport) = await unlockedModel(try loginReplies(password: "pw", serverKey: KeyDerivation.generateVaultKey()))
        #expect(await model.addLibraryIcon(label: "Mine", dataUrl: iconData, source: nil) == nil)
        let id = try #require(model.libraryIcons.first?.id)
        transport.iconStatus = 500   // so that the edit has to fetch the server's library first
        _ = await model.connect(serverUrl: "x.test", email: "a@b.c", password: "pw")
        await model.waitForPendingSync()
        transport.iconStatus = 200

        let hold = transport.holdNext("GET", ScriptedTransport.iconPath)
        let message = await lock(model, during: hold, thenUnlockWith: unlockWith) {
            edit == "add" ? await model.addLibraryIcon(label: "New", dataUrl: "data:image/png;base64,BBBB", source: nil)
                : await model.renameLibraryIcon(id: id, label: "New")
        }
        #expect(message == "The vault was locked in the meantime. Try again.")
        let relaunch = await restarted()
        #expect(await relaunch.unlock(password: "pw"))
        #expect(relaunch.libraryIcons.map(\.label) == ["Mine"])
    }

    @Test func aSyncThatEndsAfterALockDoesNotBringTheIconsBack() async throws {
        let (model, transport) = try await connectedModel(extra: [])
        #expect(await model.addLibraryIcon(label: "Mine", dataUrl: iconData, source: nil) == nil)
        await model.waitForPendingSync()
        let hold = transport.holdNext("GET", ScriptedTransport.iconPath)
        await lock(model, during: hold) { await model.syncNow() }
        #expect(model.phase == .locked && model.libraryIcons.isEmpty)
    }

    @Test func aBiometricPromptThatIsAnsweredAfterALockDoesNotUnlock() async throws {
        let (model, _) = await unlockedModel([])
        #expect(await model.setBiometricEnabled(true) == nil)
        model.lock()
        let hold = ScriptedTransport.Hold()
        biometrics.duringPrompt = hold
        let prompt = Task { await model.unlockWithBiometrics() }
        await hold.waitUntilReached()
        #expect(await model.unlock(password: strong))
        model.lock()
        hold.release()
        #expect(await prompt.value == false)
        #expect(model.phase == .locked && model.entries.isEmpty)
    }

    /// The database already has the account's key while the app still has the old one. Anything saved with that
    /// one could never be read again.
    @Test func nothingCanBeSavedWhileASignInSwitchesTheKey() async throws {
        let (model, transport) = await unlockedModel(try loginReplies(password: "server pw", serverKey: KeyDerivation.generateVaultKey()))
        let login = transport.holdNext("POST", "/api/auth/login/complete")
        let envelope = transport.holdNext("PUT", "/api/devices/self/envelope")
        let signIn = Task { await model.connect(serverUrl: "x.test", email: "a@b.c", password: "server pw") }
        await login.waitUntilReached()
        model.lock()
        #expect(await model.unlock(password: strong))
        login.release()
        await envelope.waitUntilReached()

        let busy = "Still signing in. Try again in a moment."
        #expect(await model.addEntry(newEntry) == busy)
        #expect(await model.updateEntry(model.entries[0], issuer: "Other", accountName: "x", icon: nil) == busy)
        #expect(await model.confirmImport([]) == busy)
        #expect(await model.addLibraryIcon(label: "Mine", dataUrl: iconData, source: nil) == busy)
        #expect(await model.setBiometricEnabled(true) == busy)
        #expect(await model.connect(serverUrl: "x.test", email: "a@b.c", password: "server pw") == .failed(busy))

        envelope.release()
        #expect(await signIn.value == .connected)
        #expect(await model.addEntry(newEntry) == nil)
        #expect(model.entries.count == 3)
    }

    /// What a sync stores after the unlock has read the entries, but before the vault counts as unlocked.
    @Test func entriesStoredDuringAnUnlockAreShown() async throws {
        let key = KeyDerivation.generateVaultKey()
        let (first, _) = await unlockedModel(try loginReplies(password: "pw", serverKey: key))
        _ = await first.connect(serverUrl: "x.test", email: "a@b.c", password: "pw")
        await first.waitForPendingSync()

        let keychain = FlakySecretStore(secrets, broken: true)
        let (relaunch, _) = model([], secrets: keychain)
        await relaunch.start()
        keychain.repair()
        let (repository, entry) = (VaultRepository(db: db), newEntry)
        keychain.beforeNextRead = {
            let stored = DispatchSemaphore(value: 0)
            Task.detached {
                _ = try? await repository.addEntry(vaultKey: key, plaintext: entry)
                stored.signal()
            }
            stored.wait()
        }
        #expect(await relaunch.unlock(password: "pw"))
        #expect(relaunch.entries.count == 3)
    }

    @Test func aBiometricPromptThatIsAnsweredAfterAnotherUnlockChangesNothing() async throws {
        let (model, _) = await unlockedModel([])
        #expect(await model.setBiometricEnabled(true) == nil)
        model.lock()
        let hold = ScriptedTransport.Hold()
        biometrics.duringPrompt = hold
        let prompt = Task { await model.unlockWithBiometrics() }
        await hold.waitUntilReached()
        #expect(await model.unlock(password: strong))
        hold.release()
        #expect(await prompt.value == false)
        #expect(model.phase == .unlocked && model.errorMessage == nil)
    }

    @Test func turningBiometricsOnWhileTheKeyChangesDoesNotKeepTheOldKey() async throws {
        let (model, _) = await unlockedModel(try loginReplies(password: "pw", serverKey: KeyDerivation.generateVaultKey()))
        let hold = ScriptedTransport.Hold()
        biometrics.duringPrompt = hold
        let turnOn = Task { await model.setBiometricEnabled(true) }
        await hold.waitUntilReached()
        #expect(await model.connect(serverUrl: "x.test", email: "a@b.c", password: "pw") == .connected)
        hold.release()
        #expect(await turnOn.value != nil)
        #expect(!model.biometricEnabled && biometrics.storedKey == nil)
    }

    // MARK: Recovery codes that were never saved

    private func regenerate(_ model: AppModel) async -> [String] {
        guard case .success(let codes) = await model.regenerateRecoveryCodes(password: "pw") else { return [] }
        return codes
    }

    @Test(arguments: [nil, "pw"])
    func recoveryCodesThatArriveAfterALockAreShownOnceUnlocked(unlockWith: String?) async throws {
        let challenge = try loginReplies(password: "pw", serverKey: KeyDerivation.generateVaultKey())[0]
        let (model, transport) = try await connectedModel(extra: [challenge, .init()])
        let hold = transport.holdNext("POST", "/api/recovery/codes/regenerate")
        let codes = await lock(model, during: hold, thenUnlockWith: unlockWith) { await self.regenerate(model) }
        #expect(codes.count == RecoveryCodes.count)
        if unlockWith == nil {
            #expect(model.unsavedRecoveryCodes.isEmpty)
            #expect(await model.unlock(password: "pw"))
        }
        #expect(model.unsavedRecoveryCodes == codes)
    }

    @Test func confirmingOlderCodesKeepsTheNewerOnes() async throws {
        let challenge = try loginReplies(password: "pw", serverKey: KeyDerivation.generateVaultKey())[0]
        let (model, _) = try await connectedModel(extra: [challenge, .init(), challenge, .init()])
        let older = await regenerate(model)
        let newer = await regenerate(model)
        #expect(older != newer && newer.count == RecoveryCodes.count)
        await model.recoveryCodesSaved(older)
        model.lock()
        #expect(await model.unlock(password: "pw"))
        #expect(model.unsavedRecoveryCodes == newer)
    }

    @Test func recoveryCodesAreShownAgainUntilTheyAreSaved() async throws {
        let challenge = try loginReplies(password: "pw", serverKey: KeyDerivation.generateVaultKey())[0]
        let (model, _) = try await connectedModel(extra: [challenge, .init()])
        let codes = await regenerate(model)
        #expect(codes.count == RecoveryCodes.count)
        #expect(model.unsavedRecoveryCodes.isEmpty)   // the screen that asked for them shows them

        let relaunch = await restarted()
        #expect(await relaunch.unlock(password: "pw"))
        #expect(relaunch.unsavedRecoveryCodes == codes)
        relaunch.lock()
        #expect(relaunch.unsavedRecoveryCodes.isEmpty)
        #expect(await relaunch.unlock(password: "pw"))
        #expect(relaunch.unsavedRecoveryCodes == codes)

        await relaunch.recoveryCodesSaved(codes)
        #expect(relaunch.unsavedRecoveryCodes.isEmpty)
        relaunch.lock()
        #expect(await relaunch.unlock(password: "pw"))
        #expect(relaunch.unsavedRecoveryCodes.isEmpty)
    }
}
