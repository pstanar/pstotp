import Foundation
import Observation
import PsTotpCore
import SwiftUI

/// App-wide state for the standalone vault: setup / lock state, decrypted entries, list settings.
/// The counterpart of Android's `VaultViewModel` (standalone parts only).
@MainActor
@Observable
final class AppModel {
    enum Phase: Equatable {
        case loading
        /// The vault couldn't be read, so whether there is one is unknown. `start()` tries again.
        case failed
        case needsSetup, locked, unlocked
    }

    private(set) var phase: Phase = .loading
    private(set) var entries: [VaultEntry] = []
    private(set) var sortMode: SortMode = .manual
    private(set) var sortReversed = false
    private(set) var layoutMode: LayoutMode = .list
    private(set) var lockTimeout: LockTimeout = .fiveMinutes
    /// Preview the next code near the end of each period, and copy it in the last seconds.
    private(set) var showNextCode = false
    /// The device's enrolled biometry (nil: none), read at startup.
    private(set) var biometry: BiometryKind?
    /// The user turned biometric unlock on and the key is still stored.
    private(set) var biometricEnabled = false
    /// Offer the biometric prompt on the unlock screen.
    var canUnlockWithBiometrics: Bool { biometricEnabled && biometry != nil }

    /// Shown on the setup / unlock screens.
    var errorMessage: String?
    /// Transient confirmation ("Code copied").
    private(set) var toast: String?

    /// The icon library ("My icons"), decrypted while unlocked.
    private(set) var libraryIcons: [LibraryIcon] = []
    /// Import preview option: add the imported entries' icons to My icons.
    var addIconsToLibrary = true

    /// Whether this device is linked to a server account.
    enum Connection: Equatable {
        case standalone
        case connected(serverUrl: String, email: String)
        /// Linked to an account whose session the server no longer accepts: sign in again to resume.
        case expired(serverUrl: String, email: String)
    }

    enum SyncState: Equatable {
        case idle
        case syncing
        case failed(String)
    }

    private(set) var syncState: SyncState = .idle
    /// An administrator requires a new password; the server refuses to sync until there is one.
    private(set) var passwordResetRequired = false
    /// The server's clock at the last completed sync (ISO 8601), as stored.
    private(set) var lastSyncAt: String?

    private(set) var connection: Connection = .standalone
    /// The saved session couldn't be read at startup; the next unlock tries again.
    private var connectionUnread = false

    private let repository: VaultRepository
    private let iconLibrary: IconLibraryRepository
    private let biometrics: BiometricKeyStore
    private let auth: AuthService
    private let sync: SyncService?
    private let iconSync: IconLibrarySyncService?
    private let devicesApi: DevicesApi?
    private let auditApi: AuditApi?
    private let webAuthnApi: WebAuthnApi?
    /// The in-memory library came from (or was reconciled with) the server this session, so editing it
    /// can't overwrite the account's real library with a stale local copy.
    private var libraryHydrated = false
    private var syncAgain = false
    private var runningSync: Task<Void, Never>?
    private var runningLibrarySync: Task<String?, Never>?
    private var isDisconnecting = false
    private var vaultKey: Data?
    /// Changes whenever the vault is locked or gets another key. Work that waited for something may only touch the
    /// decrypted state if this is still what it was: the vault may have been locked, and even unlocked again.
    private var session = 0
    /// Only counts locks, which take the screen that was showing recovery codes away.
    private var lockCount = 0
    /// Signing in, registering or recovering: the vault is getting the account's key. The database has it before
    /// this model does, so anything saved with the old key in between could never be read again.
    private var isSwitchingAccount = false
    /// The vault key for work that stores something encrypted with it.
    private var keyForChanges: Data? { isSwitchingAccount ? nil : vaultKey }
    /// Why `keyForChanges` is nil.
    private var noChangesReason: String {
        vaultKey == nil ? "Vault is locked" : "Still signing in. Try again in a moment."
    }
    private static let lockedMeanwhile = "The vault was locked in the meantime. Try again."
    private var usage: [String: EntryUsageRecord] = [:]
    /// Usage as of the last (re)sort. Copying a code records usage but must not re-sort the list
    /// mid-session, or the row would jump under the user's finger (same rule as Android).
    private var sortUsage: [String: EntryUsageRecord] = [:]
    private var backgroundedAt: Date?
    private var toastTask: Task<Void, Never>?
    private var writeQueue: Task<Void, Never>?

    /// Original bytes of the icons resolved for the import being previewed, by normalised data URL.
    private var importIconSources: [String: Data] = [:]

    /// - Parameter auth: Server authentication; defaults to one with no server reachable state and
    ///   in-memory secrets (tests that don't exercise connected mode).
    init(
        repository: VaultRepository, iconLibrary: IconLibraryRepository,
        biometrics: BiometricKeyStore = KeychainBiometricKeyStore(),
        server: ServerSession? = nil
    ) {
        self.repository = repository
        self.iconLibrary = iconLibrary
        self.biometrics = biometrics
        let server = server ?? Self.makeServerSession(
            db: nil, repository: repository, biometrics: biometrics, secrets: InMemorySecretStore(), transport: URLSessionTransport())
        self.auth = server.auth
        self.sync = server.sync
        self.iconSync = server.iconSync
        self.devicesApi = server.devices
        self.auditApi = server.audit
        self.webAuthnApi = server.webAuthn
    }

    /// Authentication and sync, sharing one API client (so they share one set of tokens).
    struct ServerSession {
        let auth: AuthService
        let sync: SyncService?
        let iconSync: IconLibrarySyncService?
        let devices: DevicesApi?
        let audit: AuditApi?
        let webAuthn: WebAuthnApi?
    }

    /// - Parameter db: Needed for sync; nil builds a session without it (tests of other features).
    ///
    /// Replacing the vault key (connecting) also removes the biometric copy of the old one.
    static func makeServerSession(
        db: AppDatabase?, repository: VaultRepository, biometrics: BiometricKeyStore, secrets: SecretStore,
        transport: HTTPTransport
    ) -> ServerSession {
        let client = ApiClient(baseURL: "", transport: transport)
        let auth = AuthService(repository: repository, client: client, secrets: secrets) {
            biometrics.removeKey()
            try? await repository.setSetting(SettingsKeys.biometricEnabled, "false")
        }
        return ServerSession(
            auth: auth,
            sync: db.map { SyncService(db: $0, client: client, repository: repository) },
            iconSync: db.map { IconLibrarySyncService(library: IconLibraryRepository(db: $0), client: client) },
            devices: DevicesApi(client: client),
            audit: AuditApi(client: client),
            webAuthn: WebAuthnApi(client: client))
    }

    // MARK: Startup

    /// Also the "Try Again" action after a failed start.
    func start() async {
        guard phase == .loading || phase == .failed else { return }
        phase = .loading
        errorMessage = nil
        do {
            let setUp = try await repository.isSetUp()
            sortMode = SortMode.fromStorageKey(try await repository.getSetting(SettingsKeys.sortMode))
            sortReversed = try await repository.getSetting(SettingsKeys.sortReversed) == "true"
            layoutMode = LayoutMode.fromStorageKey(try await repository.getSetting(SettingsKeys.layoutMode))
            showNextCode = try await repository.getSetting(SettingsKeys.showNextCode) == "true"
            lockTimeout = LockTimeout.fromMillis(
                try await repository.getSetting(SettingsKeys.lockTimeoutMs).flatMap { Int64($0) })
            try await loadUsage()
            sortUsage = usage
            biometry = biometrics.availableBiometry()
            if setUp {
                biometricEnabled = try await repository.getSetting(SettingsKeys.biometricEnabled) == "true"
                    && biometrics.hasStoredKey()
            } else {
                // Keychain items outlive an uninstall; keys and tokens left by an earlier install belong
                // to a vault that no longer exists.
                biometrics.removeKey()
                try? auth.removeAllSecrets()
            }
            await restoreConnection()
            phase = setUp ? .locked : .needsSetup
        } catch {
            // Never the set-up screen: there may well be a vault.
            errorMessage = error.localizedDescription
            phase = .failed
        }
    }

    // MARK: Setup & unlock

    /// - Returns: true when the vault was created and is now unlocked.
    func setupPassword(_ password: String, confirm: String) async -> Bool {
        if let problem = PasswordPolicy.validate(password, confirm: confirm) {
            errorMessage = problem
            return false
        }
        do {
            let key = try await repository.setupPassword(password)
            vaultKey = key
            entries = []
            libraryIcons = []
            errorMessage = nil
            phase = .unlocked
            return true
        } catch RepositoryError.alreadySetUp {
            errorMessage = "This device already has a vault. Unlock it with its password."
            phase = .locked
            return false
        } catch {
            errorMessage = "Setup failed: \(error.localizedDescription)"
            return false
        }
    }

    /// - Returns: true when unlocked. Sets `errorMessage` otherwise.
    func unlock(password: String) async -> Bool {
        let session = session
        do {
            guard let key = try await repository.unlockVault(password: password) else {
                errorMessage = "Incorrect password"
                return false
            }
            return await finishUnlock(key: key, in: session)
        } catch {
            errorMessage = "Unlock failed: \(error.localizedDescription)"
            return false
        }
    }

    /// Unlock with the biometric copy of the vault key. A dismissed prompt is not an error.
    /// - Returns: true when unlocked.
    func unlockWithBiometrics() async -> Bool {
        guard canUnlockWithBiometrics else { return false }
        let session = session
        do {
            guard let key = try await biometrics.loadVaultKey(reason: "Unlock PsTotp") else {
                // The enrolled faces / fingers changed, so the key is gone for good.
                await turnOffBiometrics()
                errorMessage = "Biometric unlock was turned off because the enrolled \(biometry?.name ?? "biometrics") changed. Unlock with your password."
                return false
            }
            return await finishUnlock(key: key, in: session)
        } catch BiometricError.cancelled {
            return false
        } catch {
            errorMessage = "Biometric unlock failed: \(Self.message(error))"
            return false
        }
    }

    /// - Parameter session: The one in which the user asked to unlock. If it's over, the vault was locked since, or
    ///   `key` may no longer be its key.
    private func finishUnlock(key: Data, in session: Int) async -> Bool {
        do {
            // Decrypt before touching any state: a wrong-key failure must not leave the UI
            // "unlocked" with no entries.
            let decrypted = try await repository.getAllEntries(vaultKey: key)
            let library = (try? await iconLibrary.load(vaultKey: key)) ?? []
            if connectionUnread { await restoreConnection() }
            let codes = await auth.unsavedRecoveryCodes(vaultKey: key)
            guard session == self.session else {
                if vaultKey == nil { errorMessage = "Unlocking was interrupted. Try again." }
                return false
            }
            self.session += 1   // another unlock that is still under way has nothing left to do
            vaultKey = key
            unsavedRecoveryCodes = codes
            entries = decrypted
            libraryIcons = library
            libraryHydrated = false
            sortUsage = usage
            errorMessage = nil
            phase = .unlocked
            requestSync()
            await reloadAfterUnlock()
            return true
        } catch let mismatch as VaultKeyMismatchError {
            errorMessage = "Vault key mismatch: \(mismatch.failed) of \(mismatch.total) entries could not be decrypted."
            return false
        } catch {
            errorMessage = "Unlock failed: \(error.localizedDescription)"
            return false
        }
    }

    /// Picks up what was stored between reading the vault above and it counting as unlocked. Whoever stored it
    /// (a sync, or new recovery codes) saw a locked vault and left showing it to the unlock.
    private func reloadAfterUnlock() async {
        try? await reloadEntries()
        guard let key = vaultKey else { return }
        let session = session
        let codes = await auth.unsavedRecoveryCodes(vaultKey: key)
        if session == self.session { unsavedRecoveryCodes = codes }
    }

    func lock() {
        session += 1
        lockCount += 1
        // Zero the stored buffer in place. (Zeroing a `var` copy would only zero a copy-on-write
        // duplicate.) Best effort: a copy held by an in-flight repository call survives.
        if let count = vaultKey?.count { vaultKey?.resetBytes(in: 0..<count) }
        vaultKey = nil
        entries = []
        libraryIcons = []
        libraryHydrated = false
        unsavedRecoveryCodes = []
        importIconSources = [:]
        errorMessage = nil
        if phase == .unlocked { phase = .locked }
    }

    // MARK: Server connection

    enum ConnectOutcome: Equatable {
        case connected
        /// Signed in, but another approved device must approve this one first.
        case pendingApproval
        case failed(String)
    }

    enum RegistrationStart: Equatable {
        /// `code` is only present on servers that show it instead of emailing it (development).
        case started(sessionId: String, needsEmailCode: Bool, code: String?)
        case failed(String)
    }

    /// Never fails: the vault works without its server. When the tokens can't be read, the account
    /// shows as signed out rather than as never connected.
    private func restoreConnection() async {
        connectionUnread = false
        do {
            try await auth.restoreSession()
            if try await auth.isConnected(), let url = try await auth.serverUrl() {
                connection = .connected(serverUrl: url, email: try await repository.getSetting(SettingsKeys.email) ?? "")
                lastSyncAt = try await repository.getSetting(SettingsKeys.lastSyncAt)
            } else {
                connection = .standalone
            }
        } catch {
            connectionUnread = true
            if (try? await repository.isConnected()) == true, let url = try? await auth.serverUrl() {
                connection = .expired(serverUrl: url, email: (try? await repository.getSetting(SettingsKeys.email)) ?? "")
            } else {
                connection = .standalone
            }
        }
    }

    /// Sign in to an existing account. The account's vault key replaces the local one and local
    /// entries are re-encrypted with it, so the vault must be unlocked.
    func connect(serverUrl: String, email: String, password: String) async -> ConnectOutcome {
        await waitForRunningSync()
        guard let key = keyForChanges else { return .failed(noChangesReason) }
        guard let url = ServerURL.normalize(serverUrl) else { return .failed("Enter a valid server address") }
        isSwitchingAccount = true
        defer { isSwitchingAccount = false }
        let email = email.trimmed
        do {
            switch try await auth.login(serverUrl: url, email: email, password: password, localVaultKey: key) {
            case .approved(let serverKey):
                if let message = await adoptAndConnect(serverKey, serverUrl: url, email: email, fallback: "Connection failed") {
                    return .failed(message)
                }
                return .connected
            case .pendingApproval:
                return .pendingApproval
            case .error(let message):
                return .failed(message)
            }
        } catch {
            return .failed(Self.signInMessage(error))
        }
    }

    func beginRegistration(serverUrl: String, email: String) async -> RegistrationStart {
        guard let url = ServerURL.normalize(serverUrl) else { return .failed("Enter a valid server address") }
        do {
            let reply = try await auth.registerBegin(serverUrl: url, email: email.trimmed)
            return .started(sessionId: reply.registrationSessionId, needsEmailCode: reply.emailVerificationRequired,
                            code: reply.verificationCode)
        } catch {
            return .failed(Self.connectionMessage(error))
        }
    }

    /// - Returns: nil when verified, otherwise a message for the user.
    func verifyEmail(sessionId: String, code: String) async -> String? {
        do {
            return try await auth.verifyEmail(registrationSessionId: sessionId,
                                              code: code.trimmed)
                ? nil : "Invalid verification code"
        } catch {
            return Self.connectionMessage(error)
        }
    }

    /// Create the account on the server. The new vault key is adopted at once (entries re-encrypted),
    /// so edits made while the recovery codes are on screen use the right key.
    /// - Returns: the recovery codes to show the user, or a message.
    func register(serverUrl: String, email: String, password: String, sessionId: String?) async -> Result<[String], ConnectionFailure> {
        guard let url = ServerURL.normalize(serverUrl) else { return .failure(.init("Enter a valid server address")) }
        // Android's register screen only asks for 8 characters (the strong rules are for the local setup).
        if password.count < 8 { return .failure(.init("Password must be at least 8 characters")) }
        let email = email.trimmed
        return await setUpAccount(serverUrl: url, email: email, fallback: "Registration failed") { [auth] key in
            let result = try await auth.register(serverUrl: url, email: email, password: password,
                                                 registrationSessionId: sessionId, localVaultKey: key)
            return (result.vaultKey, result.recoveryCodes, signedIn: true)
        }
    }

    /// Registration and recovery: the server hands out new recovery codes, and this device switches to the
    /// account's vault key.
    /// - Parameter work: Does it on the server and in the database, given the vault's current key.
    private func setUpAccount(
        serverUrl: String, email: String, fallback: String,
        _ work: (Data) async throws -> (vaultKey: Data, recoveryCodes: [String], signedIn: Bool)
    ) async -> Result<[String], ConnectionFailure> {
        await waitForRunningSync()
        guard let key = keyForChanges else { return .failure(.init(noChangesReason)) }
        isSwitchingAccount = true
        defer { isSwitchingAccount = false }
        let lockCount = lockCount
        var problem: String?
        let codes: [String]
        do {
            let result = try await work(key)
            codes = result.recoveryCodes
            problem = await adoptAndConnect(
                result.vaultKey, serverUrl: serverUrl, email: email, connected: result.signedIn, fallback: fallback)
        } catch let incomplete as AccountSetupIncomplete {
            (codes, problem) = (incomplete.recoveryCodes, incomplete.localizedDescription)
        } catch {
            return .failure(.init(Self.connectionMessage(error)))
        }
        showUnsaved(codes, ifLockedSince: lockCount)
        return problem.map { .failure(.init($0, recoveryCodes: codes)) } ?? .success(codes)
    }

    struct ConnectionFailure: Error, Equatable {
        let message: String
        /// Set when the server finished the account or the recovery but this device couldn't: the codes
        /// exist only here and must still be shown.
        let recoveryCodes: [String]

        init(_ message: String, recoveryCodes: [String] = []) {
            self.message = message
            self.recoveryCodes = recoveryCodes
        }
    }

    /// Change the account password (and this device's copy of it). The vault key is unchanged.
    /// - Returns: nil on success, otherwise a message for the user.
    func changePassword(current: String, new: String, confirm: String) async -> String? {
        if let problem = PasswordPolicy.changeProblem(
            current: current, new: new, confirm: confirm, mustDiffer: passwordResetRequired) {
            return problem
        }
        guard case .connected(_, let email) = connection, !email.isEmpty, let key = vaultKey else {
            return "Not connected or vault locked"
        }
        do {
            switch try await auth.changePassword(email: email, currentPassword: current, newPassword: new, vaultKey: key) {
            case .success:
                showToast("Password changed")
                if passwordResetRequired {
                    passwordResetRequired = false
                    requestSync()
                }
                return nil
            case .incorrectCurrentPassword:
                return "Current password is incorrect"
            }
        } catch ApiError.sessionExpired {
            markExpired()
            return "Session expired — sign in again, then change the password"
        } catch {
            return Self.connectionMessage(error)
        }
    }

    // MARK: Devices

    struct DevicesSnapshot: Equatable {
        var groups: DeviceGroups
        /// This device's id on the server, to mark it and keep it from being revoked from here.
        var currentDeviceId: String?
    }

    func loadDevices() async -> Result<DevicesSnapshot, ConnectionFailure> {
        await serverCall(devicesApi) { api in
            let list = try await api.fetchDevices().devices
            let current = try await self.repository.getSetting(SettingsKeys.deviceId)
            return DevicesSnapshot(groups: DeviceListing.group(list), currentDeviceId: current)
        }
    }

    /// Let a pending device in by handing it the vault key, wrapped for its public key.
    /// - Returns: nil on success, otherwise a message for the user.
    func approveDevice(_ device: DeviceInfoDto) async -> String? {
        guard let key = vaultKey else { return "Vault is locked" }
        return await serverAction(devicesApi, failure: "Approve failed") { api in
            let envelope = try DeviceApproval.envelope(for: device, vaultKey: key)
            try await api.approveDevice(
                deviceId: device.deviceId, approvalRequestId: DeviceApproval.approvalRequestId(for: device),
                deviceEnvelope: envelope)
        }
    }

    func rejectDevice(_ device: DeviceInfoDto) async -> String? {
        await serverAction(devicesApi, failure: "Reject failed") { try await $0.rejectDevice(deviceId: device.deviceId) }
    }

    /// Sign an approved device out for good: its tokens and device envelope are revoked on the server.
    func revokeDevice(_ device: DeviceInfoDto) async -> String? {
        if (try? await repository.getSetting(SettingsKeys.deviceId)) == device.deviceId {
            return "This is the device you're using. Use Disconnect in Settings instead."
        }
        return await serverAction(devicesApi, failure: "Revoke failed") { try await $0.revokeDevice(deviceId: device.deviceId) }
    }

    // MARK: Account recovery

    /// Where a recovery stands after asking the server.
    enum RecoveryProgress: Equatable {
        /// Still inside the hold period; check again after `releaseEarliestAt`.
        case waiting(PendingRecovery)
        /// The session needs a passkey step-up, which the app can't do yet.
        case needsPasskey(PendingRecovery)
        case ready(PendingRecovery, envelope: Envelope, replacementDeviceId: String)
        case failed(String)
    }

    func pendingRecovery() async -> PendingRecovery? { try? await auth.pendingRecovery() }

    func forgetRecovery() async { try? await auth.forgetPendingRecovery() }

    /// Redeem a recovery code. The password is proven here and needed again to finish.
    func startRecovery(serverUrl: String, email: String, password: String, code: String) async -> Result<PendingRecovery, ConnectionFailure> {
        guard let url = ServerURL.normalize(serverUrl) else { return .failure(.init("Enter a valid server address")) }
        do {
            return .success(try await auth.startRecovery(
                serverUrl: url, email: email.trimmed,
                password: password, recoveryCode: code.trimmed))
        } catch {
            return .failure(.init(Self.signInMessage(error)))
        }
    }

    func checkRecovery(_ pending: PendingRecovery) async -> RecoveryProgress {
        do {
            switch try await auth.recoveryMaterial(for: pending) {
            case .passkeyRequired: return .needsPasskey(pending)
            case .pending(let release):
                var updated = pending
                updated.releaseEarliestAt = release
                return .waiting(updated)
            case .ready(let envelope, let deviceId): return .ready(pending, envelope: envelope, replacementDeviceId: deviceId)
            }
        } catch {
            return .failed(Self.connectionMessage(error))
        }
    }

    /// Finish recovery: the account's vault key replaces the local one and this device is signed in.
    /// - Returns: the new recovery codes to show, or a message.
    func completeRecovery(
        _ pending: PendingRecovery, password: String, envelope: Envelope, replacementDeviceId: String
    ) async -> Result<[String], ConnectionFailure> {
        await setUpAccount(serverUrl: pending.serverUrl, email: pending.email, fallback: "Recovery failed") { [auth] key in
            let result = try await auth.completeRecovery(
                pending: pending, password: password, envelope: envelope,
                replacementDeviceId: replacementDeviceId, localVaultKey: key)
            return (result.vaultKey, result.recoveryCodes, result.signedIn)
        }
    }

    // MARK: Passkeys

    /// The account's registered passkeys. (Adding one and signing in with one need the platform's
    /// passkey ceremony, which isn't ported yet.)
    func loadPasskeys() async -> Result<[WebAuthnCredentialInfo], ConnectionFailure> {
        await serverCall(webAuthnApi) { try await $0.listCredentials() }
    }

    /// - Returns: nil on success, otherwise a message for the user.
    func renamePasskey(id: String, to name: String) async -> String? {
        let name = name.trimmed
        guard !name.isEmpty else { return "Enter a name" }
        return await serverAction(webAuthnApi, failure: "Rename failed") {
            try await $0.renameCredential(credentialId: id, friendlyName: name)
        }
    }

    func revokePasskey(id: String) async -> String? {
        await serverAction(webAuthnApi, failure: "Revoke failed") { try await $0.revokeCredential(credentialId: id) }
    }

    // MARK: Recovery codes

    /// Replace the account's recovery codes (the old ones stop working).
    /// - Returns: the new codes, or a message for the user.
    func regenerateRecoveryCodes(password: String) async -> Result<[String], ConnectionFailure> {
        guard case .connected(_, let email) = connection, !email.isEmpty else {
            return .failure(.init("Not connected"))
        }
        guard let key = vaultKey else { return .failure(.init("Vault is locked")) }
        let lockCount = lockCount
        do {
            switch try await auth.regenerateRecoveryCodes(email: email, password: password, vaultKey: key) {
            case .codes(let codes):
                showUnsaved(codes, ifLockedSince: lockCount)
                return .success(codes)
            case .incorrectPassword: return .failure(.init("Incorrect password"))
            }
        } catch {
            return .failure(.init(serverFailureMessage(error)))
        }
    }

    /// Codes to show before anything else, because the vault was locked (or the app closed) before the user
    /// confirmed having saved them. Empty while the screen that asked for them is still showing them.
    private(set) var unsavedRecoveryCodes: [String] = []

    /// The user has saved `codes`, on whichever screen showed them.
    func recoveryCodesSaved(_ codes: [String]) async {
        if unsavedRecoveryCodes == codes { unsavedRecoveryCodes = [] }
        guard let key = vaultKey else { return }
        try? await auth.forgetUnsavedRecoveryCodes(codes, vaultKey: key)   // failing that, they are shown once more
    }

    /// For codes that arrive after a lock and another unlock: the screen that asked for them is gone. (While
    /// still locked, the next unlock shows them.)
    private func showUnsaved(_ codes: [String], ifLockedSince count: Int) {
        if lockCount != count, vaultKey != nil { unsavedRecoveryCodes = codes }
    }

    // MARK: Audit log

    /// The account's latest security events, newest first (the server orders them).
    func loadAuditEvents(limit: Int = 100) async -> Result<[AuditEventDto], ConnectionFailure> {
        await serverCall(auditApi) { try await $0.fetchEvents(limit: limit).events }
    }

    // MARK: Server calls

    /// Runs a call against one of the server APIs and turns a failure into a message (and an expired
    /// session into the "sign in again" state).
    private func serverCall<API: Sendable, T: Sendable>(_ api: API?, _ call: (API) async throws -> T) async -> Result<T, ConnectionFailure> {
        guard let api else { return .failure(.init("Not connected")) }
        do {
            return .success(try await call(api))
        } catch {
            return .failure(.init(serverFailureMessage(error)))
        }
    }

    /// Like `serverCall` for actions with no result: nil on success, otherwise "<prefix>: <reason>".
    private func serverAction<API: Sendable>(_ api: API?, failure prefix: String, _ call: (API) async throws -> Void) async -> String? {
        guard api != nil else { return "Not connected" }
        if case .failure(let failure) = await serverCall(api, call) { return "\(prefix): \(failure.message)" }
        return nil
    }

    /// A message for a failed server call; an expired session also moves the app to "sign in again".
    private func serverFailureMessage(_ error: Error) -> String {
        if case ApiError.sessionExpired = error { markExpired() }
        return Self.connectionMessage(error)
    }

    /// The server no longer accepts this device's session: keep the account, ask for a new sign-in.
    private func markExpired() {
        if case .connected(let url, let email) = connection { connection = .expired(serverUrl: url, email: email) }
    }

    /// Switches to the account's vault key and, when `connected`, marks this device connected and starts
    /// syncing. Shared by sign-in, registration and recovery.
    /// - Returns: nil on success, otherwise a message.
    private func adoptAndConnect(_ key: Data, serverUrl: String, email: String, connected: Bool = true, fallback: String) async -> String? {
        guard await adoptKey(key) else { return errorMessage ?? fallback }
        if connected {
            passwordResetRequired = await auth.passwordResetRequired
            connection = .connected(serverUrl: serverUrl, email: email)
            connectionUnread = false
            requestSync()
        }
        return nil
    }

    func disconnect() async {
        guard !isDisconnecting else { return }
        isDisconnecting = true
        defer { isDisconnecting = false }
        await waitForRunningSync()
        try? await auth.logout()
        connection = .standalone
        syncState = .idle
        lastSyncAt = nil
        passwordResetRequired = false
    }

    // MARK: Sync

    /// Sync in the background, e.g. after a change. Does nothing when not connected.
    func requestSync() {
        if syncState == .syncing {
            syncAgain = true   // pick up what changed while a sync was already running
        } else {
            startSync()
        }
    }

    /// Push local changes, pull the server's, and refresh the list.
    func syncNow() async { await startSync()?.value }

    /// Waits for a sync started by `requestSync()` (tests).
    func waitForPendingSync() async { await runningSync?.value }

    /// An answer that arrives after a change of account would end up in the other account's vault, so a sign-in
    /// and a disconnect first let everything end that stores what the server says.
    private func waitForRunningSync() async {
        syncAgain = false
        await runningSync?.value
        _ = await runningLibrarySync?.value
    }

    @discardableResult
    private func startSync() -> Task<Void, Never>? {
        guard case .connected = connection, let sync, !isDisconnecting, syncState != .syncing else { return nil }
        syncState = .syncing
        let task = Task { await run(sync) }
        runningSync = task
        return task
    }

    /// The state stays `.syncing` until all of it is done, icons included: that is what keeps a second one from starting.
    private func run(_ sync: SyncService) async {
        var failures = [String]()
        repeat {
            syncAgain = false
            failures = []
            switch await sync.fullSync() {
            case .success(let pulled, _, let failure):
                lastSyncAt = try? await repository.getSetting(SettingsKeys.lastSyncAt)
                var unreadable: String?
                if pulled > 0 {
                    // A decrypt failure here means the server holds entries encrypted with another key: shown, not hidden.
                    do { try await reloadEntries() }
                    catch { unreadable = "Synced entries can't be read: \(error.localizedDescription)" }
                }
                let library = await syncLibrary()
                failures = [failure, unreadable, library].compactMap { $0 }
            case .error(let message):
                failures = [message]
            case .sessionExpired:
                markExpired()
                syncAgain = false
            case .notConnected:
                break
            }
            passwordResetRequired = await auth.passwordResetRequired
        } while syncAgain && !isDisconnecting
        syncState = failures.isEmpty ? .idle : .failed(failures.joined(separator: "\n"))
    }

    /// Reconcile My icons with the server, after any reconciliation that is already running.
    /// - Returns: a message when it failed, nil otherwise (including when locked).
    private func syncLibrary() async -> String? {
        let previous = runningLibrarySync
        let task = Task {
            _ = await previous?.value
            return await reconcileLibrary()
        }
        runningLibrarySync = task
        return await task.value
    }

    /// Needs the unlocked vault: the library is encrypted.
    private func reconcileLibrary() async -> String? {
        guard let key = vaultKey, let iconSync else { return nil }
        let session = session
        do {
            let icons = try await iconSync.sync(vaultKey: key)
            guard session == self.session else { return nil }
            libraryIcons = icons
            libraryHydrated = true
            return nil
        } catch {
            return "Couldn't sync My icons: \(Self.connectionMessage(error))"
        }
    }

    /// Connected library edits need the server's copy first (fail closed): a stale or empty local
    /// base must never replace the account's real library.
    private func libraryIsAuthoritative() async -> Bool {
        switch connection {
        case .standalone: return true
        case .connected, .expired:
            if libraryHydrated { return true }
            if isDisconnecting { return false }
            return await syncLibrary() == nil
        }
    }

    /// Call right before an edit, which has to start from the icons in memory: waiting for the server's copy may
    /// have outlasted the session, and those are then gone.
    /// - Returns: nil when the library can be edited, otherwise a message for the user.
    private func libraryProblem(in session: Int) async -> String? {
        guard await libraryIsAuthoritative() else { return Self.libraryNotSynced }
        if isSwitchingAccount { return noChangesReason }
        return session == self.session ? nil : Self.lockedMeanwhile
    }

    private static let libraryNotSynced = "Couldn't sync icon library — check your connection and try again."

    /// Show what is stored now. Does nothing when locked: the next unlock reads it.
    private func reloadEntries() async throws {
        guard let key = vaultKey else { return }
        let session = session
        let stored = try await repository.getAllEntries(vaultKey: key)
        guard session == self.session else { return }
        entries = stored
        sortUsage = usage
    }

    /// Switch the in-memory state to the account's vault key. Decrypts first, so a failure leaves the
    /// session as it was; on failure the half-made server session is dropped (as Android does).
    ///
    /// A vault that was locked in the meantime stays locked. One that was unlocked again has the old key, so it
    /// must still switch.
    private func adoptKey(_ key: Data) async -> Bool {
        do {
            let decrypted = try await repository.getAllEntries(vaultKey: key)
            let library = (try? await iconLibrary.load(vaultKey: key)) ?? []
            session += 1   // also for an unlock that is under way with the old key
            if vaultKey != nil {
                vaultKey = key
                entries = decrypted
                libraryIcons = library
                libraryHydrated = false
                sortUsage = usage
            }
            biometricEnabled = biometricEnabled && biometrics.hasStoredKey()
            errorMessage = nil
            return true
        } catch {
            errorMessage = "Vault unlock failed: \(error.localizedDescription)"
            try? await auth.logout()
            return false
        }
    }

    /// For a request that proves the password without a session: the server answers 401, with no text, for
    /// a wrong password and for an unknown email alike.
    private static func signInMessage(_ error: Error) -> String {
        if case ApiError.http(401, _) = error { return "Incorrect email or password" }
        return connectionMessage(error)
    }

    private static func connectionMessage(_ error: Error) -> String {
        switch error {
        case let error as ApiError: return error.message
        case CryptoError.kdfParameterBelowMinimum(let detail): return "The server's key-derivation settings are too weak: \(detail)"
        case CryptoError.kdfParameterAboveMaximum(let detail): return "The server's key-derivation settings are too high: \(detail)"
        case let mismatch as VaultKeyMismatchError: return "Couldn't re-encrypt your local accounts: \(mismatch)"
        default: return error.localizedDescription
        }
    }

    // MARK: Entries

    /// Validate and store a new entry.
    /// - Returns: nil on success, otherwise a message for the user.
    func addEntry(_ plaintext: VaultEntryPlaintext) async -> String? {
        guard let key = keyForChanges else { return noChangesReason }
        let session = session
        do {
            let valid = try EntryValidation.validated(plaintext)
            let entry = try await repository.addEntry(vaultKey: key, plaintext: valid)
            if session == self.session {
                entries.append(entry)
                sortUsage = usage
            } else {
                try? await reloadEntries()
            }
            requestSync()
            return nil
        } catch let error as EntryValidationError {
            return error.description
        } catch {
            return "Failed to add entry: \(error.localizedDescription)"
        }
    }

    /// Edit an entry's service name, account and icon (nil clears it). Secret, algorithm and order
    /// are untouched. An edit that changes nothing is not written, so it doesn't queue a pointless sync.
    /// - Returns: nil on success, otherwise a message for the user.
    func updateEntry(_ entry: VaultEntry, issuer: String, accountName: String, icon: String?) async -> String? {
        guard let key = keyForChanges else { return noChangesReason }
        let edited = EntryValidation.edited(entry, issuer: issuer, accountName: accountName, icon: icon)
        guard edited != entry else { return nil }
        do {
            try await repository.updateEntry(vaultKey: key, entry: edited)
            if let index = entries.firstIndex(where: { $0.id == entry.id }) { entries[index] = edited }
            requestSync()
            return nil
        } catch {
            return "Failed to update entry: \(error.localizedDescription)"
        }
    }

    func entry(id: String) -> VaultEntry? { entries.first { $0.id == id } }

    /// Apply a drag in the list. `shownIds` is the list as displayed (possibly search-filtered);
    /// hidden entries keep their slots. Only meaningful in manual sort — the user's own order.
    /// The list updates at once; the database write is queued and the list is reloaded if it fails.
    func moveEntries(shownIds: [String], fromOffsets: IndexSet, toOffset: Int) {
        guard sortMode == .manual else { return }
        let newVisible = EntryListing.moved(shownIds, fromOffsets: fromOffsets, toOffset: toOffset)
        let order = EntryListing.reordered(all: entries.map(\.id), visibleNewOrder: newVisible)
        guard order != entries.map(\.id) else { return }

        let position = Dictionary(uniqueKeysWithValues: order.enumerated().map { ($1, $0) })
        entries.sort { position[$0.id, default: .max] < position[$1.id, default: .max] }
        for index in entries.indices { entries[index].sortOrder = index }

        enqueue { [self] in
            do {
                try await repository.reorderEntries(orderedIds: order)
                requestSync()
            } catch {
                // The database didn't take the new order: show what is actually stored.
                try? await reloadEntries()
            }
        }
    }

    func deleteEntry(id: String) async {
        do {
            try await repository.deleteEntry(id: id)
            entries.removeAll { $0.id == id }
            usage[id] = nil
            sortUsage[id] = nil
            requestSync()
        } catch {
            showToast("Failed to delete: \(error.localizedDescription)")
        }
    }

    func recordUse(of entry: VaultEntry) async {
        do {
            try await repository.recordEntryUse(entryId: entry.id)
            try await loadUsage()
        } catch {
            // Usage stats are best-effort; never interrupt the user over them.
        }
    }

    private func loadUsage() async throws {
        usage = Dictionary(uniqueKeysWithValues: try await repository.getAllUsage().map { ($0.entryId, $0) })
    }

    /// Entries in display order for the current sort settings, optionally filtered.
    func displayEntries(query: String = "") -> [VaultEntry] {
        EntryListing.filtered(
            EntryListing.sorted(entries, mode: sortMode, reversed: sortReversed, usage: sortUsage),
            query: query)
    }

    // MARK: Settings

    func setSortMode(_ mode: SortMode) {
        sortMode = mode
        sortUsage = usage
        persist(SettingsKeys.sortMode, mode.rawValue)
    }

    func setSortReversed(_ reversed: Bool) {
        sortReversed = reversed
        sortUsage = usage
        persist(SettingsKeys.sortReversed, String(reversed))
    }

    func setLayoutMode(_ mode: LayoutMode) {
        layoutMode = mode
        persist(SettingsKeys.layoutMode, mode.rawValue)
    }

    func setShowNextCode(_ show: Bool) {
        showNextCode = show
        persist(SettingsKeys.showNextCode, String(show))
    }

    func setLockTimeout(_ timeout: LockTimeout) {
        lockTimeout = timeout
        persist(SettingsKeys.lockTimeoutMs, String(timeout.millis))
    }

    // MARK: Biometric unlock

    /// Turn biometric unlock on (prompts, as on Android) or off.
    /// - Returns: nil on success or a dismissed prompt, otherwise a message for the user.
    func setBiometricEnabled(_ enabled: Bool) async -> String? {
        guard enabled else {
            await turnOffBiometrics()
            return nil
        }
        guard let key = keyForChanges else { return noChangesReason }
        let session = session
        do {
            try await biometrics.enroll(vaultKey: key, reason: "Turn on biometric unlock")
            // The key may have been replaced while the prompt was open.
            guard session == self.session, !isSwitchingAccount else {
                biometrics.removeKey()
                return Self.lockedMeanwhile
            }
            try await repository.setSetting(SettingsKeys.biometricEnabled, "true")
            biometricEnabled = true
            return nil
        } catch BiometricError.cancelled {
            return nil
        } catch {
            biometrics.removeKey()
            return "Failed to enable biometric unlock: \(Self.message(error))"
        }
    }

    private func turnOffBiometrics() async {
        biometrics.removeKey()
        biometricEnabled = false
        try? await repository.setSetting(SettingsKeys.biometricEnabled, "false")
    }

    private static func message(_ error: Error) -> String {
        if case BiometricError.failed(let message) = error { return message }
        return error.localizedDescription
    }

    // MARK: Import & export

    enum ImportPreparation {
        /// Ready for the user to confirm, duplicates flagged.
        case ready([ImportCandidate], skipped: [SkippedEntry] = [])
        /// An encrypted PsTotp export: ask for its password and call `prepareImport` again.
        case needsPassword
        case failed(String)
    }

    /// (done, total) while imported icons are being downloaded / normalised; nil otherwise.
    private(set) var importIconProgress: (done: Int, total: Int)?

    enum ExportOutcome {
        case file(String)
        case failed(String)
    }

    /// The vault's contents in `format`, or a message for the user.
    func exportVault(format: ExportFormat, password: String) async -> ExportOutcome {
        guard vaultKey != nil else { return .failed("Vault is locked") }
        if format.needsPassword && password.isEmpty { return .failed("Password required") }
        let (entries, session) = (entries, session)
        do {
            // Encrypted export runs Argon2: keep it off the main actor.
            let file = try await Task.detached(priority: .userInitiated) {
                try format.export(entries: entries, password: password)
            }.value
            return session == self.session ? .file(file) : .failed(Self.lockedMeanwhile)
        } catch {
            return .failed("Export failed: \(error.localizedDescription)")
        }
    }

    /// Parse an import file (decrypting it when `password` is given), resolve its icons and match
    /// it against the vault, as Android's `prepareImport` does.
    func prepareImport(_ content: String, password: String? = nil) async -> ImportPreparation {
        guard vaultKey != nil else { return .failed("Vault is locked") }
        let session = session
        let result: VaultExport.ImportResult
        if let password {
            do {
                result = try await Task.detached(priority: .userInitiated) {
                    try VaultExport.importEncrypted(content, password: password)
                }.value
            } catch VaultExport.ExportError.wrongPasswordOrCorrupt {
                return .failed("Wrong password, or the file is damaged")
            } catch {
                return .failed("Import failed: \(error)")
            }
        } else {
            result = VaultExport.importAutoDetect(content)
        }
        let parsed: [VaultEntryPlaintext]
        let skipped: [SkippedEntry]
        switch result {
        case .success(let entries, let leftOut): (parsed, skipped) = (entries, leftOut)
        case .needsPassword: return .needsPassword
        case .error(let message): return .failed(message)
        }

        let iconCount = ImportIcons.pendingCount(parsed)
        if iconCount > 0 { importIconProgress = (0, iconCount) }
        let resolved = await ImportIcons.resolve(parsed, fetch: Self.fetchIcon) { done, total in
            await MainActor.run { self.importIconProgress = (done, total) }
        }
        importIconProgress = nil
        guard session == self.session else { return .failed(Self.lockedMeanwhile) }
        importIconSources = resolved.sourceBytes
        return .ready(ImportCandidate.buildCandidates(imported: resolved.entries, existing: entries), skipped: skipped)
    }

    /// Write the confirmed import in one transaction and reload the vault.
    /// - Returns: nil on success, otherwise a message for the user.
    func confirmImport(_ candidates: [ImportCandidate]) async -> String? {
        guard let key = keyForChanges else { return noChangesReason }
        let session = session
        let plan = ImportCandidate.plan(candidates, existing: entries)
        do {
            try await repository.importEntries(vaultKey: key, plan: plan)
            try await reloadEntries()
            requestSync()
            let icons = await addImportedIconsToLibrary(candidates, key: key, in: session)
            showToast(ImportIcons.importMessage(entries: plan.count, icons: icons))   // Android's wording
            return nil
        } catch {
            return "Import failed: \(error.localizedDescription)"
        }
    }

    /// Opt-in, one batched write. Not fatal: the entries are already imported.
    private func addImportedIconsToLibrary(_ candidates: [ImportCandidate], key: Data, in session: Int) async -> IconBatchResult? {
        guard addIconsToLibrary else { return nil }
        let items = ImportIcons.libraryItems(candidates, sourceBytes: importIconSources)
        guard !items.isEmpty, await libraryProblem(in: session) == nil,
              let (icons, result) = try? await iconLibrary.addBatch(vaultKey: key, current: libraryIcons, items: items)
        else { return nil }
        if session == self.session { libraryIcons = icons }
        requestSync()
        return result
    }

    // MARK: Icon library

    /// Download an icon for the picker (5 s timeouts). Nil when it can't be fetched or decoded.
    func downloadIcon(from url: URL) async -> (dataUrl: String, source: Data)? {
        guard let bytes = await Self.fetchIcon(url),
              let dataUrl = IconNormalizer.normalizedDataUrl(imageBytes: bytes) else { return nil }
        return (dataUrl, bytes)
    }

    /// Save an icon to My icons, de-duplicated on content. Failures (library full) come back as a
    /// message; a duplicate is not a failure, the existing icon is simply kept.
    func addLibraryIcon(label: String, dataUrl: String, source: Data?) async -> String? {
        guard let key = keyForChanges else { return noChangesReason }
        let session = session
        if let problem = await libraryProblem(in: session) { return problem }
        do {
            let icons = try await iconLibrary.add(
                vaultKey: key, current: libraryIcons,
                input: IconInput(label: label, dataUrl: dataUrl, sourceBytes: source))
            if session == self.session { libraryIcons = icons }
            requestSync()
            return nil
        } catch let error as IconLibraryError {
            return error.description
        } catch {
            return "Could not save icon"
        }
    }

    func renameLibraryIcon(id: String, label: String) async -> String? {
        let trimmed = label.trimmingCharacters(in: .whitespacesAndNewlines)
        return await changeLibrary { icons in
            icons.map { icon in
                guard icon.id == id else { return icon }
                var copy = icon
                copy.label = trimmed.isEmpty ? "Icon" : trimmed
                return copy
            }
        }
    }

    func removeLibraryIcon(id: String) async -> String? {
        await changeLibrary { $0.filter { $0.id != id } }
    }

    private func changeLibrary(_ change: ([LibraryIcon]) -> [LibraryIcon]) async -> String? {
        guard let key = keyForChanges else { return noChangesReason }
        let session = session
        if let problem = await libraryProblem(in: session) { return problem }
        let next = change(libraryIcons)
        do {
            try await iconLibrary.save(vaultKey: key, icons: next)
            if session == self.session { libraryIcons = next }
            requestSync()
            return nil
        } catch {
            return "Could not save icon"
        }
    }

    /// Icon downloads use Android's 5 s timeouts.
    private static let fetchIcon: ImportIcons.Fetch = { url in
        var request = URLRequest(url: url, timeoutInterval: 5)
        request.cachePolicy = .reloadIgnoringLocalCacheData
        guard let (data, response) = try? await URLSession.shared.data(for: request),
              let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode)
        else { return nil }
        return data
    }

    /// Writes that the UI fires and forgets (settings, reordering) run strictly in the order they
    /// were issued, so two quick changes can't land swapped.
    private func enqueue(_ work: @escaping @MainActor () async -> Void) {
        let previous = writeQueue
        writeQueue = Task {
            await previous?.value
            await work()
        }
    }

    private func persist(_ key: String, _ value: String) {
        enqueue { [repository] in try? await repository.setSetting(key, value) }
    }

    /// Waits for queued writes (tests, and anything that must read them back).
    func waitForPendingWrites() async { await writeQueue?.value }

    // MARK: Lifecycle

    /// Auto-lock after the app has been in the background longer than the timeout.
    func scenePhaseChanged(_ newPhase: ScenePhase, now: Date = Date()) {
        switch newPhase {
        case .background:
            backgroundedAt = now
        case .active:
            if phase == .unlocked,
               AutoLock.shouldLock(backgroundedAt: backgroundedAt, now: now, timeout: lockTimeout) {
                lock()
            }
            backgroundedAt = nil
        default:
            break
        }
    }

    // MARK: Feedback

    func showToast(_ message: String) {
        toast = message
        toastTask?.cancel()
        toastTask = Task {
            try? await Task.sleep(for: .seconds(2.5))
            if !Task.isCancelled { toast = nil }
        }
    }

    /// Copy what a tap on `entry` hands out right now: the current code, or the next one in the last
    /// seconds when "Show upcoming code" is on.
    func copyCode(of entry: VaultEntry, now: Date = Date()) {
        guard let pick = LiveCode(entry: entry, now: Int64(now.timeIntervalSince1970))
            .toCopy(showNextCode: showNextCode) else { return }
        Clipboard.copy(pick.code)
        showToast("\(pick.isNext ? "Next code" : "Code") copied — clears in \(Int(Clipboard.clearAfter))s")
        Task { await recordUse(of: entry) }
    }

    func copySecret(of entry: VaultEntry) {
        Clipboard.copy(entry.secret)
        showToast("Secret key copied — clears in \(Int(Clipboard.clearAfter))s")
    }
}

// MARK: - Bootstrap

extension AppModel {
    /// Builds the model on the real on-disk database, or an in-memory one for UI tests
    /// (`-uitest-inmemory`) so each run starts from a fresh, un-set-up vault.
    static func bootstrap(arguments: [String] = ProcessInfo.processInfo.arguments) throws -> AppModel {
        let db: AppDatabase
        if arguments.contains("-uitest-inmemory") {
            db = try AppDatabase.inMemory()
        } else {
            let dir = try FileManager.default
                .url(for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
                .appendingPathComponent("PsTotp", isDirectory: true)
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            // The Android app excludes everything from cloud backup / device transfer; do the same.
            var values = URLResourceValues()
            values.isExcludedFromBackup = true
            var mutableDir = dir
            try mutableDir.setResourceValues(values)
            db = try AppDatabase.open(at: dir.appendingPathComponent("pstotp.db"))
        }
        let repository = VaultRepository(db: db)
        let biometrics = KeychainBiometricKeyStore()
        // UI tests must never touch the real Keychain or network.
        let inMemory = arguments.contains("-uitest-inmemory")
        let secrets: SecretStore = inMemory ? InMemorySecretStore() : KeychainSecretStore()
        let server = makeServerSession(db: db, repository: repository, biometrics: biometrics, secrets: secrets,
                                       transport: URLSessionTransport())
        return AppModel(repository: repository, iconLibrary: IconLibraryRepository(db: db), biometrics: biometrics, server: server)
    }
}
