import CryptoKit
import Foundation

/// Vault export/import in multiple formats. Matches the web client's import-export.tsx and the
/// Android `VaultExport`.
///
/// `exportEncrypted` / `importEncrypted` run Argon2 (64 MB, ~100+ ms) synchronously: call them off
/// the main actor, as `VaultRepository` does for setup and unlock.
public enum VaultExport {
    public enum ImportResult: Equatable, Sendable {
        /// The usable accounts, and the ones left out.
        case success([VaultEntryPlaintext], skipped: [SkippedEntry] = [])
        case needsPassword
        case error(String)
    }

    public enum ExportError: Error, Equatable {
        case malformedEncryptedExport
        case wrongPasswordOrCorrupt
    }

    // MARK: Export

    /// Encrypted JSON: `{ version, format, salt, ciphertext, nonce }` (base64 fields).
    public static func exportEncrypted(entries: [VaultEntry], password: String) throws -> String {
        let plain = try JSONSerialization.data(withJSONObject: entriesToJson(entries), options: [.withoutEscapingSlashes])

        let salt = KeyDerivation.generateSalt()
        let encKey = try exportKey(password: password, salt: salt)
        let encrypted = try AesGcm.encrypt(key: encKey, plaintext: plain)

        let nonce = encrypted.prefix(AesGcm.nonceSize)
        let ciphertext = encrypted.dropFirst(AesGcm.nonceSize)

        return try serialize([
            "version": 1,
            "format": "pstotp-export",
            "salt": salt.base64EncodedString(),
            "ciphertext": Data(ciphertext).base64EncodedString(),
            "nonce": Data(nonce).base64EncodedString(),
        ])
    }

    /// Plain (unencrypted) JSON.
    public static func exportPlain(entries: [VaultEntry]) throws -> String {
        try serialize([
            "version": 1,
            "format": "pstotp-plain",
            "entries": entriesToJson(entries),
        ])
    }

    /// otpauth:// URIs, one per line.
    public static func exportOtpauthUris(entries: [VaultEntry]) -> String {
        entries.map { OtpauthUri.build($0.plaintext) }.joined(separator: "\n")
    }

    // MARK: Import

    /// Auto-detects otpauth:// and otpauth-migration:// (Google) links, one per line, pstotp-plain /
    /// pstotp-export, Aegis plain JSON and 2FAS JSON. Every account is validated (see `EntryValidation`);
    /// one that couldn't produce codes is left out and listed, and the rest are imported.
    public static func importAutoDetect(_ content: String) -> ImportResult {
        let trimmed = content.trimmingCharacters(in: .whitespacesAndNewlines)

        if trimmed.hasPrefix("otpauth://") || trimmed.hasPrefix("otpauth-migration://") {
            return parseLinks(trimmed)
        }

        guard let json = (try? JSONSerialization.jsonObject(with: Data(trimmed.utf8))) as? JSONObject else {
            return .error("Unrecognized file format")
        }
        let format = json.optString("format")

        if format == "pstotp-export" && json.has("ciphertext") { return .needsPassword }

        if format == "pstotp-plain", let array = json.optArray("entries") {
            do { return checked(try jsonArrayToPlaintexts(array)) }
            catch { return .error("Invalid PsTotp export: \(error)") }
        }

        var skipped = [SkippedEntry]()
        let thirdParty = ExternalImports.tryParseAegis(json, skipped: &skipped)
            ?? ExternalImports.tryParse2Fas(json, skipped: &skipped)
        guard let thirdParty else { return .error("Unrecognized file format") }
        return checked(thirdParty, leftOut: skipped)
    }

    /// Reads links, one per line. A line that can't be used is reported by its number (blank lines are not
    /// counted), and the rest are still read.
    private static func parseLinks(_ content: String) -> ImportResult {
        var parsed = [VaultEntryPlaintext]()
        var skipped = [SkippedEntry]()
        let lines = content.components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
        for (index, line) in lines.enumerated() {
            func reject(_ reason: String) {
                skipped.append(SkippedEntry(name: "Link \(index + 1)", reason: reason))
            }
            if line.hasPrefix("otpauth-migration://") {
                if let found = try? ExternalImports.tryParseGoogleAuthMigration(line, skipped: &skipped) {
                    parsed += found
                } else {
                    reject("Damaged Google Authenticator link")
                }
            } else if line.hasPrefix("otpauth://") {
                do { parsed.append(try OtpauthUri.parse(line)) }
                catch { reject("\(error)") }
            } else {
                reject("Not an otpauth link")
            }
        }
        return checked(parsed, leftOut: skipped)
    }

    private static func checked(_ entries: [VaultEntryPlaintext], leftOut: [SkippedEntry] = []) -> ImportResult {
        let (valid, skipped) = EntryValidation.partition(entries, leftOut: leftOut)
        return valid.isEmpty && skipped.isEmpty
            ? .error("No accounts found in the file")
            : .success(valid, skipped: skipped)
    }

    /// Import an encrypted export with its password. Entries that couldn't produce codes are left out and
    /// listed.
    public static func importEncrypted(_ content: String, password: String) throws -> ImportResult {
        guard let json = (try? JSONSerialization.jsonObject(with: Data(content.utf8))) as? JSONObject,
              let saltB64 = json["salt"] as? String, let salt = Data(base64Encoded: saltB64),
              let ctB64 = json["ciphertext"] as? String, let ciphertext = Data(base64Encoded: ctB64),
              let nonceB64 = json["nonce"] as? String, let nonce = Data(base64Encoded: nonceB64)
        else { throw ExportError.malformedEncryptedExport }

        let encKey = try exportKey(password: password, salt: salt)

        let plain: Data
        do { plain = try AesGcm.decrypt(key: encKey, payload: nonce + ciphertext) }
        catch { throw ExportError.wrongPasswordOrCorrupt }

        guard let array = (try? JSONSerialization.jsonObject(with: plain)) as? [Any] else {
            throw ExportError.malformedEncryptedExport
        }
        return checked(try jsonArrayToPlaintexts(array))
    }

    /// The same derivation as the vault's password envelope (Argon2id → HKDF), as on web/Android.
    private static func exportKey(password: String, salt: Data) throws -> Data {
        KeyDerivation.deriveEnvelopeKey(
            authKey: try KeyDerivation.derivePasswordAuthKey(password: password, salt: salt))
    }

    // MARK: JSON shape

    private static func serialize(_ object: JSONObject) throws -> String {
        let data = try JSONSerialization.data(
            withJSONObject: object, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
        return String(decoding: data, as: UTF8.self)
    }

    private static func entriesToJson(_ entries: [VaultEntry]) -> [JSONObject] {
        entries.map(\.plaintext.jsonObject)
    }

    private static func jsonArrayToPlaintexts(_ array: [Any]) throws -> [VaultEntryPlaintext] {
        try array.map { element in
            var obj = element as? JSONObject ?? [:]
            // Missing text becomes empty, and validation says what an account without a secret lacks.
            for key in ["issuer", "accountName", "secret"] where !(obj[key] is String) { obj[key] = "" }
            guard let plaintext = VaultEntryPlaintext(json: obj) else { throw ExportError.malformedEncryptedExport }
            return plaintext
        }
    }
}

/// The export formats offered in Settings, as on Android.
public enum ExportFormat: CaseIterable, Sendable {
    case encrypted, plain, otpauth

    public var label: String {
        switch self {
        case .encrypted: "Encrypted"
        case .plain: "Plain JSON"
        case .otpauth: "otpauth:// URIs"
        }
    }

    /// Plain formats put the TOTP secrets in the file in the clear.
    public var revealsSecrets: Bool { self != .encrypted }

    public var needsPassword: Bool { self == .encrypted }

    public var fileName: String { self == .otpauth ? "pstotp-export.txt" : "pstotp-export.json" }

    /// The file's contents. Encrypted runs Argon2: call it off the main actor.
    public func export(entries: [VaultEntry], password: String) throws -> String {
        switch self {
        case .encrypted: try VaultExport.exportEncrypted(entries: entries, password: password)
        case .plain: try VaultExport.exportPlain(entries: entries)
        case .otpauth: VaultExport.exportOtpauthUris(entries: entries)
        }
    }
}
