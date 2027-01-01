import Foundation

public enum EntryValidationError: Error, Equatable, CustomStringConvertible {
    case secretRequired
    case secretInvalid
    case digitsOutOfRange
    case periodInvalid
    case algorithmUnsupported(String)

    public var description: String {
        switch self {
        case .secretRequired: "Secret key is required"
        case .secretInvalid: "Secret key is not valid Base32"
        case .digitsOutOfRange:
            "Digits must be between \(EntryValidation.digitsRange.lowerBound) and \(EntryValidation.digitsRange.upperBound)"
        case .periodInvalid:
            "Period must be between \(EntryValidation.periodRange.lowerBound) and \(EntryValidation.periodRange.upperBound) seconds"
        case .algorithmUnsupported(let a): "Unsupported algorithm: \(a)"
        }
    }
}

/// An account an import left out, and why.
public struct SkippedEntry: Equatable, Sendable {
    public var name: String
    public var reason: String

    public init(name: String, reason: String) {
        self.name = name
        self.reason = reason
    }
}

/// Validation for new entries, whether typed in, scanned, or imported from a file.
///
/// An entry that could not produce codes is refused here, so that it is never stored. Web and Android have the
/// same rules, and all three are tested against `entry-vectors.json`.
public enum EntryValidation {
    public static let supportedAlgorithms = ["SHA1", "SHA256", "SHA512"]

    public static let digitsRange = 4...10
    /// Up to a day. Longer periods are no real TOTP accounts, and huge ones overflow.
    public static let periodRange = 1...86_400

    /// The form of a secret that every client can read: whitespace, "-" separators and "=" padding
    /// dropped, upper case.
    public static func normalizedSecret(_ raw: String) -> String {
        let kept = raw.unicodeScalars.filter {
            !($0.properties.isWhitespace || $0 == "-" || $0 == "=" || $0 == "\u{FEFF}")
        }
        return String(String.UnicodeScalarView(kept)).uppercased()
    }

    /// `text` as a number when it is made of digits only; nil for "", "+6", "6.5", "8x" or one too large.
    static func wholeNumber(_ text: String) -> Int? {
        text.allSatisfy { $0.isASCII && $0.isNumber } ? Int(text) : nil
    }

    /// Check an already-built entry (e.g. from `OtpauthUri.parse` or an import), returning it with
    /// a normalised secret and algorithm.
    public static func validated(_ entry: VaultEntryPlaintext) throws -> VaultEntryPlaintext {
        let secret = normalizedSecret(entry.secret)
        guard !secret.isEmpty else { throw EntryValidationError.secretRequired }
        guard let key = try? Base32.decode(secret), !key.isEmpty else { throw EntryValidationError.secretInvalid }
        guard digitsRange.contains(entry.digits) else { throw EntryValidationError.digitsOutOfRange }
        guard periodRange.contains(entry.period) else { throw EntryValidationError.periodInvalid }
        let algorithm = entry.algorithm.uppercased()
        guard supportedAlgorithms.contains(algorithm) else {
            throw EntryValidationError.algorithmUnsupported(entry.algorithm)
        }
        var result = entry
        result.secret = secret
        result.algorithm = algorithm
        return result
    }

    /// Splits an import into the usable accounts and the ones left out, so that one bad account does not
    /// lose the rest. The accounts the parser already left out come first in the skipped ones.
    static func partition(
        _ entries: [VaultEntryPlaintext], leftOut: [SkippedEntry] = []
    ) -> (valid: [VaultEntryPlaintext], skipped: [SkippedEntry]) {
        var valid = [VaultEntryPlaintext]()
        var skipped = leftOut
        for entry in entries {
            do { valid.append(try validated(entry)) }
            catch {
                skipped.append(SkippedEntry(
                    name: skippedName(issuer: entry.issuer, accountName: entry.accountName), reason: "\(error)"))
            }
        }
        return (valid, skipped)
    }

    /// How a left-out account is named to the user.
    static func skippedName(issuer: String, accountName: String) -> String {
        let name = [issuer, accountName].filter { !$0.isEmpty }.joined(separator: " / ")
        return name.isEmpty ? "An account" : name
    }

    /// An entry after the Edit screen: issuer and account are trimmed, a blank issuer becomes
    /// "Unknown" (as on Android), and everything else — secret, algorithm, digits, period, icon,
    /// id, order — is untouched.
    public static func edited(_ entry: VaultEntry, issuer: String, accountName: String) -> VaultEntry {
        edited(entry, issuer: issuer, accountName: accountName, icon: entry.icon)
    }

    /// As above, and the icon becomes `icon` (nil clears it).
    public static func edited(_ entry: VaultEntry, issuer: String, accountName: String, icon: String?) -> VaultEntry {
        var result = entry
        result.icon = icon
        result.issuer = issuerOrUnknown(issuer)
        result.accountName = accountName.trimmingCharacters(in: .whitespacesAndNewlines)
        return result
    }

    /// Build an entry from the manual-entry form fields (digits/period arrive as typed text).
    public static func manualEntry(
        issuer: String,
        accountName: String,
        secret: String,
        algorithm: String,
        digits: String,
        period: String,
        icon: String? = nil
    ) throws -> VaultEntryPlaintext {
        // A missing secret is reported first, as the form reads top-down.
        if normalizedSecret(secret).isEmpty { throw EntryValidationError.secretRequired }
        guard let d = wholeNumber(digits.trimmingCharacters(in: .whitespaces)), digitsRange.contains(d) else {
            throw EntryValidationError.digitsOutOfRange
        }
        guard let p = wholeNumber(period.trimmingCharacters(in: .whitespaces)), periodRange.contains(p) else {
            throw EntryValidationError.periodInvalid
        }
        return try validated(VaultEntryPlaintext(
            issuer: issuerOrUnknown(issuer),
            accountName: accountName.trimmingCharacters(in: .whitespacesAndNewlines),
            secret: secret,
            algorithm: algorithm,
            digits: d,
            period: p,
            icon: icon))
    }

    /// Trimmed, with a blank issuer becoming "Unknown" (as on Android).
    private static func issuerOrUnknown(_ issuer: String) -> String {
        let trimmed = issuer.trimmed
        return trimmed.isEmpty ? "Unknown" : trimmed
    }
}
