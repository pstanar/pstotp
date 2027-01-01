import Foundation

public enum OtpauthError: Error, Equatable, CustomStringConvertible {
    case notOtpauth
    case unsupportedType
    case missingSecret
    case unsupportedAlgorithm(String)
    case digitsOutOfRange
    case invalidPeriod

    public var description: String {
        switch self {
        case .notOtpauth: "Not an otpauth URI"
        case .unsupportedType: "Only TOTP is supported (not HOTP)"
        case .missingSecret: "Missing secret parameter"
        case .unsupportedAlgorithm(let a): "Unsupported algorithm: \(a)"
        case .digitsOutOfRange: EntryValidationError.digitsOutOfRange.description
        case .invalidPeriod: EntryValidationError.periodInvalid.description
        }
    }
}

/// Parse and build otpauth:// URIs.
/// Format: otpauth://totp/[Issuer:]Account?secret=X&issuer=X&algorithm=SHA1&digits=6&period=30
public enum OtpauthUri {

    public static func parse(_ uriString: String) throws -> VaultEntryPlaintext {
        guard let components = URLComponents(string: uriString), components.scheme == "otpauth" else {
            throw OtpauthError.notOtpauth
        }
        guard components.host == "totp" else { throw OtpauthError.unsupportedType }

        var path = components.path   // percent-decoded, so "Issuer%3AAccount" is split below too
        if path.hasPrefix("/") { path.removeFirst() }

        let query = QueryParameters(components.percentEncodedQuery)
        guard let secret = query["secret"] else { throw OtpauthError.missingSecret }

        let (issuer, accountName) = resolveLabel(path, queryIssuer: query["issuer"])

        let algorithm = query["algorithm"]?.uppercased() ?? "SHA1"
        guard EntryValidation.supportedAlgorithms.contains(algorithm) else {
            throw OtpauthError.unsupportedAlgorithm(algorithm)
        }

        let digits = number(query["digits"], fallback: 6)
        guard EntryValidation.digitsRange.contains(digits) else { throw OtpauthError.digitsOutOfRange }

        let period = number(query["period"], fallback: 30)
        guard EntryValidation.periodRange.contains(period) else { throw OtpauthError.invalidPeriod }

        return VaultEntryPlaintext(
            issuer: issuer,
            accountName: accountName,
            secret: secret.uppercased().replacingOccurrences(of: " ", with: ""),
            algorithm: algorithm,
            digits: digits,
            period: period
        )
    }

    /// A numeric parameter: `fallback` when absent, and -1 (which no range accepts) when present but no number.
    /// `digits=8x` quietly becoming 6 would give wrong codes with no hint why.
    private static func number(_ value: String?, fallback: Int) -> Int {
        guard let value else { return fallback }
        return EntryValidation.wholeNumber(value.trimmingCharacters(in: .whitespaces)) ?? -1
    }

    /// Split a decoded otpauth label into issuer and account name.
    ///
    /// - `issuer` query param present: it is the issuer, and the label is the account name —
    ///   except a redundant `<issuer>:` prefix (case-insensitive), which is stripped. A colon that
    ///   belongs to the account name itself ("bob: work") therefore survives.
    /// - no `issuer` param: the first colon separates "Issuer:Account".
    ///
    /// Kept identical to the Android (`OtpauthUri.resolveLabel`) and web (`resolveOtpauthLabel`)
    /// implementations.
    static func resolveLabel(_ label: String, queryIssuer: String?) -> (issuer: String, accountName: String) {
        let colon = label.firstIndex(of: ":")

        if let queryIssuer, !queryIssuer.isBlank {
            if let colon, label[..<colon].trimmed.caseInsensitiveCompare(queryIssuer.trimmed) == .orderedSame {
                return (queryIssuer, label[label.index(after: colon)...].trimmed)
            }
            return (queryIssuer, label)
        }
        guard let colon else { return ("", label) }
        return (label[..<colon].trimmed, label[label.index(after: colon)...].trimmed)
    }

    public static func build(_ entry: VaultEntryPlaintext) -> String {
        var params = ["secret=\(encode(entry.secret))"]
        if !entry.issuer.isEmpty { params.append("issuer=\(encode(entry.issuer))") }
        params.append("algorithm=\(entry.algorithm)")
        params.append("digits=\(entry.digits)")
        params.append("period=\(entry.period)")
        return "otpauth://totp/\(encode(labelFor(issuer: entry.issuer, accountName: entry.accountName)))?\(params.joined(separator: "&"))"
    }

    /// The label to write for an account. Normally just the account name (the issuer travels in the `issuer`
    /// parameter). An account that has no issuer but contains a colon would be split on read ("a:b" read back as
    /// issuer "a", account "b"), so it is written with an empty issuer in front: ":a:b", which every reader splits
    /// back into an empty issuer and "a:b". Kept identical to Android's `OtpauthUri.labelFor` and web's `otpauthLabel`.
    static func labelFor(issuer: String, accountName: String) -> String {
        issuer.isEmpty && accountName.contains(":") ? ":" + accountName : accountName
    }

    /// Percent-encode everything except RFC 3986 unreserved characters plus `!'()*`
    /// (same set as Android's `Uri.encode`).
    private static let allowed: CharacterSet = {
        var set = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
        set.insert(charactersIn: "_-!.~'()*")
        return set
    }()

    private static func encode(_ s: String) -> String {
        s.addingPercentEncoding(withAllowedCharacters: allowed) ?? s
    }
}

/// Decoded query-string lookup: first occurrence wins, `+` means space, as on Android.
struct QueryParameters {
    private let pairs: [(String, String)]

    init(_ rawQuery: String?) {
        guard let rawQuery, !rawQuery.isEmpty else { pairs = []; return }
        pairs = rawQuery.split(separator: "&", omittingEmptySubsequences: true).map { part in
            let kv = part.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            let key = Self.decode(String(kv[0]))
            let value = kv.count > 1 ? Self.decode(String(kv[1])) : ""
            return (key, value)
        }
    }

    subscript(key: String) -> String? {
        pairs.first { $0.0 == key }?.1
    }

    private static func decode(_ s: String) -> String {
        let spaced = s.replacingOccurrences(of: "+", with: " ")
        return spaced.removingPercentEncoding ?? spaced
    }
}
