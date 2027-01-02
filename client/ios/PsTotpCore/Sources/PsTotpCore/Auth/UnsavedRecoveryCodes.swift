import Foundation

/// New recovery codes that the user hasn't confirmed as saved yet, encrypted with the vault key. The server has
/// only their hashes and the old codes no longer work, so losing them would leave the account without a way to
/// recover it. Same format as Android's.
enum UnsavedRecoveryCodes {
    /// Associated data, so that nothing else encrypted with the vault key can pass for the codes.
    private static let context = Data("unsaved-recovery-codes".utf8)

    static func seal(_ codes: [String], vaultKey: Data) throws -> String {
        try AesGcm.encrypt(key: vaultKey, plaintext: Data(codes.joined(separator: "\n").utf8), associatedData: context)
            .base64EncodedString()
    }

    /// Empty when they don't open. Codes under another key belong to an account this device has left.
    static func open(_ stored: String, vaultKey: Data) -> [String] {
        guard let payload = Data(base64Encoded: stored),
              let plaintext = try? AesGcm.decrypt(key: vaultKey, payload: payload, associatedData: context) else { return [] }
        return String(decoding: plaintext, as: UTF8.self).components(separatedBy: "\n")
    }
}
