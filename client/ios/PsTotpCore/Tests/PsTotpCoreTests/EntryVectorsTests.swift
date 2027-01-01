import Foundation
import Testing
@testable import PsTotpCore

/// The rules for an account, however it arrives. Web (`EntryVectors.test.ts`) and Android
/// (`EntryVectorsTest.kt`) run the same file.
@Suite("Shared entry vectors")
struct EntryVectorsTests {

    private static let vectorsUrl = URL(fileURLWithPath: #filePath)
        .appending(path: "../../../../../web/src/tests/vectors/entry-vectors.json").standardized

    @Test func everyVectorHasItsOutcome() throws {
        let cases = try #require(
            try JSONSerialization.jsonObject(with: Data(contentsOf: Self.vectorsUrl)) as? [[String: Any]])
        #expect(!cases.isEmpty)

        for vector in cases {
            let name = try #require(vector["name"] as? String)
            var entry = try #require(vector["entry"] as? [String: Any])
            entry["issuer"] = "I"
            entry["accountName"] = "A"
            let file = try JSONSerialization.data(withJSONObject: ["format": "pstotp-plain", "entries": [entry]])

            let expected: VaultExport.ImportResult
            if let valid = vector["valid"] as? [String: Any] {
                expected = .success([VaultEntryPlaintext(
                    issuer: "I", accountName: "A",
                    secret: try #require(valid["secret"] as? String),
                    algorithm: try #require(valid["algorithm"] as? String),
                    digits: try #require(valid["digits"] as? Int),
                    period: try #require(valid["period"] as? Int))])
            } else {
                expected = .success([], skipped: [SkippedEntry(
                    name: "I / A", reason: try #require(vector["error"] as? String))])
            }

            #expect(VaultExport.importAutoDetect(String(decoding: file, as: UTF8.self)) == expected, "\(name)")
        }
    }

    /// Aegis and 2FAS files hold their own numbers; a bad one must not turn into a default or a rounded value.
    @Test(arguments: ["\"30s\"", "30.5", "true", "86401"])
    func thirdPartyFilesRejectABadPeriod(period: String) {
        let aegis = #"{"version":1,"header":{},"db":{"entries":[{"type":"totp","name":"a","issuer":"E","info":{"secret":"JBSWY3DPEHPK3PXP","period":\#(period)}}]}}"#
        let twoFas = #"{"schemaVersion":4,"services":[{"secret":"JBSWY3DPEHPK3PXP","name":"E","otp":{"period":\#(period)}}]}"#
        func expected(_ name: String) -> VaultExport.ImportResult {
            .success([], skipped: [SkippedEntry(name: name, reason: "Period must be between 1 and 86400 seconds")])
        }

        #expect(VaultExport.importAutoDetect(aegis) == expected("E / a"))
        #expect(VaultExport.importAutoDetect(twoFas) == expected("E / E"))
    }
}
