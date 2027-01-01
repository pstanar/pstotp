import Foundation
import Testing
@testable import PsTotpCore

/// One account that can't be used must not lose the rest: it is left out and listed, as on web and Android.
@Suite("Import: accounts left out")
struct ImportSkippingTests {
    private let secret = "JBSWY3DPEHPK3PXP"

    private func good(_ name: String) -> VaultEntryPlaintext {
        VaultEntryPlaintext(issuer: "Good", accountName: name, secret: secret)
    }

    @Test func aBadAccountIsListedAndTheRestAreImported() {
        let file = #"{"format":"pstotp-plain","entries":[{"issuer":"GitHub","accountName":"bob","secret":"nope!"},{"issuer":"Good","accountName":"a","secret":"JBSWY3DPEHPK3PXP"}]}"#

        #expect(VaultExport.importAutoDetect(file) == .success(
            [good("a")], skipped: [SkippedEntry(name: "GitHub / bob", reason: "Secret key is not valid Base32")]))
    }

    /// iOS accepted such a period before, so a backup it wrote can hold one.
    @Test func aBackupHoldingAPeriodOverADayStillRestores() throws {
        let entries = [
            VaultEntry(id: "1", issuer: "Good", accountName: "a", secret: secret),
            VaultEntry(id: "2", issuer: "Slow", accountName: "b", secret: secret, period: 100_000),
        ]
        let file = try VaultExport.exportEncrypted(entries: entries, password: "pw")

        #expect(try VaultExport.importEncrypted(file, password: "pw") == .success(
            [good("a")],
            skipped: [SkippedEntry(name: "Slow / b", reason: "Period must be between 1 and 86400 seconds")]))
    }

    @Test func badLinksAreListedByLineNumber() {
        let links = """
            otpauth://totp/Good:a?secret=\(secret)

            otpauth://hotp/Bank:b?secret=\(secret)&counter=1
            # a comment
            otpauth-migration://offline
            """

        #expect(VaultExport.importAutoDetect(links) == .success([good("a")], skipped: [
            SkippedEntry(name: "Link 2", reason: "Only TOTP is supported (not HOTP)"),
            SkippedEntry(name: "Link 3", reason: "Not an otpauth link"),
            SkippedEntry(name: "Link 4", reason: "Damaged Google Authenticator link"),
        ]))
    }

    /// Algorithm 4 is MD5; it used to be imported as SHA1, which gives wrong codes.
    @Test func googleAccountsThatWouldGiveWrongCodesAreListed() throws {
        let key = try Base32.decode(secret)
        func account(_ name: String, algorithm: Int, type: Int) -> Data {
            ProtoBuilder().bytes(1, key).string(2, name).string(3, "Bank")
                .varint(4, algorithm).varint(5, 1).varint(6, type).build()
        }
        let payload = ProtoBuilder()
            .bytes(1, account("md5", algorithm: 4, type: 2))
            .bytes(1, account("new", algorithm: 9, type: 2))
            .bytes(1, account("counter", algorithm: 1, type: 1))
            .bytes(1, account("unset", algorithm: 1, type: 0))
            .build()

        let result = VaultExport.importAutoDetect("otpauth-migration://offline?data=" + payload.base64EncodedString())

        #expect(result == .success([], skipped: [
            SkippedEntry(name: "Bank / counter", reason: "HOTP accounts are not supported"),
            SkippedEntry(name: "Bank / unset", reason: "Non-TOTP accounts are not supported"),
            SkippedEntry(name: "Bank / md5", reason: "Unsupported algorithm: MD5"),
            SkippedEntry(name: "Bank / new", reason: "Unsupported algorithm: number 9"),
        ]))
    }

    @Test func aegisAccountsThatAreNotTotpOrHaveNoSecretAreListed() {
        let file = #"{"version":1,"header":{},"db":{"entries":[{"type":"hotp","name":"c","issuer":"Bank","info":{"secret":"JBSWY3DPEHPK3PXP"}},{"type":"steam","name":"me","issuer":"Steam","info":{"secret":"JBSWY3DPEHPK3PXP"}},{"type":"totp","name":"n","issuer":"Empty","info":{}},{"type":"totp","name":"a","issuer":"Good","info":{"secret":"JBSWY3DPEHPK3PXP"}}]}}"#

        #expect(VaultExport.importAutoDetect(file) == .success([good("a")], skipped: [
            SkippedEntry(name: "Bank / c", reason: "HOTP accounts are not supported"),
            SkippedEntry(name: "Steam / me", reason: "STEAM accounts are not supported"),
            SkippedEntry(name: "Empty / n", reason: "Secret key is required"),
        ]))
    }

    /// HOTP and Steam accounts used to be imported as TOTP.
    @Test func twoFasAccountsThatAreNotTotpOrHaveNoSecretAreListed() {
        let file = #"{"schemaVersion":4,"services":[{"secret":"JBSWY3DPEHPK3PXP","name":"Bank","otp":{"account":"c","tokenType":"HOTP"}},{"secret":"JBSWY3DPEHPK3PXP","name":"Steam","otp":{"tokenType":"steam"}},{"name":"Empty"},{"secret":"JBSWY3DPEHPK3PXP","name":"Good","otp":{"account":"a","tokenType":"TOTP"}}]}"#

        #expect(VaultExport.importAutoDetect(file) == .success([good("a")], skipped: [
            SkippedEntry(name: "Bank / c", reason: "HOTP accounts are not supported"),
            SkippedEntry(name: "Steam", reason: "STEAM accounts are not supported"),
            SkippedEntry(name: "Empty / Empty", reason: "Secret key is required"),
        ]))
    }

    @Test func aFileWithNoAccountsSaysSo() {
        #expect(VaultExport.importAutoDetect(#"{"format":"pstotp-plain","entries":[]}"#)
            == .error("No accounts found in the file"))
    }
}
