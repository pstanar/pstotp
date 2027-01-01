import Foundation
import Testing
@testable import PsTotpCore

/// Values that crashed the process instead of being refused. A failure here takes the whole test run with it.
@Suite("Oversized values")
struct OversizedValueTests {

    /// Validation refuses such a period, but an entry stored or synced before it did must still be shown.
    @Test(arguments: [Int.max, Int.max - 1_000])
    func anEntryWithAHugePeriodDoesNotCrashTheCard(period: Int) {
        let entry = VaultEntry(id: "a", issuer: "I", accountName: "A", secret: "JBSWY3DPEHPK3PXP", period: period)

        let live = LiveCode(entry: entry, now: 1_800_000_000)

        #expect(live.code == entry.code(at: 1_800_000_000))
        #expect(live.nextCode == nil)
        #expect(live.preview(enabled: true) == nil)
    }

    /// The server sends these before anyone has signed in.
    @Test(arguments: [(4_194_304, 2, 1), (Int.max, 2, 1), (32, Int.max, 1), (32, 2, Int.max)])
    func hugeKeyDerivationSettingsAreRefused(memoryMb: Int, iterations: Int, parallelism: Int) {
        #expect(throws: CryptoError.self) {
            try Argon2.hash(password: "pw", salt: Data(repeating: 1, count: 16),
                            memoryMb: memoryMb, iterations: iterations, parallelism: parallelism)
        }
    }
}
