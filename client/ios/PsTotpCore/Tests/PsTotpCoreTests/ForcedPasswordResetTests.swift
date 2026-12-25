import Foundation
import Testing
@testable import PsTotpCore

/// An administrator can force a password reset at any time; any request can be the first to hear of it.
@Suite("Forced password reset")
struct ForcedPasswordResetTests {
    private func refused(_ error: String) async -> ApiClient {
        let stub = StubTransport([.init(status: 403, body: #"{"error":"\#(error)"}"#)])
        let client = ApiClient(baseURL: "https://x.test/api", transport: stub)
        await client.setTokens(access: "AT", refresh: "RT")
        await #expect(throws: ApiError.http(status: 403, message: error)) {
            _ = try await VaultApi(client: client).fetchVault()
        }
        return client
    }

    @Test func theRefusalIsNoticed() async {
        #expect(await refused("Password reset required").passwordResetRequired)
    }

    @Test func noOtherRefusalIsTakenForOne() async {
        #expect(await refused("Account is disabled").passwordResetRequired == false)
    }

    @Test func itEndsWithTheSessionItBelongsTo() async {
        let client = ApiClient(baseURL: "https://x.test/api", transport: StubTransport([]))
        await client.requirePasswordReset()
        await client.clearTokens()
        #expect(await client.passwordResetRequired == false)
    }

    /// The server only sees verifiers, so only the client can insist on a different password.
    @Test func aForcedChangeRefusesTheCurrentPassword() {
        let same = "The new password must be different from the current one"
        #expect(PasswordPolicy.changeProblem(current: "old-password", new: "old-password", confirm: "old-password", mustDiffer: true) == same)
        #expect(PasswordPolicy.changeProblem(current: "old-password", new: "old-password", confirm: "old-password", mustDiffer: false) == nil)
        #expect(PasswordPolicy.changeProblem(current: "old-password", new: "new-password", confirm: "new-password", mustDiffer: true) == nil)
        #expect(PasswordPolicy.changeProblem(current: "a", new: "new-password", confirm: "other", mustDiffer: true) == "Passwords do not match")
        #expect(PasswordPolicy.changeProblem(current: "a", new: "short", confirm: "short", mustDiffer: true) == "Password must be at least 8 characters")
    }
}
